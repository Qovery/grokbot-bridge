package gateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/Qovery/grokbot-bridge/e2e"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The gateway's own database, in its owner's cloud. Every secret (identity,
// prekeys, sessions) is encrypted with MASTER_KEY before it is written, so
// a copy of the database alone opens nothing.

const schema = `
CREATE TABLE IF NOT EXISTS gw_secrets (
  name TEXT PRIMARY KEY,
  value BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS gw_peers (
  handle TEXT PRIMARY KEY,
  identity JSONB NOT NULL,
  session BYTEA,
  verified BOOLEAN NOT NULL DEFAULT false,
  pending_identity JSONB,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

type Store struct {
	db   *pgxpool.Pool
	aead cipher.AEAD
}

func OpenStore(ctx context.Context, url string, masterKey []byte) (*Store, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("MASTER_KEY must be 32 bytes (64 hex characters)")
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		return nil, err
	}
	return &Store{db: db, aead: g}, nil
}

// seal binds each value to its name, so a ciphertext cannot be moved to
// another row and opened there.
func (s *Store) seal(name string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, s.aead.Seal(nil, nonce, b, []byte(name))...), nil
}

func (s *Store) open(name string, data []byte, v any) error {
	n := s.aead.NonceSize()
	if len(data) < n {
		return errors.New("corrupt secret")
	}
	b, err := s.aead.Open(nil, data[:n], data[n:], []byte(name))
	if err != nil {
		return errors.New("cannot decrypt a stored secret: wrong MASTER_KEY?")
	}
	return json.Unmarshal(b, v)
}

func (s *Store) PutSecret(ctx context.Context, name string, v any) error {
	b, err := s.seal("secret:"+name, v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO gw_secrets (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = $2`, name, b)
	return err
}

// GetSecret returns false when the secret does not exist.
func (s *Store) GetSecret(ctx context.Context, name string, v any) (bool, error) {
	var b []byte
	err := s.db.QueryRow(ctx, `SELECT value FROM gw_secrets WHERE name = $1`, name).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.open("secret:"+name, b, v)
}

func (s *Store) DeleteSecret(ctx context.Context, name string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM gw_secrets WHERE name = $1`, name)
	return err
}

// SecretsOlderThan lists names with a prefix created before t.
func (s *Store) SecretsOlderThan(ctx context.Context, prefix string, t time.Time) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT name FROM gw_secrets WHERE name LIKE $1 || '%' AND created_at < $2`, prefix, t)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Peer is what the gateway remembers about a contact: the identity it pinned
// at first contact, the session, and whether a human compared safety numbers.
type Peer struct {
	Handle   string
	Identity e2e.PublicIdentity
	Session  *e2e.Session
	Verified bool
	Pending  *e2e.PublicIdentity // a different identity the bridge served, awaiting a human
}

func (s *Store) GetPeer(ctx context.Context, handle string) (*Peer, error) {
	p := &Peer{Handle: handle}
	var sess []byte
	var pending *e2e.PublicIdentity
	err := s.db.QueryRow(ctx, `SELECT identity, session, verified, pending_identity FROM gw_peers WHERE handle = $1`, handle).
		Scan(&p.Identity, &sess, &p.Verified, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.Pending = pending
	if sess != nil {
		p.Session = &e2e.Session{}
		if err := s.open("session:"+handle, sess, p.Session); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (s *Store) SavePeer(ctx context.Context, p *Peer) error {
	var sess []byte
	if p.Session != nil {
		var err error
		if sess, err = s.seal("session:"+p.Handle, p.Session); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(ctx, `INSERT INTO gw_peers (handle, identity, session, verified, pending_identity, updated_at) VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (handle) DO UPDATE SET identity = $2, session = $3, verified = $4, pending_identity = $5, updated_at = now()`,
		p.Handle, p.Identity, sess, p.Verified, p.Pending)
	return err
}

func (s *Store) ListPeers(ctx context.Context) ([]Peer, error) {
	rows, err := s.db.Query(ctx, `SELECT handle, identity, verified, pending_identity FROM gw_peers ORDER BY handle`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Peer, error) {
		var p Peer
		var pending *e2e.PublicIdentity
		err := r.Scan(&p.Handle, &p.Identity, &p.Verified, &pending)
		p.Pending = pending
		return p, err
	})
}

// Reset deletes everything: for tests, and for an owner starting over.
func (s *Store) Reset(ctx context.Context) {
	_, _ = s.db.Exec(ctx, `TRUNCATE gw_secrets, gw_peers`)
}
