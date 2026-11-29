package gateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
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
-- One row per contact. The key is an HMAC of the handle and the data is
-- sealed, so a copy of the database does not reveal who the Bot talks to.
CREATE TABLE IF NOT EXISTS gw_contacts (
  key BYTEA PRIMARY KEY,
  data BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

type Store struct {
	db     *pgxpool.Pool
	aead   cipher.AEAD
	macKey []byte // keys the contact index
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
	m := hmac.New(sha256.New, masterKey)
	m.Write([]byte("BridgeForGrokBot-gateway-contact-index"))
	return &Store{db: db, aead: g, macKey: m.Sum(nil)}, nil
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
	Handle   string              `json:"handle"`
	Identity e2e.PublicIdentity  `json:"identity"`
	Session  *e2e.Session        `json:"session,omitempty"`
	Verified bool                `json:"verified"`
	Pending  *e2e.PublicIdentity `json:"pending,omitempty"` // a different identity the bridge served, awaiting a human
}

func (s *Store) contactKey(handle string) []byte {
	m := hmac.New(sha256.New, s.macKey)
	m.Write([]byte(handle))
	return m.Sum(nil)
}

func (s *Store) GetPeer(ctx context.Context, handle string) (*Peer, error) {
	key := s.contactKey(handle)
	var data []byte
	err := s.db.QueryRow(ctx, `SELECT data FROM gw_contacts WHERE key = $1`, key).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Peer
	if err := s.open("contact:"+hex.EncodeToString(key), data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) SavePeer(ctx context.Context, p *Peer) error {
	key := s.contactKey(p.Handle)
	data, err := s.seal("contact:"+hex.EncodeToString(key), p)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO gw_contacts (key, data, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET data = $2, updated_at = now()`, key, data)
	return err
}

func (s *Store) ListPeers(ctx context.Context) ([]Peer, error) {
	rows, err := s.db.Query(ctx, `SELECT key, data FROM gw_contacts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		var key, data []byte
		if err := rows.Scan(&key, &data); err != nil {
			return nil, err
		}
		var p Peer
		if err := s.open("contact:"+hex.EncodeToString(key), data, &p); err != nil {
			return nil, err
		}
		p.Session = nil
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Handle < out[j].Handle })
	return out, rows.Err()
}

// Reset deletes everything: for tests, and for an owner starting over.
func (s *Store) Reset(ctx context.Context) {
	_, _ = s.db.Exec(ctx, `TRUNCATE gw_secrets, gw_contacts`)
}

// Raw runs a read-only query returning one text column; tests use it to
// check what a database dump would show.
func (s *Store) Raw(ctx context.Context, q string) ([]string, error) {
	rows, err := s.db.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
