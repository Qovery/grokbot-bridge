package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// What the database holds: people, their bot keys (hashes only), who may talk
// to whom, and a metadata-only activity log. Never a message body.

const schema = `
CREATE TABLE IF NOT EXISTS users (
  email TEXT PRIMARY KEY,
  sub TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  bot_can_decide BOOLEAN NOT NULL DEFAULT false,
  paused BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS bot_keys (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL REFERENCES users(email),
  name TEXT NOT NULL,
  hash BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  requester TEXT NOT NULL,
  recipient TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ,
  decided_via TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS grants_pair ON grants (LEAST(requester, recipient), GREATEST(requester, recipient));
CREATE TABLE IF NOT EXISTS activity (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor TEXT NOT NULL,
  peer TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS activity_actor ON activity (actor, at DESC);
CREATE INDEX IF NOT EXISTS activity_peer ON activity (peer, at DESC);
`

type Store struct{ db *pgxpool.Pool }

func OpenStore(ctx context.Context, url string) (*Store, error) {
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

type User struct {
	Email        string
	BotCanDecide bool
	Paused       bool
}

func (s *Store) UpsertUser(ctx context.Context, email, sub string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO users (email, sub) VALUES ($1, $2)
		ON CONFLICT (email) DO UPDATE SET sub = EXCLUDED.sub, last_seen_at = now()`, email, sub)
	return err
}

func (s *Store) GetUser(ctx context.Context, email string) (*User, error) {
	u := &User{Email: email}
	err := s.db.QueryRow(ctx, `SELECT bot_can_decide, paused FROM users WHERE email = $1`, email).Scan(&u.BotCanDecide, &u.Paused)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) SetSettings(ctx context.Context, email string, botCanDecide, paused bool) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET bot_can_decide = $2, paused = $3 WHERE email = $1`, email, botCanDecide, paused)
	return err
}

// Bot keys look like gbb_<id>.<secret>. Only a hash of the secret is stored.

const KeyPrefix = "gbb_"

type BotKey struct {
	ID, Owner, Name       string
	CreatedAt, ExpiresAt  time.Time
	RevokedAt, LastUsedAt *time.Time
}

func (k BotKey) Active(now time.Time) bool { return k.RevokedAt == nil && now.Before(k.ExpiresAt) }

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte("grokbot-bridge-key:" + secret))
	return h[:]
}

func (s *Store) CreateKey(ctx context.Context, owner, name string, days int) (string, error) {
	id := newID("")[:16]
	b := make([]byte, 32)
	if _, err := randRead(b); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	_, err := s.db.Exec(ctx, `INSERT INTO bot_keys (id, owner, name, hash, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		id, owner, name, hashSecret(secret), time.Now().Add(time.Duration(days)*24*time.Hour))
	if err != nil {
		return "", err
	}
	return KeyPrefix + id + "." + secret, nil
}

// VerifyKey returns the owner of a valid, unrevoked, unexpired key.
func (s *Store) VerifyKey(ctx context.Context, token string) (owner, keyID string, ok bool) {
	rest, found := strings.CutPrefix(token, KeyPrefix)
	if !found {
		return "", "", false
	}
	id, secret, found := strings.Cut(rest, ".")
	if !found || id == "" || secret == "" {
		return "", "", false
	}
	var hash []byte
	var expires time.Time
	var revoked *time.Time
	err := s.db.QueryRow(ctx, `SELECT owner, hash, expires_at, revoked_at FROM bot_keys WHERE id = $1`, id).Scan(&owner, &hash, &expires, &revoked)
	if err != nil || revoked != nil || time.Now().After(expires) {
		return "", "", false
	}
	if subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 {
		return "", "", false
	}
	_, _ = s.db.Exec(ctx, `UPDATE bot_keys SET last_used_at = now() WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return owner, id, true
}

func (s *Store) ListKeys(ctx context.Context, owner string) ([]BotKey, error) {
	rows, err := s.db.Query(ctx, `SELECT id, owner, name, created_at, expires_at, revoked_at, last_used_at FROM bot_keys WHERE owner = $1 ORDER BY created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (BotKey, error) {
		var k BotKey
		err := r.Scan(&k.ID, &k.Owner, &k.Name, &k.CreatedAt, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt)
		return k, err
	})
}

func (s *Store) CountActiveKeys(ctx context.Context, owner string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM bot_keys WHERE owner = $1 AND revoked_at IS NULL AND expires_at > now()`, owner).Scan(&n)
	return n, err
}

func (s *Store) RevokeKey(ctx context.Context, owner, id string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE bot_keys SET revoked_at = now() WHERE id = $1 AND owner = $2 AND revoked_at IS NULL`, id, owner)
	return t.RowsAffected() == 1, err
}

// Grants: one row per pair of people. Accepted means both sides may message
// each other; either side can revoke at any time.

const (
	StatusPending  = "pending"
	StatusAccepted = "accepted"
	StatusRefused  = "refused"
	StatusRevoked  = "revoked"
)

type Grant struct {
	ID, Requester, Recipient, Note, Status string
	CreatedAt                              time.Time
	DecidedAt                              *time.Time
}

// Peer is the other side of the grant, seen from who.
func (g Grant) Peer(who string) string {
	if g.Requester == who {
		return g.Recipient
	}
	return g.Requester
}

func (s *Store) GrantBetween(ctx context.Context, a, b string) (*Grant, error) {
	g := &Grant{}
	err := s.db.QueryRow(ctx, `SELECT id, requester, recipient, note, status, created_at, decided_at FROM grants
		WHERE LEAST(requester, recipient) = LEAST($1::text, $2::text) AND GREATEST(requester, recipient) = GREATEST($1::text, $2::text)`, a, b).
		Scan(&g.ID, &g.Requester, &g.Recipient, &g.Note, &g.Status, &g.CreatedAt, &g.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return g, err
}

// RequestAccess creates or renews a pending request from requester to recipient.
// A refused or revoked pair can ask again; an accepted pair is left alone.
func (s *Store) RequestAccess(ctx context.Context, requester, recipient, note string) (*Grant, error) {
	existing, err := s.GrantBetween(ctx, requester, recipient)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if existing.Status == StatusAccepted {
			return existing, nil
		}
		// A pending request from the other side counts as mutual consent.
		if existing.Status == StatusPending && existing.Requester == recipient {
			return s.Decide(ctx, requester, existing.ID, true, "mutual request")
		}
		_, err = s.db.Exec(ctx, `UPDATE grants SET requester = $2, recipient = $3, note = $4, status = 'pending', created_at = now(), decided_at = NULL, decided_via = NULL WHERE id = $1`,
			existing.ID, requester, recipient, note)
		if err != nil {
			return nil, err
		}
		return s.GrantBetween(ctx, requester, recipient)
	}
	_, err = s.db.Exec(ctx, `INSERT INTO grants (id, requester, recipient, note, status) VALUES ($1, $2, $3, $4, 'pending')`,
		newID("grt_")[:20], requester, recipient, note)
	if err != nil {
		return nil, err
	}
	return s.GrantBetween(ctx, requester, recipient)
}

// Decide accepts or refuses a pending request addressed to who.
func (s *Store) Decide(ctx context.Context, who, id string, accept bool, via string) (*Grant, error) {
	status := StatusRefused
	if accept {
		status = StatusAccepted
	}
	t, err := s.db.Exec(ctx, `UPDATE grants SET status = $3, decided_at = now(), decided_via = $4 WHERE id = $1 AND recipient = $2 AND status = 'pending'`, id, who, status, via)
	if err != nil {
		return nil, err
	}
	if t.RowsAffected() != 1 {
		return nil, errors.New("no pending request with that id is addressed to you")
	}
	g := &Grant{}
	err = s.db.QueryRow(ctx, `SELECT id, requester, recipient, note, status, created_at, decided_at FROM grants WHERE id = $1`, id).
		Scan(&g.ID, &g.Requester, &g.Recipient, &g.Note, &g.Status, &g.CreatedAt, &g.DecidedAt)
	return g, err
}

// Revoke cuts an accepted connection, or withdraws a pending request, from either side.
func (s *Store) Revoke(ctx context.Context, who, peer string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE grants SET status = 'revoked', decided_at = now(), decided_via = $3
		WHERE LEAST(requester, recipient) = LEAST($1::text, $2::text) AND GREATEST(requester, recipient) = GREATEST($1::text, $2::text)
		AND status IN ('accepted', 'pending')`, who, peer, "revoked by "+who)
	return t.RowsAffected() == 1, err
}

func (s *Store) ListGrants(ctx context.Context, who string) ([]Grant, error) {
	rows, err := s.db.Query(ctx, `SELECT id, requester, recipient, note, status, created_at, decided_at FROM grants
		WHERE requester = $1 OR recipient = $1 ORDER BY created_at DESC LIMIT 200`, who)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Grant, error) {
		var g Grant
		err := r.Scan(&g.ID, &g.Requester, &g.Recipient, &g.Note, &g.Status, &g.CreatedAt, &g.DecidedAt)
		return g, err
	})
}

func (s *Store) CountPendingFrom(ctx context.Context, requester string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM grants WHERE requester = $1 AND status = 'pending' AND created_at > now() - interval '1 day'`, requester).Scan(&n)
	return n, err
}

// Activity is metadata only: who, whom, what kind of event, and for messages
// the size and risk level. Never the text.

type Activity struct {
	At                         time.Time
	Actor, Peer, Event, Detail string
}

func (s *Store) Log(ctx context.Context, actor, peer, event, detail string) {
	_, _ = s.db.Exec(ctx, `INSERT INTO activity (actor, peer, event, detail) VALUES ($1, $2, $3, $4)`, actor, peer, event, detail)
}

func (s *Store) ListActivity(ctx context.Context, who string) ([]Activity, error) {
	rows, err := s.db.Query(ctx, `SELECT at, actor, peer, event, detail FROM activity WHERE actor = $1 OR peer = $1 ORDER BY at DESC LIMIT 100`, who)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Activity, error) {
		var a Activity
		err := r.Scan(&a.At, &a.Actor, &a.Peer, &a.Event, &a.Detail)
		return a, err
	})
}

// Prune deletes activity older than 30 days.
func (s *Store) Prune(ctx context.Context) {
	_, _ = s.db.Exec(ctx, `DELETE FROM activity WHERE at < now() - interval '30 days'`)
}
