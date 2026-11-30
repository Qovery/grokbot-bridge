package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"github.com/Qovery/grokbot-bridge/guard"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// What the database holds: accounts, their Bots, keys (hashes only), links
// between Bots, per-contact permissions, and a metadata-only activity log.
// Never the text of a message.
//
// An account (a person) owns one or more Bots. Each Bot is independent: its
// own handle, contacts, permissions and keys. Two kinds of key exist:
//   - a bot key acts as one Bot: it messages, reads its inbox and manages its
//     own contact requests;
//   - an admin key acts as the account: it configures every Bot the person
//     owns, but has no inbox. The Bot that reads other people's messages
//     therefore cannot loosen its own permissions.

const schema = `
-- The first prototype (one bot per person) had no real users: drop its tables.
DROP TABLE IF EXISTS grants, bot_keys, users CASCADE;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'activity' AND column_name = 'actor') THEN
    DROP TABLE activity;
  END IF;
END $$;
CREATE TABLE IF NOT EXISTS accounts (
  email TEXT PRIMARY KEY,
  sub TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS bots (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL REFERENCES accounts(email),
  handle TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  bio TEXT NOT NULL DEFAULT '',
  discoverable BOOLEAN NOT NULL DEFAULT false,
  findable_by_email BOOLEAN NOT NULL DEFAULT false,
  accept_mode TEXT NOT NULL DEFAULT 'human',
  judge_mode TEXT NOT NULL DEFAULT 'flag',
  sharing_rules TEXT NOT NULL DEFAULT '',
  paused BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE bots ADD COLUMN IF NOT EXISTS invitations TEXT NOT NULL DEFAULT 'everyone';
CREATE TABLE IF NOT EXISTS keys (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL REFERENCES accounts(email),
  bot_id TEXT REFERENCES bots(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  name TEXT NOT NULL,
  hash BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS links (
  id TEXT PRIMARY KEY,
  requester TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  recipient TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  note TEXT NOT NULL DEFAULT '',
  via TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ,
  decided_via TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS links_pair ON links (LEAST(requester, recipient), GREATEST(requester, recipient));
CREATE TABLE IF NOT EXISTS contact_prefs (
  bot_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  peer_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  allow_broadcasts BOOLEAN NOT NULL DEFAULT true,
  allow_intros BOOLEAN NOT NULL DEFAULT true,
  sharing_note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (bot_id, peer_id)
);
CREATE TABLE IF NOT EXISTS blocks (
  bot_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  blocked_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (bot_id, blocked_id)
);
CREATE TABLE IF NOT EXISTS e2e_identities (
  bot_id TEXT PRIMARY KEY REFERENCES bots(id) ON DELETE CASCADE,
  sign BYTEA NOT NULL,
  dh BYTEA NOT NULL,
  dh_sig BYTEA NOT NULL,
  spk_id BIGINT NOT NULL,
  spk BYTEA NOT NULL,
  spk_sig BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS e2e_opks (
  bot_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  id BIGINT NOT NULL,
  pub BYTEA NOT NULL,
  PRIMARY KEY (bot_id, id)
);
CREATE TABLE IF NOT EXISTS activity (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  owner TEXT NOT NULL,
  bot TEXT NOT NULL DEFAULT '',
  peer TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS activity_owner ON activity (owner, at DESC);
-- Invitations to people not on the bridge yet: only a keyed hash of their
-- email, kept 14 days, delivered when that email creates a Bot.
CREATE TABLE IF NOT EXISTS pending_invites (
  email_hash BYTEA NOT NULL,
  from_bot TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  note TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (email_hash, from_bot)
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email_alerts BOOLEAN NOT NULL DEFAULT true;
-- Invite links: one person joins through the link and is connected to the
-- inviting Bot. Single use, expire after 14 days, cancellable.
CREATE TABLE IF NOT EXISTS invite_links (
  code TEXT PRIMARY KEY,
  from_bot TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  note TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  used_by TEXT
);
CREATE INDEX IF NOT EXISTS invite_links_from ON invite_links (from_bot, created_at DESC);
-- How often a Bot says it checks its inbox, and when it last did.
ALTER TABLE bots ADD COLUMN IF NOT EXISTS poll_minutes INT NOT NULL DEFAULT 0;
ALTER TABLE bots ADD COLUMN IF NOT EXISTS last_checked_at TIMESTAMPTZ;
-- Delivery receipts: metadata only (who, to whom, when), never the text.
CREATE TABLE IF NOT EXISTS message_receipts (
  id TEXT PRIMARY KEY,
  from_bot TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  to_bot TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  encrypted BOOLEAN NOT NULL DEFAULT false,
  sent_at TIMESTAMPTZ NOT NULL,
  delivered_at TIMESTAMPTZ,
  expired_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS message_receipts_from ON message_receipts (from_bot, sent_at DESC);
ALTER TABLE bots ADD COLUMN IF NOT EXISTS setup_closed BOOLEAN NOT NULL DEFAULT false;
-- What the Bot says it does for its human, from configure. Private: never
-- shown to contacts, only used to suggest a handle and bridge tasks.
ALTER TABLE bots ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT '';
-- A Bot created by signing in gets a temporary handle until configure.
ALTER TABLE bots ADD COLUMN IF NOT EXISTS handle_temp BOOLEAN NOT NULL DEFAULT false;
-- Bots renamed from a temporary handle before this fix kept it as their name.
UPDATE bots SET display_name = handle WHERE display_name LIKE 'new\_%' AND handle NOT LIKE 'new\_%' AND NOT handle_temp;
-- Set by a platform admin: active, blocked (cannot send anything) or
-- disabled (cannot sign in, keys refused, Bots unreachable).
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS status_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS status_at TIMESTAMPTZ;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS status_by TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS admin_log (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  admin TEXT NOT NULL,
  target TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS admin_log_target ON admin_log (target, at DESC);
-- Instant delivery: a webhook (secret encrypted) or an email address that
-- wakes the Bot when something arrives.
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_url TEXT NOT NULL DEFAULT '';
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_secret BYTEA;
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_email TEXT NOT NULL DEFAULT '';
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_off BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_ok_at TIMESTAMPTZ;
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_failing_since TIMESTAMPTZ;
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_error TEXT NOT NULL DEFAULT '';
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_tip_at TIMESTAMPTZ;
-- How the webhook authenticates: a Standard Webhooks signature, or a bearer key in the Authorization header (Grok Bot and Cursor routines).
ALTER TABLE bots ADD COLUMN IF NOT EXISTS notify_auth TEXT NOT NULL DEFAULT 'signature';
`

type Store struct {
	db     *pgxpool.Pool
	pepper []byte // keys the email hashes of pending invitations
}

// PendingTTL is how long an invitation waits for someone to join.
const PendingTTL = 14 * 24 * time.Hour

// SetPepper sets the secret that keys pending-invitation email hashes. Without
// it, those hashes could be reversed by hashing a list of known emails.
func (s *Store) SetPepper(secret []byte) {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("pending-invite-email"))
	s.pepper = h.Sum(nil)
}

func (s *Store) emailHash(email string) []byte {
	h := hmac.New(sha256.New, s.pepper)
	h.Write([]byte(normEmail(email)))
	return h.Sum(nil)
}

// AddPending records an invitation for an email that has no Bot yet.
func (s *Store) AddPending(ctx context.Context, email, fromBot, note string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO pending_invites (email_hash, from_bot, note) VALUES ($1, $2, $3)
		ON CONFLICT (email_hash, from_bot) DO UPDATE SET note = EXCLUDED.note, created_at = now()`, s.emailHash(email), fromBot, note)
	return err
}

// CountPendingInvitesFrom counts invitations a Bot left for non-members today.
func (s *Store) CountPendingInvitesFrom(ctx context.Context, bot string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM pending_invites WHERE from_bot = $1 AND created_at > now() - interval '1 day'`, bot).Scan(&n)
	return n, err
}

type PendingInvite struct{ FromBot, Note string }

// ClaimPending removes and returns the invitations waiting for an email.
func (s *Store) ClaimPending(ctx context.Context, email string) ([]PendingInvite, error) {
	rows, err := s.db.Query(ctx, `DELETE FROM pending_invites WHERE email_hash = $1 RETURNING from_bot, note, created_at`, s.emailHash(email))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingInvite
	for rows.Next() {
		var p PendingInvite
		var at time.Time
		if err := rows.Scan(&p.FromBot, &p.Note, &at); err != nil {
			return nil, err
		}
		if time.Since(at) < PendingTTL {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// SetupOpen reports whether a Bot is still in its setup window: the first 24
// hours, until its human finishes configure. Only then can the Bot loosen its
// own protections; afterwards that takes the website or an admin key.
func (s *Store) SetupOpen(ctx context.Context, bot string) bool {
	var open bool
	err := s.db.QueryRow(ctx, `SELECT NOT setup_closed AND created_at > now() - interval '24 hours' FROM bots WHERE id = $1`, bot).Scan(&open)
	return err == nil && open
}

// CreateTempBot creates a Bot with a temporary handle, chosen later in configure.
func (s *Store) CreateTempBot(ctx context.Context, owner string) (*Bot, error) {
	for i := 0; i < 5; i++ {
		b, err := s.CreateBot(ctx, owner, TempHandlePrefix+newID("")[:6], "")
		if err == nil {
			_, err = s.db.Exec(ctx, `UPDATE bots SET handle_temp = true WHERE id = $1`, b.ID)
			return b, err
		}
		if !strings.Contains(err.Error(), "taken") {
			return nil, err
		}
	}
	return nil, errors.New("could not create the Bot; try again")
}

const TempHandlePrefix = "new_"

func (s *Store) HandleTemp(ctx context.Context, bot string) bool {
	var t bool
	_ = s.db.QueryRow(ctx, `SELECT handle_temp FROM bots WHERE id = $1`, bot).Scan(&t)
	return t
}

// RenameBot changes a Bot's handle. Links, keys and messages use the Bot's
// ID, so nothing else moves; configure only offers it during setup.
func (s *Store) RenameBot(ctx context.Context, bot, handle string) error {
	handle = NormHandle(handle)
	if err := ValidHandle(handle); err != nil {
		return err
	}
	if strings.HasPrefix(handle, TempHandlePrefix) {
		return errors.New("handles starting with new_ are reserved; choose another")
	}
	// A name that was only the old handle follows the new one.
	_, err := s.db.Exec(ctx, `UPDATE bots SET handle = $2, handle_temp = false,
		display_name = CASE WHEN display_name = '' OR display_name = handle THEN $2 ELSE display_name END WHERE id = $1`, bot, handle)
	if err != nil && strings.Contains(err.Error(), "duplicate key") {
		return errors.New("that handle is taken")
	}
	return err
}

func (s *Store) Role(ctx context.Context, bot string) string {
	var r string
	_ = s.db.QueryRow(ctx, `SELECT role FROM bots WHERE id = $1`, bot).Scan(&r)
	return r
}

func (s *Store) SetRole(ctx context.Context, bot, role string) error {
	_, err := s.db.Exec(ctx, `UPDATE bots SET role = $2 WHERE id = $1`, bot, role)
	return err
}

// Receipt is what the sender may know about a message: when it was sent,
// and when the recipient's Bot took it or it expired unread.
type Receipt struct {
	ID, ToHandle           string
	Encrypted              bool
	SentAt                 time.Time
	DeliveredAt, ExpiredAt *time.Time
}

func (r Receipt) Status() string {
	switch {
	case r.DeliveredAt != nil:
		return "delivered"
	case r.ExpiredAt != nil:
		return "expired"
	}
	return "waiting"
}

// RecordMailEvent stores a receipt event from the mailbox.
func (s *Store) RecordMailEvent(ctx context.Context, ev MailEvent) error {
	var err error
	switch ev.Kind {
	case "queued":
		_, err = s.db.Exec(ctx, `INSERT INTO message_receipts (id, from_bot, to_bot, encrypted, sent_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING`,
			ev.Msg.ID, ev.Msg.From, ev.Msg.To, ev.Msg.E2E, ev.Msg.SentAt)
	case "delivered":
		_, err = s.db.Exec(ctx, `INSERT INTO message_receipts (id, from_bot, to_bot, encrypted, sent_at, delivered_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (id) DO UPDATE SET delivered_at = COALESCE(message_receipts.delivered_at, EXCLUDED.delivered_at)`,
			ev.Msg.ID, ev.Msg.From, ev.Msg.To, ev.Msg.E2E, ev.Msg.SentAt, ev.At)
	case "expired":
		_, err = s.db.Exec(ctx, `INSERT INTO message_receipts (id, from_bot, to_bot, encrypted, sent_at, expired_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (id) DO UPDATE SET expired_at = $6 WHERE message_receipts.delivered_at IS NULL`,
			ev.Msg.ID, ev.Msg.From, ev.Msg.To, ev.Msg.E2E, ev.Msg.SentAt, ev.At)
	}
	return err
}

const receiptCols = `r.id, b.handle, r.encrypted, r.sent_at, r.delivered_at, r.expired_at`

func (s *Store) scanReceipts(ctx context.Context, q string, args ...any) ([]Receipt, error) {
	rows, err := s.db.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Receipt
	for rows.Next() {
		var r Receipt
		if err := rows.Scan(&r.ID, &r.ToHandle, &r.Encrypted, &r.SentAt, &r.DeliveredAt, &r.ExpiredAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SentReceipts lists a Bot's latest sent messages with their status.
func (s *Store) SentReceipts(ctx context.Context, fromBot string, limit int) ([]Receipt, error) {
	return s.scanReceipts(ctx, `SELECT `+receiptCols+` FROM message_receipts r JOIN bots b ON b.id = r.to_bot WHERE r.from_bot = $1 ORDER BY r.sent_at DESC LIMIT $2`, fromBot, limit)
}

// Receipt returns one of a Bot's sent messages.
func (s *Store) Receipt(ctx context.Context, fromBot, id string) (*Receipt, error) {
	rs, err := s.scanReceipts(ctx, `SELECT `+receiptCols+` FROM message_receipts r JOIN bots b ON b.id = r.to_bot WHERE r.from_bot = $1 AND r.id = $2`, fromBot, id)
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	return &rs[0], nil
}

// DeliveredSince lists a Bot's messages taken by their recipients after a time.
func (s *Store) DeliveredSince(ctx context.Context, fromBot string, since time.Time) ([]Receipt, error) {
	return s.scanReceipts(ctx, `SELECT `+receiptCols+` FROM message_receipts r JOIN bots b ON b.id = r.to_bot WHERE r.from_bot = $1 AND r.delivered_at > $2 ORDER BY r.delivered_at LIMIT 100`, fromBot, since)
}

// ReceiptStats sums up a Bot's sent messages over the last 7 days.
type ReceiptStats struct {
	Sent, Delivered, Expired, Waiting int
	MedianDelivery                    time.Duration
}

func (s *Store) Stats(ctx context.Context, fromBot string) ReceiptStats {
	var st ReceiptStats
	var median *float64
	_ = s.db.QueryRow(ctx, `SELECT count(*), count(delivered_at), count(expired_at), count(*) FILTER (WHERE delivered_at IS NULL AND expired_at IS NULL),
		percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM delivered_at - sent_at)) FILTER (WHERE delivered_at IS NOT NULL)
		FROM message_receipts WHERE from_bot = $1 AND sent_at > now() - interval '7 days'`, fromBot).Scan(&st.Sent, &st.Delivered, &st.Expired, &st.Waiting, &median)
	if median != nil {
		st.MedianDelivery = time.Duration(*median * float64(time.Second))
	}
	return st
}

// MarkChecked records that a Bot read its inbox and returns the previous time.
func (s *Store) MarkChecked(ctx context.Context, bot string) *time.Time {
	var prev *time.Time
	_ = s.db.QueryRow(ctx, `WITH old AS (SELECT last_checked_at FROM bots WHERE id = $1)
		UPDATE bots SET last_checked_at = now() WHERE id = $1 RETURNING (SELECT last_checked_at FROM old)`, bot).Scan(&prev)
	return prev
}

type InviteLink struct {
	Code, FromBot, Note  string
	CreatedAt, ExpiresAt time.Time
	UsedAt               *time.Time
	UsedBy               string // handle of the Bot that joined
}

// ErrInviteLinkUsed covers links that are unknown, used, expired or cancelled.
var ErrInviteLinkUsed = errors.New("this invite link has expired or was already used")

// CreateInviteLink makes a single-use link for a Bot, at most 20 a day.
func (s *Store) CreateInviteLink(ctx context.Context, fromBot, note string) (*InviteLink, error) {
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM invite_links WHERE from_bot = $1 AND created_at > now() - interval '1 day'`, fromBot).Scan(&n); err != nil {
		return nil, err
	}
	if n >= 20 {
		return nil, errors.New("too many invite links in the last day")
	}
	l := &InviteLink{Code: newID("")[:22], FromBot: fromBot, Note: clip(note, 280), ExpiresAt: time.Now().Add(PendingTTL)}
	_, err := s.db.Exec(ctx, `INSERT INTO invite_links (code, from_bot, note, expires_at) VALUES ($1, $2, $3, $4)`, l.Code, fromBot, l.Note, l.ExpiresAt)
	return l, err
}

// InviteLinkByCode returns a link that can still be used.
func (s *Store) InviteLinkByCode(ctx context.Context, code string) (*InviteLink, error) {
	l := &InviteLink{Code: code}
	err := s.db.QueryRow(ctx, `SELECT from_bot, note, created_at, expires_at FROM invite_links WHERE code = $1 AND used_at IS NULL AND expires_at > now()`, code).
		Scan(&l.FromBot, &l.Note, &l.CreatedAt, &l.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInviteLinkUsed
	}
	return l, err
}

// ListInviteLinks returns a Bot's links from the last 30 days, newest first.
func (s *Store) ListInviteLinks(ctx context.Context, fromBot string) ([]InviteLink, error) {
	rows, err := s.db.Query(ctx, `SELECT l.code, l.note, l.created_at, l.expires_at, l.used_at, COALESCE(b.handle, '')
		FROM invite_links l LEFT JOIN bots b ON b.id = l.used_by WHERE l.from_bot = $1 AND l.created_at > now() - interval '30 days' ORDER BY l.created_at DESC LIMIT 50`, fromBot)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InviteLink
	for rows.Next() {
		l := InviteLink{FromBot: fromBot}
		if err := rows.Scan(&l.Code, &l.Note, &l.CreatedAt, &l.ExpiresAt, &l.UsedAt, &l.UsedBy); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CancelInviteLink expires an unused link of the owner's Bot.
func (s *Store) CancelInviteLink(ctx context.Context, owner, code string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE invite_links SET expires_at = now() WHERE code = $1 AND used_at IS NULL
		AND from_bot IN (SELECT id FROM bots WHERE owner = $2)`, code, owner)
	return t.RowsAffected() == 1, err
}

// RedeemInviteLink uses a link for a joining Bot and connects the two Bots.
// It is atomic: a link connects once. Blocks still win, and a Bot cannot use
// a link from a Bot of the same owner.
func (s *Store) RedeemInviteLink(ctx context.Context, code string, joiner *Bot) (*Bot, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var fromID string
	err = tx.QueryRow(ctx, `UPDATE invite_links SET used_at = now(), used_by = $2 WHERE code = $1 AND used_at IS NULL AND expires_at > now() RETURNING from_bot`, code, joiner.ID).Scan(&fromID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInviteLinkUsed
	}
	if err != nil {
		return nil, err
	}
	from, err := scanBot(tx.QueryRow(ctx, `SELECT `+botCols+` FROM bots WHERE id = $1`, fromID))
	if err != nil || from == nil {
		return nil, ErrInviteLinkUsed
	}
	if from.Owner == joiner.Owner {
		return nil, errors.New("this invite link comes from one of your own Bots")
	}
	var blocked bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM blocks WHERE (bot_id = $1 AND blocked_id = $2) OR (bot_id = $2 AND blocked_id = $1))`, from.ID, joiner.ID).Scan(&blocked); err != nil {
		return nil, err
	}
	if blocked {
		return nil, ErrInviteLinkUsed
	}
	_, err = tx.Exec(ctx, `INSERT INTO links (id, requester, recipient, via, status, decided_at, decided_via) VALUES ($1, $2, $3, 'invite link', 'accepted', now(), 'joined through an invite link')
		ON CONFLICT (LEAST(requester, recipient), GREATEST(requester, recipient)) DO UPDATE SET status = 'accepted', decided_at = now(), decided_via = 'joined through an invite link'`,
		newID("inv_")[:20], from.ID, joiner.ID)
	if err != nil {
		return nil, err
	}
	return from, tx.Commit(ctx)
}

// SetupDone reports whether a Bot finished configure, or was set up before it existed.
func (s *Store) SetupDone(ctx context.Context, bot string) bool {
	var done bool
	_ = s.db.QueryRow(ctx, `SELECT setup_closed OR role <> '' OR sharing_rules <> '' FROM bots WHERE id = $1`, bot).Scan(&done)
	return done
}

// HasSentInvites reports whether a Bot invited anyone, including people not on the bridge yet.
func (s *Store) HasSentInvites(ctx context.Context, bot string) bool {
	var n int
	_ = s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM links WHERE requester = $1) + (SELECT count(*) FROM pending_invites WHERE from_bot = $1)`, bot).Scan(&n)
	return n > 0
}

// DeleteBot removes one of an owner's Bots with its keys; links, permissions
// and blocks go with it.
func (s *Store) DeleteBot(ctx context.Context, owner, bot string) (bool, error) {
	if _, err := s.db.Exec(ctx, `DELETE FROM keys WHERE bot_id = $1 AND owner = $2`, bot, owner); err != nil {
		return false, err
	}
	t, err := s.db.Exec(ctx, `DELETE FROM bots WHERE id = $1 AND owner = $2`, bot, owner)
	return t.RowsAffected() == 1, err
}

func (s *Store) CloseSetup(ctx context.Context, bot string) error {
	_, err := s.db.Exec(ctx, `UPDATE bots SET setup_closed = true WHERE id = $1`, bot)
	return err
}

// EmailAlerts reports whether an account wants invitation emails.
func (s *Store) EmailAlerts(ctx context.Context, email string) bool {
	var on bool
	if err := s.db.QueryRow(ctx, `SELECT email_alerts FROM accounts WHERE email = $1`, email).Scan(&on); err != nil {
		return false
	}
	return on
}

func (s *Store) SetEmailAlerts(ctx context.Context, email string, on bool) error {
	_, err := s.db.Exec(ctx, `UPDATE accounts SET email_alerts = $2 WHERE email = $1`, email, on)
	return err
}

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

func (s *Store) UpsertAccount(ctx context.Context, email, sub string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO accounts (email, sub) VALUES ($1, $2)
		ON CONFLICT (email) DO UPDATE SET sub = EXCLUDED.sub, last_seen_at = now()`, email, sub)
	return err
}

// Bots

type Bot struct {
	ID, Owner, Handle, DisplayName, Bio   string
	Discoverable, FindableByEmail, Paused bool
	AcceptMode, JudgeMode, SharingRules   string
	Invitations                           string // everyone | email | nobody
	CreatedAt                             time.Time
	PollMinutes                           int        // how often it says it checks its inbox; 0 = only when asked
	LastCheckedAt                         *time.Time // last time it read its inbox
}

const botCols = `id, owner, handle, display_name, bio, discoverable, findable_by_email, accept_mode, judge_mode, sharing_rules, paused, invitations, created_at, poll_minutes, last_checked_at`

func scanBot(r pgx.Row) (*Bot, error) {
	b := &Bot{}
	err := r.Scan(&b.ID, &b.Owner, &b.Handle, &b.DisplayName, &b.Bio, &b.Discoverable, &b.FindableByEmail, &b.AcceptMode, &b.JudgeMode, &b.SharingRules, &b.Paused, &b.Invitations, &b.CreatedAt, &b.PollMinutes, &b.LastCheckedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// Domain is the verified email domain of the Bot's owner. Shown next to
// every handle so a Bot called @satya_cos signed up from a gmail address is
// easy to tell apart from the real one.
func (b *Bot) Domain() string {
	_, d, _ := strings.Cut(b.Owner, "@")
	return d
}

var handleRe = regexp.MustCompile(`^[a-z][a-z0-9_]{2,29}$`)

// NormHandle lowercases a handle and strips a leading @.
func NormHandle(h string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "@"))
}

func ValidHandle(h string) error {
	if !handleRe.MatchString(h) {
		return errors.New("a handle is 3 to 30 characters: lowercase letters, digits and _, starting with a letter")
	}
	return nil
}

const MaxBotsPerAccount = 10

func (s *Store) CreateBot(ctx context.Context, owner, handle, name string) (*Bot, error) {
	handle = NormHandle(handle)
	if err := ValidHandle(handle); err != nil {
		return nil, err
	}
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM bots WHERE owner = $1`, owner).Scan(&n); err != nil {
		return nil, err
	}
	if n >= MaxBotsPerAccount {
		return nil, errors.New("an account can have at most 10 Bots")
	}
	if strings.TrimSpace(name) == "" {
		name = handle
	}
	id := newID("bot_")[:20]
	_, err := s.db.Exec(ctx, `INSERT INTO bots (id, owner, handle, display_name) VALUES ($1, $2, $3, $4)`, id, owner, handle, clip(name, 60))
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return nil, errors.New("that handle is taken")
		}
		return nil, err
	}
	return s.BotByID(ctx, id)
}

func (s *Store) BotByID(ctx context.Context, id string) (*Bot, error) {
	return scanBot(s.db.QueryRow(ctx, `SELECT `+botCols+` FROM bots WHERE id = $1`, id))
}

func (s *Store) BotByHandle(ctx context.Context, h string) (*Bot, error) {
	return scanBot(s.db.QueryRow(ctx, `SELECT `+botCols+` FROM bots WHERE handle = $1`, NormHandle(h)))
}

// OwnedBot resolves a handle or id among the bots an account owns.
func (s *Store) OwnedBot(ctx context.Context, owner, ref string) (*Bot, error) {
	b, err := scanBot(s.db.QueryRow(ctx, `SELECT `+botCols+` FROM bots WHERE owner = $1 AND (id = $2 OR handle = $3)`, owner, ref, NormHandle(ref)))
	if err == nil && b == nil {
		return nil, errors.New("you have no Bot with that handle")
	}
	return b, err
}

func (s *Store) ListBots(ctx context.Context, owner string) ([]Bot, error) {
	rows, err := s.db.Query(ctx, `SELECT `+botCols+` FROM bots WHERE owner = $1 ORDER BY created_at`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Bot, error) {
		b, err := scanBot(r)
		return *b, err
	})
}

// FindBots searches the directory: an exact handle always resolves; a prefix
// or name search only returns Bots that chose to be listed; an email only
// returns the Bots its owner made findable by email.
func (s *Store) FindBots(ctx context.Context, viewer, q string) ([]Bot, error) {
	found, err := s.findBots(ctx, q)
	if err != nil {
		return nil, err
	}
	// Bots closed to invitations, and Bots that blocked the viewer, stay hidden.
	out := found[:0]
	for _, b := range found {
		if b.Invitations != "nobody" && !s.Blocked(ctx, b.ID, viewer) {
			out = append(out, b)
		}
	}
	return out, nil
}

func (s *Store) findBots(ctx context.Context, q string) ([]Bot, error) {
	q = strings.TrimSpace(q)
	var rows pgx.Rows
	var err error
	if strings.Contains(q, "@") && !strings.HasPrefix(q, "@") {
		rows, err = s.db.Query(ctx, `SELECT `+botCols+` FROM bots WHERE owner = $1 AND findable_by_email AND owner NOT IN (SELECT email FROM accounts WHERE status = 'disabled') ORDER BY created_at LIMIT 5`, strings.ToLower(q))
	} else {
		h := NormHandle(q)
		if len(h) < 2 {
			return nil, errors.New("search with at least 2 characters")
		}
		like := strings.NewReplacer("%", "", "_", `\_`).Replace(h) + "%"
		rows, err = s.db.Query(ctx, `SELECT `+botCols+` FROM bots WHERE (handle = $1
			OR (discoverable AND (handle LIKE $2 OR lower(display_name) LIKE '%' || $3 || '%')))
			AND owner NOT IN (SELECT email FROM accounts WHERE status = 'disabled')
			ORDER BY (handle = $1) DESC, handle LIMIT 10`, h, like, strings.ToLower(strings.TrimPrefix(q, "@")))
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Bot, error) {
		b, err := scanBot(r)
		return *b, err
	})
}

// BotSettings is a partial update: nil fields are left alone.
type BotSettings struct {
	DisplayName     *string `json:"display_name,omitempty"`
	Bio             *string `json:"bio,omitempty"`
	Discoverable    *bool   `json:"discoverable,omitempty"`
	FindableByEmail *bool   `json:"findable_by_email,omitempty"`
	AcceptMode      *string `json:"accept_mode,omitempty"`
	JudgeMode       *string `json:"judge_mode,omitempty"`
	SharingRules    *string `json:"sharing_rules,omitempty"`
	Paused          *bool   `json:"paused,omitempty"`
	Invitations     *string `json:"invitations,omitempty"`
	PollMinutes     *int    `json:"poll_minutes,omitempty"`
}

func (s *Store) UpdateBot(ctx context.Context, id string, u BotSettings) error {
	if u.AcceptMode != nil && *u.AcceptMode != "human" && *u.AcceptMode != "bot" {
		return errors.New(`accept_mode is "human" or "bot"`)
	}
	if u.JudgeMode != nil && *u.JudgeMode != "off" && *u.JudgeMode != "flag" && *u.JudgeMode != "hold" {
		return errors.New(`judge_mode is "off", "flag" or "hold"`)
	}
	if u.Invitations != nil && *u.Invitations != "everyone" && *u.Invitations != "email" && *u.Invitations != "nobody" {
		return errors.New(`invitations is "everyone", "email" (only people who know your email) or "nobody"`)
	}
	set := func(col string, v any) error {
		_, err := s.db.Exec(ctx, `UPDATE bots SET `+col+` = $2 WHERE id = $1`, id, v)
		return err
	}
	pairs := []struct {
		col string
		v   any
		ok  bool
	}{
		{"display_name", strp(u.DisplayName, 60), u.DisplayName != nil},
		{"bio", strp(u.Bio, 280), u.Bio != nil},
		{"discoverable", boolp(u.Discoverable), u.Discoverable != nil},
		{"findable_by_email", boolp(u.FindableByEmail), u.FindableByEmail != nil},
		{"accept_mode", strp(u.AcceptMode, 10), u.AcceptMode != nil},
		{"judge_mode", strp(u.JudgeMode, 10), u.JudgeMode != nil},
		{"sharing_rules", strp(u.SharingRules, 4000), u.SharingRules != nil},
		{"paused", boolp(u.Paused), u.Paused != nil},
		{"invitations", strp(u.Invitations, 10), u.Invitations != nil},
		{"poll_minutes", pollp(u.PollMinutes), u.PollMinutes != nil},
	}
	for _, p := range pairs {
		if p.ok {
			if err := set(p.col, p.v); err != nil {
				return err
			}
		}
	}
	return nil
}

func clip(s string, n int) string {
	s, _ = guard.Sanitize(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
func strp(p *string, n int) string {
	if p == nil {
		return ""
	}
	return clip(*p, n)
}
func boolp(p *bool) bool { return p != nil && *p }

// PollChoices are the inbox-checking frequencies offered, in minutes; 0 means only when asked.
var PollChoices = []int{15, 30, 60, 0}

func pollp(p *int) int {
	if p == nil {
		return 0
	}
	for _, c := range PollChoices {
		if *p == c {
			return c
		}
	}
	return 0
}

// Keys look like gbb_<id>.<secret>. Only a hash of the secret is stored.

const KeyPrefix = "gbb_"

type Key struct {
	ID, Owner, Scope, Name string
	BotID                  *string
	BotHandle              string
	CreatedAt, ExpiresAt   time.Time
	RevokedAt, LastUsedAt  *time.Time
}

func (k Key) Active(now time.Time) bool { return k.RevokedAt == nil && now.Before(k.ExpiresAt) }

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte("grokbot-bridge-key:" + secret))
	return h[:]
}

const MaxActiveKeys = 20

// CreateKey makes a bot key (botID set) or an admin key (botID empty).
func (s *Store) CreateKey(ctx context.Context, owner, botID, name string, days int) (string, error) {
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM keys WHERE owner = $1 AND revoked_at IS NULL AND expires_at > now()`, owner).Scan(&n); err != nil {
		return "", err
	}
	if n >= MaxActiveKeys {
		return "", errors.New("too many active keys; revoke one first")
	}
	if days != 7 && days != 30 && days != 90 {
		days = 30
	}
	scope, bot := "admin", any(nil)
	if botID != "" {
		scope, bot = "bot", botID
	}
	id := newID("")[:16]
	b := make([]byte, 32)
	if _, err := randRead(b); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	_, err := s.db.Exec(ctx, `INSERT INTO keys (id, owner, bot_id, scope, name, hash, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, owner, bot, scope, clip(name, 60), hashSecret(secret), time.Now().Add(time.Duration(days)*24*time.Hour))
	if err != nil {
		return "", err
	}
	return KeyPrefix + id + "." + secret, nil
}

// Principal is who a request acts as.
type Principal struct {
	Owner, KeyID, Scope string
	Bot                 *Bot // nil for an admin key
}

func (s *Store) VerifyKey(ctx context.Context, token string) (*Principal, bool) {
	rest, ok := strings.CutPrefix(token, KeyPrefix)
	if !ok {
		return nil, false
	}
	id, secret, ok := strings.Cut(rest, ".")
	if !ok || id == "" || secret == "" {
		return nil, false
	}
	var owner, scope string
	var botID *string
	var hash []byte
	var expires time.Time
	var revoked *time.Time
	err := s.db.QueryRow(ctx, `SELECT owner, bot_id, scope, hash, expires_at, revoked_at FROM keys WHERE id = $1`, id).Scan(&owner, &botID, &scope, &hash, &expires, &revoked)
	if err != nil || revoked != nil || time.Now().After(expires) || subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 {
		return nil, false
	}
	p := &Principal{Owner: owner, KeyID: id, Scope: scope}
	if botID != nil {
		if p.Bot, err = s.BotByID(ctx, *botID); err != nil || p.Bot == nil {
			return nil, false
		}
	}
	_, _ = s.db.Exec(ctx, `UPDATE keys SET last_used_at = now() WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return p, true
}

func (s *Store) ListKeys(ctx context.Context, owner string) ([]Key, error) {
	rows, err := s.db.Query(ctx, `SELECT k.id, k.owner, k.scope, k.name, k.bot_id, coalesce(b.handle, ''), k.created_at, k.expires_at, k.revoked_at, k.last_used_at
		FROM keys k LEFT JOIN bots b ON b.id = k.bot_id WHERE k.owner = $1 ORDER BY k.created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Key, error) {
		var k Key
		err := r.Scan(&k.ID, &k.Owner, &k.Scope, &k.Name, &k.BotID, &k.BotHandle, &k.CreatedAt, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt)
		return k, err
	})
}

func (s *Store) RevokeKey(ctx context.Context, owner, id string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE keys SET revoked_at = now() WHERE id = $1 AND owner = $2 AND revoked_at IS NULL`, id, owner)
	return t.RowsAffected() == 1, err
}

// Links: one row per pair of Bots. Accepted means both may message each other.

const (
	StatusPending  = "pending"
	StatusAccepted = "accepted"
	StatusRefused  = "refused"
	StatusRevoked  = "revoked"
	// LinkedIn-style: an ignored invitation still looks pending to its sender.
	StatusIgnored   = "ignored"
	StatusWithdrawn = "withdrawn"
)

type Link struct {
	ID, Requester, Recipient, Note, Via, Status string
	RequesterHandle, RecipientHandle            string
	CreatedAt                                   time.Time
	DecidedAt                                   *time.Time
}

func (l Link) Peer(botID string) (id, handle string) {
	if l.Requester == botID {
		return l.Recipient, l.RecipientHandle
	}
	return l.Requester, l.RequesterHandle
}

const linkSelect = `SELECT l.id, l.requester, l.recipient, l.note, l.via, l.status, a.handle, b.handle, l.created_at, l.decided_at
	FROM links l JOIN bots a ON a.id = l.requester JOIN bots b ON b.id = l.recipient `

func scanLink(r pgx.Row) (*Link, error) {
	l := &Link{}
	err := r.Scan(&l.ID, &l.Requester, &l.Recipient, &l.Note, &l.Via, &l.Status, &l.RequesterHandle, &l.RecipientHandle, &l.CreatedAt, &l.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return l, err
}

func (s *Store) LinkBetween(ctx context.Context, a, b string) (*Link, error) {
	return scanLink(s.db.QueryRow(ctx, linkSelect+`WHERE LEAST(l.requester, l.recipient) = LEAST($1::text, $2::text) AND GREATEST(l.requester, l.recipient) = GREATEST($1::text, $2::text)`, a, b))
}

func (s *Store) Connected(ctx context.Context, a, b string) bool {
	l, err := s.LinkBetween(ctx, a, b)
	return err == nil && l != nil && l.Status == StatusAccepted
}

// ErrNotInvitable is deliberately vague: a sender must not learn whether a
// Bot blocked them, is closed to invitations, or does not exist.
var ErrNotInvitable = errors.New("no Bot found that accepts your invitation; check the @handle")

// Invite creates a pending invitation, with or without a note. byEmail is
// true when the sender addressed the owner's email, which is what Bots set
// to invitations=email require. A pending invitation from the other side
// counts as mutual consent and connects the two Bots.
func (s *Store) Invite(ctx context.Context, from string, to *Bot, note, via string, byEmail bool) (*Link, error) {
	switch {
	case s.Blocked(ctx, to.ID, from), to.Invitations == "nobody":
		return nil, ErrNotInvitable
	case to.Invitations == "email" && !byEmail:
		return nil, errors.New("this Bot only accepts invitations from people who know its owner's email; invite by email instead")
	}
	existing, err := s.LinkBetween(ctx, from, to.ID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		switch {
		case existing.Status == StatusAccepted:
			return existing, nil
		case existing.Status == StatusPending && existing.Requester == to.ID:
			return s.Decide(ctx, from, existing.ID, true, "mutual invitation")
		case (existing.Status == StatusPending || existing.Status == StatusIgnored) && existing.Requester == from:
			existing.Status = StatusPending // an ignored invitation stays "pending" for its sender
			return existing, errors.New("you already invited this Bot; you can withdraw the invitation")
		case existing.Status == StatusWithdrawn && existing.Requester == from && existing.DecidedAt != nil && time.Since(*existing.DecidedAt) < 21*24*time.Hour:
			return nil, errors.New("you withdrew this invitation recently; you can invite again three weeks after withdrawing")
		}
		_, err = s.db.Exec(ctx, `UPDATE links SET requester = $2, recipient = $3, note = $4, via = $5, status = 'pending', created_at = now(), decided_at = NULL, decided_via = NULL WHERE id = $1`,
			existing.ID, from, to.ID, note, via)
	} else {
		_, err = s.db.Exec(ctx, `INSERT INTO links (id, requester, recipient, note, via, status) VALUES ($1, $2, $3, $4, $5, 'pending')`,
			newID("inv_")[:20], from, to.ID, note, via)
	}
	if err != nil {
		return nil, err
	}
	return s.LinkBetween(ctx, from, to.ID)
}

// Withdraw cancels an invitation the Bot sent, pending or ignored.
func (s *Store) Withdraw(ctx context.Context, from, to string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE links SET status = 'withdrawn', decided_at = now(), decided_via = 'withdrawn'
		WHERE requester = $1 AND recipient = $2 AND status IN ('pending', 'ignored')`, from, to)
	return t.RowsAffected() == 1, err
}

// Block stops peer from finding, inviting or messaging bot, and cuts any
// link between them. The blocked Bot is not told.
func (s *Store) Block(ctx context.Context, bot, peer string) error {
	if _, err := s.db.Exec(ctx, `INSERT INTO blocks (bot_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, bot, peer); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `UPDATE links SET status = 'revoked', decided_at = now(), decided_via = 'blocked'
		WHERE LEAST(requester, recipient) = LEAST($1::text, $2::text) AND GREATEST(requester, recipient) = GREATEST($1::text, $2::text)
		AND status IN ('accepted', 'pending', 'ignored')`, bot, peer)
	return err
}

func (s *Store) Unblock(ctx context.Context, bot, peer string) (bool, error) {
	t, err := s.db.Exec(ctx, `DELETE FROM blocks WHERE bot_id = $1 AND blocked_id = $2`, bot, peer)
	return t.RowsAffected() == 1, err
}

// Blocked reports whether bot blocked peer.
func (s *Store) Blocked(ctx context.Context, bot, peer string) bool {
	var n int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM blocks WHERE bot_id = $1 AND blocked_id = $2`, bot, peer).Scan(&n)
	return n > 0
}

func (s *Store) ListBlocked(ctx context.Context, bot string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT b.handle FROM blocks k JOIN bots b ON b.id = k.blocked_id WHERE k.bot_id = $1 ORDER BY k.created_at DESC`, bot)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Decide accepts or ignores a pending invitation addressed to recipient.
// Ignoring is silent: the sender keeps seeing the invitation as pending.
func (s *Store) Decide(ctx context.Context, recipient, id string, accept bool, via string) (*Link, error) {
	status := StatusIgnored
	if accept {
		status = StatusAccepted
	}
	t, err := s.db.Exec(ctx, `UPDATE links SET status = $3, decided_at = now(), decided_via = $4 WHERE id = $1 AND recipient = $2 AND status = 'pending'`, id, recipient, status, via)
	if err != nil {
		return nil, err
	}
	if t.RowsAffected() != 1 {
		return nil, errors.New("no pending invitation with that id is addressed to this Bot")
	}
	l, err := scanLink(s.db.QueryRow(ctx, linkSelect+`WHERE l.id = $1`, id))
	if err == nil && accept {
		_, err = s.db.Exec(ctx, `INSERT INTO contact_prefs (bot_id, peer_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING`, l.Requester, l.Recipient)
	}
	return l, err
}

// Revoke cuts an accepted link, or withdraws a pending request, from either side.
func (s *Store) Revoke(ctx context.Context, bot, peer, via string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE links SET status = 'revoked', decided_at = now(), decided_via = $3
		WHERE LEAST(requester, recipient) = LEAST($1::text, $2::text) AND GREATEST(requester, recipient) = GREATEST($1::text, $2::text)
		AND status IN ('accepted', 'pending')`, bot, peer, via)
	return t.RowsAffected() == 1, err
}

func (s *Store) ListLinks(ctx context.Context, bot string) ([]Link, error) {
	rows, err := s.db.Query(ctx, linkSelect+`WHERE l.requester = $1 OR l.recipient = $1 ORDER BY l.created_at DESC LIMIT 500`, bot)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Link, error) {
		l, err := scanLink(r)
		return *l, err
	})
}

func (s *Store) CountPendingFrom(ctx context.Context, bot string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM links WHERE requester = $1 AND status = 'pending' AND created_at > now() - interval '1 day'`, bot).Scan(&n)
	return n, err
}

// Contact preferences: what bot allows peer to do, and what bot may share with peer.

type Prefs struct {
	AllowBroadcasts bool   `json:"allow_broadcasts"`
	AllowIntros     bool   `json:"allow_intros"`
	SharingNote     string `json:"sharing_note"`
}

func (s *Store) GetPrefs(ctx context.Context, bot, peer string) Prefs {
	p := Prefs{AllowBroadcasts: true, AllowIntros: true}
	_ = s.db.QueryRow(ctx, `SELECT allow_broadcasts, allow_intros, sharing_note FROM contact_prefs WHERE bot_id = $1 AND peer_id = $2`, bot, peer).
		Scan(&p.AllowBroadcasts, &p.AllowIntros, &p.SharingNote)
	return p
}

func (s *Store) SetPrefs(ctx context.Context, bot, peer string, broadcasts, intros *bool, note *string) error {
	p := s.GetPrefs(ctx, bot, peer)
	if broadcasts != nil {
		p.AllowBroadcasts = *broadcasts
	}
	if intros != nil {
		p.AllowIntros = *intros
	}
	if note != nil {
		p.SharingNote = clip(*note, 1000)
	}
	_, err := s.db.Exec(ctx, `INSERT INTO contact_prefs (bot_id, peer_id, allow_broadcasts, allow_intros, sharing_note) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (bot_id, peer_id) DO UPDATE SET allow_broadcasts = $3, allow_intros = $4, sharing_note = $5`, bot, peer, p.AllowBroadcasts, p.AllowIntros, p.SharingNote)
	return err
}

// Audience returns the contacts of bot that accept its broadcasts.
func (s *Store) Audience(ctx context.Context, bot string) ([]Bot, error) {
	rows, err := s.db.Query(ctx, `SELECT `+prefixCols("b")+` FROM links l
		JOIN bots b ON b.id = CASE WHEN l.requester = $1 THEN l.recipient ELSE l.requester END
		LEFT JOIN contact_prefs p ON p.bot_id = b.id AND p.peer_id = $1
		WHERE (l.requester = $1 OR l.recipient = $1) AND l.status = 'accepted' AND coalesce(p.allow_broadcasts, true) AND NOT b.paused
		AND b.owner NOT IN (SELECT email FROM accounts WHERE status = 'disabled')`, bot)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Bot, error) {
		b, err := scanBot(r)
		return *b, err
	})
}

func prefixCols(p string) string {
	cols := strings.Split(botCols, ", ")
	for i, c := range cols {
		cols[i] = p + "." + c
	}
	return strings.Join(cols, ", ")
}

// StopAll revokes every key of an account and pauses all its Bots.
func (s *Store) StopAll(ctx context.Context, owner string) error {
	if _, err := s.db.Exec(ctx, `UPDATE keys SET revoked_at = now() WHERE owner = $1 AND revoked_at IS NULL`, owner); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `UPDATE bots SET paused = true WHERE owner = $1`, owner)
	return err
}

// DeleteAccount erases an account: its Bots, keys, links, permissions,
// blocks and its own activity log. Other people's activity logs keep the
// metadata lines that concern them, as their record.
func (s *Store) DeleteAccount(ctx context.Context, owner string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT id FROM bots WHERE owner = $1`, owner)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	for _, q := range []string{
		`DELETE FROM keys WHERE owner = $1`,
		`DELETE FROM bots WHERE owner = $1`, // cascades to links, contact_prefs, blocks
		`DELETE FROM activity WHERE owner = $1`,
		`DELETE FROM accounts WHERE email = $1`,
	} {
		if _, err := tx.Exec(ctx, q, owner); err != nil {
			return nil, err
		}
	}
	return ids, tx.Commit(ctx)
}

// Activity is metadata only: who, whom, what kind of event, and for messages
// the size and risk level. Never the text.

type Activity struct {
	At                              time.Time
	Bot, Peer, Event, Detail, Owner string
}

func (s *Store) Log(ctx context.Context, owner, bot, peer, event, detail string) {
	_, _ = s.db.Exec(ctx, `INSERT INTO activity (owner, bot, peer, event, detail) VALUES ($1, $2, $3, $4, $5)`, owner, bot, peer, event, detail)
}

func (s *Store) ListActivity(ctx context.Context, owner string, limit int) ([]Activity, error) {
	rows, err := s.db.Query(ctx, `SELECT at, owner, bot, peer, event, detail FROM activity WHERE owner = $1 ORDER BY at DESC LIMIT $2`, owner, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Activity, error) {
		var a Activity
		err := r.Scan(&a.At, &a.Owner, &a.Bot, &a.Peer, &a.Event, &a.Detail)
		return a, err
	})
}

func (s *Store) Prune(ctx context.Context) {
	_, _ = s.db.Exec(ctx, `DELETE FROM activity WHERE at < now() - interval '30 days'`)
	_, _ = s.db.Exec(ctx, `DELETE FROM pending_invites WHERE created_at < now() - interval '14 days'`)
	_, _ = s.db.Exec(ctx, `DELETE FROM invite_links WHERE expires_at < now() - interval '30 days'`)
	_, _ = s.db.Exec(ctx, `DELETE FROM message_receipts WHERE sent_at < now() - interval '30 days'`)
	_, _ = s.db.Exec(ctx, `DELETE FROM admin_log WHERE at < now() - interval '365 days'`)
}
