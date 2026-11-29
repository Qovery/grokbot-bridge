package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account status, set by a platform admin.
const (
	StatusActive   = "active"
	StatusBlocked  = "blocked"  // can sign in and read, cannot send anything
	StatusDisabled = "disabled" // cannot sign in, keys refused, Bots unreachable
)

// AccountStatus is the account's status; unknown accounts are active.
func (s *Store) AccountStatus(ctx context.Context, email string) string {
	st := StatusActive
	_ = s.db.QueryRow(ctx, `SELECT status FROM accounts WHERE email = $1`, email).Scan(&st)
	return st
}

func (s *Store) AccountDisabled(ctx context.Context, email string) bool {
	return s.AccountStatus(ctx, email) == StatusDisabled
}

// SetAccountStatus changes an account's status and records who did it.
func (s *Store) SetAccountStatus(ctx context.Context, admin, email, status, reason string) error {
	switch status {
	case StatusActive, StatusBlocked, StatusDisabled:
	default:
		return errors.New("unknown status")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 300 {
		reason = reason[:300]
	}
	t, err := s.db.Exec(ctx, `UPDATE accounts SET status = $2, status_reason = $3, status_at = now(), status_by = $4 WHERE email = $1`, email, status, reason, admin)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return errors.New("no such account")
	}
	s.AdminLogAdd(ctx, admin, email, "status_"+status, reason)
	return nil
}

// RevokeAllKeys revokes every key and connected app of an account.
func (s *Store) RevokeAllKeys(ctx context.Context, owner string) (int64, error) {
	t, err := s.db.Exec(ctx, `UPDATE keys SET revoked_at = now() WHERE owner = $1 AND revoked_at IS NULL`, owner)
	return t.RowsAffected(), err
}

// SetBotPaused pauses or resumes one Bot, whoever owns it.
func (s *Store) SetBotPaused(ctx context.Context, handle string, paused bool) (*Bot, error) {
	b, err := s.BotByHandle(ctx, handle)
	if err != nil || b == nil {
		return nil, errors.New("no such Bot")
	}
	_, err = s.db.Exec(ctx, `UPDATE bots SET paused = $2 WHERE id = $1`, b.ID, paused)
	return b, err
}

func (s *Store) AdminLogAdd(ctx context.Context, admin, target, action, detail string) {
	_, _ = s.db.Exec(ctx, `INSERT INTO admin_log (admin, target, action, detail) VALUES ($1, $2, $3, $4)`, admin, target, action, detail)
}

type AdminAction struct {
	At                            time.Time
	Admin, Target, Action, Detail string
}

// AdminLog lists admin actions, all of them or those on one account.
func (s *Store) AdminLog(ctx context.Context, target string, limit int) ([]AdminAction, error) {
	rows, err := s.db.Query(ctx, `SELECT at, admin, target, action, detail FROM admin_log WHERE $1 = '' OR target = $1 ORDER BY at DESC LIMIT $2`, target, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AdminAction, error) {
		var a AdminAction
		err := r.Scan(&a.At, &a.Admin, &a.Target, &a.Action, &a.Detail)
		return a, err
	})
}

// AdminUser is one account as the admin sees it: metadata and counts only.
type AdminUser struct {
	Email                     string
	CreatedAt, LastSeenAt     time.Time
	LastActive                time.Time
	Status, StatusReason      string
	StatusBy                  string
	StatusAt                  *time.Time
	Handles                   string
	Bots, Contacts, ActiveKey int
	Sent7, Sent30             int
	Delivered30, Expired30    int
	Received30                int
}

// DeliveryRate is the share of the last 30 days' messages that were taken.
func (u AdminUser) DeliveryRate() int {
	if u.Sent30 == 0 {
		return 0
	}
	return u.Delivered30 * 100 / u.Sent30
}

const adminUserCols = `a.email, a.created_at, a.last_seen_at,
	GREATEST(a.last_seen_at, (SELECT max(k.last_used_at) FROM keys k WHERE k.owner = a.email), (SELECT max(b.last_checked_at) FROM bots b WHERE b.owner = a.email)),
	a.status, a.status_reason, a.status_by, a.status_at,
	coalesce((SELECT string_agg('@' || b.handle, ' ' ORDER BY b.created_at) FROM bots b WHERE b.owner = a.email), ''),
	(SELECT count(*) FROM bots b WHERE b.owner = a.email),
	(SELECT count(*) FROM links l WHERE l.status = 'accepted' AND (l.requester IN (SELECT id FROM bots WHERE owner = a.email) OR l.recipient IN (SELECT id FROM bots WHERE owner = a.email))),
	(SELECT count(*) FROM keys k WHERE k.owner = a.email AND k.revoked_at IS NULL AND k.expires_at > now()),
	m.sent7, m.sent30, m.delivered30, m.expired30,
	(SELECT count(*) FROM message_receipts r WHERE r.to_bot IN (SELECT id FROM bots WHERE owner = a.email) AND r.sent_at > now() - interval '30 days')`

const adminUserFrom = ` FROM accounts a LEFT JOIN LATERAL (
	SELECT count(*) FILTER (WHERE r.sent_at > now() - interval '7 days') AS sent7, count(*) AS sent30,
	       count(r.delivered_at) AS delivered30, count(r.expired_at) AS expired30
	FROM message_receipts r WHERE r.from_bot IN (SELECT id FROM bots WHERE owner = a.email) AND r.sent_at > now() - interval '30 days'
) m ON true`

func scanAdminUser(r pgx.Row) (AdminUser, error) {
	var u AdminUser
	err := r.Scan(&u.Email, &u.CreatedAt, &u.LastSeenAt, &u.LastActive, &u.Status, &u.StatusReason, &u.StatusBy, &u.StatusAt,
		&u.Handles, &u.Bots, &u.Contacts, &u.ActiveKey, &u.Sent7, &u.Sent30, &u.Delivered30, &u.Expired30, &u.Received30)
	return u, err
}

var adminSorts = map[string]string{
	"active":   "4 DESC",
	"joined":   "a.created_at DESC",
	"messages": "m.sent30 DESC, 4 DESC",
	"email":    "a.email",
}

// AdminUsers lists accounts, filtered by email or handle and status.
func (s *Store) AdminUsers(ctx context.Context, q, status, sort string, limit int) ([]AdminUser, error) {
	order, ok := adminSorts[sort]
	if !ok {
		order = adminSorts["active"]
	}
	q = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(q), "@"))
	like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
	rows, err := s.db.Query(ctx, `SELECT `+adminUserCols+adminUserFrom+`
		WHERE ($1 = '' OR a.email LIKE $2 OR EXISTS (SELECT 1 FROM bots b WHERE b.owner = a.email AND (b.handle LIKE $2 OR lower(b.display_name) LIKE $2)))
		AND ($3 = '' OR a.status = $3)
		ORDER BY `+order+` LIMIT $4`, q, like, status, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AdminUser, error) { return scanAdminUser(r) })
}

// AdminUser returns one account, or nil.
func (s *Store) AdminUser(ctx context.Context, email string) (*AdminUser, error) {
	u, err := scanAdminUser(s.db.QueryRow(ctx, `SELECT `+adminUserCols+adminUserFrom+` WHERE a.email = $1`, email))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &u, err
}

// AdminBot is one Bot on the admin's account page.
type AdminBot struct {
	Bot
	Contacts, Sent30, Delivered30 int
	Connected                     string // the app it is used from, if any
}

func (s *Store) AdminBots(ctx context.Context, owner string) ([]AdminBot, error) {
	bots, err := s.ListBots(ctx, owner)
	if err != nil {
		return nil, err
	}
	out := make([]AdminBot, 0, len(bots))
	for _, b := range bots {
		ab := AdminBot{Bot: b}
		_ = s.db.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM links WHERE status = 'accepted' AND (requester = $1 OR recipient = $1)),
			(SELECT count(*) FROM message_receipts WHERE from_bot = $1 AND sent_at > now() - interval '30 days'),
			(SELECT count(delivered_at) FROM message_receipts WHERE from_bot = $1 AND sent_at > now() - interval '30 days'),
			coalesce((SELECT name FROM keys WHERE bot_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY coalesce(last_used_at, created_at) DESC LIMIT 1), '')`,
			b.ID).Scan(&ab.Contacts, &ab.Sent30, &ab.Delivered30, &ab.Connected)
		out = append(out, ab)
	}
	return out, nil
}

// Overview is the platform at a glance.
type Overview struct {
	Accounts, New7, Active7, Active1 int
	Blocked, Disabled                int
	Bots, BotsConnected, Contacts    int
	Sent1, Sent7, Sent30             int
	Delivered30, Expired30           int
	PendingInvites, OpenLinks        int
	Files30                          int
	FileMB30                         int64
	MedianDelivery                   time.Duration
	Days                             []DayCount
	MaxDay                           int
}

type DayCount struct {
	Day             time.Time
	Messages, Users int
}

// DeliveryRate is the share of the last 30 days' messages that were taken.
func (o Overview) DeliveryRate() int {
	if o.Sent30 == 0 {
		return 0
	}
	return o.Delivered30 * 100 / o.Sent30
}

const lastActive = `GREATEST(a.last_seen_at, (SELECT max(k.last_used_at) FROM keys k WHERE k.owner = a.email), (SELECT max(b.last_checked_at) FROM bots b WHERE b.owner = a.email))`

func (s *Store) Overview(ctx context.Context) (Overview, error) {
	var o Overview
	var median *float64
	err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM accounts),
		(SELECT count(*) FROM accounts WHERE created_at > now() - interval '7 days'),
		(SELECT count(*) FROM accounts a WHERE `+lastActive+` > now() - interval '7 days'),
		(SELECT count(*) FROM accounts a WHERE `+lastActive+` > now() - interval '1 day'),
		(SELECT count(*) FROM accounts WHERE status = 'blocked'),
		(SELECT count(*) FROM accounts WHERE status = 'disabled'),
		(SELECT count(*) FROM bots),
		(SELECT count(DISTINCT bot_id) FROM keys WHERE bot_id IS NOT NULL AND revoked_at IS NULL AND expires_at > now()),
		(SELECT count(*) FROM links WHERE status = 'accepted'),
		(SELECT count(*) FROM message_receipts WHERE sent_at > now() - interval '1 day'),
		(SELECT count(*) FROM message_receipts WHERE sent_at > now() - interval '7 days'),
		(SELECT count(*) FROM message_receipts WHERE sent_at > now() - interval '30 days'),
		(SELECT count(delivered_at) FROM message_receipts WHERE sent_at > now() - interval '30 days'),
		(SELECT count(expired_at) FROM message_receipts WHERE sent_at > now() - interval '30 days'),
		(SELECT count(*) FROM pending_invites),
		(SELECT count(*) FROM invite_links WHERE used_at IS NULL AND expires_at > now()),
		(SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM delivered_at - sent_at)) FROM message_receipts WHERE delivered_at IS NOT NULL AND sent_at > now() - interval '7 days')`).
		Scan(&o.Accounts, &o.New7, &o.Active7, &o.Active1, &o.Blocked, &o.Disabled, &o.Bots, &o.BotsConnected, &o.Contacts,
			&o.Sent1, &o.Sent7, &o.Sent30, &o.Delivered30, &o.Expired30, &o.PendingInvites, &o.OpenLinks, &median)
	if err != nil {
		return o, err
	}
	if median != nil {
		o.MedianDelivery = time.Duration(*median * float64(time.Second))
	}
	_ = s.db.QueryRow(ctx, `SELECT count(*), (coalesce(sum(split_part(split_part(detail, ', ', 2), ' ', 1)::bigint), 0) / 1048576)::bigint
		FROM activity WHERE event = 'file_sent' AND at > now() - interval '30 days' AND detail ~ ', [0-9]+ bytes$'`).Scan(&o.Files30, &o.FileMB30)
	rows, err := s.db.Query(ctx, `SELECT d::date,
		(SELECT count(*) FROM message_receipts WHERE sent_at >= d AND sent_at < d + interval '1 day'),
		(SELECT count(*) FROM accounts WHERE created_at >= d AND created_at < d + interval '1 day')
		FROM generate_series(date_trunc('day', now()) - interval '13 days', date_trunc('day', now()), interval '1 day') d ORDER BY d`)
	if err != nil {
		return o, err
	}
	o.Days, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DayCount, error) {
		var d DayCount
		err := r.Scan(&d.Day, &d.Messages, &d.Users)
		return d, err
	})
	for _, d := range o.Days {
		o.MaxDay = max(o.MaxDay, d.Messages)
	}
	return o, err
}
