package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
)

// NotifyCfg is a Bot's instant delivery settings.
type NotifyCfg struct {
	URL, Email, Error  string
	Secret             []byte // decrypted; nil when unset
	Auth               string // signature | bearer
	Off                bool   // turned off after failing for a day
	OKAt, FailingSince *time.Time
	HasSecret          bool
}

func (c *NotifyCfg) webhookOn() bool { return c != nil && c.URL != "" && len(c.Secret) > 0 && !c.Off }

// State sums the settings up for the Bot page: off, on, failing or stopped.
func (c *NotifyCfg) State() string {
	switch {
	case c == nil || (c.URL == "" && c.Email == ""):
		return "off"
	case c.URL != "" && c.Off:
		return "stopped"
	case c.FailingSince != nil:
		return "failing"
	}
	return "on"
}

func (s *Store) secretKey() []byte {
	m := hmac.New(sha256.New, s.pepper)
	m.Write([]byte("webhook-secrets"))
	return m.Sum(nil)
}

func (s *Store) seal(plain []byte) []byte {
	block, _ := aes.NewCipher(s.secretKey())
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return gcm.Seal(nonce, nonce, plain, nil)
}

func (s *Store) unseal(sealed []byte) ([]byte, error) {
	block, _ := aes.NewCipher(s.secretKey())
	gcm, _ := cipher.NewGCM(block)
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("bad secret")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
}

func (s *Store) NotifyConfig(ctx context.Context, bot string) (*NotifyCfg, error) {
	c := &NotifyCfg{}
	var sealed []byte
	err := s.db.QueryRow(ctx, `SELECT notify_url, notify_secret, notify_auth, notify_email, notify_off, notify_ok_at, notify_failing_since, notify_error FROM bots WHERE id = $1`, bot).
		Scan(&c.URL, &sealed, &c.Auth, &c.Email, &c.Off, &c.OKAt, &c.FailingSince, &c.Error)
	if err != nil {
		return nil, err
	}
	if len(sealed) > 0 {
		c.HasSecret = true
		c.Secret, _ = s.unseal(sealed)
	}
	return c, nil
}

// SetNotify saves a Bot's webhook and email. A nil key keeps the current one.
func (s *Store) SetNotify(ctx context.Context, bot, url string, key *webhookKey, email string) error {
	var sealed []byte
	auth := ""
	if key != nil {
		sealed, auth = s.seal(key.Key), key.Auth
	}
	_, err := s.db.Exec(ctx, `UPDATE bots SET notify_url = $2, notify_secret = CASE WHEN $2 = '' THEN NULL WHEN $3::bytea IS NULL THEN notify_secret ELSE $3 END,
		notify_auth = CASE WHEN $5 = '' THEN notify_auth ELSE $5 END,
		notify_email = $4, notify_off = false, notify_failing_since = NULL, notify_error = '' WHERE id = $1`, bot, url, sealed, strings.ToLower(strings.TrimSpace(email)), auth)
	return err
}

// NotifyResult records a delivery. After a day of failures the webhook is
// turned off; it reports whether that just happened.
func (s *Store) NotifyResult(ctx context.Context, bot string, err error) bool {
	if err == nil {
		_, _ = s.db.Exec(ctx, `UPDATE bots SET notify_ok_at = now(), notify_failing_since = NULL, notify_error = '' WHERE id = $1`, bot)
		return false
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	var off bool
	_ = s.db.QueryRow(ctx, `UPDATE bots SET notify_failing_since = coalesce(notify_failing_since, now()), notify_error = $2,
		notify_off = notify_off OR coalesce(notify_failing_since, now()) < now() - make_interval(secs => $3)
		WHERE id = $1 RETURNING notify_off`, bot, msg, notifyGiveUp.Seconds()).Scan(&off)
	return off
}

// TipDue reports whether the Bot may be reminded about instant delivery
// now, at most once a day, and records the reminder.
func (s *Store) TipDue(ctx context.Context, bot string) bool {
	t, err := s.db.Exec(ctx, `UPDATE bots SET notify_tip_at = now() WHERE id = $1 AND (notify_tip_at IS NULL OR notify_tip_at < now() - interval '24 hours')`, bot)
	return err == nil && t.RowsAffected() == 1
}
