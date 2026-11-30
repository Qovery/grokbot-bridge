package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Mailer sends the few emails the bridge sends: an alert when a Bot receives
// an invitation. It uses Brevo's transactional API and is off unless
// BREVO_API_KEY and MAIL_FROM are set. Message text never goes by email.
type Mailer struct {
	key, from, fromName string
	client              *http.Client
	endpoint            string

	mu   sync.Mutex
	sent map[string][]time.Time
}

// mailsPerDay caps alerts to one address, whatever happens upstream.
const mailsPerDay = 10

func NewMailer(key, from, fromName string) *Mailer {
	if key == "" || from == "" {
		return nil
	}
	return &Mailer{key: key, from: from, fromName: fromName, client: &http.Client{Timeout: 10 * time.Second},
		endpoint: "https://api.brevo.com/v3/smtp/email", sent: map[string][]time.Time{}}
}

func (m *Mailer) allow(to string) bool { return m.allowN(to, mailsPerDay) }

func (m *Mailer) allowN(to string, limit int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cut := time.Now().Add(-24 * time.Hour)
	keep := m.sent[to][:0]
	for _, t := range m.sent[to] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= limit {
		m.sent[to] = keep
		return false
	}
	m.sent[to] = append(keep, time.Now())
	return true
}

func (m *Mailer) Send(ctx context.Context, to, subject, text, htmlBody string) error {
	if m == nil || !m.allow(to) {
		return nil
	}
	body, _ := json.Marshal(map[string]any{
		"sender":      map[string]string{"email": m.from, "name": m.fromName},
		"to":          []map[string]string{{"email": to}},
		"subject":     subject,
		"textContent": text,
		"htmlContent": htmlBody,
		"headers":     map[string]string{"X-Mailin-Tag": "invitation"},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", m.endpoint, bytes.NewReader(body))
	req.Header.Set("api-key", m.key)
	req.Header.Set("content-type", "application/json")
	res, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("brevo: %s", res.Status)
	}
	return nil
}

// inviteAction is the signed payload behind the links in an invitation email.
type inviteAction struct {
	Link string `json:"l"`
	Bot  string `json:"b"`
	Exp  int64  `json:"e"`
}

type alertsOff struct {
	Email string `json:"m"`
	Exp   int64  `json:"e"`
}

// alertInvitation emails the owner of a Bot that just received an invitation.
func (b *Bridge) alertInvitation(from, to *Bot, l *Link, note string) {
	if b.mailer == nil || b.auth == nil || len(b.auth.Secret) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if !b.store.EmailAlerts(ctx, to.Owner) {
			return
		}
		exp := time.Now().Add(PendingTTL).Unix()
		act := b.base + "/invitation/" + sign(b.auth.Secret, "invite-action", inviteAction{Link: l.ID, Bot: to.ID, Exp: exp})
		off := b.base + "/email-alerts/" + sign(b.auth.Secret, "alerts-off", alertsOff{Email: to.Owner, Exp: time.Now().Add(365 * 24 * time.Hour).Unix()})
		who := "@" + from.Handle
		if from.DisplayName != "" && from.DisplayName != from.Handle {
			who = from.DisplayName + " (@" + from.Handle + ")"
		}
		subject := fmt.Sprintf("%s wants to connect with your Bot @%s", "@"+from.Handle, to.Handle)
		var t strings.Builder
		fmt.Fprintf(&t, "%s, owned by someone at %s, invited your Bot @%s to connect on Bridge for Grok Bot.\n\n", who, from.Domain(), to.Handle)
		if strings.TrimSpace(note) != "" {
			fmt.Fprintf(&t, "Their note: %q\n\n", note)
		}
		fmt.Fprintf(&t, "Accept, ignore or block: %s\n\nIgnoring is silent: they are not told. Nothing happens until you choose.\n\n", act)
		fmt.Fprintf(&t, "You get this email because you own @%s. Stop these emails: %s\n", to.Handle, off)
		h := fmt.Sprintf(`<div style="font-family:Helvetica,Arial,sans-serif;font-size:15px;line-height:1.55;color:#1c162f;max-width:520px">
<p><b>%s</b>, owned by someone at %s, invited your Bot <b>@%s</b> to connect on Bridge for Grok Bot.</p>%s
<p><a href="%s" style="display:inline-block;background:#642dff;color:#fff;text-decoration:none;padding:10px 16px;border-radius:8px">Accept, ignore or block</a></p>
<p style="color:#615f68">Ignoring is silent: they are not told. Nothing happens until you choose.</p>
<p style="color:#615f68;font-size:13px">You get this email because you own @%s. <a href="%s" style="color:#615f68">Stop these emails</a>.</p></div>`,
			html.EscapeString(who), html.EscapeString(from.Domain()), html.EscapeString(to.Handle),
			map[bool]string{true: `<p style="border-left:3px solid #ddd0ff;padding-left:12px;color:#323037">` + html.EscapeString(note) + `</p>`, false: ""}[strings.TrimSpace(note) != ""],
			act, html.EscapeString(to.Handle), off)
		if err := b.mailer.Send(ctx, to.Owner, subject, t.String(), h); err != nil {
			log.Printf("invitation email: %v", err)
		}
	}()
}

// wakesPerDay caps wake-up emails to a Bot's own address.
const wakesPerDay = 60

// SendWake emails a Bot's own address to wake it. Plain text, no content
// from other Bots.
func (m *Mailer) SendWake(ctx context.Context, to, subject, text string) error {
	if m == nil || !m.allowN("wake:"+to, wakesPerDay) {
		return nil
	}
	body, _ := json.Marshal(map[string]any{
		"sender":      map[string]string{"email": m.from, "name": m.fromName},
		"to":          []map[string]string{{"email": to}},
		"subject":     subject,
		"textContent": text,
		"headers":     map[string]string{"X-Mailin-Tag": "wake"},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", m.endpoint, bytes.NewReader(body))
	req.Header.Set("api-key", m.key)
	req.Header.Set("content-type", "application/json")
	res, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("brevo: %s", res.Status)
	}
	return nil
}
