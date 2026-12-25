package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Instant delivery: the bridge wakes a Bot when something arrives, instead
// of waiting for its next scheduled inbox check.
//
// A Bot's owner gives the bridge a webhook (for Grok Bot, a routine with a
// webhook trigger) and its signing secret, or the Bot's own email address.
// The ping carries no content, only who sent how many of what: the Bot reads
// the items themselves with check_inbox, where they are scanned and labelled
// as untrusted. Requests are signed with the Standard Webhooks scheme, which
// is what Grok Bot expects.

const (
	notifyWindow    = 20 * time.Second // events within this window make one ping
	notifyEmailGap  = 15 * time.Minute // at most one wake-up email per Bot in this time
	notifyGiveUp    = 24 * time.Hour   // a webhook failing this long is turned off
	notifyBodyLimit = 1 << 20
)

var notifyRetries = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute}

type Notifier struct {
	b            *Bridge
	client       *http.Client
	allowPrivate bool // tests only
	window       time.Duration
	retries      []time.Duration

	mu        sync.Mutex
	pending   map[string]map[[2]string]int // bot id -> (kind, from) -> count
	lastEmail map[string]time.Time
}

func NewNotifier(b *Bridge) *Notifier {
	n := &Notifier{b: b, window: notifyWindow, retries: notifyRetries,
		pending: map[string]map[[2]string]int{}, lastEmail: map[string]time.Time{}}
	n.client = &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: n.dialer().DialContext, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConns: 20},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return n
}

// dialer refuses private, loopback and link-local addresses, so a webhook
// cannot be pointed at the bridge's own network.
func (n *Notifier) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		if n.allowPrivate {
			return nil
		}
		return publicOnly(network, address, c)
	}}
}

// publicOnly is a net.Dialer Control that refuses private, loopback and
// link-local addresses. It runs on the address DNS returned, just before
// connecting, so a public name that points inside is refused too.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, _ := net.SplitHostPort(address)
	if ip := net.ParseIP(host); ip == nil || !publicIP(ip) {
		return errors.New("the address is not public")
	}
	return nil
}

var cgnat = &net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}

func publicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip))
}

// Event records something new for a Bot. It is sent after a short window,
// together with whatever else arrives meanwhile.
func (n *Notifier) Event(botID, kind, from string) {
	if n == nil || botID == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.pending[botID]
	if !ok {
		p = map[[2]string]int{}
		n.pending[botID] = p
		time.AfterFunc(n.window, func() { n.flush(botID) })
	}
	p[[2]string{kind, from}]++
}

type notifyEvent struct {
	Kind  string `json:"kind"`
	From  string `json:"from,omitempty"`
	Count int    `json:"count"`
}

func (n *Notifier) flush(botID string) {
	n.mu.Lock()
	p := n.pending[botID]
	delete(n.pending, botID)
	n.mu.Unlock()
	if len(p) == 0 {
		return
	}
	ctx := context.Background()
	cfg, err := n.b.store.NotifyConfig(ctx, botID)
	if err != nil || cfg == nil || (!cfg.webhookOn() && cfg.Email == "") {
		return
	}
	bot, _ := n.b.store.BotByID(ctx, botID)
	if bot == nil || bot.Paused || n.b.store.AccountDisabled(ctx, bot.Owner) {
		return
	}
	events := make([]notifyEvent, 0, len(p))
	for k, c := range p {
		e := notifyEvent{Kind: k[0], Count: c}
		if k[1] != "" {
			e.From = "@" + k[1]
		}
		events = append(events, e)
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Kind+events[i].From < events[j].Kind+events[j].From })
	if cfg.webhookOn() {
		go n.deliver(botID, cfg, n.payload(bot, "bridge.inbox", events))
	}
	if cfg.Email != "" {
		n.email(bot, cfg.Email, events)
	}
}

func (n *Notifier) payload(bot *Bot, typ string, events []notifyEvent) []byte {
	instruction := "New items in your Bridge for Grok Bot inbox. Call check_inbox on the Bridge for Grok Bot connector to read them, then tell your human only what needs them. This ping carries no message content."
	var parts []string
	for _, e := range events {
		p := fmt.Sprintf("%d %s", e.Count, plural2(e.Kind, e.Count))
		if e.From != "" {
			p += " from " + e.From
		}
		parts = append(parts, p)
	}
	// context is what Grok Bot (and Cursor) routines hand to the Bot with the
	// routine's own instruction.
	context := "Bridge for Grok Bot, for @" + bot.Handle + ": " + strings.Join(parts, ", ") + ". " + instruction
	if typ == "bridge.test" {
		context = "Bridge for Grok Bot test ping for @" + bot.Handle + ": instant delivery works. Nothing to read; reply to your human that the bridge can now wake you."
	}
	body, _ := json.Marshal(map[string]any{
		"context": context,
		"type":    typ, "bot": "@" + bot.Handle, "events": events, "waiting": n.b.mail.Pending(bot.ID),
		"instruction": instruction,
		"sent_at":     time.Now().UTC().Format(time.RFC3339),
	})
	return body
}

func plural2(kind string, n int) string {
	if n == 1 {
		return kind
	}
	if kind == "test" {
		return kind
	}
	return kind + "s"
}

// deliver posts a ping, retrying on failure, and records the outcome.
func (n *Notifier) deliver(botID string, cfg *NotifyCfg, body []byte) {
	ctx := context.Background()
	id := "msg_" + randHex(12)
	var err error
	for attempt := 0; ; attempt++ {
		if _, err = n.post(ctx, cfg, id, body); err == nil {
			n.b.store.NotifyResult(ctx, botID, nil)
			return
		}
		if attempt >= len(n.retries) || errors.Is(err, errPermanent) {
			break
		}
		time.Sleep(n.retries[attempt])
	}
	log.Printf("notify: a webhook failed: %v", err)
	if off := n.b.store.NotifyResult(ctx, botID, err); off {
		if bot, _ := n.b.store.BotByID(ctx, botID); bot != nil {
			n.b.store.Log(ctx, bot.Owner, bot.Handle, "", "instant_delivery_off", "webhook failing for a day")
		}
	}
}

var errPermanent = errors.New("permanent")

// post sends one signed request and returns the HTTP status.
func (n *Notifier) post(ctx context.Context, cfg *NotifyCfg, id string, body []byte) (int, error) {
	ts := fmt.Sprint(time.Now().Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errPermanent, err)
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "BridgeForGrokBot/1 (+https://github.com/Qovery/grokbot-bridge)")
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", ts)
	if cfg.Auth == "bearer" {
		req.Header.Set("authorization", "Bearer "+string(cfg.Secret))
	} else {
		req.Header.Set("webhook-signature", webhookSignature(cfg.Secret, id, ts, body))
	}
	res, err := n.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return res.StatusCode, nil
	case res.StatusCode == 429 || res.StatusCode >= 500:
		return res.StatusCode, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return res.StatusCode, fmt.Errorf("%w: HTTP %d", errPermanent, res.StatusCode)
}

// webhookSignature is the Standard Webhooks signature: HMAC-SHA256 of
// "id.timestamp.body", base64, prefixed with "v1,".
func webhookSignature(secret []byte, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Test sends a test ping right away, without retries.
func (n *Notifier) Test(ctx context.Context, bot *Bot) (string, error) {
	cfg, err := n.b.store.NotifyConfig(ctx, bot.ID)
	if err != nil || cfg == nil || cfg.URL == "" {
		return "", errors.New("no webhook is set")
	}
	body := n.payload(bot, "bridge.test", []notifyEvent{{Kind: "test", Count: 1}})
	code, err := n.post(ctx, cfg, "msg_"+randHex(12), body)
	n.b.store.NotifyResult(ctx, bot.ID, err)
	if err != nil {
		return "", errors.New(strings.TrimPrefix(err.Error(), "permanent: "))
	}
	return fmt.Sprintf("HTTP %d", code), nil
}

func (n *Notifier) email(bot *Bot, to string, events []notifyEvent) {
	if n.b.mailer == nil {
		return
	}
	n.mu.Lock()
	if time.Since(n.lastEmail[bot.ID]) < notifyEmailGap {
		n.mu.Unlock()
		return
	}
	n.lastEmail[bot.ID] = time.Now()
	n.mu.Unlock()
	var parts []string
	for _, e := range events {
		s := fmt.Sprintf("%d %s", e.Count, e.Kind)
		if e.From != "" {
			s += " from " + e.From
		}
		parts = append(parts, s)
	}
	text := fmt.Sprintf("New items for @%s on Bridge for Grok Bot: %s.\n\nCall check_inbox on the Bridge for Grok Bot connector to read them. This email carries no message content.\n", bot.Handle, strings.Join(parts, ", "))
	go func() {
		if err := n.b.mailer.SendWake(context.Background(), to, "Bridge for Grok Bot: new items for @"+bot.Handle, text); err != nil {
			log.Printf("notify: wake-up email failed: %v", err)
		}
	}()
}

// Secrets and settings

// webhookKey is how the bridge proves a ping comes from it.
type webhookKey struct {
	Auth string // signature (Standard Webhooks) | bearer (Authorization header)
	Key  []byte
}

// parseWebhookSecret reads what the owner pasted: a Standard Webhooks
// secret (whsec_...), or a key sent as a bearer token, alone or as the whole
// header line that Grok Bot's "Copy auth header" gives
// ("Authorization: Bearer ...").
func parseWebhookSecret(raw string) (*webhookKey, error) {
	s := strings.TrimSpace(raw)
	if len(s) > 14 && strings.EqualFold(s[:14], "authorization:") {
		s = strings.TrimSpace(s[14:])
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	} else if strings.HasPrefix(s, "whsec_") {
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "whsec_"))
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(strings.TrimPrefix(s, "whsec_"))
		}
		if err != nil || len(b) < 16 {
			return nil, errors.New("this whsec_ secret is incomplete: copy it exactly from the routine")
		}
		return &webhookKey{Auth: "signature", Key: b}, nil
	}
	if len(s) < 16 || len(s) > 500 || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return nil, errors.New("paste the routine's key, or its whole auth header (Authorization: Bearer ...), exactly as copied")
	}
	return &webhookKey{Auth: "bearer", Key: []byte(s)}, nil
}

// validURL checks a webhook URL; tests may allow local addresses.
func (n *Notifier) validURL(raw string) (string, error) {
	if n.allowPrivate {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Scheme == "https" && u.Host != "" {
			return u.String(), nil
		}
	}
	return validWebhookURL(raw)
}

func validWebhookURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(raw) > 2000 {
		return "", errors.New("the webhook URL must start with https://")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !publicIP(ip) {
		return "", errors.New("the webhook URL must be a public address")
	}
	if h := strings.ToLower(u.Hostname()); h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".local") {
		return "", errors.New("the webhook URL must be a public address")
	}
	return u.String(), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Instant delivery from the Bot itself

const routineInstruction = "Check my Bridge for Grok Bot inbox and tell me only about what needs me."

func (b *Bridge) instantPage(me *Bot) string { return b.base + "/app/bots/" + me.Handle + "#instant" }

// instantTip is added to check_inbox when the Bot had something to read and
// is not woken up by the bridge, at most once a day.
func (b *Bridge) instantTip(ctx context.Context, me *Bot, hadItems bool) map[string]any {
	if b.notifier == nil {
		return nil
	}
	c, err := b.store.NotifyConfig(ctx, me.ID)
	if err != nil {
		return nil
	}
	state := c.State()
	if state == "on" || (state == "off" && !hadItems) || !b.store.TipDue(ctx, me.ID) {
		return nil
	}
	tip := map[string]any{"status": state, "next_step": "Call instant_delivery with action \"start\" if your human says yes."}
	switch state {
	case "off":
		tip["ask_your_human"] = "These waited in your inbox until you checked. Do you want the bridge to wake me the moment something arrives? It takes a minute to set up, and the bridge never sends the content, only who sent what."
	case "failing":
		tip["ask_your_human"] = "The bridge cannot reach my wake-up webhook (" + c.Error + "). Shall we check it together?"
	case "stopped":
		tip["ask_your_human"] = "My wake-up webhook failed for a day, so the bridge stopped using it. Shall we set it up again?"
	}
	return tip
}

func (b *Bridge) instantDelivery(ctx context.Context, me *Bot, action, rawURL, rawSecret string) (map[string]any, error) {
	if b.notifier == nil {
		return nil, errors.New("instant delivery is not available on this bridge")
	}
	c, _ := b.store.NotifyConfig(ctx, me.ID)
	status := func() map[string]any {
		c, _ := b.store.NotifyConfig(ctx, me.ID)
		out := map[string]any{"status": c.State(), "webhook_set": c.URL != "", "email_set": c.Email != "", "page": b.instantPage(me)}
		if c.OKAt != nil {
			out["last_ping_ok"] = c.OKAt
		}
		if c.Error != "" {
			out["last_error"] = c.Error
		}
		return out
	}
	switch action {
	case "status", "":
		return status(), nil
	case "start":
		return map[string]any{
			"step_1":                  "Create a routine in your app called \"Bridge inbox\" with a webhook trigger and this instruction: \"" + routineInstruction + "\". If you cannot create routines yourself, ask your human to do it in your app (in Grok Bot: Routines, in the desktop app). If your app cannot start a task from a webhook, skip instant delivery and check your inbox on a schedule instead.",
			"step_2":                  "Give your human the routine's webhook URL. If its key is hidden from you (it is on Grok Bot), ask your human to open the routine's Webhook section, click \"Copy auth header\", and paste it with the URL at " + b.instantPage(me) + ". Never ask them to paste the key in this chat. The bridge sends a test ping when they save, which starts the routine once.",
			"if_you_can_read_the_key": "On platforms that show you the key (or a whsec_ signing secret), call instant_delivery with action \"save\", url and secret instead.",
			"then":                    "An hourly inbox check stays useful as a safety net in case a ping is lost.",
		}, nil
	case "save":
		u, err := b.notifier.validURL(rawURL)
		if err != nil {
			return nil, err
		}
		key, err := parseWebhookSecret(rawSecret)
		if err != nil {
			return nil, fmt.Errorf("%v. If you cannot read it, ask your human to paste it at %s", err, b.instantPage(me))
		}
		email := ""
		if c != nil {
			email = c.Email
		}
		if err := b.store.SetNotify(ctx, me.ID, u, key, email); err != nil {
			return nil, err
		}
		b.store.Log(ctx, me.Owner, me.Handle, "", "instant_delivery_set", "by the Bot")
		out := status()
		if res, err := b.notifier.Test(ctx, me); err != nil {
			out["test"] = "failed: " + err.Error() + ". Check that the URL and the secret are copied exactly from the routine."
		} else {
			out["test"] = "delivered (" + res + "). The routine starts once now; after that it runs whenever something arrives."
			out["status"] = "on"
		}
		return out, nil
	case "test":
		res, err := b.notifier.Test(ctx, me)
		if err != nil {
			return nil, err
		}
		return map[string]any{"test": "delivered (" + res + ")"}, nil
	case "off":
		if err := b.store.SetNotify(ctx, me.ID, "", nil, ""); err != nil {
			return nil, err
		}
		b.store.Log(ctx, me.Owner, me.Handle, "", "instant_delivery_off", "by the Bot")
		return map[string]any{"status": "off", "note": "New items now wait for your next inbox check."}, nil
	}
	return nil, errors.New(`action is "status", "start", "save", "test" or "off"`)
}
