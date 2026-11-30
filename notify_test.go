package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// The example from the Standard Webhooks reference libraries.
func TestWebhookSignatureMatchesStandardWebhooks(t *testing.T) {
	secret, err := parseWebhookSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	if secret.Auth != "signature" {
		t.Fatal(secret.Auth)
	}
	got := webhookSignature(secret.Key, "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", []byte(`{"test": 2432232314}`))
	if got != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Fatalf("got %s", got)
	}
	// Grok Bot routines take a bearer key, pasted alone or as the whole header line.
	for _, in := range []string{"Authorization: Bearer crsr_abcdefghijklmnop1234", "authorization:bearer crsr_abcdefghijklmnop1234", "Bearer crsr_abcdefghijklmnop1234", "  crsr_abcdefghijklmnop1234\n"} {
		k, err := parseWebhookSecret(in)
		if err != nil || k.Auth != "bearer" || string(k.Key) != "crsr_abcdefghijklmnop1234" {
			t.Errorf("%q: %+v %v", in, k, err)
		}
	}
	for _, bad := range []string{"", "whsec_", "not base64 !!", "whsec_c2hvcnQ=", "short", "Authorization: Bearer two words here x"} {
		if _, err := parseWebhookSecret(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWebhooksOnlyGoToPublicHTTPS(t *testing.T) {
	for _, u := range []string{"http://hooks.example.com/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://169.254.169.254/latest", "https://localhost/x",
		"https://[::1]/x", "https://100.64.1.1/x", "https://metadata.google.internal/x", "https://user:pw@hooks.example.com/x", "ftp://x"} {
		if _, err := validWebhookURL(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if _, err := validWebhookURL("https://api.x.ai/v1/hooks/abc"); err != nil {
		t.Error(err)
	}
	for ip, want := range map[string]bool{"8.8.8.8": true, "192.168.1.1": false, "fd00::1": false, "::ffff:127.0.0.1": false, "100.100.1.1": false} {
		if publicIP(net.ParseIP(ip)) != want {
			t.Errorf("%s public = %v", ip, !want)
		}
	}
	// The dialer refuses private addresses even when DNS points there.
	n := NewNotifier(&Bridge{})
	_, err := n.client.Get("https://127.0.0.1:1/")
	if err == nil || !strings.Contains(err.Error(), "not public") {
		t.Fatalf("dialer: %v", err)
	}
}

type hookRecorder struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
	code int
}

func (h *hookRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.reqs = append(h.reqs, r)
	h.body = append(h.body, b)
	code := h.code
	h.mu.Unlock()
	if code == 0 {
		code = 200
	}
	w.WriteHeader(code)
}

func (h *hookRecorder) wait(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 300; i++ {
		h.mu.Lock()
		got := len(h.reqs)
		h.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d webhook calls, got %d", n, len(h.reqs))
}

func TestInstantDelivery(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("n"), 32)}
	app, st := testApp(t, auth, nil)
	hook := &hookRecorder{}
	srv := httptest.NewTLSServer(hook)
	defer srv.Close()
	n := app.bridge.notifier
	n.client, n.allowPrivate, n.window, n.retries = srv.Client(), true, 60*time.Millisecond, []time.Duration{10 * time.Millisecond}
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "")
	morKey, _ := st.CreateKey(ctx, mor.Owner, mor.ID, "test", 30)

	cookie := sessionCookie + "=" + sign(auth.Secret, "session", session{Email: rom.Owner, Exp: time.Now().Add(time.Hour).Unix(), CSRF: "tok"})
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", "tok")
		v.Set("bot", "romaric_cos")
		v.Set("return", "/app/bots/romaric_cos")
		req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	flash := func(rec *httptest.ResponseRecorder) string {
		for _, c := range rec.Result().Cookies() {
			if c.Name == flashCookie {
				v, _ := url.QueryUnescape(c.Value)
				return v
			}
		}
		return ""
	}

	// Saving refuses plain HTTP and a bad secret, then saves and tests.
	if f := flash(post("/app/notify", url.Values{"url": {"http://hooks.example.com/x"}, "secret": {"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}})); !strings.Contains(f, "https://") {
		t.Fatalf("http accepted: %q", f)
	}
	if f := flash(post("/app/notify", url.Values{"url": {srv.URL + "/hook"}, "secret": {"hunter2"}})); !strings.Contains(f, "auth header") {
		t.Fatalf("bad secret accepted: %q", f)
	}
	secret := "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	rec := post("/app/notify", url.Values{"url": {srv.URL + "/hook"}, "secret": {secret}})
	if f := flash(rec); !strings.Contains(f, "Saved and tested") || rec.Header().Get("location") != "/app/bots/romaric_cos#instant" {
		t.Fatalf("save: %q %s", f, rec.Header().Get("location"))
	}
	hook.wait(t, 1)
	if !bytes.Contains(hook.body[0], []byte(`"bridge.test"`)) {
		t.Fatalf("test ping: %s", hook.body[0])
	}
	if c, _ := st.NotifyConfig(ctx, rom.ID); c.State() != "on" || bytes.Contains([]byte(c.URL), []byte("whsec")) {
		t.Fatalf("state: %+v", c)
	}
	var sealed []byte
	_ = st.db.QueryRow(ctx, `SELECT notify_secret FROM bots WHERE id = $1`, rom.ID).Scan(&sealed)
	if raw, _ := parseWebhookSecret(secret); bytes.Contains(sealed, raw.Key) {
		t.Fatal("the signing secret is stored in clear")
	}

	// Three messages and an invitation in a burst make one signed ping, with
	// counts and senders but no content.
	l, _ := st.Invite(ctx, mor.ID, rom, "", "invitation", false)
	_, _ = st.Decide(ctx, rom.ID, l.ID, true, "test")
	for i := 0; i < 3; i++ {
		if _, isErr, _ := mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "Secret plan number 42"}); isErr {
			t.Fatal("send failed")
		}
	}
	hook.wait(t, 2)
	time.Sleep(150 * time.Millisecond)
	hook.mu.Lock()
	if len(hook.reqs) != 2 {
		t.Fatalf("a burst made %d pings", len(hook.reqs)-1)
	}
	r, body := hook.reqs[1], hook.body[1]
	hook.mu.Unlock()
	raw, _ := parseWebhookSecret(secret)
	if r.Header.Get("webhook-signature") != webhookSignature(raw.Key, r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), body) {
		t.Fatal("bad signature")
	}
	var ping struct {
		Type    string
		Bot     string
		Waiting int
		Events  []notifyEvent
	}
	_ = json.Unmarshal(body, &ping)
	if ping.Type != "bridge.inbox" || ping.Bot != "@romaric_cos" || ping.Waiting != 3 || len(ping.Events) != 1 || ping.Events[0] != (notifyEvent{"message", "@morgan_pa", 3}) {
		t.Fatalf("ping: %s", body)
	}
	if bytes.Contains(body, []byte("Secret plan")) {
		t.Fatal("the ping carries message content")
	}

	// A failing webhook is retried, then marked failing.
	hook.mu.Lock()
	hook.code = 500
	hook.mu.Unlock()
	mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "hello"})
	hook.wait(t, 4) // first try and one retry
	time.Sleep(50 * time.Millisecond)
	if c, _ := st.NotifyConfig(ctx, rom.ID); c.State() != "failing" || !strings.Contains(c.Error, "500") {
		t.Fatalf("after failures: %+v", c)
	}
	// After a day of failures it turns itself off.
	_, _ = st.db.Exec(ctx, `UPDATE bots SET notify_failing_since = now() - interval '25 hours' WHERE id = $1`, rom.ID)
	st.NotifyResult(ctx, rom.ID, io.EOF)
	if c, _ := st.NotifyConfig(ctx, rom.ID); c.State() != "stopped" {
		t.Fatalf("not stopped: %s", c.State())
	}

	// Turn off.
	post("/app/notify-off", url.Values{})
	if c, _ := st.NotifyConfig(ctx, rom.ID); c.State() != "off" || c.HasSecret {
		t.Fatalf("still on: %+v", c)
	}
}

func TestConfigureOffersInstantDelivery(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("k"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	bot, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	key, _ := st.CreateKey(ctx, bot.Owner, bot.ID, "test", 30)
	out, isErr, _ := mcpCall(t, h, "/mcp", key, "configure", map[string]any{"step": "checking", "answer": "instant"})
	if isErr || !strings.Contains(out["instant_delivery"].(string), `instant_delivery with action "start"`) {
		t.Fatalf("configure: %v", out)
	}
	if b, _ := st.BotByID(ctx, bot.ID); b.PollMinutes != 60 {
		t.Fatalf("no hourly safety net: %d", b.PollMinutes)
	}
}

// When a Bot reads its inbox without instant delivery, it gets a tip once a
// day, and can set everything up through the instant_delivery tool.
func TestInstantDeliveryFromTheBot(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("q"), 32)}
	app, st := testApp(t, auth, nil)
	hook := &hookRecorder{}
	srv := httptest.NewTLSServer(hook)
	defer srv.Close()
	n := app.bridge.notifier
	n.client, n.allowPrivate = srv.Client(), true
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "")
	l, _ := st.Invite(ctx, mor.ID, rom, "", "invitation", false)
	_, _ = st.Decide(ctx, rom.ID, l.ID, true, "test")
	romKey, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)
	morKey, _ := st.CreateKey(ctx, mor.Owner, mor.ID, "test", 30)

	// An empty inbox: no tip.
	if out, _, _ := mcpCall(t, h, "/mcp", romKey, "check_inbox", map[string]any{}); out["instant_delivery"] != nil {
		t.Fatal("tip on an empty inbox")
	}
	mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "Hi"})
	out, _, _ := mcpCall(t, h, "/mcp", romKey, "check_inbox", map[string]any{})
	tip, _ := out["instant_delivery"].(map[string]any)
	if tip == nil || tip["status"] != "off" || !strings.Contains(tip["next_step"].(string), "start") {
		t.Fatalf("no tip: %v", out)
	}
	mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "Again"})
	if out, _, _ := mcpCall(t, h, "/mcp", romKey, "check_inbox", map[string]any{}); out["instant_delivery"] != nil {
		t.Fatal("tip twice in a day")
	}

	steps, isErr, _ := mcpCall(t, h, "/mcp", romKey, "instant_delivery", map[string]any{"action": "start"})
	if isErr || !strings.Contains(steps["step_1"].(string), "webhook trigger") || !strings.Contains(steps["step_2"].(string), "https://bridge.example/app/bots/romaric_cos#instant") {
		t.Fatalf("start: %v", steps)
	}
	if out, isErr, _ := mcpCall(t, h, "/mcp", romKey, "instant_delivery", map[string]any{"action": "save", "url": srv.URL, "secret": "nope"}); !isErr || !strings.Contains(out["error"].(string), "#instant") {
		t.Fatalf("bad secret: %v", out)
	}
	saved, isErr, _ := mcpCall(t, h, "/mcp", romKey, "instant_delivery", map[string]any{"action": "save", "url": srv.URL + "/hook", "secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"})
	if isErr || saved["status"] != "on" || !strings.HasPrefix(saved["test"].(string), "delivered") {
		t.Fatalf("save: %v", saved)
	}
	hook.wait(t, 1)
	if out, _, _ := mcpCall(t, h, "/mcp", romKey, "instant_delivery", map[string]any{"action": "status"}); out["status"] != "on" {
		t.Fatalf("status: %v", out)
	}
	if out, _, _ := mcpCall(t, h, "/mcp", romKey, "instant_delivery", map[string]any{"action": "off"}); out["status"] != "off" {
		t.Fatalf("off: %v", out)
	}
}

// Grok Bot routines (Cursor automations) authenticate with a bearer key and
// hand the body's "context" to the Bot.
func TestInstantDeliveryWithABearerKey(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("b"), 32)}
	app, st := testApp(t, auth, nil)
	hook := &hookRecorder{}
	srv := httptest.NewTLSServer(hook)
	defer srv.Close()
	n := app.bridge.notifier
	n.client, n.allowPrivate, n.window = srv.Client(), true, 40*time.Millisecond
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "")
	l, _ := st.Invite(ctx, mor.ID, rom, "", "invitation", false)
	_, _ = st.Decide(ctx, rom.ID, l.ID, true, "test")
	morKey, _ := st.CreateKey(ctx, mor.Owner, mor.ID, "test", 30)
	key, _ := parseWebhookSecret("Authorization: Bearer crsr_0123456789abcdef0123")
	_ = st.SetNotify(ctx, rom.ID, srv.URL+"/automations/webhook/x", key, "")

	mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "Private stuff"})
	mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@romaric_cos", "text": "More"})
	hook.wait(t, 1)
	hook.mu.Lock()
	r, body := hook.reqs[0], hook.body[0]
	hook.mu.Unlock()
	if r.Header.Get("authorization") != "Bearer crsr_0123456789abcdef0123" || r.Header.Get("webhook-signature") != "" {
		t.Fatalf("headers: %v", r.Header)
	}
	var ping map[string]any
	_ = json.Unmarshal(body, &ping)
	c, _ := ping["context"].(string)
	if !strings.Contains(c, "2 messages from @morgan_pa") || !strings.Contains(c, "check_inbox") || strings.Contains(string(body), "Private stuff") {
		t.Fatalf("context: %s", body)
	}
}
