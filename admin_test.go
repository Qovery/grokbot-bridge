package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAdminBackOffice(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("a"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	admin, user, other := "admin@qovery.example", "eve@example.com", "morgan@example.com"
	for _, e := range []string{admin, user, other} {
		_ = st.UpsertAccount(ctx, e, e)
	}
	eve, _ := st.CreateBot(ctx, user, "eve_pa", "")
	mor, _ := st.CreateBot(ctx, other, "morgan_pa", "")
	l, _ := st.Invite(ctx, eve.ID, mor, "", "invitation", false)
	_, _ = st.Decide(ctx, mor.ID, l.ID, true, "test")
	eveKey, _ := st.CreateKey(ctx, user, eve.ID, "Grok", 30)
	morKey, _ := st.CreateKey(ctx, other, mor.ID, "Grok", 30)

	cookieFor := func(email string) string {
		return sessionCookie + "=" + sign(auth.Secret, "session", session{Email: email, Exp: time.Now().Add(time.Hour).Unix(), CSRF: "c" + email})
	}
	get := func(email, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("cookie", cookieFor(email))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	post := func(email, path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", "c"+email)
		req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("cookie", cookieFor(email))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	send := func() (map[string]any, bool, *http.Response) {
		return mcpCall(t, h, "/mcp", eveKey, "send_message", map[string]any{"to": "@morgan_pa", "text": "Hello"})
	}

	// Only admins see the back office; everyone else gets a plain 404.
	if rec := get(user, "/admin"); rec.Code != 404 {
		t.Fatalf("non-admin sees /admin: %d", rec.Code)
	}
	if rec := post(user, "/admin/disable", url.Values{"email": {other}}); rec.Code != 404 || st.AccountStatus(ctx, other) != StatusActive {
		t.Fatalf("non-admin action: %d", rec.Code)
	}
	if _, isErr, _ := send(); isErr {
		t.Fatal("first message failed")
	}
	home := get(admin, "/admin").Body.String()
	for _, want := range []string{user, other, "@eve_pa", "Platform", "messages in 30 days"} {
		if !strings.Contains(home, want) {
			t.Errorf("admin home misses %q", want)
		}
	}
	if !strings.Contains(get(admin, "/app").Body.String(), `href="/admin"`) {
		t.Error("the admin has no link to the back office")
	}
	if strings.Contains(get(user, "/app").Body.String(), `href="/admin"`) {
		t.Error("a non-admin sees the admin link")
	}
	if !strings.Contains(get(admin, "/admin?q=morgan").Body.String(), other) || strings.Contains(get(admin, "/admin?q=morgan").Body.String(), user+"<") {
		t.Error("search does not filter")
	}
	page := get(admin, "/admin/users/"+user).Body.String()
	for _, want := range []string{"@eve_pa", "Block from sending", "Disable the account", "Grok"} {
		if !strings.Contains(page, want) {
			t.Errorf("user page misses %q", want)
		}
	}

	// Block: reading works, sending does not.
	if rec := post(admin, "/admin/block", url.Values{"email": {user}, "reason": {"spam"}}); rec.Code != 303 {
		t.Fatalf("block: %d", rec.Code)
	}
	if out, isErr, _ := send(); !isErr || !strings.Contains(out["error"].(string), "blocked") {
		t.Fatalf("a blocked account could send: %v", out)
	}
	if _, isErr, _ := mcpCall(t, h, "/mcp", eveKey, "check_inbox", map[string]any{}); isErr {
		t.Fatal("a blocked account cannot read")
	}
	if !strings.Contains(get(user, "/app").Body.String(), "blocked from sending") {
		t.Error("the blocked person is not told")
	}

	// Disable: sign-in, keys and reachability all stop.
	post(admin, "/admin/disable", url.Values{"email": {user}, "reason": {"abuse"}})
	if _, _, resp := send(); resp.StatusCode != 403 {
		t.Fatalf("a disabled account's key still works: %d", resp.StatusCode)
	}
	if rec := get(user, "/app"); rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("location"), "/login") {
		t.Fatalf("a disabled account is still signed in: %d", rec.Code)
	}
	if out, isErr, _ := mcpCall(t, h, "/mcp", morKey, "send_message", map[string]any{"to": "@eve_pa", "text": "Hi"}); !isErr {
		t.Fatalf("a disabled account's Bot can still be messaged: %v", out)
	}
	if out, _, _ := mcpCall(t, h, "/mcp", morKey, "find_bots", map[string]any{"query": "@eve_pa"}); strings.Contains(keysOf(out)+strings.Join(fmtBots(out), ","), "eve_pa") {
		t.Fatalf("a disabled account's Bot is still found: %v", out)
	}

	// Restore brings everything back; the log records each step.
	post(admin, "/admin/restore", url.Values{"email": {user}})
	if _, isErr, _ := send(); isErr {
		t.Fatal("a restored account cannot send")
	}
	log, _ := st.AdminLog(ctx, user, 10)
	if len(log) != 3 || log[0].Action != "status_active" || log[2].Detail != "spam" || log[0].Admin != admin {
		t.Fatalf("admin log: %+v", log)
	}

	// Admins cannot lock out an admin, themselves included.
	post(admin, "/admin/disable", url.Values{"email": {admin}})
	if st.AccountStatus(ctx, admin) != StatusActive {
		t.Fatal("an admin disabled themselves")
	}

	// Revoke all keys, pause a Bot, then delete with confirmation.
	post(admin, "/admin/revoke-keys", url.Values{"email": {user}})
	if _, ok := st.VerifyKey(ctx, eveKey); ok {
		t.Fatal("keys were not revoked")
	}
	post(admin, "/admin/bot-pause", url.Values{"email": {other}, "bot": {"morgan_pa"}})
	if b, _ := st.BotByHandle(ctx, "morgan_pa"); !b.Paused {
		t.Fatal("Bot not paused")
	}
	post(admin, "/admin/delete", url.Values{"email": {user}, "confirm": {"wrong@example.com"}})
	if u, _ := st.AdminUser(ctx, user); u == nil {
		t.Fatal("deleted without the right confirmation")
	}
	post(admin, "/admin/delete", url.Values{"email": {user}, "confirm": {user}})
	if u, _ := st.AdminUser(ctx, user); u != nil {
		t.Fatal("not deleted")
	}
}

func fmtBots(out map[string]any) []string {
	var s []string
	if bots, ok := out["bots"].([]any); ok {
		for _, b := range bots {
			if m, ok := b.(map[string]any); ok {
				s = append(s, strings.TrimPrefix(m["handle"].(string), "@"))
			}
		}
	}
	return s
}

func TestParseAdmins(t *testing.T) {
	m := parseAdmins(" RPhilogene@qovery.com, , not-an-email ,b@x.io")
	if len(m) != 2 || !m["rphilogene@qovery.com"] || !m["b@x.io"] {
		t.Fatalf("%v", m)
	}
}
