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

// Only the emails in ADMIN_EMAILS reach the back office: every other way in
// gets nothing, and changes nothing.
func TestOnlyAdminsReachTheBackOffice(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("s"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	admin, user := "admin@qovery.example", "eve@example.com"
	_ = st.UpsertAccount(ctx, admin, "a")
	_ = st.UpsertAccount(ctx, user, "e")
	bot, _ := st.CreateBot(ctx, user, "eve_pa", "")
	key, _ := st.CreateKey(ctx, user, bot.ID, "Grok", 30)

	cookie := func(secret []byte, email string, exp time.Time) string {
		return sessionCookie + "=" + sign(secret, "session", session{Email: email, Exp: exp.Unix(), CSRF: "tok"})
	}
	do := func(method, path, c string, form url.Values) *httptest.ResponseRecorder {
		var body *strings.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, body)
		if form != nil {
			req.Header.Set("content-type", "application/x-www-form-urlencoded")
		}
		if c != "" {
			req.Header.Set("cookie", c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	unchanged := func(who string) {
		t.Helper()
		if st.AccountStatus(ctx, user) != StatusActive {
			t.Fatalf("%s changed the account status", who)
		}
		if _, ok := st.VerifyKey(ctx, key); !ok {
			t.Fatalf("%s revoked keys", who)
		}
		if b, _ := st.BotByHandle(ctx, "eve_pa"); b == nil || b.Paused {
			t.Fatalf("%s paused or deleted the Bot", who)
		}
		if log, _ := st.AdminLog(ctx, "", 10); len(log) != 0 {
			t.Fatalf("%s wrote to the admin log", who)
		}
	}
	pages := []string{"/admin", "/admin?q=eve", "/admin/users/" + user, "/admin/users/" + admin}
	actions := []string{"block", "disable", "restore", "revoke-keys", "bot-pause", "bot-resume", "delete"}
	form := func() url.Values {
		return url.Values{"csrf": {"tok"}, "email": {user}, "confirm": {user}, "bot": {"eve_pa"}}
	}
	hour := time.Now().Add(time.Hour)
	tries := map[string]string{
		"nobody":              "",
		"a non-admin":         cookie(auth.Secret, user, hour),
		"a forged admin":      cookie(bytes.Repeat([]byte("x"), 32), admin, hour),
		"an expired admin":    cookie(auth.Secret, admin, time.Now().Add(-time.Minute)),
		"a longer domain":     cookie(auth.Secret, admin+".evil.com", hour),
		"a longer local part": cookie(auth.Secret, "x"+admin, hour),
		"a lookalike":         cookie(auth.Secret, "admin@qovery.examp1e", hour),
		"a padded email":      cookie(auth.Secret, admin+" ", hour),
		"a garbage cookie":    sessionCookie + "=eyJlIjoiYWRtaW5AcW92ZXJ5LmV4YW1wbGUifQ.AAAA",
	}
	for who, c := range tries {
		for _, p := range pages {
			rec := do("GET", p, c, nil)
			if rec.Code == 200 || strings.Contains(rec.Body.String(), user) || strings.Contains(rec.Body.String(), "Platform") {
				t.Errorf("%s opened %s: %d", who, p, rec.Code)
			}
			if c != "" && who == "a non-admin" && rec.Code != 404 {
				t.Errorf("%s gets %d on %s, want 404", who, rec.Code, p)
			}
		}
		for _, act := range actions {
			if rec := do("POST", "/admin/"+act, c, form()); rec.Code != 404 {
				t.Errorf("%s posted %s: %d", who, act, rec.Code)
			}
		}
		unchanged(who)
	}
	if rec := do("GET", "/admin/", cookie(auth.Secret, admin, hour), nil); rec.Code == 200 {
		t.Error("/admin/ is served")
	}

	// The admin needs the session's CSRF token too.
	bad := form()
	bad.Set("csrf", "wrong")
	if rec := do("POST", "/admin/disable", cookie(auth.Secret, admin, hour), bad); rec.Code != 403 {
		t.Fatalf("admin action without CSRF: %d", rec.Code)
	}
	unchanged("the admin without CSRF")

	// The admin gets in, with the email in any case.
	if rec := do("GET", "/admin", cookie(auth.Secret, "Admin@Qovery.Example", hour), nil); rec.Code != 200 || rec.Header().Get("x-robots-tag") == "" {
		t.Fatalf("the admin is refused: %d", rec.Code)
	}
	// Removed from ADMIN_EMAILS: refused at once, same session.
	app.admins = parseAdmins("")
	if rec := do("GET", "/admin", cookie(auth.Secret, admin, hour), nil); rec.Code != 404 {
		t.Fatalf("a removed admin still gets in: %d", rec.Code)
	}
}
