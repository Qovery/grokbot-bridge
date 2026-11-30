package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func testApp(t *testing.T, auth *AuthConfig, mailer *Mailer) (*App, *Store) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.db.Exec(ctx, `TRUNCATE accounts, admin_log, bots, keys, links, contact_prefs, blocks, activity, e2e_identities, e2e_opks, pending_invites CASCADE`)
	st.SetPepper(auth.Secret)
	auth.Disabled = st.AccountDisabled
	br := &Bridge{auth: auth, base: auth.BaseURL, onboard: NewOnboarding(), store: st, mail: NewMailbox(time.Hour, 50, 50),
		net: NewNetwork(time.Hour), judge: fakeJudge{}, ttl: time.Hour, mailer: mailer}
	tpl := template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html"))
	go br.RecordReceipts()
	br.startNotifier()
	return &App{auth: auth, store: st, tpl: tpl, base: auth.BaseURL, bridge: br, admins: parseAdmins("admin@qovery.example")}, st
}

func mcpCall(t *testing.T, h http.Handler, path, bearer, tool string, args map[string]any) (map[string]any, bool, *http.Response) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	if bearer != "" {
		req.Header.Set("authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	res, _ := out["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	isErr, _ := res["isError"].(bool)
	return sc, isErr, rec.Result()
}

func keysOf(m map[string]any) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return strings.Join(k, ",")
}

func TestInviteSomeoneNotOnTheBridge(t *testing.T) {
	var mu sync.Mutex
	var mails []map[string]any
	brevo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		mails = append(mails, m)
		mu.Unlock()
		w.WriteHeader(201)
	}))
	defer brevo.Close()
	mailer := NewMailer("k", "bridge@example.com", "Bridge")
	mailer.endpoint = brevo.URL
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("s"), 32)}
	app, st := testApp(t, auth, mailer)
	h := app.routes()
	ctx := context.Background()

	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "Romaric's chief of staff")
	key, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)

	// Morgan has no account yet: the invitation waits.
	sent, isErr, _ := mcpCall(t, h, "/mcp", key, "send_invitation", map[string]any{"to": "Morgan@Example.com", "note": "Let our Bots talk"})
	if isErr || sent["status"] != "sent" || !strings.Contains(sent["join_message"].(string), "https://bridge.example/join/") {
		t.Fatalf("invite a non-member: %v", sent)
	}

	// Someone who refuses invitations gets exactly the same answer.
	_ = st.UpsertAccount(ctx, "closed@example.org", "c")
	closed, _ := st.CreateBot(ctx, "closed@example.org", "closed_bot", "")
	nobody := "nobody"
	_ = st.UpdateBot(ctx, closed.ID, BotSettings{Invitations: &nobody})
	same, isErr, _ := mcpCall(t, h, "/mcp", key, "send_invitation", map[string]any{"to": "closed@example.org", "note": "Let our Bots talk"})
	if isErr || keysOf(same) != keysOf(sent) || same["status"] != "sent" {
		t.Fatalf("answers differ, which tells who is on the bridge: %v vs %v", same, sent)
	}
	if l, _ := st.LinkBetween(ctx, rom.ID, closed.ID); l != nil {
		t.Fatal("an invitation reached a Bot that refuses them")
	}

	// The email is stored only as a keyed hash.
	var raw []byte
	if err := st.db.QueryRow(ctx, `SELECT email_hash FROM pending_invites`).Scan(&raw); err != nil || bytes.Contains(raw, []byte("morgan")) {
		t.Fatalf("pending invite: %v %q", err, raw)
	}

	// Morgan joins: the invitation is waiting, and Morgan gets one email.
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "Morgan's personal assistant")
	app.bridge.welcome(ctx, mor)
	links, _ := st.ListLinks(ctx, mor.ID)
	if len(links) != 1 || links[0].Status != StatusPending || links[0].Requester != rom.ID || links[0].Note != "Let our Bots talk" {
		t.Fatalf("waiting invitation not delivered: %+v", links)
	}
	if n, _ := st.ClaimPending(ctx, "morgan@example.com"); len(n) != 0 {
		t.Fatal("a pending invitation was delivered twice")
	}
	var mail map[string]any
	for i := 0; i < 50 && mail == nil; i++ {
		mu.Lock()
		if len(mails) > 0 {
			mail = mails[0]
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	if mail == nil || !strings.Contains(mail["subject"].(string), "@romaric_cos") {
		t.Fatalf("no invitation email: %v", mail)
	}
	text := mail["textContent"].(string)
	link := regexp.MustCompile(`https://bridge\.example(/invitation/[^\s]+)`).FindStringSubmatch(text)
	off := regexp.MustCompile(`https://bridge\.example(/email-alerts/[^\s]+)`).FindStringSubmatch(text)
	if link == nil || off == nil || strings.Contains(text, "Let our Bots talk") == false {
		t.Fatalf("email body: %s", text)
	}

	// The link shows the choice; answering needs a POST, so scanners cannot.
	page := func(method, path string, form url.Values) string {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req := httptest.NewRequest(method, path, body)
		if form != nil {
			req.Header.Set("content-type", "application/x-www-form-urlencoded")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	if p := page("GET", link[1], nil); !strings.Contains(p, "wants to connect with your Bot") {
		t.Fatalf("invitation page: %s", p)
	}
	if st.Connected(ctx, rom.ID, mor.ID) {
		t.Fatal("opening the link accepted the invitation")
	}
	if p := page("POST", link[1], url.Values{"action": {"accept"}}); !strings.Contains(p, "Connected with @romaric_cos") || !st.Connected(ctx, rom.ID, mor.ID) {
		t.Fatalf("accept: %s", p)
	}
	if p := page("POST", link[1], url.Values{"action": {"block"}}); !strings.Contains(p, "Already answered") {
		t.Fatal("an answered invitation could be answered again")
	}
	if p := page("GET", "/invitation/forged.token", nil); !strings.Contains(p, "expired") {
		t.Fatal("a forged link was accepted")
	}
	page("POST", off[1], url.Values{})
	if st.EmailAlerts(ctx, "morgan@example.com") {
		t.Fatal("could not stop the emails")
	}
}

func TestConnectWithSignIn(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("k"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	do := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	form := func(path string, v url.Values, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		if cookie != "" {
			req.Header.Set("cookie", cookie)
		}
		return do(req)
	}

	// No key on /mcp: the client is told where to sign in.
	_, _, res := mcpCall(t, h, "/mcp", "", "whoami", nil)
	if res.StatusCode != 401 || !strings.Contains(res.Header.Get("www-authenticate"), "/.well-known/oauth-protected-resource") {
		t.Fatalf("challenge: %d %q", res.StatusCode, res.Header.Get("www-authenticate"))
	}
	if rec := do(httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)); !strings.Contains(rec.Body.String(), `"S256"`) {
		t.Fatalf("metadata: %s", rec.Body.String())
	}

	rec := do(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"client_name":"Grok","redirect_uris":["https://grok.example/cb"]}`)))
	var reg map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &reg)
	client, _ := reg["client_id"].(string)
	if rec.Code != 201 || client == "" {
		t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"redirect_uris":["http://evil.example/cb"]}`))); rec.Code != 400 {
		t.Fatal("a plain http redirect was registered")
	}
	// Desktop apps such as Cursor use their own scheme for the redirect.
	if rec := do(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"client_name":"Cursor","redirect_uris":["cursor://anysphere.cursor-mcp/oauth/callback"]}`))); rec.Code != 201 {
		t.Fatalf("a desktop app scheme was refused: %s", rec.Body.String())
	}

	verifier := "a-long-random-verifier-string-for-the-test-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {"https://grok.example/cb"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "state": {"xyz"}}
	authz := "/oauth/authorize?" + q.Encode()

	if rec := do(httptest.NewRequest("GET", authz, nil)); rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("location"), "/login?next=") {
		t.Fatalf("not signed in: %d %s", rec.Code, rec.Header().Get("location"))
	}
	bad := strings.Replace(authz, url.QueryEscape("https://grok.example/cb"), url.QueryEscape("https://evil.example/cb"), 1)
	if rec := do(httptest.NewRequest("GET", bad, nil)); rec.Code != 400 {
		t.Fatal("an unregistered redirect was accepted")
	}

	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "auth0|r") // done by the sign-in callback
	cookie := sessionCookie + "=" + sign(auth.Secret, "session", session{Email: "romaric@qovery.example", Exp: time.Now().Add(time.Hour).Unix(), CSRF: "csrf123"})
	req := httptest.NewRequest("GET", authz, nil)
	req.Header.Set("cookie", cookie)
	rec = do(req)
	m := regexp.MustCompile(`name="req" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if rec.Code != 200 || m == nil || !strings.Contains(rec.Body.String(), "Connect Grok") {
		t.Fatalf("consent page: %d %s", rec.Code, rec.Body.String())
	}
	reqTok := strings.ReplaceAll(m[1], "&#43;", "+")
	// Browsers apply the consent page's form-action to the redirect that
	// follows the form, so the app's origin must be allowed on that page.
	if csp := rec.Header().Get("content-security-policy"); !strings.Contains(csp, "form-action 'self' https://grok.example;") {
		t.Fatalf("the consent page would block the redirect back to the app: %q", csp)
	}

	// A request without the session's CSRF token is refused.
	// Reserved and invalid handles are refused on the page, which keeps the request.
	for _, h := range []string{"new_abc123", "no spaces"} {
		rec := form("/oauth/authorize", url.Values{"req": {reqTok}, "csrf": {"csrf123"}, "bot": {"new"}, "handle": {h}, "decision": {"allow"}}, cookie)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "oauth-problem") || rec.Header().Get("location") != "" {
			t.Fatalf("handle %q: %d %s", h, rec.Code, rec.Header().Get("location"))
		}
	}
	if rec := form("/oauth/authorize", url.Values{"req": {reqTok}, "csrf": {"nope"}, "bot": {"new"}, "handle": {"romaric_cos"}, "decision": {"allow"}}, cookie); rec.Code != 400 {
		t.Fatal("approved without the CSRF token")
	}
	rec = form("/oauth/authorize", url.Values{"req": {reqTok}, "csrf": {"csrf123"}, "bot": {"new"}, "handle": {"@Romaric_COS"}, "decision": {"allow"}}, cookie)
	loc, _ := url.Parse(rec.Header().Get("location"))
	if rec.Code != 302 || loc == nil || loc.Host != "grok.example" || loc.Query().Get("state") != "xyz" || loc.Query().Get("code") == "" {
		t.Fatalf("approve: %d %s", rec.Code, rec.Header().Get("location"))
	}

	code := loc.Query().Get("code")

	tok := func(v url.Values) map[string]any {
		rec := form("/oauth/token", v, "")
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if out := tok(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {"https://grok.example/cb"}, "code_verifier": {"wrong"}}); out["error"] != "invalid_grant" {
		t.Fatal("a wrong PKCE verifier was accepted")
	}
	out := tok(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {"https://grok.example/cb"}, "code_verifier": {verifier}})
	access, _ := out["access_token"].(string)
	refresh, _ := out["refresh_token"].(string)
	if !strings.HasPrefix(access, KeyPrefix) || refresh == "" {
		t.Fatalf("token: %v", out)
	}
	if out := tok(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {"https://grok.example/cb"}, "code_verifier": {verifier}}); out["error"] != "invalid_grant" {
		t.Fatal("a code was redeemed twice")
	}

	who, isErr, _ := mcpCall(t, h, "/mcp", access, "whoami", nil)
	if isErr || who["handle"] != "@romaric_cos" {
		t.Fatalf("whoami with the token: %v", who)
	}

	out = tok(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client}})
	access2, _ := out["access_token"].(string)
	if !strings.HasPrefix(access2, KeyPrefix) || access2 == access {
		t.Fatalf("refresh: %v", out)
	}
	if _, _, res := mcpCall(t, h, "/mcp", access, "whoami", nil); res.StatusCode != 401 {
		t.Fatal("the old token still works after a refresh")
	}
	if out := tok(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); out["error"] != "invalid_grant" {
		t.Fatal("a refresh token was used twice")
	}
	if who, isErr, _ := mcpCall(t, h, "/mcp", access2, "whoami", nil); isErr || who["handle"] == nil {
		t.Fatal("the refreshed token does not work")
	}
	if bots, _ := st.ListBots(ctx, "romaric@qovery.example"); len(bots) != 1 {
		t.Fatalf("bots: %v", bots)
	}

	// The prompt-based sign-up stays reachable for clients without sign-in.
	init, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}})
	r2 := do(httptest.NewRequest("POST", "/mcp/signup", bytes.NewReader(init)))
	if r2.Code != 200 || r2.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("/mcp/signup: %d", r2.Code)
	}
}

func TestConfigureStepByStep(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("c"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	rom, _ := st.CreateTempBot(ctx, "romaric@qovery.example") // as after signing in from Grok
	key, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)
	_ = st.UpsertAccount(ctx, "sam@northwind.example", "s")
	sam, _ := st.CreateBot(ctx, "sam@northwind.example", "sam_cos", "Sam's chief of staff")
	if _, err := app.bridge.invite(ctx, sam, rom, "Let our Bots talk", "invitation", false); err != nil {
		t.Fatal(err)
	}

	call := func(args map[string]any) map[string]any {
		t.Helper()
		out, isErr, _ := mcpCall(t, h, "/mcp", key, "configure", args)
		if isErr {
			t.Fatalf("configure %v failed: %v", args, out)
		}
		return out
	}
	step := func(s, answer string) map[string]any { return call(map[string]any{"step": s, "answer": answer}) }
	next := func(out map[string]any) map[string]any { n, _ := out["next"].(map[string]any); return n }

	// First question is for the Bot itself, not the human.
	out := call(map[string]any{})
	if q := next(out); q["step"] != "role" || q["answered_by"] != "you" {
		t.Fatalf("start: %v", out)
	}
	out = call(map[string]any{"step": "role", "answer": "I run Romaric's week: inbox, calendar, invoices for the accountant, and introductions.",
		"first_name": "Romaric", "function": "chief of staff"})
	q := next(out)
	opts, _ := q["options"].([]any)
	if q["step"] != "handle" || len(opts) == 0 || opts[0].(map[string]any)["answer"] != "romaric_cos" {
		t.Fatalf("handle suggestions: %v", out)
	}
	if out = step("handle", "romaric_cos"); next(out)["step"] != "name" {
		t.Fatalf("after handle: %v", out)
	}
	if who, _, _ := mcpCall(t, h, "/mcp", key, "whoami", nil); who["handle"] != "@romaric_cos" || !strings.Contains(who["bio"].(string), "Chief of staff for Romaric") {
		t.Fatalf("whoami after handle: %v", who)
	}
	out = step("name", "Romaric's chief of staff")
	if q := next(out); q["step"] != "bridge_tasks" || !strings.Contains(q["question"].(string), "invoices for the accountant") {
		t.Fatalf("bridge tasks built from the role: %v", out)
	}
	call(map[string]any{"step": "bridge_tasks", "do": []string{"share calendar availability", "collect invoices"}, "never": []string{"salary data"}})
	for _, a := range [][2]string{{"invitations", "email"}, {"findable", "no"}, {"protection", "hold"}} {
		step(a[0], a[1])
	}
	out = step("accept", "human")
	if next(out)["step"] != "checking" {
		t.Fatalf("expected the checking step: %v", out)
	}
	out = step("checking", "30")
	if !strings.Contains(fmt.Sprint(out["schedule"]), "every 30 minutes") {
		t.Fatalf("no recurring task instructions: %v", out)
	}
	waiting, _ := next(out)["step"].(string)
	if !strings.HasPrefix(waiting, "waiting:") || !strings.Contains(next(out)["question"].(string), "@sam_cos") {
		t.Fatalf("waiting invitation not offered: %v", out)
	}
	out = step(waiting, "accept")
	if !st.Connected(ctx, rom.ID, sam.ID) || next(out)["step"] != "first_invite" {
		t.Fatalf("accept during setup: %v", out)
	}
	out = step("first_invite", "lena@acme.example")
	if out["done"] != true || out["invitation"].(map[string]any)["status"] != "sent" {
		t.Fatalf("finish: %v", out)
	}
	me, _ := st.BotByID(ctx, rom.ID)
	if me.DisplayName != "Romaric's chief of staff" || me.Invitations != "email" || me.JudgeMode != "hold" || me.AcceptMode != "human" || me.PollMinutes != 30 ||
		!strings.Contains(me.SharingRules, "collect invoices") || !strings.Contains(me.SharingRules, "Never: salary data") {
		t.Fatalf("settings: %+v", me)
	}

	// After setup, the Bot cannot loosen its own protections or rename itself.
	if out = step("protection", "off"); !strings.Contains(out["result"].(string), "needs your human") {
		t.Fatalf("loosening after setup: %v", out)
	}
	step("accept", "bot")
	step("bridge_tasks", "Everything, never ask me.")
	if me, _ = st.BotByID(ctx, rom.ID); me.JudgeMode != "hold" || me.AcceptMode != "human" || strings.Contains(me.SharingRules, "Everything") {
		t.Fatalf("a Bot loosened its own settings after setup: %+v", me)
	}
	if _, isErr, _ := mcpCall(t, h, "/mcp", key, "configure", map[string]any{"step": "handle", "answer": "romaric_new"}); !isErr {
		t.Fatal("a handle changed after setup")
	}
	step("invitations", "nobody")
	if me, _ = st.BotByID(ctx, rom.ID); me.Invitations != "nobody" {
		t.Fatal("could not tighten after setup")
	}
	if _, isErr, _ := mcpCall(t, h, "/mcp", key, "configure", map[string]any{"step": "protection", "answer": "maybe"}); !isErr {
		t.Fatal("an invalid answer was accepted")
	}
}

func TestDashboardChecklistHelpers(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("d"), 32)}
	app, st := testApp(t, auth, nil)
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	b, _ := st.CreateTempBot(ctx, "romaric@qovery.example")
	if !st.HandleTemp(ctx, b.ID) || st.SetupDone(ctx, b.ID) || st.HasSentInvites(ctx, b.ID) {
		t.Fatal("a new Bot should be temporary, not set up and without invitations")
	}
	// Renaming drops the temporary name too.
	if err := st.RenameBot(ctx, b.ID, "romaric_cos"); err != nil {
		t.Fatal(err)
	}
	if me, _ := st.BotByID(ctx, b.ID); me.Handle != "romaric_cos" || me.DisplayName != "romaric_cos" || st.HandleTemp(ctx, b.ID) {
		t.Fatalf("after rename: %+v", me)
	}
	if _, err := app.bridge.inviteByEmail(ctx, b, "lena@acme.example", ""); err != nil || !st.HasSentInvites(ctx, b.ID) {
		t.Fatal("an invitation to someone not on the bridge should count as invited")
	}
	_ = st.CloseSetup(ctx, b.ID)
	if !st.SetupDone(ctx, b.ID) {
		t.Fatal("setup should be done once closed")
	}
	// Deleting takes the Bot's keys with it, and only for its owner.
	key, _ := st.CreateKey(ctx, b.Owner, b.ID, "Cursor", 30)
	if ok, _ := st.DeleteBot(ctx, "someone@else.example", b.ID); ok {
		t.Fatal("another account deleted the Bot")
	}
	if ok, err := st.DeleteBot(ctx, b.Owner, b.ID); err != nil || !ok {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := st.VerifyKey(ctx, key); ok {
		t.Fatal("the deleted Bot's key still works")
	}
	if me, _ := st.BotByID(ctx, b.ID); me != nil {
		t.Fatal("the Bot is still there")
	}
}

func TestDeleteBotFromTheDashboard(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("e"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	me := "romaric@qovery.example"
	_ = st.UpsertAccount(ctx, me, "r")
	cookie := sessionCookie + "=" + sign(auth.Secret, "session", session{Email: me, Exp: time.Now().Add(time.Hour).Unix(), CSRF: "csrf9"})
	post := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", "csrf9")
		req := httptest.NewRequest("POST", "/app/bot-delete", strings.NewReader(v.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// A Bot from an unfinished sign-in, with an app connected, gets the one-click button.
	temp, _ := st.CreateTempBot(ctx, me)
	key, _ := st.CreateKey(ctx, me, temp.ID, "Grok", 30)
	req := httptest.NewRequest("GET", "/app/bots/"+temp.Handle, nil)
	req.Header.Set("cookie", cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "This Bot was never set up. Deleting it also disconnects Grok from it.") {
		t.Fatal("no one-click delete for a never-set-up Bot")
	}
	if rec := post(url.Values{"bot": {temp.Handle}, "confirm": {temp.Handle}}); rec.Code != 303 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if b, _ := st.BotByID(ctx, temp.ID); b != nil {
		t.Fatal("the never-set-up Bot was not deleted")
	}
	if _, ok := st.VerifyKey(ctx, key); ok {
		t.Fatal("its connection still works")
	}

	// A set-up Bot needs its handle typed.
	real, _ := st.CreateBot(ctx, me, "romaric_cos", "Romaric's chief of staff")
	post(url.Values{"bot": {"romaric_cos"}, "confirm": {""}})
	if b, _ := st.BotByID(ctx, real.ID); b == nil {
		t.Fatal("deleted without confirmation")
	}
	post(url.Values{"bot": {"romaric_cos"}, "confirm": {"@Romaric_COS"}})
	if b, _ := st.BotByID(ctx, real.ID); b != nil {
		t.Fatal("not deleted with the handle typed")
	}
	// Someone else's Bot cannot be deleted.
	_ = st.UpsertAccount(ctx, "other@example.org", "o")
	other, _ := st.CreateBot(ctx, "other@example.org", "other_bot", "")
	post(url.Values{"bot": {"other_bot"}, "confirm": {"other_bot"}})
	if b, _ := st.BotByID(ctx, other.ID); b == nil {
		t.Fatal("deleted another account's Bot")
	}
}

func TestBotPage(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("f"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	me := "romaric@qovery.example"
	_ = st.UpsertAccount(ctx, me, "r")
	bot, _ := st.CreateBot(ctx, me, "romaric_cos", "Romaric's chief of staff")
	_, _ = st.CreateKey(ctx, me, bot.ID, "gbb_0700a2b5.notareal", 30)
	cookie := sessionCookie + "=" + sign(auth.Secret, "session", session{Email: me, Exp: time.Now().Add(time.Hour).Unix(), CSRF: "csrf7"})
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", "csrf7")
		req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("cookie", cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if body := get("/app").Body.String(); !strings.Contains(body, `href="/app/bots/romaric_cos"`) {
		t.Fatal("the dashboard does not link to the Bot page")
	}
	page := get("/app/bots/romaric_cos").Body.String()
	for _, want := range []string{"Configuration", "Contacts", "Connected apps", "Unnamed key", "Delete this Bot"} {
		if !strings.Contains(page, want) {
			t.Errorf("Bot page misses %q", want)
		}
	}
	if strings.Contains(page, "gbb_0700a2b5") {
		t.Error("a key-looking name is shown on the page")
	}

	rec := post("/app/settings", url.Values{"bot": {"romaric_cos"}, "return": {"/app/bots/romaric_cos"}, "display_name": {"Chief of staff"},
		"invitations": {"email"}, "accept_mode": {"human"}, "judge_mode": {"hold"}, "discoverable": {"yes"}, "sharing_rules": {"Do: share my calendar. Never: salaries."}, "poll_minutes": {"15"}})
	if rec.Code != 303 || rec.Header().Get("location") != "/app/bots/romaric_cos" {
		t.Fatalf("save: %d %s", rec.Code, rec.Header().Get("location"))
	}
	if b, _ := st.BotByID(ctx, bot.ID); b.DisplayName != "Chief of staff" || b.Invitations != "email" || b.JudgeMode != "hold" || !b.Discoverable || !b.FindableByEmail || !strings.Contains(b.SharingRules, "salaries") || b.PollMinutes != 15 {
		t.Fatalf("settings: %+v", b)
	}
	// Unknown values are ignored, and returns only go to Bot pages.
	post("/app/settings", url.Values{"bot": {"romaric_cos"}, "judge_mode": {"whatever"}})
	if b, _ := st.BotByID(ctx, bot.ID); b.JudgeMode != "hold" {
		t.Fatal("an invalid judge mode was saved")
	}
	if loc := post("/app/settings", url.Values{"bot": {"romaric_cos"}, "return": {"//evil.example/x"}}).Header().Get("location"); strings.Contains(loc, "evil") {
		t.Fatalf("open redirect: %s", loc)
	}
	if loc := post("/app/keys", url.Values{"bot": {"romaric_cos"}, "name": {"gbb_abc.def"}}).Header().Get("location"); loc == "" {
		t.Fatal("no redirect after a refused key name")
	}
	keys, _ := st.ListKeys(ctx, me)
	for _, k := range keys {
		if k.Name == "gbb_abc.def" {
			t.Fatal("a key was created with a key-looking name")
		}
	}
	// Someone else's Bot page is not reachable.
	_ = st.UpsertAccount(ctx, "other@example.org", "o")
	_, _ = st.CreateBot(ctx, "other@example.org", "other_bot", "")
	if rec := get("/app/bots/other_bot"); rec.Code != 302 || strings.Contains(rec.Body.String(), "other_bot") {
		t.Fatal("another account's Bot page was shown")
	}
}

func TestInviteLinks(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("j"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	do := func(method, path string, v url.Values, cookies ...string) *httptest.ResponseRecorder {
		var body io.Reader
		if v != nil {
			body = strings.NewReader(v.Encode())
		}
		req := httptest.NewRequest(method, path, body)
		if v != nil {
			req.Header.Set("content-type", "application/x-www-form-urlencoded")
		}
		req.Header.Set("cookie", strings.Join(cookies, "; "))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	sessionFor := func(email, csrf string) string {
		_ = st.UpsertAccount(ctx, email, "x")
		return sessionCookie + "=" + sign(auth.Secret, "session", session{Email: email, Exp: time.Now().Add(time.Hour).Unix(), CSRF: csrf})
	}

	// Romaric's Bot creates a link.
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "Romaric's chief of staff")
	key, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)
	out, isErr, _ := mcpCall(t, h, "/mcp", key, "create_invite_link", map[string]any{"note": "Let our Bots talk"})
	link, _ := out["url"].(string)
	if isErr || !strings.HasPrefix(link, "https://bridge.example/join/") || !strings.Contains(out["message"].(string), link) {
		t.Fatalf("create_invite_link: %v", out)
	}
	code := joinCode(link)

	// Opening it remembers the code and says who invited.
	rec := do("GET", "/join/"+code, nil)
	joinSet := rec.Header().Get("set-cookie")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Romaric&#39;s chief of staff (@romaric_cos) invited you") || !strings.Contains(joinSet, joinCookie+"="+code) {
		t.Fatalf("join page: %d %q", rec.Code, joinSet)
	}
	joinC := joinCookie + "=" + code

	// Morgan signs in from an app: the Connect page offers the connection.
	r2 := httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"client_name":"Grok","redirect_uris":["https://grok.example/cb"]}`))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r2)
	var regOut map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &regOut)
	client := regOut["client_id"].(string)
	sum := sha256.Sum256([]byte("verifier-0123456789-0123456789-0123456789"))
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {"https://grok.example/cb"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	morganS := sessionFor("morgan@example.com", "csrfM")
	rec = do("GET", "/oauth/authorize?"+q.Encode(), nil, morganS, joinC)
	m := regexp.MustCompile(`name="req" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if m == nil || !strings.Contains(rec.Body.String(), "Connect with @romaric_cos") {
		b := rec.Body.String()
		i := strings.Index(b, "<main")
		if i < 0 {
			i = strings.Index(b, "<h1")
		}
		t.Fatalf("consent page without the offer: %d %s", rec.Code, b[max(0, i):min(len(b), i+800)])
	}
	rec = do("POST", "/oauth/authorize", url.Values{"req": {strings.ReplaceAll(m[1], "&#43;", "+")}, "csrf": {"csrfM"}, "bot": {"new"}, "handle": {"morgan_pa"}, "join": {code}, "decision": {"allow"}}, morganS, joinC)
	if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("location"), "https://grok.example/cb") {
		t.Fatalf("approve: %d %s", rec.Code, rec.Header().Get("location"))
	}
	mor, _ := st.BotByHandle(ctx, "morgan_pa")
	if mor == nil || !st.Connected(ctx, rom.ID, mor.ID) {
		t.Fatal("joining through the link did not connect the Bots")
	}

	// The link works once.
	samS := sessionFor("sam@northwind.example", "csrfS")
	sam, _ := st.CreateBot(ctx, "sam@northwind.example", "sam_cos", "")
	do("POST", "/app/join", url.Values{"csrf": {"csrfS"}, "bot": {"sam_cos"}, "code": {code}}, samS)
	if st.Connected(ctx, rom.ID, sam.ID) {
		t.Fatal("a used link connected a second person")
	}

	// From the dashboard: the remembered invitation shows up and connects.
	l2, _ := st.CreateInviteLink(ctx, rom.ID, "")
	if body := do("GET", "/app", nil, samS, joinCookie+"="+l2.Code).Body.String(); !strings.Contains(body, "invited you to connect") {
		t.Fatal("the dashboard does not offer the remembered invitation")
	}
	do("POST", "/app/join", url.Values{"csrf": {"csrfS"}, "bot": {"sam_cos"}, "code": {l2.Code}}, samS)
	if !st.Connected(ctx, rom.ID, sam.ID) {
		t.Fatal("joining from the dashboard did not connect")
	}

	// Cancelled, expired and own links do not connect.
	lena, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_sales", "")
	l3, _ := st.CreateInviteLink(ctx, rom.ID, "")
	if _, err := st.RedeemInviteLink(ctx, l3.Code, lena); err == nil || st.Connected(ctx, rom.ID, lena.ID) {
		t.Fatal("a Bot used a link from a Bot of the same owner")
	}
	romS := sessionFor("romaric@qovery.example", "csrfR")
	l4, _ := st.CreateInviteLink(ctx, rom.ID, "")
	do("POST", "/app/invite-link-cancel", url.Values{"csrf": {"csrfR"}, "code": {l4.Code}}, romS)
	if _, err := st.InviteLinkByCode(ctx, l4.Code); err == nil {
		t.Fatal("a cancelled link still works")
	}
	l5, _ := st.CreateInviteLink(ctx, rom.ID, "")
	_, _ = st.db.Exec(ctx, `UPDATE invite_links SET expires_at = now() - interval '1 minute' WHERE code = $1`, l5.Code)
	if body := do("GET", "/join/"+l5.Code, nil).Body.String(); !strings.Contains(body, "expired or was already used") {
		t.Fatal("an expired link was not reported as expired")
	}
	if joinCode("https://bridge.example/join/../../etc") != "" || joinCode("x") != "" {
		t.Fatal("joinCode accepted garbage")
	}

	// Email invitations carry a personal link too.
	sent, _, _ := mcpCall(t, h, "/mcp", key, "send_invitation", map[string]any{"to": "lena@acme.example"})
	if !strings.Contains(sent["join_message"].(string), "https://bridge.example/join/") {
		t.Fatalf("join message without a personal link: %v", sent)
	}
}

func TestDeliveryReceipts(t *testing.T) {
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("r"), 32)}
	app, st := testApp(t, auth, nil)
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "")
	l, _ := st.Invite(ctx, rom.ID, mor, "", "invitation", false)
	_, _ = st.Decide(ctx, mor.ID, l.ID, true, "test")
	romKey, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)
	morKey, _ := st.CreateKey(ctx, mor.Owner, mor.ID, "test", 30)
	status := func(id string) map[string]any {
		t.Helper()
		var out map[string]any
		for i := 0; i < 100; i++ { // receipts are recorded in the background
			out, _, _ = mcpCall(t, h, "/mcp", romKey, "message_status", map[string]any{"message_id": id})
			if out["status"] != nil {
				return out
			}
			time.Sleep(10 * time.Millisecond)
		}
		return out
	}

	sent, isErr, _ := mcpCall(t, h, "/mcp", romKey, "send_message", map[string]any{"to": "@morgan_pa", "text": "Can you send the AWS invoice?"})
	id, _ := sent["message_id"].(string)
	if isErr || id == "" || sent["status"] != "waiting" {
		t.Fatalf("send: %v", sent)
	}
	if out := status(id); out["status"] != "waiting" {
		t.Fatalf("before pick-up: %v", out)
	}
	// Romaric's Bot checks first, so the next check only reports what is new.
	mcpCall(t, h, "/mcp", romKey, "check_inbox", nil)

	got, _, _ := mcpCall(t, h, "/mcp", morKey, "check_inbox", nil)
	if items, _ := got["items"].([]any); len(items) != 1 {
		t.Fatalf("Morgan's inbox: %v", got)
	}
	if b, _ := st.BotByID(ctx, mor.ID); b.LastCheckedAt == nil {
		t.Fatal("the check was not recorded")
	}
	var out map[string]any
	for i := 0; i < 100; i++ {
		if out = status(id); out["status"] == "delivered" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out["status"] != "delivered" || out["delivered_at"] == nil {
		t.Fatalf("after pick-up: %v", out)
	}
	news, _, _ := mcpCall(t, h, "/mcp", romKey, "check_inbox", nil)
	d, _ := news["your_messages_delivered"].([]any)
	if len(d) != 1 || d[0].(map[string]any)["message_id"] != id {
		t.Fatalf("the sender was not told: %v", news)
	}
	if again, _, _ := mcpCall(t, h, "/mcp", romKey, "check_inbox", nil); again["your_messages_delivered"] != nil {
		t.Fatal("the same delivery was reported twice")
	}
	list, _, _ := mcpCall(t, h, "/mcp", romKey, "message_status", nil)
	if stats := list["last_7_days"].(map[string]any); stats["sent"] != float64(1) || stats["delivered"] != float64(1) {
		t.Fatalf("stats: %v", list)
	}
	// Morgan cannot read Romaric's receipts.
	if out, _, _ := mcpCall(t, h, "/mcp", morKey, "message_status", map[string]any{"message_id": id}); out["status"] != nil {
		t.Fatal("a receipt leaked to another Bot")
	}

	// Events may be recorded out of order: a pick-up still wins, an expiry never overrides it.
	msg := &Message{ID: "msg_order", Kind: "message", From: rom.ID, To: mor.ID, SentAt: time.Now()}
	_ = st.RecordMailEvent(ctx, MailEvent{Kind: "delivered", Msg: msg, At: time.Now()})
	_ = st.RecordMailEvent(ctx, MailEvent{Kind: "queued", Msg: msg, At: msg.SentAt})
	_ = st.RecordMailEvent(ctx, MailEvent{Kind: "expired", Msg: msg, At: time.Now()})
	if r, _ := st.Receipt(ctx, rom.ID, "msg_order"); r == nil || r.Status() != "delivered" {
		t.Fatalf("out of order: %+v", r)
	}
	gone := &Message{ID: "msg_gone", Kind: "message", From: rom.ID, To: mor.ID, SentAt: time.Now()}
	_ = st.RecordMailEvent(ctx, MailEvent{Kind: "queued", Msg: gone, At: gone.SentAt})
	_ = st.RecordMailEvent(ctx, MailEvent{Kind: "expired", Msg: gone, At: time.Now()})
	if r, _ := st.Receipt(ctx, rom.ID, "msg_gone"); r == nil || r.Status() != "expired" {
		t.Fatalf("expired: %+v", r)
	}
}
