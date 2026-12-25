package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MCP authorization (OAuth 2.1 with PKCE): Grok adds the bridge's URL, gets a
// 401 pointing here, opens the sign-in page, and receives a bot key as its
// access token. Nobody copies a key by hand. Clients either register
// dynamically (RFC 7591) or use a client ID metadata document (an https URL).
// Client IDs, authorization codes and refresh tokens are signed, not stored.

const (
	oauthCodeTTL    = 5 * time.Minute
	oauthAccessDays = 30
	oauthRefreshTTL = 180 * 24 * time.Hour
)

func (b *Bridge) oauthOn() bool {
	return b.auth != nil && b.auth.Domain != "" && b.auth.ClientID != "" && len(b.auth.Secret) > 0 && b.store != nil
}

func (b *Bridge) challenge(w http.ResponseWriter, errCode string) {
	v := fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, b.base)
	if errCode != "" {
		v += fmt.Sprintf(`, error="%s"`, errCode)
	}
	w.Header().Set("www-authenticate", v)
	writeJSON(w, 401, map[string]string{"error": "unauthorized", "error_description": "Sign in to Bridge for Grok Bot to connect this Bot. Clients without sign-in support can use " + b.base + "/mcp/signup."})
}

type oauthClient struct {
	Name      string   `json:"n"`
	Redirects []string `json:"r"`
}

type oauthRequest struct {
	Client, Redirect, Challenge, State, Email string
	Exp                                       int64
}

type oauthCode struct {
	Client, Redirect, Challenge, Bot, Email, Nonce string
	Exp                                            int64
}

type oauthRefresh struct {
	Client, Bot, Email, Key string
	Exp                     int64
}

// used remembers redeemed codes until they expire (single instance).
var used = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

func redeemOnce(nonce string) bool {
	used.Lock()
	defer used.Unlock()
	now := time.Now()
	for k, t := range used.m {
		if now.After(t) {
			delete(used.m, k)
		}
	}
	if _, ok := used.m[nonce]; ok {
		return false
	}
	used.m[nonce] = now.Add(oauthCodeTTL + time.Minute)
	return true
}

func cors(w http.ResponseWriter) {
	w.Header().Set("access-control-allow-origin", "*")
	w.Header().Set("access-control-allow-headers", "authorization, content-type, mcp-protocol-version")
	w.Header().Set("access-control-allow-methods", "GET, POST, OPTIONS")
}

// validRedirect accepts https, http on loopback, and the private URI schemes
// desktop apps register for themselves (RFC 8252), such as cursor://.
func validRedirect(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Fragment != "" {
		return false
	}
	switch p.Scheme {
	case "https":
		return p.Host != ""
	case "http":
		host := p.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	case "", "javascript", "data", "file", "vbscript", "about", "blob", "ftp", "ws", "wss", "mailto", "tel":
		return false
	}
	return regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`).MatchString(p.Scheme) && (p.Host != "" || p.Opaque != "" || p.Path != "")
}

// formAction is the CSP source that lets the consent form's redirect reach
// the app: its origin for web redirects, its scheme for desktop apps.
func formAction(redirect string) string {
	u, err := url.Parse(redirect)
	if err != nil {
		return ""
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + ":"
}

// consentCSP is the site's policy, with the app's redirect target added to
// form-action. Browsers apply the submitting page's form-action to the
// redirect that follows the form, so it must be set on the consent page.
func consentCSP(redirect string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; form-action 'self' " +
		formAction(redirect) + "; frame-ancestors 'none'; base-uri 'none'"
}

// newPublicClient makes requests to URLs that strangers choose. It connects
// to public addresses only, and does not follow redirects.
func newPublicClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: publicOnly}
	return &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConns: 20, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

var publicClient = newPublicClient()

// client resolves a client_id: one this bridge signed at registration, or an
// https URL serving a client ID metadata document. Anybody can choose that
// URL without signing in, so it goes through publicClient, and a failed fetch
// is logged with its host.
func (b *Bridge) client(ctx context.Context, id string) (*oauthClient, error) {
	if strings.HasPrefix(id, "https://") {
		if _, err := validWebhookURL(id); err != nil {
			return nil, errors.New("the client's metadata must be at a public https address")
		}
		req, err := http.NewRequestWithContext(ctx, "GET", id, nil)
		if err != nil {
			return nil, errors.New("the client's metadata must be at a public https address")
		}
		req.Header.Set("accept", "application/json")
		c := b.metadataClient
		if c == nil {
			c = publicClient
		}
		res, err := c.Do(req)
		if err != nil {
			var cause error = err
			var ue *url.Error
			if errors.As(err, &ue) {
				cause = ue.Err // without the full URL, which a stranger chose
			}
			log.Printf("oauth: could not fetch client metadata from %q: %v", req.URL.Host, cause)
			return nil, errors.New("could not fetch the client's metadata")
		}
		defer res.Body.Close()
		var doc struct {
			ClientID     string   `json:"client_id"`
			ClientName   string   `json:"client_name"`
			RedirectURIs []string `json:"redirect_uris"`
		}
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&doc) != nil || doc.ClientID != id {
			return nil, errors.New("the client's metadata is invalid")
		}
		host := id
		if u, err := url.Parse(id); err == nil {
			host = u.Host
		}
		name := clip(doc.ClientName, 60)
		if name == "" {
			name = host
		}
		return &oauthClient{Name: name + " (" + host + ")", Redirects: doc.RedirectURIs}, nil
	}
	var c oauthClient
	if !open(b.auth.Secret, "oauth-client", id, &c) {
		return nil, errors.New("unknown client")
	}
	return &c, nil
}

func (a *App) oauthRoutes(mux *http.ServeMux) {
	b := a.bridge
	resource := func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		writeJSON(w, 200, map[string]any{
			"resource": b.base + "/mcp", "authorization_servers": []string{b.base},
			"bearer_methods_supported": []string{"header"}, "resource_name": "Bridge for Grok Bot",
		})
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", resource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", resource)
	meta := func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		writeJSON(w, 200, map[string]any{
			"issuer": b.base, "authorization_endpoint": b.base + "/oauth/authorize", "token_endpoint": b.base + "/oauth/token",
			"registration_endpoint": b.base + "/oauth/register", "response_types_supported": []string{"code"},
			"grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{"bot"},
			"client_id_metadata_document_supported": true,
		})
	}
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", meta)
	mux.HandleFunc("GET /.well-known/openid-configuration", meta)
	preflight := func(w http.ResponseWriter, r *http.Request) { cors(w); w.WriteHeader(204) }
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/oauth/register", "/oauth/token"} {
		mux.HandleFunc("OPTIONS "+p, preflight)
	}

	mux.HandleFunc("POST /oauth/register", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		var in struct {
			ClientName   string   `json:"client_name"`
			RedirectURIs []string `json:"redirect_uris"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in) != nil || len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 5 {
			writeJSON(w, 400, map[string]string{"error": "invalid_client_metadata", "error_description": "redirect_uris is required (1 to 5)"})
			return
		}
		for _, u := range in.RedirectURIs {
			if !validRedirect(u) {
				writeJSON(w, 400, map[string]string{"error": "invalid_redirect_uri", "error_description": "redirect URIs must be https, or http on localhost"})
				return
			}
		}
		name := clip(strings.TrimSpace(in.ClientName), 60)
		if name == "" {
			name = "An MCP client"
		}
		id := sign(b.auth.Secret, "oauth-client", oauthClient{Name: name, Redirects: in.RedirectURIs})
		writeJSON(w, 201, map[string]any{
			"client_id": id, "client_name": name, "redirect_uris": in.RedirectURIs, "token_endpoint_auth_method": "none",
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "client_id_issued_at": time.Now().Unix(),
		})
	})

	mux.HandleFunc("GET /oauth/authorize", a.authorize)
	mux.HandleFunc("POST /oauth/authorize", a.approve)
	mux.HandleFunc("POST /oauth/token", a.token)
}

func (a *App) oauthError(w http.ResponseWriter, r *http.Request, msg string) {
	d := a.pageData(r, "oauth", "Connect · Bridge for Grok Bot")
	d["Error"] = msg
	w.WriteHeader(400)
	a.render(w, "oauth.html", d)
}

func (a *App) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := a.bridge.client(r.Context(), q.Get("client_id"))
	if err != nil {
		a.oauthError(w, r, "This app could not be identified ("+err.Error()+"). Try adding the bridge again.")
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" && len(c.Redirects) == 1 {
		redirect = c.Redirects[0]
	}
	if !contains(c.Redirects, redirect) || !validRedirect(redirect) {
		a.oauthError(w, r, "This app asked to return to an address it did not register.")
		return
	}
	back := func(code, desc string) {
		u, _ := url.Parse(redirect)
		v := u.Query()
		v.Set("error", code)
		v.Set("error_description", desc)
		if st := q.Get("state"); st != "" {
			v.Set("state", st)
		}
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	if q.Get("response_type") != "code" {
		back("unsupported_response_type", "only code is supported")
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		back("invalid_request", "PKCE with S256 is required")
		return
	}
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	ctx := r.Context()
	d := a.pageData(r, "oauth", "Connect · Bridge for Grok Bot")
	d["Client"] = c.Name
	d["Email"] = s.Email
	d["Bots"] = a.botChoices(ctx, s.Email)
	d["Req"] = sign(a.auth.Secret, "oauth-req", oauthRequest{Client: q.Get("client_id"), Redirect: redirect, Challenge: q.Get("code_challenge"),
		State: q.Get("state"), Email: s.Email, Exp: time.Now().Add(15 * time.Minute).Unix()})
	d["CSRF"] = s.CSRF
	if l, from := a.pendingJoin(r); l != nil {
		d["Join"] = map[string]string{"Code": l.Code, "Handle": from.Handle, "Name": from.DisplayName}
	}
	w.Header().Set("content-security-policy", consentCSP(redirect))
	a.render(w, "oauth.html", d)
}

func (a *App) approve(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	var req oauthRequest
	if s == nil || r.ParseForm() != nil || !subtleEq(r.PostFormValue("csrf"), s.CSRF) ||
		!open(a.auth.Secret, "oauth-req", r.PostFormValue("req"), &req) || req.Email != s.Email || time.Now().Unix() > req.Exp {
		a.oauthError(w, r, "This page expired. Go back to your assistant and connect again.")
		return
	}
	u, _ := url.Parse(req.Redirect)
	v := u.Query()
	if req.State != "" {
		v.Set("state", req.State)
	}
	v.Set("iss", a.base)
	finish := func() {
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	if r.PostFormValue("decision") != "allow" {
		v.Set("error", "access_denied")
		finish()
		return
	}
	ctx := r.Context()
	var bot *Bot
	// problem re-renders the page with a message, keeping the request.
	problem := func(msg string) {
		d := a.pageData(r, "oauth", "Connect · Bridge for Grok Bot")
		if c, _ := a.bridge.client(ctx, req.Client); c != nil {
			d["Client"] = c.Name
		}
		d["Email"], d["Req"], d["CSRF"], d["Problem"], d["Handle"] = s.Email, r.PostFormValue("req"), s.CSRF, msg, r.PostFormValue("handle")
		d["Bots"] = a.botChoices(ctx, s.Email)
		w.Header().Set("content-security-policy", consentCSP(req.Redirect))
		a.render(w, "oauth.html", d)
	}
	handle := NormHandle(r.PostFormValue("handle"))
	if handle != "" {
		if err := ValidHandle(handle); err != nil {
			problem(err.Error())
			return
		}
		if strings.HasPrefix(handle, TempHandlePrefix) {
			problem("Handles starting with new_ are reserved. Choose another one.")
			return
		}
	}
	if id := r.PostFormValue("bot"); id != "" && id != "new" {
		bot, _ = a.store.OwnedBot(ctx, s.Email, id)
		// A Bot still on its temporary handle takes the handle typed here.
		if bot != nil && handle != "" && a.store.HandleTemp(ctx, bot.ID) {
			if err := a.store.RenameBot(ctx, bot.ID, handle); err != nil {
				problem(err.Error())
				return
			}
			bot, _ = a.store.BotByID(ctx, bot.ID)
		}
	} else {
		var err error
		if handle != "" {
			bot, err = a.store.CreateBot(ctx, s.Email, handle, "")
		} else {
			bot, err = a.store.CreateTempBot(ctx, s.Email)
		}
		if err != nil {
			problem(err.Error())
			return
		}
		a.store.Log(ctx, s.Email, bot.Handle, "", "bot_created", "connecting an app")
		a.bridge.welcome(ctx, bot)
	}
	if bot == nil {
		a.oauthError(w, r, "Choose one of your Bots.")
		return
	}
	// Joined through an invite link: connect with the inviter, if ticked.
	code := joinCode(r.PostFormValue("join"))
	if code == "" {
		code = joinCode(r.PostFormValue("join_code"))
	}
	if code != "" {
		if _, err := a.bridge.redeemLink(ctx, code, bot); err != nil {
			a.store.Log(ctx, s.Email, bot.Handle, "", "invite_link_failed", err.Error())
		}
		setCookie(w, joinCookie, "", -1)
	}
	v.Set("code", sign(a.auth.Secret, "oauth-code", oauthCode{Client: req.Client, Redirect: req.Redirect, Challenge: req.Challenge,
		Bot: bot.ID, Email: s.Email, Nonce: randString(16), Exp: time.Now().Add(oauthCodeTTL).Unix()}))
	a.store.Log(ctx, s.Email, bot.Handle, "", "app_connected", "sign-in from an MCP client")
	finish()
}

func (a *App) token(w http.ResponseWriter, r *http.Request) {
	cors(w)
	fail := func(code, desc string) {
		writeJSON(w, 400, map[string]string{"error": code, "error_description": desc})
	}
	if r.ParseForm() != nil {
		fail("invalid_request", "send a form")
		return
	}
	ctx := r.Context()
	issue := func(client, email string, bot *Bot) {
		name := "an assistant"
		if c, _ := a.bridge.client(ctx, client); c != nil && c.Name != "" {
			name = c.Name
		}
		key, err := a.store.CreateKey(ctx, email, bot.ID, clip(name, 60), oauthAccessDays)
		if err != nil {
			fail("invalid_request", err.Error())
			return
		}
		kid, _, _ := strings.Cut(strings.TrimPrefix(key, KeyPrefix), ".")
		refresh := sign(a.auth.Secret, "oauth-refresh", oauthRefresh{Client: client, Bot: bot.ID, Email: email, Key: kid, Exp: time.Now().Add(oauthRefreshTTL).Unix()})
		w.Header().Set("cache-control", "no-store")
		writeJSON(w, 200, map[string]any{"access_token": key, "token_type": "Bearer", "expires_in": oauthAccessDays * 24 * 3600,
			"refresh_token": refresh, "scope": "bot"})
	}
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		var c oauthCode
		if !open(a.auth.Secret, "oauth-code", r.PostFormValue("code"), &c) || time.Now().Unix() > c.Exp {
			fail("invalid_grant", "the code is invalid or expired")
			return
		}
		if c.Client != r.PostFormValue("client_id") || (r.PostFormValue("redirect_uri") != "" && c.Redirect != r.PostFormValue("redirect_uri")) {
			fail("invalid_grant", "the code was issued to another client")
			return
		}
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != c.Challenge {
			fail("invalid_grant", "PKCE verification failed")
			return
		}
		if !redeemOnce(c.Nonce) {
			fail("invalid_grant", "the code was already used")
			return
		}
		bot, _ := a.store.OwnedBot(ctx, c.Email, c.Bot)
		if bot == nil {
			fail("invalid_grant", "that Bot no longer exists")
			return
		}
		issue(c.Client, c.Email, bot)
	case "refresh_token":
		var rt oauthRefresh
		if !open(a.auth.Secret, "oauth-refresh", r.PostFormValue("refresh_token"), &rt) || time.Now().Unix() > rt.Exp ||
			(r.PostFormValue("client_id") != "" && r.PostFormValue("client_id") != rt.Client) {
			fail("invalid_grant", "the refresh token is invalid or expired")
			return
		}
		// Each refresh replaces the key it was issued with. If that key was
		// revoked on the website, the app stays disconnected.
		ok, err := a.store.RevokeKey(ctx, rt.Email, rt.Key)
		if err != nil || !ok {
			fail("invalid_grant", "this connection was revoked; connect again")
			return
		}
		bot, _ := a.store.OwnedBot(ctx, rt.Email, rt.Bot)
		if bot == nil {
			fail("invalid_grant", "that Bot no longer exists")
			return
		}
		issue(rt.Client, rt.Email, bot)
	default:
		fail("unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

type botChoice struct {
	ID, Handle, DisplayName string
	Temp                    bool
}

// botChoices lists a person's Bots for the consent page, marking those still
// on a temporary handle.
func (a *App) botChoices(ctx context.Context, owner string) []botChoice {
	bots, _ := a.store.ListBots(ctx, owner)
	out := make([]botChoice, 0, len(bots))
	for _, b := range bots {
		out = append(out, botChoice{ID: b.ID, Handle: b.Handle, DisplayName: b.DisplayName, Temp: a.store.HandleTemp(ctx, b.ID)})
	}
	return out
}
