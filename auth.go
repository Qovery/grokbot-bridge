package main

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Sign-in: Authorization Code with PKCE against the bridge's own Auth0
// tenant, separate from any Qovery login. The ID token is checked here
// (signature against the tenant's JWKS, issuer, audience, expiry, nonce) and
// the email must be verified, because the email is the identity bots are
// addressed by. Afterwards the session is an HMAC-signed cookie.

type AuthConfig struct {
	Domain, ClientID, Audience string
	// ClientSecret is set for a Regular Web Application (confidential
	// client). PKCE is used either way.
	ClientSecret string
	BaseURL      string
	Secret       []byte
	// AllowedDomains restricts sign-in to these email domains; empty means any
	// verified Qovery account.
	AllowedDomains []string
	// Disabled reports accounts a platform admin has disabled: their
	// sessions stop working at once.
	Disabled func(ctx context.Context, email string) bool
}

const (
	sessionCookie = "__Host-gbb_session"
	loginCookie   = "__Host-gbb_login"
	sessionTTL    = 12 * time.Hour
)

var randRead = rand.Read

func randString(n int) string {
	b := make([]byte, n)
	_, _ = randRead(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// sign and open: a payload, a purpose and an HMAC. The purpose keeps a login
// cookie from passing as a session cookie or the reverse.
func sign(secret []byte, purpose string, v any) string {
	body, _ := json.Marshal(v)
	p := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(purpose + "." + p))
	return p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func open(secret []byte, purpose, token string, v any) bool {
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(purpose + "." + p))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return false
	}
	body, err := base64.RawURLEncoding.DecodeString(p)
	return err == nil && json.Unmarshal(body, v) == nil
}

type session struct {
	Email string `json:"e"`
	Exp   int64  `json:"x"`
	CSRF  string `json:"c"`
}

type loginState struct {
	State, Nonce, Verifier, Next string
	Exp                          int64
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// Session returns the signed-in person, or nil.
func (a *AuthConfig) Session(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	var s session
	if !open(a.Secret, "session", c.Value, &s) || time.Now().Unix() > s.Exp || s.Email == "" {
		return nil
	}
	if a.Disabled != nil && a.Disabled(r.Context(), s.Email) {
		return nil
	}
	return &s
}

func (a *AuthConfig) callbackURL() string { return a.BaseURL + "/login/callback" }

func (a *AuthConfig) Login(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/app"
	}
	st := loginState{State: randString(16), Nonce: randString(16), Verifier: randString(48), Next: next, Exp: time.Now().Add(10 * time.Minute).Unix()}
	setCookie(w, loginCookie, sign(a.Secret, "login", st), 600)
	ch := sha256.Sum256([]byte(st.Verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {a.ClientID}, "redirect_uri": {a.callbackURL()},
		"scope": {"openid email profile"}, "state": {st.State}, "nonce": {st.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"},
	}
	if a.Audience != "" {
		q.Set("audience", a.Audience)
	}
	http.Redirect(w, r, "https://"+a.Domain+"/authorize?"+q.Encode(), http.StatusFound)
}

// Callback finishes the sign-in and returns the verified email.
func (a *AuthConfig) Callback(w http.ResponseWriter, r *http.Request) (email, sub, next string, err error) {
	c, cerr := r.Cookie(loginCookie)
	var st loginState
	if cerr != nil || !open(a.Secret, "login", c.Value, &st) || time.Now().Unix() > st.Exp {
		return "", "", "", errors.New("the sign-in attempt expired; start again")
	}
	setCookie(w, loginCookie, "", -1)
	if e := r.URL.Query().Get("error"); e != "" {
		return "", "", "", fmt.Errorf("sign-in refused: %s", r.URL.Query().Get("error_description"))
	}
	if subtleEq(r.URL.Query().Get("state"), st.State) == false {
		return "", "", "", errors.New("the sign-in state did not match")
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {a.ClientID}, "code": {r.URL.Query().Get("code")},
		"redirect_uri": {a.callbackURL()}, "code_verifier": {st.Verifier},
	}
	if a.ClientSecret != "" {
		form.Set("client_secret", a.ClientSecret)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+a.Domain+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer res.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&tok) != nil || tok.IDToken == "" {
		return "", "", "", fmt.Errorf("token exchange failed (%d)", res.StatusCode)
	}
	claims, err := a.verifyIDToken(ctx, tok.IDToken)
	if err != nil {
		return "", "", "", err
	}
	if n, _ := claims["nonce"].(string); !subtleEq(n, st.Nonce) {
		return "", "", "", errors.New("the sign-in nonce did not match")
	}
	email, _ = claims["email"].(string)
	email = strings.ToLower(strings.TrimSpace(email))
	sub, _ = claims["sub"].(string)
	if v, _ := claims["email_verified"].(bool); !v || email == "" {
		return "", "", "", errors.New("your Qovery account needs a verified email address")
	}
	if len(a.AllowedDomains) > 0 {
		_, dom, _ := strings.Cut(email, "@")
		if !slices.Contains(a.AllowedDomains, dom) {
			return "", "", "", errors.New("this bridge is not open to your email domain yet")
		}
	}
	s := session{Email: email, Exp: time.Now().Add(sessionTTL).Unix(), CSRF: randString(16)}
	setCookie(w, sessionCookie, sign(a.Secret, "session", s), int(sessionTTL.Seconds()))
	return email, sub, st.Next, nil
}

func (a *AuthConfig) Logout(w http.ResponseWriter, r *http.Request) {
	setCookie(w, sessionCookie, "", -1)
	q := url.Values{"client_id": {a.ClientID}, "returnTo": {a.BaseURL + "/"}}
	http.Redirect(w, r, "https://"+a.Domain+"/v2/logout?"+q.Encode(), http.StatusFound)
}

func subtleEq(a, b string) bool { return a != "" && hmac.Equal([]byte(a), []byte(b)) }

// ID token verification, RS256 only.

var (
	jwksMu    sync.Mutex
	jwksCache = map[string]*rsa.PublicKey{}
)

func (a *AuthConfig) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	jwksMu.Lock()
	defer jwksMu.Unlock()
	if k, ok := jwksCache[kid]; ok {
		return k, nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Domain+"/.well-known/jwks.json", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var set struct {
		Keys []struct{ Kid, Kty, N, E string } `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		jwksCache[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if k, ok := jwksCache[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

func (a *AuthConfig) verifyIDToken(ctx context.Context, tok string) (map[string]any, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed ID token")
	}
	var hdr struct{ Alg, Kid string }
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "RS256" {
		return nil, errors.New("unsupported ID token")
	}
	pub, err := a.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("bad ID token signature")
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c map[string]any
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, err
	}
	if c["iss"] != "https://"+a.Domain+"/" {
		return nil, errors.New("wrong issuer")
	}
	audOK := false
	switch aud := c["aud"].(type) {
	case string:
		audOK = aud == a.ClientID
	case []any:
		audOK = slices.Contains(aud, any(a.ClientID))
	}
	exp, _ := c["exp"].(float64)
	if !audOK || time.Now().Unix() > int64(exp)+60 {
		return nil, errors.New("ID token audience or expiry invalid")
	}
	return c, nil
}
