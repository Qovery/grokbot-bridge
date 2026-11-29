package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAuth0 sends passwordless codes and signs ID tokens like Auth0 does.
type fakeAuth0 struct {
	mu    sync.Mutex
	codes map[string]string
	key   *rsa.PrivateKey
	host  string
}

func (f *fakeAuth0) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /passwordless/start", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Email, Connection, Send string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.codes[in.Email] = "123456"
		f.mu.Unlock()
		w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		ok := f.codes[r.Form.Get("username")] == r.Form.Get("otp") && r.Form.Get("otp") != ""
		f.mu.Unlock()
		if !ok || r.Form.Get("realm") != "email" {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		writeJSON(w, 200, map[string]string{"id_token": f.sign(map[string]any{
			"iss": "https://" + f.host + "/", "aud": "client", "sub": "email|" + r.Form.Get("username"),
			"email": r.Form.Get("username"), "email_verified": true, "exp": time.Now().Add(time.Hour).Unix(),
		})})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		enc := base64.RawURLEncoding
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{
			"kid": "k1", "kty": "RSA", "n": enc.EncodeToString(f.key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(f.key.E)).Bytes()),
		}}})
	})
	return mux
}

func (f *fakeAuth0) sign(claims map[string]any) string {
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	c, _ := json.Marshal(claims)
	head := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	d := sha256.Sum256([]byte(head))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, d[:])
	return head + "." + enc.EncodeToString(sig)
}

func TestSignUpFromTheBot(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.db.Exec(ctx, `TRUNCATE accounts, bots, keys, links, contact_prefs, blocks, activity, e2e_identities, e2e_opks CASCADE`)

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	fa := &fakeAuth0{codes: map[string]string{}, key: key}
	authSrv := httptest.NewTLSServer(fa.handler())
	defer authSrv.Close()
	u, _ := url.Parse(authSrv.URL)
	fa.host = u.Host
	saved := http.DefaultClient
	http.DefaultClient = authSrv.Client()
	defer func() { http.DefaultClient = saved }()

	auth := &AuthConfig{Domain: u.Host, ClientID: "client", ClientSecret: "secret", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("s"), 32)}
	br := &Bridge{auth: auth, base: "https://bridge.example", onboard: NewOnboarding(), store: st,
		mail: NewMailbox(time.Hour, 50, 50), net: NewNetwork(time.Hour), judge: fakeJudge{}, ttl: time.Hour}
	srv := httptest.NewServer(http.HandlerFunc(br.ServeMCP))
	defer srv.Close()

	rpc := func(sid, bearer, method string, params any) (map[string]any, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, _ := http.NewRequest("POST", srv.URL, bytes.NewReader(body))
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		if bearer != "" {
			req.Header.Set("authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return out, res.Header.Get("Mcp-Session-Id")
	}
	call := func(sid, bearer, tool string, args map[string]any) (map[string]any, bool) {
		t.Helper()
		out, _ := rpc(sid, bearer, "tools/call", map[string]any{"name": tool, "arguments": args})
		res, _ := out["result"].(map[string]any)
		sc, _ := res["structuredContent"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		return sc, isErr
	}

	// Connect with only the URL.
	_, sid := rpc("", "", "initialize", map[string]any{"protocolVersion": protocolVersion})
	if sid == "" {
		t.Fatal("no session id on initialize")
	}
	list, _ := rpc(sid, "", "tools/list", nil)
	names := []string{}
	for _, tl := range list["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if !strings.Contains(strings.Join(names, ","), "sign_up") || !strings.Contains(strings.Join(names, ","), "send_message") {
		t.Fatalf("tools: %v", names)
	}
	if _, isErr := call(sid, "", "whoami", nil); !isErr {
		t.Fatal("a Bot tool worked before sign-up")
	}

	// Sign up, wrong code, right code.
	if out, isErr := call(sid, "", "sign_up", map[string]any{"email": "Romaric@Example.com", "handle": "@romaric_cos", "display_name": "Romaric's chief of staff"}); isErr || out["status"] != "code_sent" {
		t.Fatalf("sign_up: %v", out)
	}
	if _, isErr := call(sid, "", "verify_email", map[string]any{"code": "000000"}); !isErr {
		t.Fatal("a wrong code was accepted")
	}
	out, isErr := call(sid, "", "verify_email", map[string]any{"code": "123456"})
	if isErr || out["status"] != "connected" || out["you_are"] != "@romaric_cos" {
		t.Fatalf("verify: %v", out)
	}
	botKey := out["bot_key"].(string)

	// The same conversation keeps working, then the saved key does too.
	if who, isErr := call(sid, "", "whoami", nil); isErr || who["handle"] != "@romaric_cos" {
		t.Fatalf("whoami in session: %v", who)
	}
	if who, isErr := call("", botKey, "whoami", nil); isErr || who["handle"] != "@romaric_cos" {
		t.Fatalf("whoami with the key: %v", who)
	}

	// Another connection does not inherit the account.
	_, other := rpc("", "", "initialize", map[string]any{})
	if _, isErr := call(other, "", "whoami", nil); !isErr {
		t.Fatal("a new session used someone else's account")
	}
	// A made-up session id is not bound either.
	if _, isErr := call("forged-session-id", "", "whoami", nil); !isErr {
		t.Fatal("a forged session id was accepted")
	}

	// Someone else cannot take the handle by signing up with it.
	if _, isErr := call(other, "", "sign_up", map[string]any{"email": "eve@example.net", "handle": "romaric_cos"}); !isErr {
		t.Fatal("a taken handle was offered to another email")
	}
	// Codes cannot be guessed: five wrong attempts, then a new code is needed.
	call(other, "", "sign_up", map[string]any{"email": "eve@example.net", "handle": "eve_cos"})
	for i := 0; i < 5; i++ {
		call(other, "", "verify_email", map[string]any{"code": "999999"})
	}
	if _, isErr := call(other, "", "verify_email", map[string]any{"code": "123456"}); !isErr {
		t.Fatal("the right code worked after too many attempts")
	}
	// And an email cannot be spammed with codes.
	for i := 0; i < 3; i++ {
		call(other, "", "sign_up", map[string]any{"email": "victim@example.org", "handle": "v_cos"})
	}
	if out, isErr := call(other, "", "sign_up", map[string]any{"email": "victim@example.org", "handle": "v_cos"}); !isErr {
		t.Fatalf("no rate limit on codes to one email: %v", out)
	}
}
