package main

import (
	"context"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// countConns listens on loopback and counts the connections it receives.
func countConns(t *testing.T) (port string, conns *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, conns
}

// Anybody can call /oauth/authorize, so its client_id must never make the
// bridge connect to its own network.
func TestClientMetadataNeverReachesPrivateAddresses(t *testing.T) {
	port, conns := countConns(t)
	b := &Bridge{}
	for _, id := range []string{
		"https://127.0.0.1:" + port + "/client.json",
		"https://localhost:" + port + "/client.json",
		"https://169.254.169.254/latest",
		"https://metadata.google.internal/x",
		"https://user:pw@app.example/client.json",
		"https://%zz/client.json",
	} {
		if _, err := b.client(context.Background(), id); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
	// A public-looking name can still resolve to a private address: the
	// check that counts is made on the address, when connecting.
	if res, err := newPublicClient().Get("https://localhost:" + port + "/client.json"); err == nil {
		res.Body.Close()
		t.Error("a name resolving to loopback was reached")
	}
	if n := conns.Load(); n != 0 {
		t.Fatalf("%d connections reached the private address", n)
	}
}

func TestClientMetadata(t *testing.T) {
	var inner atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "https://app.example/client.json", "client_name": "App",
				"redirect_uris": []string{"https://app.example/cb"}})
		case "/redirect.json":
			http.Redirect(w, r, "/inner", http.StatusFound)
		default:
			inner.Add(1)
		}
	}))
	defer srv.Close()

	// The real client, except that every name leads to the test server.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	b := &Bridge{metadataClient: newPublicClient()}
	b.metadataClient.Transport = tr

	c, err := b.client(context.Background(), "https://app.example/client.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "App (app.example)" || len(c.Redirects) != 1 || c.Redirects[0] != "https://app.example/cb" {
		t.Fatalf("got %+v", c)
	}
	if _, err := b.client(context.Background(), "https://app.example/redirect.json"); err == nil || inner.Load() != 0 {
		t.Fatalf("a redirect was followed (%d requests, err %v)", inner.Load(), err)
	}
}

// The same through the page behind /oauth/authorize, without signing in.
func TestAuthorizeRefusesPrivateClientID(t *testing.T) {
	port, conns := countConns(t)
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: []byte("0123456789abcdef0123456789abcdef")}
	app := &App{auth: auth, base: auth.BaseURL, bridge: &Bridge{auth: auth, base: auth.BaseURL},
		tpl: template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html"))}
	rec := httptest.NewRecorder()
	app.authorize(rec, httptest.NewRequest("GET", "/oauth/authorize?client_id="+url.QueryEscape("https://127.0.0.1:"+port+"/x"), nil))
	if rec.Code != http.StatusBadRequest || conns.Load() != 0 {
		t.Fatalf("status %d, %d connections", rec.Code, conns.Load())
	}
}
