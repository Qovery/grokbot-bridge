package main

import (
	"bytes"
	"fmt"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Qovery/grokbot-bridge/e2e"
)

// gw plays a gateway: it holds keys and talks to the relay over HTTP.
type gw struct {
	t    *testing.T
	url  string
	key  string
	id   *e2e.Identity
	spk  *e2e.SignedPreKey
	opks map[uint32]*e2e.OneTimePreKey
}

func (g *gw) do(method, path string, in any) (map[string]any, int) {
	g.t.Helper()
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	req, _ := http.NewRequest(method, g.url+path, bytes.NewReader(body))
	req.Header.Set("authorization", "Bearer "+g.key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return out, res.StatusCode
}

func (g *gw) upload(n int) map[string]any {
	g.t.Helper()
	pub, _ := g.id.Public()
	var opks []map[string]any
	for i := 0; i < n; i++ {
		k, _ := e2e.NewOneTimePreKey(uint32(len(g.opks) + 1))
		g.opks[k.ID] = k
		opks = append(opks, map[string]any{"id": k.ID, "pub": k.Pub})
	}
	out, code := g.do("POST", "/e2e/v1/keys", map[string]any{"identity": pub, "spk_id": g.spk.ID, "spk": g.spk.Pub, "spk_sig": g.spk.Sig, "opks": opks})
	if code != 200 {
		g.t.Fatalf("upload: %v", out)
	}
	return out
}

func newGW(t *testing.T, url, key string) *gw {
	id, _ := e2e.NewIdentity()
	spk, _ := e2e.NewSignedPreKey(1, id)
	return &gw{t: t, url: url, key: key, id: id, spk: spk, opks: map[uint32]*e2e.OneTimePreKey{}}
}

func bundleOf(t *testing.T, out map[string]any) e2e.Bundle {
	raw, _ := json.Marshal(out["bundle"])
	var b e2e.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The relay, seen by an attacker: a stranger, a forger, a Bot trying to
// drain prekeys, and the operator reading its own memory and database.
func TestRelayBlind(t *testing.T) {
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
	br := &Bridge{store: st, mail: NewMailbox(time.Hour, 50, 50), net: NewNetwork(time.Hour), judge: fakeJudge{}, ttl: time.Hour}
	mux := http.NewServeMux()
	mux.HandleFunc("/e2e/v1/", br.ServeRelay)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	keys := map[string]string{}
	var adminKey string
	for _, who := range []string{"alice", "bob", "carol", "eve"} {
		email := who + "@" + who + ".example"
		_ = st.UpsertAccount(ctx, email, who)
		b, err := st.CreateBot(ctx, email, who+"_cos", who)
		if err != nil {
			t.Fatal(err)
		}
		keys[who], _ = st.CreateKey(ctx, email, b.ID, "gw", 7)
		if who == "alice" {
			adminKey, _ = st.CreateKey(ctx, email, "", "admin", 7)
		}
	}
	bot := func(h string) *Bot { b, _ := st.BotByHandle(ctx, h); return b }
	connect := func(a, b string) {
		l, err := st.Invite(ctx, bot(a).ID, bot(b), "", "test", true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Decide(ctx, bot(b).ID, l.ID, true, "test"); err != nil {
			t.Fatal(err)
		}
	}
	connect("alice_cos", "bob_cos")
	connect("alice_cos", "carol_cos") // carol stays Hosted
	connect("alice_cos", "eve_cos")   // eve is a contact, but opts out of Alice's asks
	no := false
	if err := st.SetPrefs(ctx, bot("eve_cos").ID, bot("alice_cos").ID, &no, nil, nil); err != nil {
		t.Fatal(err)
	}

	alice, bob, eve := newGW(t, srv.URL, keys["alice"]), newGW(t, srv.URL, keys["bob"]), newGW(t, srv.URL, keys["eve"])
	alice.upload(2)
	bob.upload(2)
	eve.upload(2)

	// An admin key cannot act as a gateway.
	if _, code := (&gw{t: t, url: srv.URL, key: adminKey}).do("GET", "/e2e/v1/inbox", nil); code != 401 {
		t.Fatalf("admin key used the relay: %d", code)
	}

	// Forged keys are refused: an SPK signature from another identity.
	other, _ := e2e.NewIdentity()
	forged, _ := e2e.NewSignedPreKey(9, other)
	pub, _ := bob.id.Public()
	if out, code := bob.do("POST", "/e2e/v1/keys", map[string]any{"identity": pub, "spk_id": forged.ID, "spk": forged.Pub, "spk_sig": forged.Sig}); code == 200 {
		t.Fatalf("forged prekey accepted: %v", out)
	}

	// A stranger cannot fetch keys, so cannot drain one-time prekeys.
	if _, code := eve.do("GET", "/e2e/v1/bundle?handle=bob_cos", nil); code == 200 {
		t.Fatal("a stranger fetched a bundle")
	}

	// Each one-time prekey is served once; then bundles come without one.
	seen := map[float64]bool{}
	for i := 0; i < 2; i++ {
		out, _ := alice.do("GET", "/e2e/v1/bundle?handle=@bob_cos", nil)
		id := out["bundle"].(map[string]any)["opk_id"].(float64)
		if seen[id] {
			t.Fatal("a one-time prekey was served twice")
		}
		seen[id] = true
	}
	out, _ := alice.do("GET", "/e2e/v1/bundle?handle=@bob_cos", nil)
	if _, has := out["bundle"].(map[string]any)["opk_id"]; has {
		t.Fatal("served a one-time prekey after they ran out")
	}
	bob.upload(5) // the gateway tops up

	// Alice encrypts for Bob; the bridge relays what it cannot read.
	out, _ = alice.do("GET", "/e2e/v1/bundle?handle=@bob_cos", nil)
	sess, err := e2e.Initiate(alice.id, bundleOf(t, out))
	if err != nil {
		t.Fatal(err)
	}
	secret := "November invoices: AWS 4,812.33 USD, Notion 960 USD"
	env, _ := sess.Encrypt([]byte(secret))
	if out, code := alice.do("POST", "/e2e/v1/send", map[string]any{"to": "@bob_cos", "kind": "message", "envelope": env}); code != 200 {
		t.Fatalf("send: %v", out)
	}

	// The operator looks at its own memory: no plaintext.
	br.mail.mu.Lock()
	for _, q := range br.mail.queues {
		for _, m := range q {
			if strings.Contains(m.Text, "invoices") || strings.Contains(string(m.Envelope), "invoices") {
				t.Fatal("plaintext in the bridge's memory")
			}
		}
	}
	br.mail.mu.Unlock()

	in, _ := bob.do("GET", "/e2e/v1/inbox", nil)
	items := in["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("inbox: %v", in)
	}
	item := items[0].(map[string]any)
	if item["e2e"] != true || item["from_verified"] != "@alice_cos" {
		t.Fatalf("item: %v", item)
	}
	raw, _ := json.Marshal(item["envelope"])
	var got e2e.Envelope
	_ = json.Unmarshal(raw, &got)
	var opk *e2e.OneTimePreKey
	if got.PreKey.OPKID != nil {
		opk = bob.opks[*got.PreKey.OPKID]
	}
	bs, err := e2e.Accept(bob.id, bob.spk, opk, got.PreKey)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bs.Decrypt(&got)
	if err != nil || string(pt) != secret {
		t.Fatalf("decrypt: %v", err)
	}

	// The operator looks at its database: no plaintext anywhere.
	var n int
	_ = st.db.QueryRow(ctx, `SELECT count(*) FROM activity WHERE detail ILIKE '%invoices%' OR detail ILIKE '%AWS%'`).Scan(&n)
	if n != 0 {
		t.Fatal("plaintext in the database")
	}

	// Private mode cannot reach a Hosted Bot.
	env2, _ := sess.Encrypt([]byte("to carol"))
	if _, code := alice.do("POST", "/e2e/v1/send", map[string]any{"to": "@carol_cos", "kind": "message", "envelope": env2}); code == 200 {
		t.Fatal("encrypted message sent to a Bot without a gateway")
	}

	// Malformed and oversized envelopes are refused.
	if _, code := alice.do("POST", "/e2e/v1/send", map[string]any{"to": "@bob_cos", "kind": "message", "envelope": map[string]any{"v": 9}}); code == 200 {
		t.Fatal("malformed envelope accepted")
	}
	big := map[string]any{"v": 1, "header": map[string]any{"dh": make([]byte, 32)}, "ct": make([]byte, maxEnvelopeBytes)}
	if _, code := alice.do("POST", "/e2e/v1/send", map[string]any{"to": "@bob_cos", "kind": "message", "envelope": big}); code == 200 {
		t.Fatal("oversized envelope accepted")
	}

	// Encrypted network asks: per recipient, anycast closes on the first yes.
	ask, _ := alice.do("POST", "/e2e/v1/ask", map[string]any{"mode": "anycast"})
	askID := ask["ask_id"].(string)
	envAsk, _ := sess.Encrypt([]byte("who knows Acme's CTO?"))
	if out, code := alice.do("POST", "/e2e/v1/send", map[string]any{"to": "@bob_cos", "kind": "ask", "ask_id": askID, "envelope": envAsk}); code != 200 {
		t.Fatalf("ask: %v", out)
	}
	if out, code := eve.do("POST", "/e2e/v1/send", map[string]any{"to": "@alice_cos", "kind": "answer", "ask_id": askID, "can_help": true, "envelope": envAsk}); code == 200 || !strings.Contains(fmt.Sprint(out["error"]), "not sent to you") {
		t.Fatalf("a contact outside the ask's audience answered it: %v", out)
	}
	// A misdirected answer (to someone other than the asker) is refused
	// without consuming Bob's right to answer.
	if _, code := bob.do("POST", "/e2e/v1/send", map[string]any{"to": "@eve_cos", "kind": "answer", "ask_id": askID, "can_help": true, "envelope": envAsk}); code == 200 {
		t.Fatal("an answer went to someone other than the asker")
	}
	bob.do("GET", "/e2e/v1/inbox", nil)
	bobSessReply, _ := bs.Encrypt([]byte("Sam Lee, I can introduce you"))
	if out, code := bob.do("POST", "/e2e/v1/send", map[string]any{"to": "@alice_cos", "kind": "answer", "ask_id": askID, "can_help": true, "envelope": bobSessReply}); code != 200 || out["closed_ask"] != true {
		t.Fatalf("answer: %v", out)
	}

	// A new identity key is accepted but logged, for contacts to notice.
	bob.id, _ = e2e.NewIdentity()
	bob.spk, _ = e2e.NewSignedPreKey(2, bob.id)
	if out := bob.upload(1); out["identity_changed"] != true {
		t.Fatalf("identity change not reported: %v", out)
	}
}
