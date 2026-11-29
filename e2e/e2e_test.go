package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

// party is one side with its long-term keys, as a gateway would hold them.
type party struct {
	id   *Identity
	spk  *SignedPreKey
	opks map[uint32]*OneTimePreKey
}

func newParty(t *testing.T) *party {
	t.Helper()
	id, err := NewIdentity()
	must(t, err)
	spk, err := NewSignedPreKey(1, id)
	must(t, err)
	p := &party{id: id, spk: spk, opks: map[uint32]*OneTimePreKey{}}
	for i := uint32(1); i <= 3; i++ {
		k, err := NewOneTimePreKey(i)
		must(t, err)
		p.opks[i] = k
	}
	return p
}

func (p *party) bundle(t *testing.T, withOPK bool) Bundle {
	pub, err := p.id.Public()
	must(t, err)
	b := Bundle{Identity: pub, SPKID: p.spk.ID, SPK: p.spk.Pub, SPKSig: p.spk.Sig}
	if withOPK {
		id := uint32(1)
		b.OPKID, b.OPK = &id, p.opks[1].Pub
	}
	return b
}

// accept plays the responder's gateway on a first message.
func (p *party) accept(t *testing.T, env *Envelope) *Session {
	t.Helper()
	var opk *OneTimePreKey
	if env.PreKey.OPKID != nil {
		opk = p.opks[*env.PreKey.OPKID]
	}
	s, err := Accept(p.id, p.spk, opk, env.PreKey)
	must(t, err)
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func roundTrip(t *testing.T, from, to *Session, text string) *Envelope {
	t.Helper()
	env, err := from.Encrypt([]byte(text))
	must(t, err)
	pt, err := to.Decrypt(wire(t, env))
	must(t, err)
	if string(pt) != text {
		t.Fatalf("got %q want %q", pt, text)
	}
	return env
}

// wire serialises like the gateways do, so tests cover the JSON format too.
func wire(t *testing.T, env *Envelope) *Envelope {
	b, err := json.Marshal(env)
	must(t, err)
	var out Envelope
	must(t, json.Unmarshal(b, &out))
	return &out
}

func setup(t *testing.T, withOPK bool) (alice, bob *Session, a, b *party) {
	a, b = newParty(t), newParty(t)
	alice, err := Initiate(a.id, b.bundle(t, withOPK))
	must(t, err)
	first, err := alice.Encrypt([]byte("hello"))
	must(t, err)
	if first.PreKey == nil {
		t.Fatal("first message carries no prekey header")
	}
	bob = b.accept(t, wire(t, first))
	pt, err := bob.Decrypt(wire(t, first))
	must(t, err)
	if string(pt) != "hello" {
		t.Fatal("first message")
	}
	return alice, bob, a, b
}

func TestConversationBothWays(t *testing.T) {
	for _, withOPK := range []bool{true, false} {
		alice, bob, _, _ := setup(t, withOPK)
		for i := 0; i < 5; i++ {
			roundTrip(t, bob, alice, "from bob")
			roundTrip(t, alice, bob, "from alice")
			roundTrip(t, alice, bob, "again from alice")
		}
		if alice.Pending != nil {
			t.Fatal("initiator still sends the prekey header after a reply")
		}
	}
}

func TestOutOfOrderAndLost(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	var envs []*Envelope
	for i := 0; i < 5; i++ {
		e, _ := alice.Encrypt([]byte{byte('a' + i)})
		envs = append(envs, wire(t, e))
	}
	for _, i := range []int{3, 0, 4, 1} { // 2 is lost
		pt, err := bob.Decrypt(envs[i])
		must(t, err)
		if pt[0] != byte('a'+i) {
			t.Fatal("wrong message")
		}
	}
	roundTrip(t, bob, alice, "still works")
}

func TestReplayRejected(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	env := roundTrip(t, alice, bob, "once")
	before, _ := json.Marshal(bob)
	if _, err := bob.Decrypt(wire(t, env)); err == nil {
		t.Fatal("replayed message accepted")
	}
	after, _ := json.Marshal(bob)
	if !bytes.Equal(before, after) {
		t.Fatal("a rejected replay changed the session")
	}
}

// A relay that edits anything in transit is caught, and the session survives.
func TestTamperingRejected(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	cases := map[string]func(e *Envelope){
		"ciphertext": func(e *Envelope) { e.CT[0] ^= 1 },
		"counter":    func(e *Envelope) { e.Header.N++ },
		"prev chain": func(e *Envelope) { e.Header.PN++ },
		"ratchet key": func(e *Envelope) {
			e.Header.DH = append([]byte{}, e.Header.DH...)
			e.Header.DH[5] ^= 1
		},
		"truncated": func(e *Envelope) { e.CT = e.CT[:len(e.CT)-1] },
	}
	for name, mutate := range cases {
		env, _ := alice.Encrypt([]byte("secret invoice list"))
		bad := wire(t, env)
		mutate(bad)
		if _, err := bob.Decrypt(bad); err == nil {
			t.Fatalf("%s: tampered message accepted", name)
		}
		pt, err := bob.Decrypt(wire(t, env))
		if err != nil || string(pt) != "secret invoice list" {
			t.Fatalf("%s: genuine message failed after tampering attempt: %v", name, err)
		}
	}
}

// The bridge publishes bundles; it must not be able to slip in its own prekey.
func TestBridgeCannotSubstitutePrekeys(t *testing.T) {
	bob, mallory := newParty(t), newParty(t)
	b := bob.bundle(t, true)
	evil := mallory.bundle(t, true)

	forged := b
	forged.SPK, forged.SPKSig = evil.SPK, evil.SPKSig // Mallory's prekey under Bob's identity
	if _, err := Initiate(newParty(t).id, forged); err == nil {
		t.Fatal("accepted a prekey signed by someone else")
	}
	forged = b
	forged.Identity.DH = evil.Identity.DH // Mallory's DH key under Bob's signing key
	if _, err := Initiate(newParty(t).id, forged); err == nil {
		t.Fatal("accepted an identity DH key not signed by the identity")
	}
}

// A low-order (all-zero) prekey is rejected by the key agreement itself,
// even when it carries a valid signature.
func TestLowOrderPrekeyRejected(t *testing.T) {
	bob := newParty(t)
	b := bob.bundle(t, false)
	b.SPK = make([]byte, 32)
	b.SPKSig = ed25519.Sign(bob.id.SignPriv, spkMessage(b.SPKID, b.SPK))
	if err := b.Verify(); err != nil {
		t.Fatalf("test setup: the zero key should carry a valid signature: %v", err)
	}
	if _, err := Initiate(newParty(t).id, b); err == nil {
		t.Fatal("accepted an all-zero prekey")
	}
}

func TestMalformedIdentityKeyIsAnError(t *testing.T) {
	id := &Identity{SignPriv: []byte{1, 2, 3}, DHPriv: make([]byte, 32)}
	if _, err := id.Public(); err == nil {
		t.Fatal("no error for a short signing key")
	}
	if _, err := NewSignedPreKey(1, id); err == nil {
		t.Fatal("no error for a short signing key")
	}
}

// If the bridge swaps the whole identity (a man in the middle), the
// cryptography cannot tell on its own: the safety numbers differ, which is
// what the gateways compare and pin.
func TestKeySwapChangesSafetyNumber(t *testing.T) {
	alice, bob, mallory := newParty(t), newParty(t), newParty(t)
	ap, _ := alice.id.Public()
	bp, _ := bob.id.Public()
	mp, _ := mallory.id.Public()
	real := SafetyNumber("alice", ap, "bob", bp)
	if real != SafetyNumber("bob", bp, "alice", ap) {
		t.Fatal("safety number differs between the two sides")
	}
	if len(real) != 60 {
		t.Fatalf("safety number has %d digits", len(real))
	}
	if real == SafetyNumber("alice", ap, "bob", mp) {
		t.Fatal("a swapped key gives the same safety number")
	}
}

// Messages from one conversation cannot be replayed into another one, and a
// Bot cannot be fed its own messages back.
func TestCrossSessionAndReflection(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	carol, bob2, _, _ := setup(t, true)
	env, _ := alice.Encrypt([]byte("for bob, from alice"))
	if _, err := bob2.Decrypt(wire(t, env)); err == nil {
		t.Fatal("message accepted in another session")
	}
	if _, err := alice.Decrypt(wire(t, env)); err == nil {
		t.Fatal("reflected message accepted by its sender")
	}
	_ = carol
	pt, err := bob.Decrypt(wire(t, env))
	if err != nil || string(pt) != "for bob, from alice" {
		t.Fatal("genuine message failed")
	}
}

// A sender cannot make the receiver derive keys without limit.
func TestSkipFloodBounded(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	env, _ := alice.Encrypt([]byte("x"))
	env = wire(t, env)
	env.Header.N = MaxSkip + 10
	before, _ := json.Marshal(bob)
	if _, err := bob.Decrypt(env); err == nil {
		t.Fatal("accepted a jump over MaxSkip")
	}
	after, _ := json.Marshal(bob)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected flood changed the session")
	}
}

// Forward secrecy: stealing today's session state does not open yesterday's
// messages. Post-compromise security: after a round trip, a stolen copy of
// the state no longer opens new messages.
func TestForwardAndPostCompromiseSecrecy(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	old := roundTrip(t, alice, bob, "yesterday")
	stolen := bob.clone()
	// The thief ignores the replay check and rewinds the counter: the chain
	// key has moved on through a one-way function, so the old message key
	// cannot be recomputed, and it was not kept.
	stolen.Nr = old.Header.N
	if len(stolen.Skipped) != 0 {
		t.Fatal("a used message key was kept")
	}
	if _, err := stolen.Decrypt(wire(t, old)); err == nil {
		t.Fatal("stolen state opened an old message")
	}
	roundTrip(t, bob, alice, "reply")
	roundTrip(t, alice, bob, "next")
	roundTrip(t, bob, alice, "reply 2")
	fresh, _ := alice.Encrypt([]byte("after the healing round trip"))
	if _, err := stolen.Decrypt(wire(t, fresh)); err == nil {
		t.Fatal("stolen state still opens new messages after the ratchet moved on")
	}
	if pt, err := bob.Decrypt(wire(t, fresh)); err != nil || string(pt) != "after the healing round trip" {
		t.Fatal("genuine receiver failed")
	}
}

// A one-time prekey cannot be used to start two different sessions with a
// mismatched id, and the responder checks the ids it is handed.
func TestPrekeyIDsChecked(t *testing.T) {
	a, b := newParty(t), newParty(t)
	s, _ := Initiate(a.id, b.bundle(t, true))
	env, _ := s.Encrypt([]byte("hi"))
	wrong := uint32(2)
	env.PreKey.OPKID = &wrong
	if _, err := Accept(b.id, b.spk, b.opks[1], env.PreKey); err == nil {
		t.Fatal("accepted mismatched one-time prekey id")
	}
}

// Garbage from the network never panics.
func TestRandomInputNeverPanics(t *testing.T) {
	_, bob, _, _ := setup(t, true)
	for i := 0; i < 500; i++ {
		buf := make([]byte, i%200)
		_, _ = rand.Read(buf)
		var env Envelope
		if json.Unmarshal(buf, &env) == nil {
			_, _ = bob.Decrypt(&env)
		}
		env = Envelope{V: 1, Header: Header{DH: buf[:min(len(buf), 32)], N: uint32(i)}, CT: buf}
		_, _ = bob.Decrypt(&env)
	}
}

func TestUnknownVersionRejected(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	env, _ := alice.Encrypt([]byte("x"))
	env.V = 2
	if _, err := bob.Decrypt(wire(t, env)); err == nil {
		t.Fatal("accepted an unknown version")
	}
}

// Ciphertext length only reveals a 256-byte bucket, not the message length.
func TestPaddingHidesLength(t *testing.T) {
	alice, bob, _, _ := setup(t, true)
	short, _ := alice.Encrypt([]byte("yes"))
	long, _ := alice.Encrypt(bytes.Repeat([]byte("x"), 200))
	if len(short.CT) != len(long.CT) {
		t.Fatalf("lengths leak: %d vs %d", len(short.CT), len(long.CT))
	}
	for _, e := range []*Envelope{short, long} {
		if _, err := bob.Decrypt(wire(t, e)); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{0, 1, 254, 255, 256, 511, 512} {
		in := bytes.Repeat([]byte{0}, n) // zeros in the message itself survive
		out, err := unpad(pad(in))
		if err != nil || !bytes.Equal(in, out) || len(pad(in))%PadBlock != 0 {
			t.Fatalf("pad round trip failed for %d bytes", n)
		}
	}
}

func FuzzDecrypt(f *testing.F) {
	f.Add([]byte(`{"v":1,"header":{"dh":"AAAA","pn":0,"n":0},"ct":"AAAA"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, bob, _, _ := setup(t, false)
		var env Envelope
		if json.Unmarshal(data, &env) != nil {
			return
		}
		_, _ = bob.Decrypt(&env)
	})
}
