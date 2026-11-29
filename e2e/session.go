package e2e

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// MaxSkip bounds how many message keys a receiver stores for messages that
// arrive out of order, so a peer cannot make it compute keys without limit.
const MaxSkip = 1000

// PreKeyHeader travels with every message of a new session until the peer
// answers, so the peer can run X3DH and start its side of the session.
type PreKeyHeader struct {
	Identity PublicIdentity `json:"identity"`
	EK       []byte         `json:"ek"` // the initiator's ephemeral X25519 key
	SPKID    uint32         `json:"spk_id"`
	OPKID    *uint32        `json:"opk_id,omitempty"`
}

// Header is the Double Ratchet header: the sender's current ratchet key, the
// length of its previous sending chain, and the message number.
type Header struct {
	DH []byte `json:"dh"`
	PN uint32 `json:"pn"`
	N  uint32 `json:"n"`
}

func (h Header) bytes() []byte {
	b := make([]byte, 0, 40)
	b = append(b, h.DH...)
	b = binary.BigEndian.AppendUint32(b, h.PN)
	return binary.BigEndian.AppendUint32(b, h.N)
}

// Envelope is the only thing the bridge relays between two private Bots.
type Envelope struct {
	V      int           `json:"v"`
	PreKey *PreKeyHeader `json:"prekey,omitempty"`
	Header Header        `json:"header"`
	CT     []byte        `json:"ct"`
}

// Session is one side of a Double Ratchet conversation. It is serialised to
// JSON by the gateway and stored encrypted at rest.
type Session struct {
	AD           []byte            `json:"ad"`
	DHsPriv      []byte            `json:"dhs_priv"`
	DHsPub       []byte            `json:"dhs_pub"`
	DHr          []byte            `json:"dhr,omitempty"`
	RK           []byte            `json:"rk"`
	CKs          []byte            `json:"cks,omitempty"`
	CKr          []byte            `json:"ckr,omitempty"`
	Ns           uint32            `json:"ns"`
	Nr           uint32            `json:"nr"`
	PN           uint32            `json:"pn"`
	Skipped      map[string][]byte `json:"skipped,omitempty"`
	PeerIdentity PublicIdentity    `json:"peer_identity"`
	// Pending is sent with every message until the peer has replied.
	Pending *PreKeyHeader `json:"pending,omitempty"`
	// InitEK is the ephemeral key that started this session, to recognise
	// repeated prekey messages for the same session.
	InitEK []byte `json:"init_ek,omitempty"`
}

func kdfRK(rk, dhOut []byte) (newRK, ck []byte, err error) {
	out, err := hkdf.Key(sha256.New, dhOut, rk, labelRatchet, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func kdfCK(ck []byte) (newCK, mk []byte) {
	m := hmac.New(sha256.New, ck)
	m.Write([]byte{0x01})
	mk = m.Sum(nil)
	m = hmac.New(sha256.New, ck)
	m.Write([]byte{0x02})
	return m.Sum(nil), mk
}

// seal and open use a fresh key and nonce derived from each message key.
// Every message key is used exactly once, so the derived nonce never repeats.
func aead(mk []byte) (cipher.AEAD, []byte, error) {
	km, err := hkdf.Key(sha256.New, mk, make([]byte, 32), labelMessage, 44)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(km[:32])
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(block)
	return g, km[32:], err
}

func seal(mk, plaintext, ad []byte) ([]byte, error) {
	g, nonce, err := aead(mk)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce, plaintext, ad), nil
}

func open(mk, ct, ad []byte) ([]byte, error) {
	g, nonce, err := aead(mk)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce, ct, ad)
}

func associatedData(initiator, responder PublicIdentity) []byte {
	var b []byte
	for _, p := range []PublicIdentity{initiator, responder} {
		b = append(b, p.Sign...)
		b = append(b, p.DH...)
	}
	return b
}

func x3dhSecret(dhs ...[]byte) ([]byte, error) {
	ikm := bytes.Repeat([]byte{0xFF}, 32)
	for _, d := range dhs {
		ikm = append(ikm, d...)
	}
	return hkdf.Key(sha256.New, ikm, make([]byte, 32), labelX3DH, 32)
}

// Initiate starts a session with the owner of bundle (X3DH, initiator side).
func Initiate(me *Identity, b Bundle) (*Session, error) {
	if err := b.Verify(); err != nil {
		return nil, err
	}
	myPub, err := me.Public()
	if err != nil {
		return nil, err
	}
	ek, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh1, err := dh(me.DHPriv, b.SPK)
	if err != nil {
		return nil, err
	}
	dh2, err := dh(ek.Bytes(), b.Identity.DH)
	if err != nil {
		return nil, err
	}
	dh3, err := dh(ek.Bytes(), b.SPK)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{dh1, dh2, dh3}
	if b.OPKID != nil {
		dh4, err := dh(ek.Bytes(), b.OPK)
		if err != nil {
			return nil, err
		}
		parts = append(parts, dh4)
	}
	sk, err := x3dhSecret(parts...)
	if err != nil {
		return nil, err
	}
	// Double Ratchet, initiator side: the responder's signed prekey is its
	// first ratchet public key.
	r, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	out, err := dh(r.Bytes(), b.SPK)
	if err != nil {
		return nil, err
	}
	rk, cks, err := kdfRK(sk, out)
	if err != nil {
		return nil, err
	}
	return &Session{
		AD: associatedData(myPub, b.Identity), DHsPriv: r.Bytes(), DHsPub: r.PublicKey().Bytes(), DHr: b.SPK,
		RK: rk, CKs: cks, PeerIdentity: b.Identity, InitEK: ek.PublicKey().Bytes(),
		Pending: &PreKeyHeader{Identity: myPub, EK: ek.PublicKey().Bytes(), SPKID: b.SPKID, OPKID: b.OPKID},
	}, nil
}

// Accept is the responder side of X3DH. opk is nil when the initiator used
// no one-time prekey (the bridge had run out). The caller must delete the
// one-time prekey once the first message decrypts.
func Accept(me *Identity, spk *SignedPreKey, opk *OneTimePreKey, h *PreKeyHeader) (*Session, error) {
	if err := h.Identity.Verify(); err != nil {
		return nil, err
	}
	if h.SPKID != spk.ID || (h.OPKID == nil) != (opk == nil) || (opk != nil && *h.OPKID != opk.ID) {
		return nil, errors.New("e2e: prekey ids do not match")
	}
	myPub, err := me.Public()
	if err != nil {
		return nil, err
	}
	dh1, err := dh(spk.Priv, h.Identity.DH)
	if err != nil {
		return nil, err
	}
	dh2, err := dh(me.DHPriv, h.EK)
	if err != nil {
		return nil, err
	}
	dh3, err := dh(spk.Priv, h.EK)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{dh1, dh2, dh3}
	if opk != nil {
		dh4, err := dh(opk.Priv, h.EK)
		if err != nil {
			return nil, err
		}
		parts = append(parts, dh4)
	}
	sk, err := x3dhSecret(parts...)
	if err != nil {
		return nil, err
	}
	return &Session{
		AD: associatedData(h.Identity, myPub), DHsPriv: spk.Priv, DHsPub: spk.Pub,
		RK: sk, PeerIdentity: h.Identity, InitEK: h.EK,
	}, nil
}

// PadBlock hides a message's exact length: plaintexts are padded to a
// multiple of this size (ISO/IEC 7816-4: a 0x80 byte, then zeros).
const PadBlock = 256

func pad(b []byte) []byte {
	n := PadBlock - (len(b)+1)%PadBlock
	if n == PadBlock {
		n = 0
	}
	out := make([]byte, len(b)+1+n)
	copy(out, b)
	out[len(b)] = 0x80
	return out
}

func unpad(b []byte) ([]byte, error) {
	i := len(b) - 1
	for i >= 0 && b[i] == 0 {
		i--
	}
	if i < 0 || b[i] != 0x80 {
		return nil, errors.New("e2e: bad padding")
	}
	return b[:i], nil
}

// Encrypt seals one message and advances the sending chain.
func (s *Session) Encrypt(plaintext []byte) (*Envelope, error) {
	plaintext = pad(plaintext)
	if s.CKs == nil {
		return nil, errors.New("e2e: no sending chain yet; wait for the peer's first message")
	}
	var mk []byte
	s.CKs, mk = kdfCK(s.CKs)
	h := Header{DH: s.DHsPub, PN: s.PN, N: s.Ns}
	s.Ns++
	ct, err := seal(mk, plaintext, append(append([]byte{}, s.AD...), h.bytes()...))
	if err != nil {
		return nil, err
	}
	return &Envelope{V: 1, PreKey: s.Pending, Header: h, CT: ct}, nil
}

func skipKey(dh []byte, n uint32) string { return hex.EncodeToString(dh) + ":" + fmt.Sprint(n) }

func (s *Session) clone() *Session {
	b, _ := json.Marshal(s)
	var c Session
	_ = json.Unmarshal(b, &c)
	return &c
}

// Decrypt opens one message. The session only changes if the message is
// authentic, so a forged or replayed message leaves it untouched.
func (s *Session) Decrypt(env *Envelope) ([]byte, error) {
	if env.V != 1 {
		return nil, fmt.Errorf("e2e: unsupported version %d", env.V)
	}
	if len(env.Header.DH) != 32 {
		return nil, errors.New("e2e: malformed header")
	}
	t := s.clone()
	ad := append(append([]byte{}, t.AD...), env.Header.bytes()...)

	if mk, ok := t.Skipped[skipKey(env.Header.DH, env.Header.N)]; ok {
		pt, err := open(mk, env.CT, ad)
		if err != nil {
			return nil, errors.New("e2e: message does not authenticate")
		}
		if pt, err = unpad(pt); err != nil {
			return nil, err
		}
		delete(t.Skipped, skipKey(env.Header.DH, env.Header.N))
		*s = *t
		return pt, nil
	}
	if !bytes.Equal(env.Header.DH, t.DHr) {
		if err := t.skip(env.Header.PN); err != nil {
			return nil, err
		}
		if err := t.dhRatchet(env.Header.DH); err != nil {
			return nil, err
		}
	} else if env.Header.N < t.Nr {
		return nil, errors.New("e2e: message already received (replay)")
	}
	if err := t.skip(env.Header.N); err != nil {
		return nil, err
	}
	var mk []byte
	t.CKr, mk = kdfCK(t.CKr)
	t.Nr++
	pt, err := open(mk, env.CT, ad)
	if err != nil {
		return nil, errors.New("e2e: message does not authenticate")
	}
	if pt, err = unpad(pt); err != nil {
		return nil, err
	}
	t.Pending = nil // the peer has our session: stop sending the prekey header
	*s = *t
	return pt, nil
}

func (s *Session) skip(until uint32) error {
	if s.CKr == nil {
		return nil
	}
	if until > s.Nr+MaxSkip {
		return errors.New("e2e: too many skipped messages")
	}
	if s.Skipped == nil {
		s.Skipped = map[string][]byte{}
	}
	for s.Nr < until {
		var mk []byte
		s.CKr, mk = kdfCK(s.CKr)
		s.Skipped[skipKey(s.DHr, s.Nr)] = mk
		s.Nr++
	}
	if len(s.Skipped) > MaxSkip {
		return errors.New("e2e: too many stored skipped keys")
	}
	return nil
}

func (s *Session) dhRatchet(remote []byte) error {
	s.PN, s.Ns, s.Nr = s.Ns, 0, 0
	s.DHr = remote
	out, err := dh(s.DHsPriv, s.DHr)
	if err != nil {
		return err
	}
	if s.RK, s.CKr, err = kdfRK(s.RK, out); err != nil {
		return err
	}
	k, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	s.DHsPriv, s.DHsPub = k.Bytes(), k.PublicKey().Bytes()
	if out, err = dh(s.DHsPriv, s.DHr); err != nil {
		return err
	}
	s.RK, s.CKs, err = kdfRK(s.RK, out)
	return err
}
