// Package e2e implements end-to-end encryption between Bots, following
// Signal's published designs: X3DH for the first key agreement and the
// Double Ratchet for every message after it. It uses only Go's standard
// library (crypto/ecdh X25519, crypto/ed25519, crypto/hkdf, AES-256-GCM).
//
// The package does no I/O. Keys live with whoever calls it: the gateway each
// person runs in their own cloud. The bridge only ever sees public keys and
// ciphertext. PROTOCOL.md at the root of the repository describes the wire
// format and the reasoning for auditors.
package e2e

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

// Domain separation strings. Changing one is a protocol version change.
const (
	labelIdentityDH = "BridgeForGrokBot-v1-IdentityDH"
	labelSPK        = "BridgeForGrokBot-v1-SignedPreKey"
	labelX3DH       = "BridgeForGrokBot-v1-X3DH"
	labelRatchet    = "BridgeForGrokBot-v1-Ratchet"
	labelMessage    = "BridgeForGrokBot-v1-MessageKeys"
)

var curve = ecdh.X25519()

// Identity is a Bot's long-term key pair, held only by its gateway: an
// Ed25519 key that signs, and an X25519 key for the key agreement, bound to
// the signing key by a signature.
type Identity struct {
	SignPriv ed25519.PrivateKey `json:"sign_priv"`
	DHPriv   []byte             `json:"dh_priv"`
}

// PublicIdentity is what the bridge publishes for a Bot.
type PublicIdentity struct {
	Sign  []byte `json:"sign"`   // Ed25519 public key, 32 bytes
	DH    []byte `json:"dh"`     // X25519 public key, 32 bytes
	DHSig []byte `json:"dh_sig"` // Ed25519 signature over labelIdentityDH || DH
}

func NewIdentity() (*Identity, error) {
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{SignPriv: sk, DHPriv: dh.Bytes()}, nil
}

func (id *Identity) valid() error {
	if len(id.SignPriv) != ed25519.PrivateKeySize {
		return errors.New("e2e: malformed identity signing key")
	}
	return nil
}

func (id *Identity) Public() (PublicIdentity, error) {
	if err := id.valid(); err != nil {
		return PublicIdentity{}, err
	}
	priv, err := curve.NewPrivateKey(id.DHPriv)
	if err != nil {
		return PublicIdentity{}, err
	}
	dhPub := priv.PublicKey().Bytes()
	return PublicIdentity{
		Sign:  id.SignPriv.Public().(ed25519.PublicKey),
		DH:    dhPub,
		DHSig: ed25519.Sign(id.SignPriv, append([]byte(labelIdentityDH), dhPub...)),
	}, nil
}

// Verify checks that the X25519 key really belongs to the signing key.
func (p PublicIdentity) Verify() error {
	if len(p.Sign) != ed25519.PublicKeySize || len(p.DH) != 32 {
		return errors.New("e2e: malformed identity key")
	}
	if !ed25519.Verify(p.Sign, append([]byte(labelIdentityDH), p.DH...), p.DHSig) {
		return errors.New("e2e: identity signature does not verify")
	}
	return nil
}

// Equal reports whether two public identities are the same keys.
func (p PublicIdentity) Equal(q PublicIdentity) bool {
	return string(p.Sign) == string(q.Sign) && string(p.DH) == string(q.DH)
}

// SignedPreKey is a medium-term X25519 key, rotated by the gateway and
// signed by the identity, so the bridge cannot substitute its own.
type SignedPreKey struct {
	ID   uint32 `json:"id"`
	Priv []byte `json:"priv"`
	Pub  []byte `json:"pub"`
	Sig  []byte `json:"sig"`
}

func spkMessage(id uint32, pub []byte) []byte {
	b := append([]byte(labelSPK), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[len(labelSPK):], id)
	return append(b, pub...)
}

func NewSignedPreKey(id uint32, ident *Identity) (*SignedPreKey, error) {
	if err := ident.valid(); err != nil {
		return nil, err
	}
	k, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := k.PublicKey().Bytes()
	return &SignedPreKey{ID: id, Priv: k.Bytes(), Pub: pub, Sig: ed25519.Sign(ident.SignPriv, spkMessage(id, pub))}, nil
}

// OneTimePreKey is used for a single first contact, then deleted.
type OneTimePreKey struct {
	ID   uint32 `json:"id"`
	Priv []byte `json:"priv"`
	Pub  []byte `json:"pub"`
}

func NewOneTimePreKey(id uint32) (*OneTimePreKey, error) {
	k, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &OneTimePreKey{ID: id, Priv: k.Bytes(), Pub: k.PublicKey().Bytes()}, nil
}

// Bundle is what a sender fetches from the bridge to start a session.
type Bundle struct {
	Identity PublicIdentity `json:"identity"`
	SPKID    uint32         `json:"spk_id"`
	SPK      []byte         `json:"spk"`
	SPKSig   []byte         `json:"spk_sig"`
	OPKID    *uint32        `json:"opk_id,omitempty"`
	OPK      []byte         `json:"opk,omitempty"`
}

func (b Bundle) Verify() error {
	if err := b.Identity.Verify(); err != nil {
		return err
	}
	if len(b.SPK) != 32 || !ed25519.Verify(b.Identity.Sign, spkMessage(b.SPKID, b.SPK), b.SPKSig) {
		return errors.New("e2e: signed prekey does not verify against the identity")
	}
	if (b.OPKID == nil) != (len(b.OPK) == 0) || (len(b.OPK) != 0 && len(b.OPK) != 32) {
		return errors.New("e2e: malformed one-time prekey")
	}
	return nil
}

func dh(priv, pub []byte) ([]byte, error) {
	sk, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pk, err := curve.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	// crypto/ecdh rejects an all-zero shared secret (low-order public keys).
	return sk.ECDH(pk)
}

// SafetyNumber is the 60-digit number two people compare, by voice or in
// person, to check that nobody, the bridge included, swapped a key. It is
// built like Signal's: each side's fingerprint is 5,200 iterations of
// SHA-512 over its identity keys and handle; the two are sorted so both
// sides compute the same number.
func SafetyNumber(localHandle string, local PublicIdentity, remoteHandle string, remote PublicIdentity) string {
	a, b := fingerprint(localHandle, local), fingerprint(remoteHandle, remote)
	if a > b {
		a, b = b, a
	}
	return a + b
}

func fingerprint(handle string, p PublicIdentity) string {
	key := append(append([]byte{}, p.Sign...), p.DH...)
	h := sha512.Sum512(append(append([]byte{0, 1}, key...), []byte(handle)...))
	for i := 0; i < 5200; i++ {
		h = sha512.Sum512(append(h[:], key...))
	}
	out := ""
	for i := 0; i < 30; i += 5 {
		v := uint64(h[i])<<32 | uint64(h[i+1])<<24 | uint64(h[i+2])<<16 | uint64(h[i+3])<<8 | uint64(h[i+4])
		out += fmt.Sprintf("%05d", v%100000)
	}
	return out
}
