package gateway

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Qovery/grokbot-bridge/e2e"
)

// Key management: one identity for the Bot, a signed prekey rotated every
// week (older ones kept 30 days so messages in flight still open), and a
// stock of one-time prekeys topped up when the bridge runs low.

const (
	spkRotateEvery = 7 * 24 * time.Hour
	spkKeepFor     = 30 * 24 * time.Hour
	opkBatch       = 50
	opkLowWater    = 20
	// maxOPKsAtBridge mirrors the bridge's per-Bot cap.
	maxOPKsAtBridge = 200
)

type storedSPK struct {
	SPK     e2e.SignedPreKey `json:"spk"`
	Created time.Time        `json:"created"`
}

type Keys struct {
	st *Store
	br *BridgeClient
	mu sync.Mutex
	id *e2e.Identity
}

func LoadKeys(ctx context.Context, st *Store, br *BridgeClient) (*Keys, error) {
	k := &Keys{st: st, br: br}
	var id e2e.Identity
	found, err := st.GetSecret(ctx, "identity", &id)
	if err != nil {
		return nil, err
	}
	if !found {
		nid, err := e2e.NewIdentity()
		if err != nil {
			return nil, err
		}
		if err := st.PutSecret(ctx, "identity", nid); err != nil {
			return nil, err
		}
		id = *nid
	}
	k.id = &id
	return k, nil
}

func (k *Keys) Identity() *e2e.Identity { return k.id }

func (k *Keys) currentSPK(ctx context.Context) (*storedSPK, error) {
	var cur uint32
	found, err := k.st.GetSecret(ctx, "spk_current", &cur)
	if err != nil {
		return nil, err
	}
	if found {
		var s storedSPK
		ok, err := k.st.GetSecret(ctx, fmt.Sprintf("spk:%d", cur), &s)
		if err != nil {
			return nil, err
		}
		if ok && time.Since(s.Created) < spkRotateEvery {
			return &s, nil
		}
	}
	next := cur + 1
	spk, err := e2e.NewSignedPreKey(next, k.id)
	if err != nil {
		return nil, err
	}
	s := &storedSPK{SPK: *spk, Created: time.Now()}
	if err := k.st.PutSecret(ctx, fmt.Sprintf("spk:%d", next), s); err != nil {
		return nil, err
	}
	if err := k.st.PutSecret(ctx, "spk_current", next); err != nil {
		return nil, err
	}
	// Forget signed prekeys past their grace period.
	old, _ := k.st.SecretsOlderThan(ctx, "spk:", time.Now().Add(-spkKeepFor))
	for _, name := range old {
		if name != fmt.Sprintf("spk:%d", next) {
			_ = k.st.DeleteSecret(ctx, name)
		}
	}
	return s, nil
}

// SPK returns a signed prekey by id, if it is still kept.
func (k *Keys) SPK(ctx context.Context, id uint32) (*e2e.SignedPreKey, error) {
	var s storedSPK
	ok, err := k.st.GetSecret(ctx, fmt.Sprintf("spk:%d", id), &s)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("signed prekey %d is no longer kept", id)
	}
	return &s.SPK, nil
}

func (k *Keys) OPK(ctx context.Context, id uint32) (*e2e.OneTimePreKey, error) {
	var o e2e.OneTimePreKey
	ok, err := k.st.GetSecret(ctx, fmt.Sprintf("opk:%d", id), &o)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("one-time prekey %d was already used", id)
	}
	return &o, nil
}

func (k *Keys) ForgetOPK(ctx context.Context, id uint32) {
	_ = k.st.DeleteSecret(ctx, fmt.Sprintf("opk:%d", id))
}

// Publish uploads the public identity and the current signed prekey
// (rotating it when due), then tops up one-time prekeys only if the
// bridge's stock is low: restarts never pile up unused prekeys.
func (k *Keys) Publish(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	spk, err := k.currentSPK(ctx)
	if err != nil {
		return err
	}
	pub, err := k.id.Public()
	if err != nil {
		return err
	}
	body := map[string]any{"identity": pub, "spk_id": spk.SPK.ID, "spk": spk.SPK.Pub, "spk_sig": spk.SPK.Sig}
	out, err := k.br.Relay(ctx, "POST", "keys", body)
	if err != nil {
		return err
	}
	stored, _ := out["opks_stored"].(float64)
	if int(stored) >= opkLowWater {
		return nil
	}
	n := min(opkBatch, maxOPKsAtBridge-int(stored))
	var next uint32
	if _, err := k.st.GetSecret(ctx, "opk_next", &next); err != nil {
		return err
	}
	opks := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		next++
		o, err := e2e.NewOneTimePreKey(next)
		if err != nil {
			return err
		}
		if err := k.st.PutSecret(ctx, fmt.Sprintf("opk:%d", next), o); err != nil {
			return err
		}
		opks = append(opks, map[string]any{"id": o.ID, "pub": o.Pub})
	}
	if err := k.st.PutSecret(ctx, "opk_next", next); err != nil {
		return err
	}
	body["opks"] = opks
	_, err = k.br.Relay(ctx, "POST", "keys", body)
	return err
}
