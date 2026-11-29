package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Qovery/grokbot-bridge/e2e"
	"github.com/jackc/pgx/v5"
)

// Private mode: the bridge as a blind relay.
//
// A gateway (run by the Bot's owner) holds the Bot's keys. The bridge keeps
// a directory of public keys and relays ciphertext envelopes it cannot
// read. These endpoints are for gateways, which are programs, so they speak
// plain JSON rather than MCP. They take the Bot's bot key as a bearer token;
// an admin key cannot use them.
//
// The bridge checks everything it can without the content: who is
// connected with whom, invitations, blocks, pauses, rate limits, sizes, and
// that uploaded keys carry valid signatures. It does not scan or judge
// Private messages; the receiving gateway does that after decrypting.

const (
	maxEnvelopeBytes = 16 * 1024
	maxOPKsStored    = 200
)

// Key directory

func (s *Store) PutKeys(ctx context.Context, botID string, id e2e.PublicIdentity, spkID uint32, spk, spkSig []byte, opks []e2e.OneTimePreKey) (changed bool, err error) {
	var old e2e.PublicIdentity
	err = s.db.QueryRow(ctx, `SELECT sign, dh, dh_sig FROM e2e_identities WHERE bot_id = $1`, botID).Scan(&old.Sign, &old.DH, &old.DHSig)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return false, err
	default:
		changed = !old.Equal(id)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// One writer or reader of a Bot's keys at a time: the prekey cap holds
	// under concurrent uploads, and a bundle never mixes two identities.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('e2e:' || $1))`, botID); err != nil {
		return false, err
	}
	var stored int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM e2e_opks WHERE bot_id = $1`, botID).Scan(&stored); err != nil {
		return false, err
	}
	if !changed && stored+len(opks) > maxOPKsStored {
		return false, fmt.Errorf("at most %d one-time prekeys may be stored", maxOPKsStored)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO e2e_identities (bot_id, sign, dh, dh_sig, spk_id, spk, spk_sig) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (bot_id) DO UPDATE SET sign = $2, dh = $3, dh_sig = $4, spk_id = $5, spk = $6, spk_sig = $7, updated_at = now()`,
		botID, id.Sign, id.DH, id.DHSig, int64(spkID), spk, spkSig); err != nil {
		return false, err
	}
	if changed {
		// One-time prekeys of the old identity are useless now.
		if _, err = tx.Exec(ctx, `DELETE FROM e2e_opks WHERE bot_id = $1`, botID); err != nil {
			return false, err
		}
	}
	for _, k := range opks {
		if _, err = tx.Exec(ctx, `INSERT INTO e2e_opks (bot_id, id, pub) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, botID, int64(k.ID), k.Pub); err != nil {
			return false, err
		}
	}
	return changed, tx.Commit(ctx)
}

func (s *Store) Private(ctx context.Context, botID string) bool {
	var n int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM e2e_identities WHERE bot_id = $1`, botID).Scan(&n)
	return n > 0
}

func (s *Store) OPKCount(ctx context.Context, botID string) int {
	var n int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM e2e_opks WHERE bot_id = $1`, botID).Scan(&n)
	return n
}

// Bundle returns a Bot's keys and hands out one one-time prekey, which is
// deleted in the same statement so it is never served twice.
func (s *Store) Bundle(ctx context.Context, botID string, consumeOPK bool) (*e2e.Bundle, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('e2e:' || $1))`, botID); err != nil {
		return nil, err
	}
	b := &e2e.Bundle{}
	var spkID int64
	err = tx.QueryRow(ctx, `SELECT sign, dh, dh_sig, spk_id, spk, spk_sig FROM e2e_identities WHERE bot_id = $1`, botID).
		Scan(&b.Identity.Sign, &b.Identity.DH, &b.Identity.DHSig, &spkID, &b.SPK, &b.SPKSig)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b.SPKID = uint32(spkID)
	if consumeOPK {
		var id int64
		var pub []byte
		err := tx.QueryRow(ctx, `DELETE FROM e2e_opks WHERE ctid IN (SELECT ctid FROM e2e_opks WHERE bot_id = $1 ORDER BY id LIMIT 1) RETURNING id, pub`, botID).Scan(&id, &pub)
		if err == nil {
			u := uint32(id)
			b.OPKID, b.OPK = &u, pub
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	return b, tx.Commit(ctx)
}

// HTTP

func (b *Bridge) ServeRelay(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("authorization"), "Bearer ")
	p, ok := b.store.VerifyKey(r.Context(), strings.TrimSpace(token))
	if !ok || p.Bot == nil {
		writeJSON(w, 401, map[string]string{"error": "a bot key is required"})
		return
	}
	me, err := b.store.BotByID(r.Context(), p.Bot.ID)
	if err != nil || me == nil {
		writeJSON(w, 401, map[string]string{"error": "unknown Bot"})
		return
	}
	switch st := b.store.AccountStatus(r.Context(), me.Owner); {
	case st == StatusDisabled:
		writeJSON(w, 403, map[string]string{"error": "this account has been disabled by the bridge admins"})
		return
	case st == StatusBlocked && (strings.HasSuffix(r.URL.Path, "/send") || strings.HasSuffix(r.URL.Path, "/ask")):
		writeJSON(w, 403, map[string]string{"error": "this account is blocked from sending by the bridge admins"})
		return
	}
	var out any
	switch strings.TrimPrefix(r.URL.Path, "/e2e/v1/") {
	case "keys":
		out, err = b.relayKeys(r, me)
	case "bundle":
		out, err = b.relayBundle(r, me, true)
	case "identity":
		out, err = b.relayBundle(r, me, false)
	case "ask":
		out, err = b.relayAsk(r, me)
	case "send":
		out, err = b.relaySend(r, me)
	case "inbox":
		out, err = b.relayInbox(r, me)
	default:
		writeJSON(w, 404, map[string]string{"error": "unknown endpoint"})
		return
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}

func decode(r *http.Request, v any) error {
	if r.Method != http.MethodPost {
		return errors.New("use POST")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelopeBytes+4096))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func (b *Bridge) relayKeys(r *http.Request, me *Bot) (any, error) {
	var in struct {
		Identity e2e.PublicIdentity `json:"identity"`
		SPKID    uint32             `json:"spk_id"`
		SPK      []byte             `json:"spk"`
		SPKSig   []byte             `json:"spk_sig"`
		OPKs     []struct {
			ID  uint32 `json:"id"`
			Pub []byte `json:"pub"`
		} `json:"opks"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	// The bridge cannot forge these, but it refuses garbage: the bundle it
	// serves later must verify for the sender's gateway.
	if err := (e2e.Bundle{Identity: in.Identity, SPKID: in.SPKID, SPK: in.SPK, SPKSig: in.SPKSig}).Verify(); err != nil {
		return nil, err
	}
	ctx := r.Context()
	if len(in.OPKs) > maxOPKsStored {
		return nil, fmt.Errorf("at most %d one-time prekeys may be stored", maxOPKsStored)
	}
	opks := make([]e2e.OneTimePreKey, 0, len(in.OPKs))
	for _, k := range in.OPKs {
		if len(k.Pub) != 32 {
			return nil, errors.New("malformed one-time prekey")
		}
		opks = append(opks, e2e.OneTimePreKey{ID: k.ID, Pub: k.Pub})
	}
	changed, err := b.store.PutKeys(ctx, me.ID, in.Identity, in.SPKID, in.SPK, in.SPKSig, opks)
	if err != nil {
		return nil, err
	}
	if changed {
		b.store.Log(ctx, me.Owner, me.Handle, "", "identity_key_changed", "contacts' gateways will ask their humans to approve the new key")
	}
	return map[string]any{"opks_stored": b.store.OPKCount(ctx, me.ID), "identity_changed": changed}, nil
}

// relayBundle serves keys only to connected contacts, so strangers cannot
// drain one-time prekeys or map who runs a gateway.
func (b *Bridge) relayBundle(r *http.Request, me *Bot, consume bool) (any, error) {
	peer, err := b.contact(r.Context(), me, r.URL.Query().Get("handle"))
	if err != nil {
		return nil, err
	}
	bundle, err := b.store.Bundle(r.Context(), peer.ID, consume)
	if err != nil {
		return nil, err
	}
	if bundle == nil {
		return map[string]any{"handle": "@" + peer.Handle, "private": false}, nil
	}
	return map[string]any{"handle": "@" + peer.Handle, "owner_domain": peer.Domain(), "private": true, "bundle": bundle}, nil
}

func (b *Bridge) relayAsk(r *http.Request, me *Bot) (any, error) {
	var in struct{ Mode string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Mode != "broadcast" && in.Mode != "anycast" {
		return nil, errors.New(`mode is "broadcast" or "anycast"`)
	}
	audience, err := b.store.Audience(r.Context(), me.ID)
	if err != nil {
		return nil, err
	}
	if len(audience) == 0 {
		return nil, errors.New("none of your contacts accepts broadcasts yet")
	}
	ids := make([]string, len(audience))
	recipients := make([]map[string]any, len(audience))
	for i := range audience {
		ids[i] = audience[i].ID
		recipients[i] = map[string]any{"handle": "@" + audience[i].Handle, "private": b.store.Private(r.Context(), audience[i].ID)}
	}
	ask, ok := b.net.NewAsk(me.ID, me.Handle, in.Mode, ids)
	if !ok {
		return nil, fmt.Errorf("at most %d network asks a day", MaxAsksPerDay)
	}
	b.store.Log(r.Context(), me.Owner, me.Handle, "", "network_ask", fmt.Sprintf("%s to %d contacts (encrypted per recipient)", in.Mode, len(audience)))
	return map[string]any{"ask_id": ask.ID, "mode": in.Mode, "recipients": recipients, "expires_at": ask.ExpiresAt}, nil
}

func (b *Bridge) relaySend(r *http.Request, me *Bot) (any, error) {
	var in struct {
		To           string          `json:"to"`
		Kind         string          `json:"kind"`
		AskID        string          `json:"ask_id"`
		CanHelp      bool            `json:"can_help"`
		ReplyTo      string          `json:"reply_to"`
		ExpectsReply bool            `json:"expects_reply"`
		Envelope     json.RawMessage `json:"envelope"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	ctx := r.Context()
	peer, err := b.contact(ctx, me, in.To)
	if err != nil {
		return nil, err
	}
	if peer.Paused || b.store.AccountDisabled(ctx, peer.Owner) {
		return nil, fmt.Errorf("@%s has paused its inbox", peer.Handle)
	}
	if !b.store.Private(ctx, peer.ID) {
		return nil, fmt.Errorf("@%s does not run a gateway; its messages cannot be end-to-end encrypted", peer.Handle)
	}
	if len(in.Envelope) == 0 || len(in.Envelope) > maxEnvelopeBytes {
		return nil, fmt.Errorf("envelope missing or larger than %d bytes", maxEnvelopeBytes)
	}
	var probe e2e.Envelope // the bridge checks the shape, never the content
	if json.Unmarshal(in.Envelope, &probe) != nil || probe.V != 1 || len(probe.CT) == 0 {
		return nil, errors.New("malformed envelope")
	}
	msg := &Message{Kind: in.Kind, From: me.ID, FromHandle: me.Handle, FromDomain: me.Domain(), To: peer.ID, ToHandle: peer.Handle,
		ReplyTo: in.ReplyTo, WantReply: in.ExpectsReply, E2E: true, Envelope: in.Envelope, Text: "[end-to-end encrypted]"}
	closes := false
	switch in.Kind {
	case "message":
	case "ask":
		if !b.net.AskFrom(in.AskID, me.ID, peer.ID) {
			return nil, errors.New("unknown ask, or this contact is not in its audience")
		}
		msg.AskID, msg.WantReply = in.AskID, true
		msg.AskMode = b.net.Mode(in.AskID)
	case "answer":
		ask, why := b.net.PeekAnswer(in.AskID, me.ID)
		if why != "" {
			return nil, errors.New(why)
		}
		if ask.From != peer.ID {
			return nil, errors.New("answers go to the asker only")
		}
		msg.AskID, msg.AskMode, msg.CanHelp = ask.ID, ask.Mode, in.CanHelp
	default:
		return nil, errors.New(`kind is "message", "ask" or "answer"`)
	}
	if err := b.mail.Put(msg); err != nil {
		return nil, err
	}
	switch in.Kind {
	case "answer": // recorded only once the answer is queued
		if closes = b.net.CommitAnswer(in.AskID, me.ID, in.CanHelp); closes {
			b.mail.DropAsk(in.AskID)
		}
	case "ask": // an anycast closed while this copy was queued: withdraw it
		if b.net.Closed(in.AskID) {
			b.mail.DropAsk(in.AskID)
			return nil, errors.New("this ask was closed before this copy was delivered")
		}
	}
	detail := fmt.Sprintf("%s, end-to-end encrypted, %d bytes", in.Kind, len(in.Envelope))
	b.store.Log(ctx, me.Owner, me.Handle, peer.Handle, "sent", detail)
	b.store.Log(ctx, peer.Owner, peer.Handle, me.Handle, "received", detail)
	return map[string]any{"id": msg.ID, "status": "queued", "to": "@" + peer.Handle, "expires_at": msg.ExpiresAt, "closed_ask": closes}, nil
}

func (b *Bridge) relayInbox(r *http.Request, me *Bot) (any, error) {
	wait := 0
	fmt.Sscan(r.URL.Query().Get("wait"), &wait)
	b.store.MarkChecked(r.Context(), me.ID)
	msgs := b.mail.Take(r.Context(), me.ID, time.Duration(max(0, min(wait, 25)))*time.Second)
	items := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		if m.Kind != "notice" && !b.store.Connected(r.Context(), me.ID, m.From) {
			continue
		}
		it := envelope(m)
		it["e2e"] = m.E2E
		if m.E2E {
			delete(it, "untrusted_content")
			delete(it, "bridge_scan")
			it["envelope"] = m.Envelope
		}
		items = append(items, it)
	}
	return map[string]any{"items": items, "opks_left": b.store.OPKCount(r.Context(), me.ID)}, nil
}
