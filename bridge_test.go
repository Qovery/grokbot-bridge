package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestMailboxDeliversOnceAndExpires(t *testing.T) {
	m := NewMailbox(time.Minute, 10, 100)
	now := time.Now()
	m.now = func() time.Time { return now }
	if err := m.Put(&Message{From: "a", To: "b", Text: "one"}); err != nil {
		t.Fatal(err)
	}
	if got := m.Take(context.Background(), "b", 0); len(got) != 1 || got[0].Text != "one" {
		t.Fatalf("first read: %v", got)
	}
	if got := m.Take(context.Background(), "b", 0); len(got) != 0 {
		t.Fatalf("message delivered twice")
	}
	_ = m.Put(&Message{From: "a", To: "b", Text: "two"})
	now = now.Add(2 * time.Minute)
	if got := m.Take(context.Background(), "b", 0); len(got) != 0 {
		t.Fatalf("expired message delivered")
	}
}

func TestMailboxWaitWakesUp(t *testing.T) {
	m := NewMailbox(time.Minute, 10, 100)
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = m.Put(&Message{From: "a", To: "b", Text: "late"})
	}()
	start := time.Now()
	got := m.Take(context.Background(), "b", 5*time.Second)
	if len(got) != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("long poll did not wake: %v", got)
	}
}

func TestMailboxLimitsAndRevocation(t *testing.T) {
	m := NewMailbox(time.Minute, 2, 3)
	_ = m.Put(&Message{From: "a", To: "b"})
	_ = m.Put(&Message{From: "a", To: "b"})
	if err := m.Put(&Message{From: "a", To: "b"}); err != ErrInboxFull {
		t.Fatalf("want inbox full, got %v", err)
	}
	_ = m.Put(&Message{From: "a", To: "c"})
	if err := m.Put(&Message{From: "a", To: "c"}); err != ErrRateLimited {
		t.Fatalf("want rate limit, got %v", err)
	}
	_ = m.Put(&Message{From: "x", To: "b"}) // b is full: fine, just checking DropBetween
	m.DropBetween("a", "b")
	if m.Pending("b") != 0 {
		t.Fatalf("revocation left messages from a")
	}
}

func TestSignedValuesKeepTheirPurpose(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	tok := sign(secret, "login", session{Email: "a@b.c"})
	var s session
	if open(secret, "session", tok, &s) {
		t.Fatal("a login cookie opened as a session")
	}
	if !open(secret, "login", tok, &s) || s.Email != "a@b.c" {
		t.Fatal("round trip failed")
	}
	if open(secret, "login", tok+"x", &s) {
		t.Fatal("tampered token accepted")
	}
}

func TestExpiredMessageNotifiesSender(t *testing.T) {
	m := NewMailbox(time.Minute, 10, 100)
	now := time.Now()
	m.now = func() time.Time { return now }
	_ = m.Put(&Message{Kind: "message", From: "a", To: "b", ToHandle: "bob", Text: "hello"})
	now = now.Add(2 * time.Minute)
	if got := m.Take(context.Background(), "b", 0); len(got) != 0 {
		t.Fatal("expired message delivered")
	}
	got := m.Take(context.Background(), "a", 0)
	if len(got) != 1 || got[0].Kind != "notice" || !strings.Contains(got[0].Text, "@bob") {
		t.Fatalf("sender not told: %+v", got)
	}
}
