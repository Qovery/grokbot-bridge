package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Qovery/grokbot-bridge/guard"
	"sync"
	"time"
)

// The mailbox holds messages in memory only.
//
// A message is never written to the database, a file or a log. It waits in
// the receiver's queue until the receiver reads it, which removes it, or
// until it expires. A restart or a redeploy drops every message in flight.
// That is the point: the bridge passes notes, it does not keep a record of
// what two people's assistants said to each other.
//
// Because of this the service must run as a single instance.

// Message is one note in transit.
type Message struct {
	ID         string
	Kind       string // message | ask | answer | notice
	From       string // bot id
	FromHandle string
	FromDomain string // verified email domain of the sender's owner
	To         string // bot id
	ToHandle   string
	Text       string
	ReplyTo    string
	WantReply  bool
	AskID      string
	AskMode    string
	CanHelp    bool
	SentAt     time.Time
	ExpiresAt  time.Time
	Scan       guard.ScanResult
	// E2E is set for messages between two Private Bots. Envelope is the
	// ciphertext the bridge relays without being able to read it.
	E2E      bool
	Envelope json.RawMessage
	Judge    *guard.Verdict
	// File is set when the message carries a file. Only its description
	// and link are here; the bytes are encrypted in the file store.
	File *FileRef
}

var (
	ErrInboxFull   = errors.New("the recipient's inbox is full; try again after they read it")
	ErrRateLimited = errors.New("too many messages sent in the last hour")
)

// MailEvent tells what happened to a message between two Bots, for
// delivery receipts: queued, delivered (taken by the recipient) or expired.
type MailEvent struct {
	Kind string // queued | delivered | expired
	Msg  *Message
	At   time.Time
}

type Mailbox struct {
	events   chan MailEvent // ordered; nil when nobody listens
	onPut    func(*Message) // called for each queued message, outside the lock
	mu       sync.Mutex
	queues   map[string][]*Message
	waiters  map[string]chan struct{}
	sent     map[string][]time.Time
	ttl      time.Duration
	maxQueue int
	perHour  int
	now      func() time.Time
}

func NewMailbox(ttl time.Duration, maxQueue, perHour int) *Mailbox {
	return &Mailbox{
		queues: map[string][]*Message{}, waiters: map[string]chan struct{}{}, sent: map[string][]time.Time{},
		ttl: ttl, maxQueue: maxQueue, perHour: perHour, now: time.Now,
	}
}

// Events returns the ordered stream of receipt events, creating it on first use.
func (m *Mailbox) Events() <-chan MailEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.events == nil {
		m.events = make(chan MailEvent, 4096)
	}
	return m.events
}

// emitLocked records an event for messages between Bots. It never blocks:
// if nobody keeps up, receipts are lost, never messages.
func (m *Mailbox) emitLocked(kind string, msg *Message, at time.Time) {
	if m.events == nil || msg.Kind != "message" {
		return
	}
	select {
	case m.events <- MailEvent{Kind: kind, Msg: msg, At: at}:
	default:
	}
}

func newID(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Put queues a message and wakes the receiver if it is waiting.
func (m *Mailbox) Put(msg *Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.pruneLocked(now)

	recent := m.sent[msg.From][:0]
	for _, t := range m.sent[msg.From] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	m.sent[msg.From] = recent
	if len(recent) >= m.perHour {
		return ErrRateLimited
	}
	if len(m.queues[msg.To]) >= m.maxQueue {
		return ErrInboxFull
	}
	msg.ID = newID("msg_")
	msg.SentAt = now
	msg.ExpiresAt = now.Add(m.ttl)
	m.queues[msg.To] = append(m.queues[msg.To], msg)
	m.sent[msg.From] = append(m.sent[msg.From], now)
	m.emitLocked("queued", msg, now)
	if m.onPut != nil {
		go m.onPut(msg)
	}
	if ch, ok := m.waiters[msg.To]; ok {
		close(ch)
		delete(m.waiters, msg.To)
	}
	return nil
}

// Take removes and returns every message waiting for who. With a wait, it
// blocks until something arrives, the wait ends or the context is cancelled.
func (m *Mailbox) Take(ctx context.Context, who string, wait time.Duration) []*Message {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		m.mu.Lock()
		m.pruneLocked(m.now())
		if q := m.queues[who]; len(q) > 0 || wait <= 0 {
			delete(m.queues, who)
			now := m.now()
			for _, msg := range q {
				m.emitLocked("delivered", msg, now)
			}
			m.mu.Unlock()
			return q
		}
		ch, ok := m.waiters[who]
		if !ok {
			ch = make(chan struct{})
			m.waiters[who] = ch
		}
		m.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-ctx.Done():
			return nil
		}
	}
}

// Pending counts the messages waiting for who, without reading them.
func (m *Mailbox) Pending(who string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(m.now())
	return len(m.queues[who])
}

// PendingAll counts the messages waiting in every inbox.
func (m *Mailbox) PendingAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(m.now())
	n := 0
	for _, q := range m.queues {
		n += len(q)
	}
	return n
}

// DropBetween removes every queued message between two people, both ways.
// Called when access is revoked, so a cut connection delivers nothing more.
func (m *Mailbox) DropBetween(a, b string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		q := m.queues[pair[1]]
		kept := q[:0]
		for _, msg := range q {
			if msg.From != pair[0] {
				kept = append(kept, msg)
			}
		}
		m.queues[pair[1]] = kept
	}
}

// DropAsk removes undelivered copies of a network ask, except for keep.
func (m *Mailbox) DropAsk(askID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for who, q := range m.queues {
		kept := q[:0]
		for _, msg := range q {
			if !(msg.Kind == "ask" && msg.AskID == askID) {
				kept = append(kept, msg)
			}
		}
		m.queues[who] = kept
	}
}

// DropFor removes everything waiting for who (pausing an inbox).
func (m *Mailbox) DropFor(who string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.queues, who)
}

func (m *Mailbox) pruneLocked(now time.Time) {
	var expired []*Message
	for who, q := range m.queues {
		kept := q[:0]
		for _, msg := range q {
			if now.Before(msg.ExpiresAt) {
				kept = append(kept, msg)
			} else if msg.Kind == "message" || msg.Kind == "answer" {
				expired = append(expired, msg)
				m.emitLocked("expired", msg, now)
			}
		}
		if len(kept) == 0 {
			delete(m.queues, who)
		} else {
			m.queues[who] = kept
		}
	}
	// Tell senders when a message expired unread, so nothing is lost silently.
	for _, msg := range expired {
		m.queues[msg.From] = append(m.queues[msg.From], &Message{
			ID: newID("msg_"), Kind: "notice", From: "bridge", FromHandle: "bridge", To: msg.From,
			Text:   fmt.Sprintf("Your %s to @%s sent at %s expired unread and was deleted.", msg.Kind, msg.ToHandle, msg.SentAt.UTC().Format("2006-01-02 15:04 UTC")),
			SentAt: now, ExpiresAt: now.Add(m.ttl),
		})
	}
}
