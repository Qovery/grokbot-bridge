package main

import (
	"github.com/Qovery/grokbot-bridge/guard"
	"sync"
	"time"
)

// Network asks and held messages live in memory only, like messages.

// Ask is a question a Bot sent to all its contacts that accept broadcasts.
// In broadcast mode every answer goes back to the asker. In anycast mode the
// first answer that says it can help closes the ask: undelivered copies are
// withdrawn and later answers are refused.
type Ask struct {
	ID, From, FromHandle, Mode string
	Recipients                 map[string]bool
	Answered                   map[string]bool
	Closed                     bool
	Winner                     string
	ExpiresAt                  time.Time
}

// Held is a message the judge stopped. Outbound: the sender's human decides.
// Inbound: the receiver's human decides. Either way it is not delivered
// until released, and it expires like any message.
type Held struct {
	ID, Direction string // outbound | inbound
	Owner         string // the account whose human decides
	Msg           *Message
	ToHandle      string
	Verdict       guard.Verdict
	ExpiresAt     time.Time
}

type Network struct {
	mu    sync.Mutex
	asks  map[string]*Ask
	held  map[string]*Held
	daily map[string][]time.Time
	ttl   time.Duration
}

func NewNetwork(ttl time.Duration) *Network {
	return &Network{asks: map[string]*Ask{}, held: map[string]*Held{}, daily: map[string][]time.Time{}, ttl: ttl}
}

const MaxAsksPerDay = 10

func (n *Network) prune() {
	now := time.Now()
	for id, a := range n.asks {
		if now.After(a.ExpiresAt) {
			delete(n.asks, id)
		}
	}
	for id, h := range n.held {
		if now.After(h.ExpiresAt) {
			delete(n.held, id)
		}
	}
}

// NewAsk registers an ask, or returns false if the Bot hit its daily limit.
func (n *Network) NewAsk(from, fromHandle, mode string, recipients []string) (*Ask, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune()
	recent := n.daily[from][:0]
	for _, t := range n.daily[from] {
		if time.Since(t) < 24*time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= MaxAsksPerDay {
		n.daily[from] = recent
		return nil, false
	}
	n.daily[from] = append(recent, time.Now())
	a := &Ask{ID: newID("ask_")[:20], From: from, FromHandle: fromHandle, Mode: mode, Recipients: map[string]bool{}, Answered: map[string]bool{}, ExpiresAt: time.Now().Add(n.ttl)}
	for _, r := range recipients {
		a.Recipients[r] = true
	}
	n.asks[a.ID] = a
	return a, true
}

// PeekAnswer checks, without changing anything, that from may answer
// askID. It returns a copy of the ask so the caller can check the asker
// and deliver the answer before CommitAnswer records it: a refused or
// misdirected answer never consumes the ask.
func (n *Network) PeekAnswer(askID, from string) (Ask, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune()
	a := n.asks[askID]
	switch {
	case a == nil:
		return Ask{}, "this ask has expired or does not exist"
	case !a.Recipients[from]:
		return Ask{}, "this ask was not sent to you"
	case a.Answered[from]:
		return Ask{}, "you already answered this ask"
	case a.Closed:
		return Ask{}, "someone already helped; the asker closed this ask"
	}
	return Ask{ID: a.ID, From: a.From, FromHandle: a.FromHandle, Mode: a.Mode}, ""
}

// CommitAnswer records a delivered answer and reports whether it closed an
// anycast ask.
func (n *Network) CommitAnswer(askID, from string, canHelp bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	a := n.asks[askID]
	if a == nil || a.Closed {
		return false
	}
	a.Answered[from] = true
	if a.Mode == "anycast" && canHelp {
		a.Closed, a.Winner = true, from
		return true
	}
	return false
}

// Closed reports whether an ask is closed or gone.
func (n *Network) Closed(askID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	a := n.asks[askID]
	return a == nil || a.Closed
}

func (n *Network) Hold(h *Held) {
	n.mu.Lock()
	defer n.mu.Unlock()
	h.ID = newID("held_")[:20]
	h.ExpiresAt = time.Now().Add(n.ttl)
	n.held[h.ID] = h
}

func (n *Network) HeldFor(owner string) []*Held {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune()
	var out []*Held
	for _, h := range n.held {
		if h.Owner == owner {
			out = append(out, h)
		}
	}
	return out
}

// Take removes a held message if it belongs to owner.
func (n *Network) Take(owner, id string) *Held {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.held[id]
	if h == nil || h.Owner != owner {
		return nil
	}
	delete(n.held, id)
	return h
}

// Asked reports whether asker has a live network ask that reached me, which
// counts as asking me for an introduction.
func (n *Network) Asked(asker, me string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune()
	for _, a := range n.asks {
		if a.From == asker && a.Recipients[me] {
			return true
		}
	}
	return false
}

// DropOwner forgets every held message an account had to decide on.
func (n *Network) DropOwner(owner string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, h := range n.held {
		if h.Owner == owner {
			delete(n.held, id)
		}
	}
}

// AskFrom reports whether askID is a live ask sent by from that includes to.
func (n *Network) AskFrom(askID, from, to string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune()
	a := n.asks[askID]
	return a != nil && a.From == from && a.Recipients[to] && !a.Closed
}

// Mode returns the mode of a live ask.
func (n *Network) Mode(askID string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if a := n.asks[askID]; a != nil {
		return a.Mode
	}
	return ""
}
