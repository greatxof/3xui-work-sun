package amneziawgnet

import (
	"context"
	"errors"
	"slices"
	"sync"
)

const maxPendingRelayOpens = 64

var (
	// ErrRelayUnavailable reports that the target AWG loopback SOCKS5 relay is not ready yet.
	ErrRelayUnavailable = errors.New("amneziawg socks relay is temporarily unavailable")
	// ErrRelayQueueFull reports that too many peers are waiting for a SOCKS5 relay swap.
	ErrRelayQueueFull = errors.New("amneziawg socks relay wait queue full")
)

var (
	relayGatesMu sync.Mutex
	relayGates   = map[int]*RelayGate{}
)

// ManagedRelayGate returns the process-wide gate bound to a loopback SOCKS5 port.
func ManagedRelayGate(port int) *RelayGate {
	if port <= 0 {
		return nil
	}
	relayGatesMu.Lock()
	defer relayGatesMu.Unlock()
	if g := relayGates[port]; g != nil {
		return g
	}
	g := newRelayGate()
	relayGates[port] = g
	return g
}

func newRelayGate() *RelayGate {
	return &RelayGate{
		writer:  make(chan struct{}, 1),
		changed: make(chan struct{}),
	}
}

// RelayGate serializes AWG loopback SOCKS5 hot swaps against new peer SOCKS5 dials
// without disturbing established streams or un-managed standalone test runs.
type RelayGate struct {
	writer chan struct{}

	mu      sync.Mutex
	changed chan struct{}
	armed   bool
	paused  bool
	ready   bool
	owner   int
	allowed map[string]struct{}
	active  int
	waiting int
}

// RelayUpdate represents an exclusive hot-swap window on a RelayGate.
type RelayUpdate struct {
	gate *RelayGate
	done bool
}

// ReadyFor reports whether the relay gate currently admits dials for inboundID.
func (g *RelayGate) ReadyFor(inboundID int) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ready && g.owner == inboundID
}

// Invalidate marks the loopback SOCKS5 port unready for new managed dials until MarkReady
// or Finish completes. It arms lifecycle gating for this port.
func (g *RelayGate) Invalidate(inboundID int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.armed = true
	g.ready = false
	g.owner = inboundID
	g.allowed = nil
	g.notifyLocked()
	g.mu.Unlock()
}

// MarkReady admits new managed dials for inboundID and the given peer emails.
func (g *RelayGate) MarkReady(inboundID int, emails []string) {
	if g == nil {
		return
	}
	allowed := makeEmailSet(emails)
	g.mu.Lock()
	g.armed = true
	g.ready = true
	g.paused = false
	g.owner = inboundID
	g.allowed = allowed
	g.notifyLocked()
	g.mu.Unlock()
}

// MarkInactive clears readiness after all AWG peers are disabled or the inbound is removed
// cleanly, keeping paused=false so callers know no active relay owns the port.
func (g *RelayGate) MarkInactive(inboundID int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.owner == 0 || g.owner == inboundID {
		g.armed = true
		g.ready = false
		g.paused = false
		g.owner = 0
		g.allowed = nil
		g.notifyLocked()
	}
	g.mu.Unlock()
}

// BeginUpdate pauses new SOCKS5 dials for this port and waits for active authentication dials
// to finish before Xray replaces the loopback SOCKS5 inbound.
func (g *RelayGate) BeginUpdate(ctx context.Context) (*RelayUpdate, error) {
	if g == nil {
		return &RelayUpdate{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case g.writer <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	g.mu.Lock()
	g.armed = true
	g.paused = true
	g.notifyLocked()
	for g.active > 0 {
		ch := g.changed
		g.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			g.mu.Lock()
			g.paused = false
			g.notifyLocked()
			g.mu.Unlock()
			<-g.writer
			return nil, ctx.Err()
		}
		g.mu.Lock()
	}
	g.mu.Unlock()
	return &RelayUpdate{gate: g}, nil
}

// Finish completes a hot-swap window, optionally marking the port ready with the new peer list.
func (u *RelayUpdate) Finish(inboundID int, emails []string, ready bool) {
	if u == nil || u.gate == nil || u.done {
		return
	}
	u.done = true
	allowed := makeEmailSet(emails)
	u.gate.mu.Lock()
	u.gate.armed = true
	u.gate.paused = false
	u.gate.ready = ready
	if ready {
		u.gate.owner = inboundID
		u.gate.allowed = allowed
	} else {
		if u.gate.owner == inboundID || inboundID == 0 {
			u.gate.owner = 0
		}
		u.gate.allowed = nil
	}
	u.gate.notifyLocked()
	u.gate.mu.Unlock()
	<-u.gate.writer
}

// Cancel aborts a hot-swap window without changing the prior readiness or allowed set.
func (u *RelayUpdate) Cancel() {
	if u == nil || u.gate == nil || u.done {
		return
	}
	u.done = true
	u.gate.mu.Lock()
	u.gate.paused = false
	u.gate.notifyLocked()
	u.gate.mu.Unlock()
	<-u.gate.writer
}

// acquire admits one SOCKS5 auth+dial attempt once the port is unpaused and ready, returning
// a release callback that must be invoked right after SOCKS5 auth/command finishes.
func (g *RelayGate) acquire(ctx context.Context, inboundID int, email string) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	counted := false
	defer func() {
		if counted {
			g.waiting--
		}
	}()

	for {
		if !g.paused {
			if !g.armed {
				g.active++
				return g.release, nil
			}
			if g.ready && (inboundID == 0 || g.owner == 0 || g.owner == inboundID) && g.emailAllowedLocked(email) {
				g.active++
				return g.release, nil
			}
		}
		if !counted {
			if g.waiting >= maxPendingRelayOpens {
				return nil, ErrRelayQueueFull
			}
			g.waiting++
			counted = true
		}
		ch := g.changed
		g.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			g.mu.Lock()
			return nil, ctx.Err()
		}
		g.mu.Lock()
	}
}

func (g *RelayGate) release() {
	g.mu.Lock()
	if g.active > 0 {
		g.active--
	}
	g.notifyLocked()
	g.mu.Unlock()
}

func (g *RelayGate) emailAllowedLocked(email string) bool {
	if email == "" || len(g.allowed) == 0 {
		return false
	}
	_, ok := g.allowed[email]
	return ok
}

func (g *RelayGate) notifyLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func makeEmailSet(emails []string) map[string]struct{} {
	if len(emails) == 0 {
		return nil
	}
	cp := slices.Clone(emails)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	out := make(map[string]struct{}, len(cp))
	for _, email := range cp {
		if email != "" {
			out[email] = struct{}{}
		}
	}
	return out
}
