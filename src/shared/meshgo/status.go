package ncmesh

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

var (
	ErrDisconnected  = errors.New("peer has no active session")
	ErrPeerForbidden = errors.New("peer connection forbidden by policy")
)

type Transport string

const (
	Direct     Transport = "direct"
	Relayed    Transport = "udp-relay"
	RelayedTCP Transport = "tcp-relay"
)

// RelayTransport is the link into a relay. Only the first can be WebRTC.
type RelayTransport string

const (
	RelayUnknown RelayTransport = "unknown"
	RelayUDP     RelayTransport = "udp"
	RelayTCP     RelayTransport = "tcp"
	RelayWebRTC  RelayTransport = "webrtc"
)

// RelayHop is diagnostic. The relay ID is not a peer identity.
type RelayHop struct {
	ID       [8]byte
	TCP      bool // Use Incoming to distinguish WebRTC from UDP.
	Incoming RelayTransport
}

// PeerState describes a tracked peer's admission and session lifecycle.
type PeerState string

const (
	StateDisconnected PeerState = "disconnected"
	StateWaitingAuth  PeerState = "waiting_auth"
	StateConnected    PeerState = "connected"
)

// AuthDecisionKind selects Allow, Deny, or deferred WaitingAuth admission.
type AuthDecisionKind uint8

const (
	AuthAllow AuthDecisionKind = iota
	AuthDeny
	AuthWaiting
)

// AuthDecision is returned by Config.AuthPeer / Endpoint.SetAuthHook.
type AuthDecision struct {
	Kind AuthDecisionKind
	// NextRequestAt is the optional clean timestamp for the next auth/connect
	// request when Kind == AuthWaiting. Zero uses Timers.AuthWaitRetry (2s).
	NextRequestAt time.Time
}

func AllowAuth() AuthDecision   { return AuthDecision{Kind: AuthAllow} }
func DenyAuth() AuthDecision    { return AuthDecision{Kind: AuthDeny} }
func WaitingAuth() AuthDecision { return AuthDecision{Kind: AuthWaiting} }
func WaitingAuthUntil(at time.Time) AuthDecision {
	return AuthDecision{Kind: AuthWaiting, NextRequestAt: at}
}
func WaitingAuthAfter(d time.Duration) AuthDecision {
	return AuthDecision{Kind: AuthWaiting, NextRequestAt: time.Now().Add(d)}
}

type PeerStatus struct {
	ID                   ID
	Name                 string
	Connected, Initiator bool
	State                PeerState
	// NextAuthRequestAt is the clean timestamp of the next auth/connect request
	// while State == StateWaitingAuth (zero otherwise).
	NextAuthRequestAt time.Time
	Floor             uint64
	Transport         Transport
	Endpoint          netip.AddrPort
	Circuit           [16]byte
	RTT               time.Duration
	// RelayHops runs from the remote peer towards this endpoint. It is
	// empty on a direct path or when any relay omitted its report.
	RelayHops         []RelayHop
	ProbeLossBP       uint32
	ProbeLossMeasured bool
}

const (
	// CloseReasonSessionReplaced is sent on the superseded path when a silent
	// session is replaced by a fresh handshake from a different endpoint/circuit.
	CloseReasonSessionReplaced byte = 0xFE
)

type EventKind uint8

const (
	PeerConnected EventKind = iota + 1
	PeerMigrated
	MessageReceived
	PeerClosed
	PeerDuplicateDetected
	PeerWaitingAuth
)

type Event struct {
	Kind              EventKind
	Peer              PeerStatus
	Payload           []byte
	Reason            byte
	DuplicateEndpoint netip.AddrPort
	NextRequestAt     time.Time
	RetryAfter        time.Duration
}

// Events delivers lifecycle changes and best-effort datagrams. A full buffer
// drops messages, so an idle consumer cannot block streams or session timers.
// Each peer's last close and the connection or migration after it wait for
// room. Earlier changes for that peer are merged into them.
func (e *Endpoint) Events() <-chan Event { return e.events }
func (e *Endpoint) emit(p *peer, kind EventKind, data []byte, reason byte) {
	if e.closed {
		return
	}
	event := Event{Kind: kind, Peer: e.status(p), Payload: data, Reason: reason}
	e.flushEvents()
	// Nothing may overtake a waiting session boundary.
	if len(e.unsent) == 0 && e.offer(event) || kind == MessageReceived || kind == PeerDuplicateDetected || kind == PeerWaitingAuth {
		return
	}
	i := slices.IndexFunc(e.unsent, func(w unsentEvents) bool { return w.id == p.id })
	if i < 0 {
		// Peers can be forgotten after a close. At the limit, at least one
		// entry belongs to such a peer, because p itself has none.
		if len(e.unsent) >= e.maxPeers {
			if old := slices.IndexFunc(e.unsent, func(w unsentEvents) bool { return e.peers[w.id] == nil }); old >= 0 {
				e.unsent = slices.Delete(e.unsent, old, old+1)
			}
		}
		i = len(e.unsent)
		e.unsent = append(e.unsent, unsentEvents{id: p.id})
	}
	e.unsent[i].add(event)
}

// unsentEvents holds the lifecycle changes of one peer that did not fit in
// the event buffer: its last close, then what followed it.
type unsentEvents struct {
	id           ID
	closed, then *Event
}

func (w *unsentEvents) add(event Event) {
	switch {
	case event.Kind == PeerClosed:
		w.closed, w.then = &event, nil
	case event.Kind == PeerMigrated && w.then != nil:
		// Report an unseen connection once, on its current route.
		event.Kind = w.then.Kind
		w.then = &event
	default:
		w.then = &event
	}
}

func (e *Endpoint) emitDuplicate(p *peer, conflicting netip.AddrPort) {
	if e.closed {
		return
	}
	e.flushEvents()
	if len(e.unsent) == 0 {
		e.offer(Event{
			Kind:              PeerDuplicateDetected,
			Peer:              e.status(p),
			DuplicateEndpoint: conflicting,
		})
	}
}

func (e *Endpoint) emitWaitingAuth(id ID, nextAt time.Time, retryAfter time.Duration) {
	if e.closed {
		return
	}
	var st PeerStatus
	if p := e.peers[id]; p != nil {
		st = e.status(p)
	} else {
		st = PeerStatus{
			ID:                id,
			Initiator:         initiator(e.ID(), id),
			State:             StateWaitingAuth,
			NextAuthRequestAt: nextAt,
			Floor:             1,
		}
	}
	e.flushEvents()
	if len(e.unsent) == 0 {
		e.offer(Event{
			Kind:          PeerWaitingAuth,
			Peer:          st,
			NextRequestAt: nextAt,
			RetryAfter:    retryAfter,
		})
	}
}

func (e *Endpoint) offer(event Event) bool {
	select {
	case e.events <- event:
		return true
	default:
		return false
	}
}

// flushEvents runs on every tick and before each new event, with e.mu held.
func (e *Endpoint) flushEvents() {
	if e.closed {
		return
	}
	for len(e.unsent) > 0 {
		w := &e.unsent[0]
		for _, next := range []**Event{&w.closed, &w.then} {
			if *next != nil {
				if !e.offer(**next) {
					return
				}
				*next = nil
			}
		}
		e.unsent = slices.Delete(e.unsent, 0, 1)
	}
}

func (e *Endpoint) status(p *peer) PeerStatus {
	connected := p.current.valid()
	state := StateDisconnected
	var nextAuth time.Time
	if connected {
		state = StateConnected
	} else if w := e.waitingAuth[p.id]; w != nil && time.Now().Before(w.nextRetryAt) {
		state = StateWaitingAuth
		nextAuth = w.nextRequestAt
	}
	s := PeerStatus{
		ID:                p.id,
		Name:              p.name,
		Connected:         connected,
		State:             state,
		NextAuthRequestAt: nextAuth,
		Initiator:         initiator(e.ID(), p.id),
		Floor:             p.floor,
	}
	if s.Connected && p.primary.addr.IsValid() {
		s.Transport = Direct
		if p.primary.relayed() {
			s.Transport = Relayed
		}
		if p.primary.tcp {
			s.Transport = RelayedTCP
		}
		s.Endpoint = p.primary.addr
		s.Circuit = p.primary.circuit
		s.RTT = p.rtt[p.primary]
		if p.primary.relayed() {
			s.RelayHops = slices.Clone(p.trace)
		}
		if loss, ok := p.samples.loss[p.primary]; ok {
			s.ProbeLossBP, s.ProbeLossMeasured = uint32(loss), true
		}
	}
	return s
}

func (e *Endpoint) PeerStatus(id ID) (PeerStatus, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.reapWaitingAuth(now)
	if p := e.peers[id]; p != nil {
		return e.status(p), true
	}
	if w := e.waitingAuth[id]; w != nil && now.Before(w.nextRetryAt) {
		return PeerStatus{
			ID:                id,
			Initiator:         initiator(e.ID(), id),
			State:             StateWaitingAuth,
			NextAuthRequestAt: w.nextRequestAt,
			Floor:             1,
		}, true
	}
	return PeerStatus{}, false
}

func (e *Endpoint) AllStatuses() []PeerStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.reapWaitingAuth(now)
	out := make([]PeerStatus, 0, len(e.peers)+len(e.waitingAuth))
	for _, p := range e.peers {
		out = append(out, e.status(p))
	}
	for id, w := range e.waitingAuth {
		if e.peers[id] == nil && now.Before(w.nextRetryAt) {
			out = append(out, PeerStatus{
				ID:                id,
				Initiator:         initiator(e.ID(), id),
				State:             StateWaitingAuth,
				NextAuthRequestAt: w.nextRequestAt,
				Floor:             1,
			})
		}
	}
	return out
}

// RekeyPeer starts a replacement handshake without closing active streams.
func (e *Endpoint) RekeyPeer(id ID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	delete(e.waitingAuth, id)
	p := e.peers[id]
	if p == nil || !p.current.valid() {
		return ErrDisconnected
	}
	if !e.allowed(id) {
		return ErrPeerForbidden
	}
	p.rekey = true
	p.lastTry = time.Time{}
	e.tick(p, time.Now())
	return p.err
}

func (e *Endpoint) ClosePeer(id ID, reason byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	delete(e.waitingAuth, id)
	p := e.peers[id]
	if p == nil || !p.current.valid() {
		return ErrDisconnected
	}
	e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_CLOSE, []byte{reason}))
	e.disconnect(p, reason)
	return nil
}

// SetAllowPeer installs, replaces, or clears (nil) the synchronous peer connect hook.
func (e *Endpoint) SetAllowPeer(fn func(ID) bool) {
	e.mu.Lock()
	e.allowPeer = fn
	e.signal()
	e.mu.Unlock()
}

// SetAuthHook installs, replaces, or clears (nil) the tri-state peer authorization hook.
func (e *Endpoint) SetAuthHook(fn func(ID) AuthDecision) {
	e.mu.Lock()
	e.authPeer = fn
	e.signal()
	e.mu.Unlock()
}

// NotifyAuthUpdated immediately wakes id out of WAITING_AUTH after an external
// asynchronous access service resolves authorization.
func (e *Endpoint) NotifyAuthUpdated(id ID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	now := time.Now()
	prev := e.waitingAuth[id]
	delete(e.waitingAuth, id)
	dec := e.authDecision(id)
	switch dec.Kind {
	case AuthAllow:
		if prev != nil && !prev.remote && prev.replyPath.addr.IsValid() && len(prev.replyNonce) > 0 {
			e.sendWaitingAuth(prev.replyPath, prev.replyNonce, 0, now, w.AuthWaitStatus_AUTH_WAIT_READY)
		}
		if p := e.peers[id]; p != nil && !p.current.valid() {
			p.lastEnroll = time.Time{}
			p.lastTry = time.Time{}
			e.discover(p)
			e.enroll(p)
			if p.hs == nil && p.key != nil && initiator(e.ID(), p.id) {
				e.startHandshake(p, p.primary)
			}
		}
		e.signal()
	case AuthWaiting:
		retry, nextAt := e.resolveAuthWait(dec.NextRequestAt, now)
		var rp route
		var rn []byte
		if prev != nil {
			rp, rn = prev.replyPath, prev.replyNonce
		}
		e.recordWaitingAuth(id, retry, nextAt, now, rp, rn, false)
	case AuthDeny:
		e.signal()
	}
}

// DisconnectPeer breaks every active session, in-flight handshake, pending enrollment,
// and open or pending stream associated with id. Unlike ClosePeer, it is idempotent and
// succeeds even when id is mid-handshake, enrolling, or unknown.
func (e *Endpoint) DisconnectPeer(id ID, reason byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	delete(e.waitingAuth, id)
	p := e.peers[id]
	if p == nil {
		return nil
	}
	wasConnected := p.current.valid()
	if wasConnected {
		e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_CLOSE, []byte{reason}))
	}
	p.contact = nil
	clear(p.outbound)
	p.outbound = nil
	p.sealed = nil
	p.intro = [introParts][]byte{}
	p.nonce = nil
	p.introNonce = nil
	p.disconnects++
	if wasConnected {
		e.disconnect(p, reason)
	} else {
		p.current, p.pending, p.old, p.hs = nil, nil, nil, nil
		p.lastTry = time.Time{}
		p.primary = route{}
		p.replacedRoute = route{}
		p.trace = nil
		p.rekey = false
		p.auto = false
		p.failStreams(ErrDisconnected)
		clear(p.closed)
		e.signal()
	}
	if !p.pinned && !p.saved && p.waiters == 0 {
		e.forgetPeer(id)
		e.reconfigure()
	}
	return nil
}

func (e *Endpoint) disconnect(p *peer, reason byte) {
	p.current, p.pending, p.old, p.hs = nil, nil, nil, nil
	// Do not carry the old handshake throttle into a fresh enrollment.
	// A responder may send its key just once, then wait for our M1.
	p.lastTry = time.Time{}
	p.primary = route{}
	p.replacedRoute = route{}
	p.trace = nil
	p.rekey = false
	p.auto = false
	p.failStreams(ErrDisconnected)
	// Late packets cannot cross the session boundary. A restarted peer
	// can reuse IDs, including those just retired by failStreams.
	clear(p.closed)
	e.emit(p, PeerClosed, nil, reason)
	e.signal()
}
