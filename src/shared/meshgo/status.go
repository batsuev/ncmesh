package ncmesh

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

var ErrDisconnected = errors.New("peer has no active session")

type Transport string

const (
	Direct     Transport = "direct"
	Relayed    Transport = "udp-relay"
	RelayedTCP Transport = "tcp-relay"
)

// RelayHop is reported by the relay. TCP describes the incoming link.
// Hop IDs are diagnostics, never authenticated peer identities.
type RelayHop struct {
	ID  [8]byte
	TCP bool
}

type PeerStatus struct {
	ID                   ID
	Name                 string
	Connected, Initiator bool
	Floor                uint64
	Transport            Transport
	Endpoint             netip.AddrPort
	Circuit              [16]byte
	RTT                  time.Duration
	// RelayHops runs from the remote peer towards this endpoint. It is
	// empty on a direct path or when any relay omitted its report.
	RelayHops         []RelayHop
	ProbeLossBP       uint32
	ProbeLossMeasured bool
}

type EventKind uint8

const (
	PeerConnected EventKind = iota + 1
	PeerMigrated
	MessageReceived
	PeerClosed
)

type Event struct {
	Kind    EventKind
	Peer    PeerStatus
	Payload []byte
	Reason  byte
}

// Events delivers lifecycle changes and best-effort datagrams. A full buffer
// drops new events so an idle consumer cannot block streams or session timers.
func (e *Endpoint) Events() <-chan Event { return e.events }
func (e *Endpoint) emit(p *peer, kind EventKind, data []byte, reason byte) {
	if e.closed {
		return
	}
	select {
	case e.events <- Event{kind, e.status(p), data, reason}:
	default:
	}
}

func (e *Endpoint) status(p *peer) PeerStatus {
	s := PeerStatus{ID: p.id, Name: p.name, Connected: p.current.valid(), Initiator: initiator(e.ID(), p.id), Floor: p.floor}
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
	if p := e.peers[id]; p != nil {
		return e.status(p), true
	}
	return PeerStatus{}, false
}

func (e *Endpoint) AllStatuses() []PeerStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]PeerStatus, 0, len(e.peers))
	for _, p := range e.peers {
		out = append(out, e.status(p))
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
	p := e.peers[id]
	if p == nil || !p.current.valid() {
		return ErrDisconnected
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
	p := e.peers[id]
	if p == nil || !p.current.valid() {
		return ErrDisconnected
	}
	e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_CLOSE, []byte{reason}))
	e.disconnect(p, reason)
	return nil
}

func (e *Endpoint) disconnect(p *peer, reason byte) {
	p.current, p.pending, p.old, p.hs = nil, nil, nil, nil
	// Do not carry the old handshake throttle into a fresh enrollment.
	// A responder may send its key just once, then wait for our M1.
	p.lastTry = time.Time{}
	p.primary = route{}
	p.trace = nil
	p.rekey = false
	p.auto = false
	p.failStreams(ErrDisconnected)
	e.emit(p, PeerClosed, nil, reason)
	e.signal()
}
