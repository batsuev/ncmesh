package ncmesh

import (
	"bytes"
	"encoding/binary"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

type assemblyKey struct {
	path       route
	nonce      [32]byte
	flight     w.Flight
	commitment [48]byte
}

type assembly struct {
	start time.Time
	buf   []byte
	mask  uint32
}

func (e *Endpoint) startHandshake(p *peer, r route) {
	e.beginHandshake(p, r, false)
}

func (e *Endpoint) startSpeculativeHandshake(p *peer, r route) {
	e.beginHandshake(p, r, true)
}

func (e *Endpoint) beginHandshake(p *peer, r route, speculative bool) {
	now := time.Now()
	if e.isWaitingAuth(p.id, now) {
		return
	}
	switch dec := e.authDecision(p.id); dec.Kind {
	case AuthDeny:
		return
	case AuthWaiting:
		retry, nextAt := e.resolveAuthWait(dec.NextRequestAt, now)
		e.recordWaitingAuth(p.id, retry, nextAt, now, route{}, nil, false)
		return
	}
	if !r.addr.IsValid() && len(p.routes) == 0 || p.hs != nil || p.key == nil || now.Sub(p.lastTry) < time.Second {
		return
	}
	p.lastTry = now
	seq, err := e.store.advance(p.id, 0)
	if err == nil {
		p.hs, err = initiate(e.local, p.id, seq)
	}
	if err != nil {
		p.err = err
		e.signal()
		return
	}
	p.lastHSNonce = append([]byte(nil), p.hs.nonce...)
	p.hs.path = r
	p.hs.speculative = speculative && p.current.valid()
	e.retry(p)
}

func (e *Endpoint) retry(p *peer) {
	h := p.hs
	if h.outgoing == w.Flight_FLIGHT_M1 {
		h.sent = time.Now()
		if h.speculative && p.current.valid() {
			e.hintsOn(p, h.path, true)
		}
		probe := &w.Packet{Probe: &w.Probe{Nonce: h.nonce, Commitment: commitment(w.Flight_FLIGHT_M1, h.body), Padding: make([]byte, 71)}}
		e.send(h.path, probe)
		for r := range p.routes {
			if r != h.path {
				e.send(r, probe)
			}
		}
	} else if p.pending != nil && p.pending.role == w.Sender_SENDER_INITIATOR {
		h.sent = time.Now()
		e.transmit(h.path, p.pending.seal(w.RecordType_RECORD_READY, nil))
	} else {
		e.sendFlight(h, h.path, nil, nil)
	}
}

func (e *Endpoint) sendFlight(h *handshake, r route, gen, tag []byte) {
	h.sent = time.Now()
	digest := commitment(h.outgoing, h.body)
	for i := 0; i < len(h.body); i += 1000 {
		e.send(r, &w.Packet{Fragment: &w.Fragment{Flight: h.outgoing, Index: uint32(i / 1000),
			Nonce: h.nonce, Commitment: digest, Generation: gen, Tag: tag, Payload: h.body[i:min(i+1000, len(h.body))]}})
	}
}

func (e *Endpoint) waiting(nonce []byte) *peer {
	for _, p := range e.peers {
		if p.hs != nil && bytes.Equal(nonce, p.hs.nonce) {
			return p
		}
	}
	return nil
}

func (e *Endpoint) handshakePacket(r route, m *w.Packet) {
	if v := m.Probe; v != nil {
		if len(v.Nonce) != 32 || len(v.Commitment) != 48 || !bytes.Equal(v.Padding, make([]byte, 71)) {
			return
		}
		gen := binary.BigEndian.AppendUint64(nil, generation())
		e.send(r, &w.Packet{Cookie: &w.Cookie{Nonce: v.Nonce, Commitment: v.Commitment, Generation: gen, Tag: e.tag(r, gen, v.Nonce, v.Commitment), Padding: make([]byte, 11)}})
		return
	}
	if v := m.Cookie; v != nil {
		p := e.waiting(v.Nonce)
		if p == nil || p.hs.outgoing != w.Flight_FLIGHT_M1 || len(v.Tag) != 48 || len(v.Generation) != 8 || !bytes.Equal(v.Padding, make([]byte, 11)) ||
			!bytes.Equal(v.Commitment, commitment(w.Flight_FLIGHT_M1, p.hs.body)) {
			return
		}
		if _, ok := p.routes[r]; !ok && p.hs.path != r {
			return
		}
		e.sendFlight(p.hs, r, v.Generation, v.Tag)
		return
	}
	f := m.Fragment
	if !validFragment(f) {
		return
	}
	if f.Flight == w.Flight_FLIGHT_M1 {
		if !e.validTag(r, f.Generation, f.Nonce, f.Commitment, f.Tag) {
			return
		}
	} else if e.waiting(f.Nonce) == nil {
		return
	}
	size := flightSize[f.Flight]
	offset := int(f.Index) * 1000
	key := assemblyKey{r, [32]byte(f.Nonce), f.Flight, [48]byte(f.Commitment)}
	a := e.fragments[key]
	if a == nil {
		if len(e.fragments) >= 128 {
			return
		}
		a = &assembly{start: time.Now(), buf: make([]byte, size)}
		e.fragments[key] = a
	}
	copy(a.buf[offset:], f.Payload)
	a.mask |= 1 << f.Index
	if a.mask != 1<<((size+999)/1000)-1 {
		return
	}
	delete(e.fragments, key)
	if !bytes.Equal(commitment(f.Flight, a.buf), f.Commitment) || e.budget <= 0 {
		return
	}
	e.budget--
	e.completeFlight(r, f, a.buf)
}

func (e *Endpoint) completeFlight(r route, f *w.Fragment, body []byte) {
	p := e.waiting(f.Nonce)
	if p != nil && bytes.Equal(p.hs.previous, f.Commitment) {
		if time.Since(p.hs.sent) > 50*time.Millisecond {
			e.retry(p)
		}
		return
	}
	if f.Flight == w.Flight_FLIGHT_M1 {
		m, i, ok := readM1(e.local.id, f.Nonce, body)
		if !ok {
			return
		}
		p = e.peers[ID(i.Initiator)]
		if p == nil || p.key == nil || i.Sequence < p.floor || p.err != nil {
			return
		}
		switch dec := e.authDecision(p.id); dec.Kind {
		case AuthDeny:
			return
		case AuthWaiting:
			e.deferInboundPeer(p.id, dec.NextRequestAt, f.Nonce, r, time.Now())
			return
		case AuthAllow:
			delete(e.waitingAuth, p.id)
		}
		h, err := respond(e.local, p.key, p.ek, m, i)
		if err != nil {
			return
		}
		if p.current.valid() && p.primary != r {
			if !p.lastAlive.IsZero() && time.Since(p.lastAlive) < e.timers.DuplicateGuard {
				e.hintsOn(p, p.primary, true)
				e.emitDuplicate(p, r.addr)
				return
			}
			p.replacedRoute = p.primary
		} else {
			p.replacedRoute = route{}
		}
		next, err := e.store.advance(p.id, i.Sequence)
		if err != nil {
			if err != errInvalid {
				p.err = err
				e.signal()
			}
			return
		}
		p.floor = next
		p.hs = h
		p.pending = nil
		if p.current.valid() {
			e.hintsOn(p, r, false)
		}
	} else {
		if p == nil || p.hs.outgoing != f.Flight-1 {
			return
		}
		if !e.allowed(p.id) {
			p.hs = nil
			p.pending = nil
			return
		}
		h := p.hs
		switch f.Flight {
		case w.Flight_FLIGHT_M2:
			if h.acceptM2(e.local, p.key, body) != nil {
				return
			}
		case w.Flight_FLIGHT_M3:
			if h.acceptM3(p.key, body) != nil {
				return
			}
			p.pending = newSession(h.root, h.sid, false)
		case w.Flight_FLIGHT_M4:
			if !h.acceptM4(body) {
				return
			}
			p.pending = newSession(h.root, h.sid, true)
		}
	}
	p.hs.previous = f.Commitment
	p.hs.path = r
	e.retry(p)
}

func validFragment(f *w.Fragment) bool {
	if f.Flight < 1 || f.Flight > 4 || len(f.Nonce) != 32 || len(f.Commitment) != 48 {
		return false
	}
	size := flightSize[f.Flight]
	if f.Index >= uint32((size+999)/1000) || len(f.Payload) != min(size-int(f.Index)*1000, 1000) {
		return false
	}
	if f.Flight == w.Flight_FLIGHT_M1 {
		return len(f.Generation) == 8 && len(f.Tag) == 48
	}
	return len(f.Generation) == 0 && len(f.Tag) == 0
}
