package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func (p *peer) addRoute(r route, expiry time.Time) {
	if !r.addr.IsValid() {
		return
	}
	if _, ok := p.routes[r]; !ok {
		if len(p.routes) >= 32 {
			return
		}
		p.samples.candidatesChanged()
	}
	if !p.resolved[r] {
		p.routes[r] = expiry
	}
}

// Enrollment requires a nonzero 16-byte nonce, as in the C peer.
func validEnrollmentNonce(nonce []byte) bool {
	return len(nonce) == 16 && [16]byte(nonce) != [16]byte{}
}

// Only the issuer interprets a cookie. Bind it to the transport and return
// circuit as well as the request, so it cannot authorize a different path.
func generation() uint64 { return uint64(time.Now().Unix() / 15) }
func (e *Endpoint) tag(r route, gen, nonce, binding []byte) []byte {
	transport := byte(0)
	if r.tcp {
		transport = 1
	}
	return mac(e.cookieKey, tuple(e.local.id[:], []byte{transport}, []byte(r.addr.String()), r.circuit[:], gen, nonce, binding))
}

func (e *Endpoint) validTag(r route, gen, nonce, binding, tag []byte) bool {
	if len(gen) != 8 || len(tag) != 48 {
		return false
	}
	epoch := binary.BigEndian.Uint64(gen)
	return generation()-epoch <= 1 && hmac.Equal(tag, e.tag(r, gen, nonce, binding))
}

func (e *Endpoint) enroll(p *peer) {
	now := time.Now()
	if e.isWaitingAuth(p.id, now) {
		return
	}
	switch dec := e.authDecision(p.id); dec.Kind {
	case AuthDeny:
		return
	case AuthWaiting:
		retry := e.timers.clampAuthWait(dec.RetryAfter)
		e.recordWaitingAuth(p.id, retry, now, route{}, nil, false)
		return
	}
	p.lastEnroll = now
	for r := range p.routes {
		e.sendProbe(p, r)
	}
}

func (e *Endpoint) sendProbe(p *peer, r route) {
	e.send(r, &w.Packet{EnrollProbe: &w.EnrollProbe{Nonce: p.nonce, Sender: e.local.id[:], Target: p.id[:], Padding: make([]byte, 58)}})
}

func (e *Endpoint) enrollment(r route, m *w.Packet) {
	switch {
	case m.EnrollProbe != nil:
		v := m.EnrollProbe
		if !validEnrollmentNonce(v.Nonce) || len(v.Sender) != 48 || !bytes.Equal(v.Target, e.local.id[:]) || !bytes.Equal(v.Padding, make([]byte, 58)) {
			return
		}
		id := ID(v.Sender)
		if id == (ID{}) || id == e.ID() {
			return
		}
		switch dec := e.authDecision(id); dec.Kind {
		case AuthDeny:
			return
		case AuthWaiting:
			e.deferInboundPeer(id, dec.RetryAfter, v.Nonce, r, time.Now())
			return
		case AuthAllow:
			delete(e.waitingAuth, id)
		}
		gen := binary.BigEndian.AppendUint64(nil, generation())
		e.send(r, &w.Packet{EnrollCookie: &w.EnrollCookie{Nonce: v.Nonce, Sender: v.Sender, Target: v.Target, Generation: gen, Cookie: e.tag(r, gen, v.Nonce, v.Sender)}})
	case m.EnrollCookie != nil:
		v := m.EnrollCookie
		if !validEnrollmentNonce(v.Nonce) || len(v.Target) != 48 || len(v.Generation) != 8 || len(v.Cookie) != 48 || !bytes.Equal(v.Sender, e.local.id[:]) {
			return
		}
		target := ID(v.Target)
		if !e.allowed(target) {
			return
		}
		p := e.peers[target]
		if p == nil || !bytes.Equal(p.nonce, v.Nonce) {
			return
		}
		if _, ok := p.routes[r]; !ok {
			return
		}
		if p.contact == nil && p.ek != nil && p.pinned {
			p.contact = &contact{p.key, p.ek}
			raw := privateAddress(p.key.Bytes(), p.ek.Bytes())
			p.outbound = credential(raw)
			clear(raw)
		}
		if p.contact != nil {
			if p.sealed == nil {
				raw := e.ContactKeys()
				p.sealed = p.contact.seal(p.nonce, e.ID(), p.id, raw)
				clear(raw)
			}
			for i := range introParts {
				push := &w.EnrollPush{Sender: v.Sender, Nonce: v.Nonce, Generation: v.Generation, Cookie: v.Cookie, Part: firstSealed + w.SealedPart(i),
					Chunk: p.sealed[i*introPartSize : (i+1)*introPartSize]}
				push.Tag = sealedTag(p.outbound, push, p.id)
				e.send(r, &w.Packet{EnrollPush: push})
			}
			p.key, p.ek = p.contact.verify, p.contact.ek
			e.enrolled(p, r)
			return
		}
	case m.EnrollPush != nil:
		v := m.EnrollPush
		if len(v.Sender) != 48 || !validEnrollmentNonce(v.Nonce) || !e.validTag(r, v.Generation, v.Nonce, v.Sender, v.Cookie) {
			return
		}
		sender := ID(v.Sender)
		if sender == (ID{}) || sender == e.ID() {
			return
		}
		switch dec := e.authDecision(sender); dec.Kind {
		case AuthAllow:
			delete(e.waitingAuth, sender)
			e.receiveSealed(r, v)
		case AuthWaiting:
			e.deferInboundPeer(sender, dec.RetryAfter, v.Nonce, r, time.Now())
		}
	}
}

func (e *Endpoint) enrolled(p *peer, r route) {
	if _, ok := p.routes[r]; !ok {
		p.addRoute(r, time.Now().Add(30*time.Second))
	}
	if !p.current.valid() && !p.primary.addr.IsValid() {
		p.primary = r
	}
	if initiator(e.ID(), p.id) && p.hs == nil && (!p.current.valid() || time.Since(p.lastHeard) > 4*time.Second) {
		if p.current.valid() {
			e.startSpeculativeHandshake(p, r)
		} else {
			e.startHandshake(p, r)
		}
	}
}
