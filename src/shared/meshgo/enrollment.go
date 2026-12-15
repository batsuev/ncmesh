package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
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
	p.lastEnroll = time.Now()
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
		if len(v.Nonce) != 16 || len(v.Sender) != 48 || !bytes.Equal(v.Target, e.local.id[:]) || !bytes.Equal(v.Padding, make([]byte, 58)) {
			return
		}
		id := ID(v.Sender)
		if id == (ID{}) || id == e.ID() {
			return
		}
		gen := binary.BigEndian.AppendUint64(nil, generation())
		e.send(r, &w.Packet{EnrollCookie: &w.EnrollCookie{Nonce: v.Nonce, Sender: v.Sender, Target: v.Target, Generation: gen, Cookie: e.tag(r, gen, v.Nonce, v.Sender)}})
	case m.EnrollCookie != nil:
		v := m.EnrollCookie
		if len(v.Target) != 48 || len(v.Generation) != 8 || len(v.Cookie) != 48 || !bytes.Equal(v.Sender, e.local.id[:]) {
			return
		}
		p := e.peers[ID(v.Target)]
		if p == nil || !bytes.Equal(p.nonce, v.Nonce) {
			return
		}
		if _, ok := p.routes[r]; !ok {
			return
		}
		var tag, padding []byte
		if len(p.outbound) > 0 {
			tag = inviteTag(p.outbound, v.Nonce, v.Sender, v.Target)
		} else {
			padding = make([]byte, 48)
		}
		for i := range 2 {
			e.send(r, &w.Packet{EnrollPush: &w.EnrollPush{Sender: v.Sender, Nonce: v.Nonce, Generation: v.Generation, Cookie: v.Cookie,
				Part: w.KeyPart(i + 1), KeyChunk: e.local.public[i*976 : (i+1)*976], Padding: padding, Invite: tag}})
		}
	case m.EnrollPush != nil:
		v := m.EnrollPush
		if len(v.Sender) != 48 || len(v.Nonce) != 16 || v.Part < 1 || v.Part > 2 || len(v.KeyChunk) != 976 ||
			!(len(v.Invite) == 48 && len(v.Padding) == 0 || len(v.Invite) == 0 && bytes.Equal(v.Padding, make([]byte, 48))) || !e.validTag(r, v.Generation, v.Nonce, v.Sender, v.Cookie) {
			return
		}
		id := ID(v.Sender)
		var inv *invite
		known := e.peers[id]
		if !e.allowAll && (known == nil || !known.pinned && known.waiters == 0) {
			inv = e.matchInvite(v.Invite, v.Nonce, v.Sender)
			if inv == nil {
				return
			}
		}
		p := e.peerFor(id, false)
		if p == nil {
			return
		}
		if !bytes.Equal(p.pushNonce, v.Nonce) {
			p.pushNonce = v.Nonce
			p.push = [2][]byte{}
		}
		p.push[v.Part-1] = v.KeyChunk
		if !p.learn(&p.push) {
			return
		}
		p.invite = inv
		for i := range 2 {
			e.send(r, &w.Packet{EnrollReply: &w.EnrollReply{Sender: e.local.id[:], Target: v.Sender, Nonce: v.Nonce,
				Part: w.KeyPart(i + 1), KeyChunk: e.local.public[i*976 : (i+1)*976]}})
		}
		e.enrolled(p, r)
	case m.EnrollReply != nil:
		v := m.EnrollReply
		if len(v.Sender) != 48 || !bytes.Equal(v.Target, e.local.id[:]) || v.Part < 1 || v.Part > 2 || len(v.KeyChunk) != 976 {
			return
		}
		p := e.peers[ID(v.Sender)]
		if p == nil || !bytes.Equal(v.Nonce, p.nonce) {
			return
		}
		if _, ok := p.routes[r]; !ok {
			return
		}
		p.parts[v.Part-1] = v.KeyChunk
		if p.learn(&p.parts) {
			e.enrolled(p, r)
		}
	}
}

func (p *peer) learn(parts *[2][]byte) bool {
	if parts[0] == nil || parts[1] == nil {
		return false
	}
	raw := bytes.Join(parts[:], nil)
	*parts = [2][]byte{}
	if identity(raw) != p.id {
		return false
	}
	if p.key == nil {
		pk := new(mldsa65.PublicKey)
		if pk.UnmarshalBinary(raw) != nil {
			return false
		}
		p.key = pk
	}
	return true
}

func (e *Endpoint) enrolled(p *peer, r route) {
	if _, ok := p.routes[r]; !ok {
		p.addRoute(r, time.Now().Add(30*time.Second))
	}
	if !p.current.valid() && !p.primary.addr.IsValid() {
		p.primary = r
	}
	if initiator(e.ID(), p.id) && p.hs == nil && (!p.current.valid() || time.Since(p.lastHeard) > 4*time.Second) {
		e.startHandshake(p, r)
	}
}
