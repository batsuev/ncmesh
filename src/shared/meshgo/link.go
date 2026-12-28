package ncmesh

import (
	"bytes"
	"net/netip"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

type challenge struct {
	nonce []byte
	sent  time.Time
}

func (e *Endpoint) tick(p *peer, now time.Time) {
	if !p.pinned && p.waiters == 0 && p.hs == nil && p.current == nil && now.Sub(p.lastHeard) > 15*time.Second {
		e.forgetPeer(p.id)
		if len(p.targets) > 0 {
			e.reconfigure()
		}
		return
	}
	for id, tomb := range p.closed {
		if now.After(tomb.until) {
			delete(p.closed, id)
		}
	}
	if p.err != nil {
		return
	}
	for r, exp := range p.routes {
		if !exp.IsZero() && now.After(exp) && r != p.primary {
			delete(p.routes, r)
			delete(p.challenges, r)
			delete(p.rtt, r)
		}
	}
	if p.old != nil && now.After(p.grace) {
		p.old = nil
	}
	if p.current != nil && !p.current.valid() {
		e.lose(p)
	}
	if p.current != nil {
		e.checkAlive(p, now)
	}
	if p.hs != nil {
		if now.Sub(p.hs.started) > 12*time.Second {
			p.hs = nil
			p.pending = nil
		} else if now.Sub(p.hs.sent) > 450*time.Millisecond {
			e.retry(p)
		}
	}
	if p.current == nil {
		if e.isWaitingAuth(p.id, now) || (!p.auto && p.waiters == 0 && p.hs == nil) {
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
		if now.Sub(p.lastEnroll) > 700*time.Millisecond && (p.hs == nil || p.hs.outgoing == w.Flight_FLIGHT_M1) {
			e.enroll(p)
			if p.hs == nil && p.key != nil && initiator(e.ID(), p.id) {
				e.startHandshake(p, p.primary)
			}
		}
		return
	}
	if p.hs == nil && (p.rekey || now.Sub(p.current.created) > 120*time.Second || p.current.sent >= recordLimit/2) {
		if p.current.role == w.Sender_SENDER_INITIATOR {
			e.startHandshake(p, p.primary)
		} else if now.Sub(p.lastTry) > time.Second {
			e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_REKEY_REQUEST, nil))
			p.lastTry = now
		}
	}
	if now.Sub(p.lastHint) > 30*time.Second {
		e.hints(p, true)
	}
	e.measure(p, now)
	dead := now.Sub(p.lastHeard) > e.timers.DirectDeadTimeout
	if now.Sub(p.lastPing) > e.timers.pingInterval() {
		p.lastPing = now
		if p.primary.addr.IsValid() {
			e.challenge(p, p.primary)
		}
		retry := now.Sub(p.lastUpgrade) > e.timers.UpgradeRetryInterval
		if retry {
			p.lastUpgrade = now
		}
		if retry && !p.samples.enabled {
			e.hints(p, true)
		}
		if dead {
			for path := range p.routes {
				if path != p.primary {
					e.challenge(p, path)
				}
			}
		}
		if dead && now.Sub(p.lastHeard) > max(6*time.Second, e.timers.DirectDeadTimeout) && !p.lastHeard.IsZero() {
			e.enroll(p)
			if p.hs == nil && p.current.role == w.Sender_SENDER_INITIATOR {
				e.startSpeculativeHandshake(p, p.primary)
			}
		}
	}
}

func (p *peer) alive() {
	p.lastAlive = time.Now()
	p.unanswered = 0
}

// checkAlive pings a silent peer and ends its session if nothing answers.
// Measure from the first unanswered ping. After a suspend the clock can jump,
// and the peer still needs a chance to answer.
func (e *Endpoint) checkAlive(p *peer, now time.Time) {
	if now.Sub(p.lastAlive) < e.timers.pingInterval() {
		return
	}
	if p.unanswered >= e.timers.minPings() && now.Sub(p.firstUnanswered) >= e.timers.unansweredTimeout() {
		e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_CLOSE, []byte{0}))
		e.lose(p)
		return
	}
	if p.unanswered > 0 && now.Sub(p.lastRetry) < e.timers.pingRetry() {
		return
	}
	if p.unanswered == 0 {
		p.firstUnanswered = now
	}
	p.unanswered++
	p.lastRetry = now
	e.hints(p, true)
}

// lose ends a session that the application did not close. Keep redialing.
func (e *Endpoint) lose(p *peer) {
	auto := p.auto
	e.disconnect(p, 0)
	p.auto = auto
}

func reportedHops(f *w.Forward) []RelayHop {
	if f == nil || f.Ttl >= 4 {
		return nil
	}
	n := 4 - int(f.Ttl)
	if len(f.Via) != n*8 || f.TcpMask>>n != 0 {
		return nil
	}
	hops := make([]RelayHop, n)
	for i := range hops {
		id := [8]byte(f.Via[i*8:])
		if id == [8]byte{} {
			return nil
		}
		for _, h := range hops[:i] {
			if h.ID == id {
				return nil
			}
		}
		tcp := f.TcpMask&(1<<i) != 0
		incoming := RelayUDP
		if tcp {
			incoming = RelayTCP
		}
		if i == 0 {
			switch f.ClientTransport {
			case w.ClientTransport_CLIENT_TRANSPORT_UDP:
				incoming = RelayUDP
			case w.ClientTransport_CLIENT_TRANSPORT_TCP:
				incoming = RelayTCP
			case w.ClientTransport_CLIENT_TRANSPORT_WEBRTC:
				incoming = RelayWebRTC
			case w.ClientTransport_CLIENT_TRANSPORT_UNSPECIFIED:
				if !tcp {
					incoming = RelayUnknown
				}
			default:
				incoming = RelayUnknown
			}
			if tcp != (incoming == RelayTCP) {
				return nil
			}
		}
		hops[i] = RelayHop{ID: id, TCP: tcp, Incoming: incoming}
	}
	return hops
}

func (e *Endpoint) activate(p *peer, r route, report *w.Forward) {
	if dec := e.authDecision(p.id); dec.Kind != AuthAllow {
		if p.pending != nil {
			e.transmit(r, p.pending.seal(w.RecordType_RECORD_CLOSE, []byte{1}))
		}
		p.hs = nil
		p.pending = nil
		if dec.Kind == AuthWaiting {
			now := time.Now()
			retry, nextAt := e.resolveAuthWait(dec.NextRequestAt, now)
			e.recordWaitingAuth(p.id, retry, nextAt, now, r, nil, false)
		}
		return
	}
	delete(e.waitingAuth, p.id)
	p.lastHSNonce = nil
	if !e.commitPeer(p) {
		p.hs = nil
		p.pending = nil
		return
	}
	fresh := p.current == nil
	p.rekey = false
	p.samples = measurements{}
	p.lastUpdate = time.Time{}
	p.grace = time.Now().Add(10 * time.Second)
	p.old = p.current
	p.current = p.pending
	p.pending = nil
	p.hs = nil
	p.primary = r
	if oldRoute := p.replacedRoute; oldRoute != (route{}) {
		p.replacedRoute = route{}
		if oldRoute != r && p.old.valid() {
			e.transmit(oldRoute, p.old.seal(w.RecordType_RECORD_CLOSE, []byte{CloseReasonSessionReplaced}))
		}
	}
	p.trace = reportedHops(report)
	p.lastHeard = time.Now()
	p.alive()
	p.addRoute(r, time.Now().Add(30*time.Second))
	p.rtt = make(map[route]time.Duration)
	p.challenges = make(map[route]challenge)
	if fresh {
		e.emit(p, PeerConnected, nil, 0)
	} else {
		for _, s := range p.streams {
			s.confirmPeer = true
			s.lastProbe = time.Time{}
			s.probeDelay = 0
		}
	}
	e.signal()
}

func (e *Endpoint) receiveRecord(r route, v *w.Record, raw []byte, report *w.Forward) {
	for _, p := range e.peers {
		for _, s := range []*session{p.pending, p.current, p.old} {
			if s == nil || !bytes.Equal(s.sid, v.Session) {
				continue
			}
			plain, ok := s.openLimited(v, raw, &e.remaining)
			if !ok {
				return
			}
			if s == p.pending {
				if v.RecordType != w.RecordType_RECORD_READY && v.RecordType != w.RecordType_RECORD_READY_ACK {
					return
				}
				e.activate(p, r, report)
				if p.current != s {
					return
				}
				if s.role == w.Sender_SENDER_RESPONDER {
					e.transmit(r, s.seal(w.RecordType_RECORD_READY_ACK, nil))
				}
				e.hints(p, true)
				return
			}
			if s == p.old && time.Now().After(p.grace) {
				return
			}
			if s == p.current {
				p.alive()
				if p.hs != nil && p.hs.speculative {
					p.hs = nil
					p.pending = nil
				}
			}
			// An alternate's trace must not replace the active circuit's.
			if s == p.current && r == p.primary && report != nil {
				switch v.RecordType {
				case w.RecordType_RECORD_READY, w.RecordType_RECORD_READY_ACK,
					w.RecordType_RECORD_PATH_CHALLENGE, w.RecordType_RECORD_PATH_RESPONSE:
					p.trace = reportedHops(report)
				}
			}
			// Sampling traffic must not refresh application liveness or turn
			// an incoming probe into another candidate and return challenge.
			if v.RecordType == w.RecordType_RECORD_DATA && len(plain) >= 2 && plain[0] == 8 &&
				(w.Channel(plain[1]) == w.Channel_CHANNEL_PATH_PING || w.Channel(plain[1]) == w.Channel_CHANNEL_PATH_PONG) {
				e.receiveData(p, s, r, v.Number, plain)
				return
			}
			if r == p.primary {
				p.lastHeard = time.Now()
			}
			if s == p.current && r != p.primary && v.RecordType != w.RecordType_RECORD_PATH_RESPONSE && (!e.noUpgrade || r.relayed() || !p.primary.relayed()) {
				p.addRoute(r, time.Now().Add(30*time.Second))
				if !p.samples.enabled || !p.primary.addr.IsValid() {
					e.challenge(p, r)
				}
			}
			switch v.RecordType {
			case w.RecordType_RECORD_READY:
				e.transmit(r, s.seal(w.RecordType_RECORD_READY_ACK, nil))
			case w.RecordType_RECORD_DATA:
				e.receiveData(p, s, r, v.Number, plain)
			case w.RecordType_RECORD_PATH_CHALLENGE:
				e.transmit(r, s.seal(w.RecordType_RECORD_PATH_RESPONSE, plain))
			case w.RecordType_RECORD_PATH_RESPONSE:
				if s == p.current {
					old := p.primary
					p.confirm(r, plain, e.timers.DirectDeadTimeout)
					if old != p.primary {
						p.trace = reportedHops(report)
						e.emit(p, PeerMigrated, nil, 0)
					}
				}
			case w.RecordType_RECORD_REKEY_REQUEST:
				if s == p.current && p.hs == nil {
					e.startHandshake(p, p.primary)
				}
			case w.RecordType_RECORD_CLOSE:
				if s == p.current {
					e.disconnect(p, plain[0])
				}
			}
			return
		}
	}
}

func (e *Endpoint) tryDirect(p *peer, addr netip.AddrPort) {
	if e.relayOnly || e.noUpgrade || !validEndpoint(addr) || addr == e.LocalAddr() || !reaches(e.LocalAddr(), addr.Addr()) {
		return
	}
	path := route{addr: addr}
	p.addRoute(path, time.Now().Add(40*time.Second))
	if !p.samples.enabled {
		e.challenge(p, path)
	}
}

func (e *Endpoint) challenge(p *peer, r route) {
	if !p.current.valid() {
		return
	}
	if _, ok := p.routes[r]; !ok {
		return
	}
	if c, ok := p.challenges[r]; ok && time.Since(c.sent) < time.Second {
		return
	}
	c := challenge{random(32), time.Now()}
	p.challenges[r] = c
	e.transmit(r, p.current.seal(w.RecordType_RECORD_PATH_CHALLENGE, c.nonce))
}

func (p *peer) confirm(r route, nonce []byte, dead time.Duration) {
	c, ok := p.challenges[r]
	if !ok || !bytes.Equal(c.nonce, nonce) || time.Since(c.sent) > 4*time.Second {
		return
	}
	delete(p.challenges, r)
	sample := time.Since(c.sent)
	if prev := p.rtt[r]; prev != 0 {
		sample = (3*prev + sample) / 4
	}
	p.rtt[r] = sample
	if time.Since(p.lastHeard) > dead || p.samples.qualified == r {
		p.primary = r
		p.samples.pair = [2]pathProbe{}
		p.samples.confirming = [2]route{}
		p.samples.qualified = route{}
		p.samples.next = time.Now().Add(pathSampleInterval)
		p.lastHeard = time.Now()
	}
}

func (e *Endpoint) hints(p *peer, request bool) {
	e.hintsOn(p, p.primary, request)
}

func (e *Endpoint) hintsOn(p *peer, target route, request bool) {
	if !p.current.valid() {
		return
	}
	v := &w.Hints{Channel: w.Channel_CHANNEL_HINTS, Flags: 2}
	if request {
		v.Flags |= 1
	}
	if !e.relayOnly {
		var wan []netip.AddrPort
		var seenDirect []netip.AddrPort
		addUnique := func(dst *[]netip.AddrPort, ap netip.AddrPort, limit int) {
			if !validEndpoint(ap) || len(*dst) >= limit {
				return
			}
			for _, existing := range *dst {
				if existing == ap {
					return
				}
			}
			*dst = append(*dst, ap)
		}
		// Emit pinned seed relays first, then up to maxHintCommunityRelays() fastest
		// active community relays per transport so paired peers can converge on them.
		seenUDP := make(map[netip.AddrPort]bool)
		seenTCP := make(map[netip.AddrPort]bool)
		addRelayHint := func(ap netip.AddrPort, tcp bool) {
			if tcp {
				if seenTCP[ap] || len(v.Tcp) >= 8 {
					return
				}
				seenTCP[ap] = true
				v.Tcp = append(v.Tcp, (&w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}).Marshal())
			} else {
				if seenUDP[ap] || len(v.Udp) >= 8 {
					return
				}
				seenUDP[ap] = true
				v.Udp = append(v.Udp, (&w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}).Marshal())
			}
		}
		for _, r := range e.relays {
			if !r.scope[ID{}] {
				continue
			}
			if !r.tcp {
				addUnique(&wan, r.observed, 4)
			}
			if e.isPinnedSeedRoute(r.route) {
				addRelayHint(r.addr, r.tcp)
			}
		}
		hintCap := e.timers.maxHintCommunityRelays()
		for i, ap := range e.communityUDP {
			if i >= hintCap {
				break
			}
			addRelayHint(ap, false)
		}
		for i, ap := range e.communityTCP {
			if i >= hintCap {
				break
			}
			addRelayHint(ap, true)
		}
		lanBudget := 8 - len(wan)
		for _, ap := range e.localHints() {
			addUnique(&seenDirect, ap, lanBudget)
		}
		for _, ap := range wan {
			addUnique(&seenDirect, ap, 8)
		}
		for _, ap := range seenDirect {
			ep := &w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}
			v.Direct = append(v.Direct, ep.Marshal())
		}
	} else if e.enableCommunityRelays {
		hintCap := e.timers.maxHintCommunityRelays()
		for i, ap := range e.communityUDP {
			if i >= hintCap {
				break
			}
			v.Udp = append(v.Udp, (&w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}).Marshal())
		}
		for i, ap := range e.communityTCP {
			if i >= hintCap {
				break
			}
			v.Tcp = append(v.Tcp, (&w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}).Marshal())
		}
	}
	p.lastHint = time.Now()
	e.transmit(target, p.current.seal(w.RecordType_RECORD_DATA, v.Marshal()))
}

func (e *Endpoint) receiveData(p *peer, s *session, r route, n uint64, data []byte) {
	if len(data) < 2 || data[0] != 8 {
		return
	}
	switch w.Channel(data[1]) {
	case w.Channel_CHANNEL_CHUNK:
		payload := s.join(n, data)
		if payload == nil {
			return
		}
		if seg := readSegment(payload); seg != nil {
			e.receiveSegment(p, seg, s, n)
		} else {
			e.emit(p, MessageReceived, payload, 0)
		}
	case w.Channel_CHANNEL_HINTS:
		v, ok := decode(data, w.NewHintsReader())
		if !ok || v.Channel != w.Channel_CHANNEL_HINTS || len(v.Direct) > 8 || len(v.Udp) > 8 || len(v.Tcp) > 8 {
			return
		}
		if p.current != s {
			return
		}
		p.samples.enabled = v.Flags&2 != 0
		if !e.relayOnly {
			for _, d := range v.Direct {
				if ep, valid := decode(d, w.NewEndpointReader()); valid {
					if addr := hostPort(ep.Ip, ep.Port); safeHint(addr, r.addr, false) {
						e.tryDirect(p, addr)
					}
				}
			}
		}
		if (!e.relayOnly || e.enableCommunityRelays) && time.Since(p.lastUpdate) > 5*time.Second {
			p.lastUpdate = time.Now()
			next := targets{}
			for kind, list := range map[string][][]byte{"relay": v.Udp, "tcp": v.Tcp} {
				for _, d := range list {
					if ep, valid := decode(d, w.NewEndpointReader()); valid {
						addr := hostPort(ep.Ip, ep.Port)
						if safeHint(addr, r.addr, true) && e.relays[route{addr: addr, tcp: kind == "tcp"}] == nil {
							_ = next.add(addr.String(), kind)
						}
					}
				}
			}
			if len(next) > 0 {
				p.learned = next
				e.updateRoutes()
			}
		}
		if v.Flags&1 != 0 && time.Since(p.lastPong) >= 100*time.Millisecond {
			p.lastPong = time.Now()
			e.hintsOn(p, r, false)
		}
	case w.Channel_CHANNEL_PATH_PING, w.Channel_CHANNEL_PATH_PONG:
		sample, ok := decode(data, w.NewPathSampleReader())
		if !ok || sample.Channel != w.Channel(data[1]) || len(sample.Nonce) != 16 || s != p.current || !p.current.valid() {
			return
		}
		if sample.Channel == w.Channel_CHANNEL_PATH_PONG {
			if alt, ok := p.samples.echo(r, sample.Nonce, time.Now()); ok {
				delete(p.challenges, alt)
				e.challenge(p, alt)
			}
			return
		}
		if !p.samples.allowPong(time.Now()) {
			return
		}
		sample.Channel = w.Channel_CHANNEL_PATH_PONG
		e.transmit(r, p.current.seal(w.RecordType_RECORD_DATA, sample.Marshal()))
	}
}
