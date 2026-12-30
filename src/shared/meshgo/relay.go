package ncmesh

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

type relay struct {
	scope map[ID]bool
	route
	pending           map[[16]byte]lookup
	schedules         map[ID]querySchedule
	next              time.Time
	retryRegistration time.Time
	observed          netip.AddrPort
	circuit           [16]byte
	token             [16]byte
	out               chan []byte
	health            uint8 // guarded by Endpoint.mu, zero until the first forward
	cancel            context.CancelFunc
}

type lookup struct {
	id    ID
	start time.Time
	bound bool
}

type querySchedule struct {
	last  time.Time
	delay time.Duration
}

func (r *relay) serves(id ID) bool { return r.scope[ID{}] || r.scope[id] }

func (e *Endpoint) query(r *relay, id ID, now time.Time) bool {
	if until, ok := e.relayAuthWait[r.route]; ok && now.Before(until) {
		return false
	}
	if !r.serves(id) || len(r.pending) >= e.timers.pendingQueries() {
		return false
	}
	nonce := [16]byte(random(16))
	if !e.sendHello(r, nonce) {
		return false
	}
	r.pending[nonce] = lookup{id: id, start: now}
	return true
}

func (e *Endpoint) sendHello(r *relay, nonce [16]byte) bool {
	return e.transmit(r.route, (&w.Packet{Hello: &w.Hello{Node: e.local.id[:], Nonce: nonce[:], Padding: make([]byte, 58)}}).Marshal())
}

func (e *Endpoint) discover(p *peer) {
	now := time.Now()
	if !p.current.valid() && (!e.allowed(p.id) || e.isWaitingAuth(p.id, now)) {
		return
	}
	for _, r := range e.relays {
		if r.serves(p.id) && (!r.tcp || r.out != nil) {
			r.retryRegistration = time.Time{}
			e.queryTarget(r, p, now)
		}
	}
}

// A dial checks just its own schedule. Only the periodic refresh walks peers.
func (e *Endpoint) queryTarget(r *relay, p *peer, now time.Time) {
	fast, regular := e.timers.DiscoveryFastInterval, e.timers.DiscoveryKeepaliveInterval
	s := r.schedules[p.id]
	offline := !p.current.valid() || now.Sub(p.lastHeard) > e.timers.DirectDeadTimeout
	interval := regular
	if offline {
		interval = min(regular, max(fast, s.delay))
	} else {
		s.delay = 0
	}
	due := s.last.Add(interval)
	if s.last.IsZero() || !now.Before(due) {
		if !e.query(r, p.id, now) {
			// A full queue does not spend the target's retry.
			r.wakeBy(now.Add(min(fast, regular)))
			return
		}
		s.last = now
		if offline {
			s.delay = e.timers.discoveryDelay(s.delay)
			interval = s.delay
		}
		due = now.Add(interval)
	}
	if r.schedules == nil {
		r.schedules = make(map[ID]querySchedule)
	}
	r.schedules[p.id] = s
	r.wakeBy(due)
}

func (r *relay) wakeBy(due time.Time) {
	if r.next.IsZero() || due.Before(r.next) {
		r.next = due
	}
}

func (e *Endpoint) refresh(r *relay, now time.Time) {
	if r.tcp && r.out == nil {
		return
	}
	if now.Before(r.next) {
		if !r.retryRegistration.IsZero() && !now.Before(r.retryRegistration) {
			r.retryRegistration = time.Time{}
			e.query(r, ID{}, now)
		}
		return
	}
	r.retryRegistration = time.Time{}
	for nonce, q := range r.pending {
		if now.Sub(q.start) >= e.timers.queryTTL() || !r.serves(q.id) || q.id != (ID{}) && e.peers[q.id] == nil {
			delete(r.pending, nonce)
		}
	}
	for id := range r.schedules {
		if e.peers[id] == nil || !r.serves(id) {
			delete(r.schedules, id)
		}
	}
	fast, regular := e.timers.DiscoveryFastInterval, e.timers.DiscoveryKeepaliveInterval
	r.next = now.Add(regular)
	active := false
	for id, p := range e.peers {
		if !r.serves(id) || (!p.current.valid() && (!e.allowed(id) || e.isWaitingAuth(id, now))) || !p.auto && p.waiters == 0 && p.current == nil && p.hs == nil {
			delete(r.schedules, id)
			continue
		}
		active = true
		e.queryTarget(r, p, now)
	}
	if !active && r.scope[ID{}] {
		e.query(r, ID{}, now)
		r.retryRegistration = now.Add(fast)
	}
}

func hostPort(ip []byte, port uint32) netip.AddrPort {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || port == 0 || port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port))
}

func (e *Endpoint) relayPacket(r *relay, pkt *w.Packet) {
	if pkt.WaitingAuth != nil {
		e.handleWaitingAuth(r.route, r, pkt.WaitingAuth)
		return
	}
	if c := pkt.Challenge; c != nil {
		if len(c.Nonce) != 16 || !bytes.Equal(c.Node, e.local.id[:]) || len(c.Generation) != 8 || len(c.Tag) != 48 {
			return
		}
		key := [16]byte(c.Nonce)
		q, ok := r.pending[key]
		if !ok || q.bound || time.Since(q.start) >= e.timers.queryTTL() || !r.serves(q.id) {
			return
		}
		// Keep the nonce for Peers, but consume its single Bind allowance.
		q.bound = true
		r.pending[key] = q
		if cand := e.communityCatalog[communityKey{addr: r.addr, tcp: r.tcp}]; cand != nil {
			rtt := uint32(max(1, min(10_000, time.Since(q.start).Milliseconds())))
			if cand.hasRTT {
				cand.rttMS = (cand.rttMS*3 + rtt) / 4
			} else {
				cand.rttMS = rtt
				cand.hasRTT = true
			}
			cand.failures = 0
		}
		bind := &w.Bind{Node: c.Node, Nonce: c.Nonce, Generation: c.Generation, Tag: c.Tag, Peer: q.id[:]}
		// Generation is big-endian. Echo the authenticated bytes unchanged.
		if c.Generation[0]&0x80 != 0 {
			bind.Reports = w.RelayReports_RELAY_REPORTS_PATH
		}
		if c.Generation[0]&0x40 != 0 && r.token != ([16]byte{}) {
			bind.Token = r.token[:]
		}
		e.send(r.route, &w.Packet{Bind: bind})
		return
	}
	m := pkt.Peers
	if m == nil || len(m.Nonce) != 16 || len(m.Circuit) != 16 || len(m.Candidates) > 4 {
		return
	}
	key := [16]byte(m.Nonce)
	q, ok := r.pending[key]
	if !ok || time.Since(q.start) >= e.timers.queryTTL() || !bytes.Equal(q.id[:], m.Peer) || !r.serves(q.id) {
		return
	}
	delete(r.pending, key)
	if q.id == (ID{}) {
		r.retryRegistration = time.Time{}
	}
	r.circuit = [16]byte(m.Circuit)
	if len(m.Token) == 16 {
		tok := [16]byte(m.Token)
		if tok != ([16]byte{}) {
			r.token = tok
		}
	}
	if e.enableCommunityRelays && e.lastCommunityDirPoll.IsZero() && e.isPinnedSeedRoute(r.route) {
		e.maybePollCommunityDirectory(time.Now())
	}
	if !r.tcp && !e.relayOnly {
		if obs := hostPort(m.Ip, m.Port); safeHint(obs, r.addr, true) && r.observed != obs {
			r.observed = obs
			for _, peer := range e.peers {
				if peer.current.valid() {
					e.hints(peer, false)
				}
			}
		}
	}
	p := e.peers[q.id]
	if p == nil {
		return
	}
	for _, candidate := range m.Candidates {
		if candidate == nil || len(candidate.Circuit) != 16 {
			continue
		}
		path := r.route
		path.circuit = [16]byte(candidate.Circuit)
		if !path.relayed() {
			continue
		}
		p.addRoute(path, time.Now().Add(30*time.Second))
		if !p.current.valid() && p.hs == nil {
			e.sendProbe(p, path)
		}
	}
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n := int(first)
	if first >= 128 {
		second, err := r.ReadByte()
		if err != nil || second == 0 || second >= 128 {
			return nil, errInvalid
		}
		n = int(first&127) + int(second)<<7
	}
	if n < 5 || n > mtu {
		return nil, errInvalid
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

func (e *Endpoint) trunk(ctx context.Context, r *relay) {
	d := net.Dialer{Timeout: e.timers.tcpConnectTimeout()}
	for ctx.Err() == nil {
		conn, err := d.DialContext(ctx, "tcp", r.addr.String())
		if err == nil {
			// A relay is reached like an HTTPS server: a TLS handshake
			// follows the connection, inside the same timeout.
			conn.SetDeadline(time.Now().Add(e.timers.tcpConnectTimeout()))
			if err = tlsConnect(conn, e.timers); err != nil {
				conn.Close()
			}
		}
		if err == nil {
			conn.SetDeadline(time.Time{})
			e.pump(ctx, r, conn)
		} else {
			e.mu.Lock()
			if cand := e.communityCatalog[communityKey{addr: r.addr, tcp: true}]; cand != nil {
				if cand.failures < 255 {
					cand.failures++
				}
				cand.hasRTT = false
				cand.rttMS = 0
				e.reconcileCommunityRelays(time.Now())
			}
			e.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(e.timers.tcpReconnectDelay()):
		}
	}
}

func (e *Endpoint) pump(ctx context.Context, r *relay, conn net.Conn) {
	// Never carry frames or pending queries across registrations.
	e.mu.Lock()
	if e.closed || ctx.Err() != nil || e.relays[r.route] != r {
		e.mu.Unlock()
		conn.Close()
		return
	}
	out := make(chan []byte, e.timers.tcpQueueSize())
	r.out = out
	r.health = 0
	clear(r.pending)
	clear(r.schedules)
	r.next = time.Time{}
	e.refresh(r, time.Now())
	e.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		reader := bufio.NewReader(conn)
		for {
			if err := conn.SetReadDeadline(time.Now().Add(e.timers.tcpReadTimeout())); err != nil {
				return
			}
			data, err := readTLSFrame(reader)
			if err != nil {
				return
			}
			e.ingest(r.route, data)
		}
	}()
	defer func() {
		conn.Close()
		<-done
		e.mu.Lock()
		r.out = nil
		e.mu.Unlock()
	}()
	health := time.NewTicker(e.timers.tcpHealthInterval())
	defer health.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-health.C:
			if !e.checkRelay(r) {
				return
			}
		case data := <-out:
			if err := conn.SetWriteDeadline(time.Now().Add(e.timers.tcpWriteTimeout())); err != nil {
				return
			}
			if _, err := conn.Write(tlsFrame(data)); err != nil {
				return
			}
		}
	}
}

// Only received traffic resets the timer. A local write can succeed on
// a disconnected TCP path. Probes carry no target or pending lookup.
func (e *Endpoint) checkRelay(r *relay) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.health == 0 {
		return true
	}
	if r.health > 1+e.timers.tcpHealthProbes() {
		return false
	}
	if r.health > 1 {
		e.sendHello(r, [16]byte(random(16)))
	}
	r.health++
	return true
}
