package ncmesh

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const (
	relaysTransportUDP uint32 = 1 << 0
	relaysTransportTCP uint32 = 1 << 1
)

type communityDirReq struct {
	sent  time.Time
	token [16]byte
}

func relaysReplyMAC(token [16]byte, nonce [16]byte, udp, tcp, webrtc, wss [][]byte) [16]byte {
	h := hmac.New(sha512.New384, token[:])
	h.Write([]byte("mesh/relays-reply"))
	h.Write(nonce[:])
	var len4 [4]byte
	var len2 [2]byte
	for _, list := range [][][]byte{udp, tcp, webrtc, wss} {
		binary.BigEndian.PutUint32(len4[:], uint32(len(list)))
		h.Write(len4[:])
		for _, item := range list {
			binary.BigEndian.PutUint16(len2[:], uint16(len(item)))
			h.Write(len2[:])
			h.Write(item)
		}
	}
	var sum [sha512.Size384]byte
	h.Sum(sum[:0])
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

type communityKey struct {
	addr netip.AddrPort
	tcp  bool
}

type communityDirKey struct {
	relay route
	nonce [16]byte
}

type communityProbeKey struct {
	addr  netip.AddrPort
	nonce [16]byte
}

type communityCandidate struct {
	addr       netip.AddrPort
	tcp        bool
	rttMS      uint32
	hasRTT     bool
	lastProbed time.Time
	lastSeen   time.Time
	failures   uint8
}

// CommunityRelays returns the currently active community/volunteer relays.
func (e *Endpoint) CommunityRelays() []CommunityRelay {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]CommunityRelay, 0, len(e.communityUDP)+len(e.communityTCP))
	for _, ap := range e.communityUDP {
		out = append(out, CommunityRelay{Addr: ap, TCP: false})
	}
	for _, ap := range e.communityTCP {
		out = append(out, CommunityRelay{Addr: ap, TCP: true})
	}
	return out
}

func (e *Endpoint) isPinnedSeedRoute(r route) bool {
	for t := range e.names {
		if t.kind == "direct" || (t.kind == "tcp") != r.tcp || t.port != r.addr.Port() {
			continue
		}
		if a, err := netip.ParseAddr(t.host); err == nil {
			if a.Unmap() == r.addr.Addr().Unmap() {
				return true
			}
			continue
		}
		for _, ip := range e.answers[t.host] {
			if ip.Unmap() == r.addr.Addr().Unmap() {
				return true
			}
		}
	}
	return false
}

func (e *Endpoint) maybePollCommunityDirectory(now time.Time) {
	if !e.enableCommunityRelays {
		return
	}
	interval := e.timers.communityDirectoryPoll()
	if len(e.communityUDP) == 0 && len(e.communityTCP) == 0 {
		interval = e.timers.communityDirectoryRetry()
	}
	if !e.lastCommunityDirPoll.IsZero() && now.Sub(e.lastCommunityDirPoll) < interval {
		return
	}
	var seeds []*relay
	for _, r := range e.relays {
		if r.circuit != ([16]byte{}) && e.isPinnedSeedRoute(r.route) && (!r.tcp || r.out != nil) {
			seeds = append(seeds, r)
		}
	}
	if len(seeds) == 0 {
		return
	}
	slices.SortFunc(seeds, func(a, b *relay) int {
		if a.tcp != b.tcp {
			if !a.tcp {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.addr.String(), b.addr.String())
	})
	chosen := seeds[e.communityDirCursor%len(seeds)]
	e.communityDirCursor++
	nonce := [16]byte(random(16))
	pkt := (&w.Packet{RelaysRequest: &w.RelaysRequest{
		Nonce:      nonce[:],
		Circuit:    chosen.circuit[:],
		Transports: relaysTransportUDP | relaysTransportTCP,
	}}).Marshal()
	if len(pkt) == 0 || len(pkt) > mtu {
		return
	}
	if len(e.communityDirReqs) >= 16 {
		for k, req := range e.communityDirReqs {
			if now.Sub(req.sent) >= e.timers.queryTTL() {
				delete(e.communityDirReqs, k)
			}
		}
	}
	e.communityDirReqs[communityDirKey{relay: chosen.route, nonce: nonce}] = communityDirReq{
		sent:  now,
		token: chosen.token,
	}
	e.lastCommunityDirPoll = now
	e.transmit(chosen.route, pkt)
}

func (e *Endpoint) handleRelaysReply(from route, reply *w.RelaysReply, now time.Time) {
	if !e.enableCommunityRelays || len(reply.Nonce) != 16 {
		return
	}
	nonce := [16]byte(reply.Nonce)
	key := communityDirKey{relay: from, nonce: nonce}
	req, ok := e.communityDirReqs[key]
	if !ok {
		return
	}
	delete(e.communityDirReqs, key)
	if now.Sub(req.sent) >= e.timers.queryTTL() {
		return
	}
	if req.token != ([16]byte{}) {
		expected := relaysReplyMAC(req.token, nonce, reply.Udp, reply.Tcp, reply.Webrtc, reply.Wss)
		if len(reply.Mac) != 16 || subtle.ConstantTimeCompare(reply.Mac, expected[:]) != 1 {
			return
		}
	}
	local := e.LocalAddr()
	ingest := func(raw []byte, tcp bool) {
		ep, ok := decode(raw, w.NewEndpointReader())
		if !ok {
			return
		}
		ap := hostPort(ep.Ip, ep.Port)
		if !validEndpoint(ap) || isNonRoutableSpecialIP(ap.Addr()) {
			return
		}
		if !e.allowNonGlobalCommunityRelays && !isGlobalWANIP(ap.Addr()) {
			return
		}
		if !tcp && !reaches(local, ap.Addr()) {
			return
		}
		if e.isPinnedSeedRoute(route{addr: ap, tcp: tcp}) {
			return
		}
		ck := communityKey{addr: ap, tcp: tcp}
		if existing := e.communityCatalog[ck]; existing != nil {
			existing.lastSeen = now
			return
		}
		if len(e.communityCatalog) >= e.timers.maxCommunityCatalog() {
			var oldestKey communityKey
			var oldestTime time.Time
			first := true
			for k, c := range e.communityCatalog {
				if first || c.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime, first = k, c.lastSeen, false
				}
			}
			if !first {
				delete(e.communityCatalog, oldestKey)
			}
		}
		e.communityCatalog[ck] = &communityCandidate{
			addr:     ap,
			tcp:      tcp,
			lastSeen: now,
		}
	}
	for _, raw := range reply.Udp {
		ingest(raw, false)
	}
	for _, raw := range reply.Tcp {
		ingest(raw, true)
	}
	e.launchCommunityProbes(now, true)
	e.reconcileCommunityRelays(now)
}

func (e *Endpoint) handleCommunityProbeChallenge(from netip.AddrPort, c *w.Challenge, now time.Time) bool {
	if len(c.Nonce) != 16 {
		return false
	}
	key := communityProbeKey{addr: from, nonce: [16]byte(c.Nonce)}
	sent, ok := e.communityProbes[key]
	if !ok {
		return false
	}
	delete(e.communityProbes, key)
	if !bytes.Equal(c.Node, e.local.id[:]) || len(c.Generation) != 8 || len(c.Tag) != 48 {
		return true
	}
	rtt := uint32(max(1, min(10_000, now.Sub(sent).Milliseconds())))
	if cand := e.communityCatalog[communityKey{addr: from, tcp: false}]; cand != nil {
		if cand.hasRTT {
			cand.rttMS = (cand.rttMS*3 + rtt) / 4
		} else {
			cand.rttMS = rtt
			cand.hasRTT = true
		}
		cand.failures = 0
	}
	e.reconcileCommunityRelays(now)
	return true
}

func (e *Endpoint) launchCommunityProbes(now time.Time, unprobedOnly bool) {
	if !e.enableCommunityRelays {
		return
	}
	type probeItem struct {
		prio uint8
		last time.Time
		addr netip.AddrPort
	}
	exploreInterval := e.timers.communityExploreInterval()
	var due []probeItem
	for _, c := range e.communityCatalog {
		if c.tcp {
			continue
		}
		if !c.lastProbed.IsZero() && (unprobedOnly || now.Sub(c.lastProbed) < exploreInterval) {
			continue
		}
		prio := uint8(2)
		if c.lastProbed.IsZero() {
			prio = 0
		} else if slices.Contains(e.communityUDP, c.addr) {
			prio = 1
		}
		due = append(due, probeItem{prio: prio, last: c.lastProbed, addr: c.addr})
	}
	slices.SortFunc(due, func(a, b probeItem) int {
		if c := cmp.Compare(a.prio, b.prio); c != 0 {
			return c
		}
		if a.last.Before(b.last) {
			return -1
		}
		if b.last.Before(a.last) {
			return 1
		}
		return cmp.Compare(a.addr.String(), b.addr.String())
	})
	if limit := e.timers.communityProbeBatch(); len(due) > limit {
		due = due[:limit]
	}
	if len(due) == 0 {
		return
	}
	if !unprobedOnly {
		e.lastCommunityExplore = now
	}
	for _, item := range due {
		if len(e.communityProbes) >= 64 {
			break
		}
		nonce := [16]byte(random(16))
		if cand := e.communityCatalog[communityKey{addr: item.addr, tcp: false}]; cand != nil {
			cand.lastProbed = now
		}
		e.communityProbes[communityProbeKey{addr: item.addr, nonce: nonce}] = now
		pkt := (&w.Packet{Hello: &w.Hello{
			Node:    e.local.id[:],
			Nonce:   nonce[:],
			Padding: make([]byte, 58),
		}}).Marshal()
		greeting, packets := e.cover.outgoing(item.addr, pkt, now)
		if greeting != nil {
			e.socket.WriteToUDPAddrPort(greeting, item.addr)
		}
		for _, packet := range packets {
			e.socket.WriteToUDPAddrPort(packet, item.addr)
		}
	}
}

func (e *Endpoint) tickCommunityRelays(now time.Time) {
	if !e.enableCommunityRelays {
		return
	}
	for k, req := range e.communityDirReqs {
		if now.Sub(req.sent) >= e.timers.queryTTL() {
			delete(e.communityDirReqs, k)
		}
	}
	changed := false
	timeout := e.timers.communityProbeTimeout()
	for k, sent := range e.communityProbes {
		if now.Sub(sent) >= timeout {
			delete(e.communityProbes, k)
			if cand := e.communityCatalog[communityKey{addr: k.addr, tcp: false}]; cand != nil {
				if cand.failures < 255 {
					cand.failures++
				}
				if cand.hasRTT {
					cand.hasRTT = false
					cand.rttMS = 0
					changed = true
				}
			}
		}
	}
	ttl := e.timers.communityCatalogTTL()
	for k, c := range e.communityCatalog {
		if now.Sub(c.lastSeen) > ttl {
			delete(e.communityCatalog, k)
			changed = true
		}
	}
	if changed {
		e.reconcileCommunityRelays(now)
	}
	e.maybePollCommunityDirectory(now)
	if e.lastCommunityExplore.IsZero() || now.Sub(e.lastCommunityExplore) >= e.timers.communityExploreInterval() {
		e.launchCommunityProbes(now, false)
	}
}

func (e *Endpoint) reconcileCommunityRelays(now time.Time) {
	if !e.enableCommunityRelays {
		return
	}
	maxUDP := e.timers.maxCommunityUDPRelays()
	maxTCP := e.timers.maxCommunityTCPRelays()

	type udpChoice struct {
		addr  netip.AddrPort
		rttMS uint32
	}
	var selectedUDP []udpChoice
	for _, ap := range e.communityUDP {
		if c := e.communityCatalog[communityKey{addr: ap, tcp: false}]; c != nil && c.hasRTT {
			selectedUDP = append(selectedUDP, udpChoice{addr: ap, rttMS: c.rttMS})
		}
	}
	var rankedUDP []udpChoice
	for _, c := range e.communityCatalog {
		if !c.tcp && c.hasRTT {
			rankedUDP = append(rankedUDP, udpChoice{addr: c.addr, rttMS: c.rttMS})
		}
	}
	slices.SortFunc(rankedUDP, func(a, b udpChoice) int {
		if c := cmp.Compare(a.rttMS, b.rttMS); c != 0 {
			return c
		}
		return cmp.Compare(a.addr.String(), b.addr.String())
	})
	bucketTaken := func(list []udpChoice, ap netip.AddrPort) bool {
		b := subnetBucketFor(ap)
		return slices.ContainsFunc(list, func(x udpChoice) bool { return subnetBucketFor(x.addr) == b })
	}
	for _, cand := range rankedUDP {
		if len(selectedUDP) >= maxUDP {
			break
		}
		if !slices.ContainsFunc(selectedUDP, func(x udpChoice) bool { return x.addr == cand.addr }) && !bucketTaken(selectedUDP, cand.addr) {
			selectedUDP = append(selectedUDP, cand)
		}
	}
	if len(selectedUDP) == maxUDP {
		for _, cand := range rankedUDP {
			if slices.ContainsFunc(selectedUDP, func(x udpChoice) bool { return x.addr == cand.addr }) || bucketTaken(selectedUDP, cand.addr) {
				continue
			}
			worstIdx := 0
			for i := 1; i < len(selectedUDP); i++ {
				if selectedUDP[i].rttMS > selectedUDP[worstIdx].rttMS {
					worstIdx = i
				}
			}
			if pathWins(selectedUDP[worstIdx].rttMS, cand.rttMS) {
				selectedUDP[worstIdx] = cand
			} else {
				break
			}
		}
	}
	slices.SortFunc(selectedUDP, func(a, b udpChoice) int {
		if c := cmp.Compare(a.rttMS, b.rttMS); c != 0 {
			return c
		}
		return cmp.Compare(a.addr.String(), b.addr.String())
	})
	nextUDP := make([]netip.AddrPort, 0, len(selectedUDP))
	for _, s := range selectedUDP {
		nextUDP = append(nextUDP, s.addr)
	}

	type tcpChoice struct {
		failures uint8
		ipRTT    uint32
		addr     netip.AddrPort
	}
	var rankedTCP []tcpChoice
	for _, c := range e.communityCatalog {
		if !c.tcp {
			continue
		}
		ipRTT := ^uint32(0)
		if c.hasRTT {
			ipRTT = c.rttMS
		} else {
			for _, u := range e.communityCatalog {
				if !u.tcp && u.hasRTT && u.addr.Addr() == c.addr.Addr() && u.rttMS < ipRTT {
					ipRTT = u.rttMS
				}
			}
		}
		rankedTCP = append(rankedTCP, tcpChoice{failures: c.failures, ipRTT: ipRTT, addr: c.addr})
	}
	slices.SortFunc(rankedTCP, func(a, b tcpChoice) int {
		if c := cmp.Compare(a.failures, b.failures); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ipRTT, b.ipRTT); c != 0 {
			return c
		}
		return cmp.Compare(a.addr.String(), b.addr.String())
	})
	var nextTCP []netip.AddrPort
	for _, cand := range rankedTCP {
		if len(nextTCP) >= maxTCP {
			break
		}
		b := subnetBucketFor(cand.addr)
		if !slices.ContainsFunc(nextTCP, func(a netip.AddrPort) bool { return subnetBucketFor(a) == b }) {
			nextTCP = append(nextTCP, cand.addr)
		}
	}

	if !slices.Equal(nextUDP, e.communityUDP) || !slices.Equal(nextTCP, e.communityTCP) {
		e.communityUDP = nextUDP
		e.communityTCP = nextTCP
		e.updateRoutes()
		if !e.relayOnly || e.enableCommunityRelays {
			for _, p := range e.peers {
				if p.current.valid() {
					e.hints(p, false)
				}
			}
		}
	}
	_ = now
}
