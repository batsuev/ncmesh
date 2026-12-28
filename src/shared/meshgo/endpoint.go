package ncmesh

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const (
	PortNormFS uint16 = 1
	PortWeb    uint16 = 2
	maxPeers          = 128

	// Public relays on UDP and TCP. The name has one address per relay.
	defaultRelayHost = "mesh.normacore.dev:443"
)

// Config describes one peer. Newly authenticated peers are saved unless
// DisablePeerPersistence is set. Anyone with PrivateAddress can pair.
type Config struct {
	StateDir string // Required. One writer per directory.
	SeedDir  string // Optional root seed directory, shared with the Rust service.
	Name     string
	Listen   string // Local UDP IP:port. Defaults to [::]:0, for IPv4 and IPv6.

	Relays, TCPRelays    []string
	UseDefaultRelays     bool
	RelayOnly            bool // Suppress direct connectivity and address advertisement.
	DisableDirectUpgrade bool
	DisableAutoConnect   bool

	Peers                  []PeerConfig
	PeerAddresses          []string
	MaxPeers               int
	IgnoreSavedPeers       bool
	DisablePeerPersistence bool

	Timers        Timers
	VerifyHorizon uint64 // Lifetime AEAD verification budget. Defaults to 2^50.
	// AllowPeer is an optional synchronous connect hook evaluated with each
	// peer's 48-byte public ID before accepting an inbound enrollment/handshake
	// or initiating an outbound connection. Returning false forbids the peer.
	// A nil hook allows all peers.
	AllowPeer func(ID) bool
	// AuthPeer is an optional tri-state admission hook supporting AuthAllow,
	// AuthDeny, and deferred AuthWaiting replies. Takes precedence over AllowPeer.
	AuthPeer func(ID) AuthDecision
	// EnableCommunityRelays enables pure-mesh RelaysRequest/RelaysReply catalog
	// polling and stateless HELLO/CHALLENGE RTT probe-and-pick of verified
	// community/volunteer relays alongside pinned seed relays.
	EnableCommunityRelays bool
	// AllowNonGlobalCommunityRelays permits loopback/private/CGNAT addresses in
	// Endpoint.AddCommunityRelays and automatic community discovery (for local
	// loopback tests only; keep false on WAN).
	AllowNonGlobalCommunityRelays bool
}

// Endpoint multiplexes peer sessions, datagrams and virtual listeners.
type Endpoint struct {
	timers            Timers
	remaining         uint64
	name              string
	noSave, noUpgrade bool
	maxPeers          int
	names             targets
	dnsWake           chan struct{}
	answers           map[string][]netip.Addr
	events            chan Event
	unsent            []unsentEvents
	local             credentials
	store             *store
	socket            *net.UDPConn
	cover             *cover
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup

	// Protocol state changes are serialized. Blocking DNS, TCP, reads and
	// application backpressure run outside the critical section.
	mu                            sync.Mutex
	closed                        bool
	allowPeer                     func(ID) bool
	authPeer                      func(ID) AuthDecision
	waitingAuth                   map[ID]*waitingAuthEntry
	relayAuthWait                 map[route]time.Time
	enableCommunityRelays         bool
	allowNonGlobalCommunityRelays bool
	communityUDP                  []netip.AddrPort
	communityTCP                  []netip.AddrPort
	communityCatalog              map[communityKey]*communityCandidate
	communityDirReqs              map[communityDirKey]communityDirReq
	communityDirCursor            int
	communityProbes               map[communityProbeKey]time.Time
	lastCommunityDirPoll          time.Time
	lastCommunityExplore          time.Time
	changed                       chan struct{}
	relayOnly                     bool
	cookieKey                     []byte
	peers                         map[ID]*peer
	listeners                     map[uint16]*listener
	relays                        map[route]*relay
	fragments                     map[assemblyKey]*assembly
	budget                        int
	refill                        time.Time
}

type peer struct {
	id                  ID
	name                string
	key                 *mldsa65.PublicKey
	ek                  *mlkem.EncapsulationKey768
	pinned, saved, auto bool
	waiters             int
	disconnects         uint64
	err                 error

	// Enrollment state, discarded once a session is established.
	contact            *contact
	sealed, introNonce []byte
	intro              [introParts][]byte
	outbound           []byte
	nonce              []byte
	lastEnroll         time.Time

	// Configured paths outlive hints and DNS answers.
	targets, learned                  targets
	resolved                          map[route]bool
	routes                            map[route]time.Time
	primary                           route
	replacedRoute                     route
	trace                             []RelayHop
	samples                           measurements
	challenges                        map[route]challenge
	rtt                               map[route]time.Duration
	lastHeard, lastPing, lastHint     time.Time
	lastUpgrade, lastPong, lastUpdate time.Time
	// Any authenticated record on the current session and any path counts as
	// alive, while lastHeard tracks only the primary path.
	lastAlive, firstUnanswered, lastRetry time.Time
	unanswered                            int

	hs                    *handshake
	lastHSNonce           []byte
	current, pending, old *session
	grace, lastTry        time.Time
	floor                 uint64
	rekey                 bool

	streams    map[uint64]*Conn
	closed     map[uint64]closedStream
	nextID     uint64
	synTokens  int
	lastRefill time.Time
}

// Open binds one UDP socket and exclusively opens the persistent identity.
// Empty relay lists leave discovery disabled.
func Open(cfg Config) (*Endpoint, error) {
	if err := cfg.Timers.defaults(); err != nil {
		return nil, err
	}
	if cfg.VerifyHorizon == 0 {
		cfg.VerifyHorizon = 1 << 50
	}
	if cfg.Listen == "" {
		cfg.Listen = "[::]:0"
	}
	listen, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	if cfg.UseDefaultRelays {
		cfg.Relays = append(append([]string{}, cfg.Relays...), defaultRelayHost)
		cfg.TCPRelays = append(append([]string{}, cfg.TCPRelays...), defaultRelayHost)
	}
	if cfg.MaxPeers < 0 {
		return nil, errors.New("invalid peer limit")
	}
	if cfg.MaxPeers == 0 {
		cfg.MaxPeers = maxPeers
	}
	names, err := relayNames(cfg.Relays, cfg.TCPRelays, listen)
	if err != nil {
		return nil, err
	}
	store, local, err := openStore(cfg.StateDir, cfg.SeedDir)
	if err != nil {
		return nil, err
	}
	socket, err := listenUDP(listen)
	if err != nil {
		store.lock.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Endpoint{
		timers: cfg.Timers, remaining: max(65536, cfg.VerifyHorizon),
		name: cfg.Name, maxPeers: cfg.MaxPeers,
		noSave: cfg.DisablePeerPersistence, noUpgrade: cfg.DisableDirectUpgrade,
		relayOnly: cfg.RelayOnly,
		names:     names, dnsWake: make(chan struct{}, 1), answers: make(map[string][]netip.Addr),
		events: make(chan Event, 256),
		local:  local, store: store, socket: socket, cover: newCover(cfg.Timers), ctx: ctx, cancel: cancel,
		changed: make(chan struct{}), cookieKey: random(48),
		allowPeer:                     cfg.AllowPeer,
		authPeer:                      cfg.AuthPeer,
		waitingAuth:                   make(map[ID]*waitingAuthEntry),
		relayAuthWait:                 make(map[route]time.Time),
		enableCommunityRelays:         cfg.EnableCommunityRelays,
		allowNonGlobalCommunityRelays: cfg.AllowNonGlobalCommunityRelays,
		communityCatalog:              make(map[communityKey]*communityCandidate),
		communityDirReqs:              make(map[communityDirKey]communityDirReq),
		communityProbes:               make(map[communityProbeKey]time.Time),
		peers:                         make(map[ID]*peer), listeners: make(map[uint16]*listener),
		relays: make(map[route]*relay), fragments: make(map[assemblyKey]*assembly),
		budget: 64, refill: time.Now(),
	}
	if err = e.configurePeers(cfg); err != nil {
		e.Close()
		return nil, err
	}
	e.mu.Lock()
	e.reconfigure()
	e.mu.Unlock()
	e.wg.Go(e.receive)
	e.wg.Go(e.run)
	e.wg.Go(e.resolve)
	return e, nil
}

func (e *Endpoint) ID() ID          { return e.local.id }
func (e *Endpoint) Address() string { return e.ID().Address() }

type waitingAuthEntry struct {
	nextRetryAt   time.Time
	nextRequestAt time.Time
	retryAfter    time.Duration
	lastReply     time.Time
	replyPath     route
	replyNonce    []byte
	remote        bool
}

func (e *Endpoint) authDecision(id ID) AuthDecision {
	if e.authPeer != nil {
		return e.authPeer(id)
	}
	if e.allowPeer != nil && !e.allowPeer(id) {
		return DenyAuth()
	}
	return AllowAuth()
}

func (e *Endpoint) allowed(id ID) bool {
	return e.authDecision(id).Kind == AuthAllow
}

func (e *Endpoint) isWaitingAuth(id ID, now time.Time) bool {
	w := e.waitingAuth[id]
	return w != nil && now.Before(w.nextRetryAt)
}

func (e *Endpoint) reapWaitingAuth(now time.Time) {
	for id, w := range e.waitingAuth {
		if !now.Before(w.nextRetryAt) {
			delete(e.waitingAuth, id)
		}
	}
	for r, until := range e.relayAuthWait {
		if !now.Before(until) {
			delete(e.relayAuthWait, r)
		}
	}
}

func (e *Endpoint) resolveAuthWait(target time.Time, now time.Time) (time.Duration, time.Time) {
	if target.IsZero() {
		d := e.timers.clampAuthWait(0)
		return d, now.Add(d)
	}
	raw := target.Sub(now)
	d := e.timers.clampAuthWait(raw)
	if raw == d {
		return d, target
	}
	return d, now.Add(d)
}

func (e *Endpoint) recordWaitingAuth(id ID, retry time.Duration, nextAt time.Time, now time.Time, replyPath route, replyNonce []byte, remote bool) bool {
	retry = e.timers.clampAuthWait(retry)
	nextRetry := now.Add(retry)
	var shouldEmit, canReply bool
	if cur := e.waitingAuth[id]; cur != nil {
		expired := !now.Before(cur.nextRetryAt)
		canReply = cur.lastReply.IsZero() || now.Sub(cur.lastReply) >= e.timers.authWaitReplyCooldown()
		if expired || cur.remote != remote {
			cur.nextRetryAt = nextRetry
			cur.nextRequestAt = nextAt
			cur.retryAfter = retry
			cur.remote = remote
		}
		if replyPath.addr.IsValid() {
			cur.replyPath = replyPath
		}
		if len(replyNonce) > 0 {
			cur.replyNonce = append([]byte(nil), replyNonce...)
		}
		if canReply {
			cur.lastReply = now
		}
		shouldEmit = expired
	} else {
		if len(e.waitingAuth) >= e.timers.authWaitMaxTracked() {
			e.reapWaitingAuth(now)
		}
		if len(e.waitingAuth) >= e.timers.authWaitMaxTracked() {
			var oldestID ID
			var oldestAt time.Time
			for k, v := range e.waitingAuth {
				if oldestAt.IsZero() || v.nextRetryAt.Before(oldestAt) {
					oldestID, oldestAt = k, v.nextRetryAt
				}
			}
			delete(e.waitingAuth, oldestID)
		}
		var nonceCopy []byte
		if len(replyNonce) > 0 {
			nonceCopy = append([]byte(nil), replyNonce...)
		}
		e.waitingAuth[id] = &waitingAuthEntry{
			nextRetryAt:   nextRetry,
			nextRequestAt: nextAt,
			retryAfter:    retry,
			lastReply:     now,
			replyPath:     replyPath,
			replyNonce:    nonceCopy,
			remote:        remote,
		}
		shouldEmit, canReply = true, true
	}
	if shouldEmit {
		entry := e.waitingAuth[id]
		e.emitWaitingAuth(id, entry.nextRequestAt, entry.retryAfter)
	}
	return canReply
}

func (e *Endpoint) sendWaitingAuth(r route, nonce []byte, retry time.Duration, nextAt time.Time, status w.AuthWaitStatus) {
	retryMs := uint32(0)
	if retry > 0 {
		ms := retry.Milliseconds()
		if ms > int64(^uint32(0)) {
			retryMs = ^uint32(0)
		} else {
			retryMs = uint32(ms)
		}
	}
	var nextMs uint64
	if !nextAt.IsZero() && nextAt.UnixMilli() > 0 {
		nextMs = uint64(nextAt.UnixMilli())
	}
	e.send(r, &w.Packet{WaitingAuth: &w.WaitingAuth{
		Nonce:         nonce,
		Peer:          e.local.id[:],
		RetryAfterMs:  retryMs,
		NextRequestMs: nextMs,
		Status:        status,
	}})
}

func (e *Endpoint) deferInboundPeer(id ID, target time.Time, nonce []byte, r route, now time.Time) {
	retry, nextAt := e.resolveAuthWait(target, now)
	if e.recordWaitingAuth(id, retry, nextAt, now, r, nonce, false) && len(nonce) > 0 {
		entry := e.waitingAuth[id]
		e.sendWaitingAuth(r, nonce, entry.retryAfter, entry.nextRequestAt, w.AuthWaitStatus_AUTH_WAIT_PENDING)
	}
}

func (e *Endpoint) handleWaitingAuth(path route, fromRelay *relay, msg *w.WaitingAuth) {
	if msg == nil || len(msg.Peer) != 48 || (len(msg.Nonce) != 16 && len(msg.Nonce) != 32) {
		return
	}
	sender := ID(msg.Peer)
	if sender == (ID{}) || sender == e.local.id {
		return
	}
	now := time.Now()

	// Case 1: Bare WaitingAuth from a relay replying to our HELLO/BIND.
	if fromRelay != nil {
		if len(msg.Nonce) != 16 {
			return
		}
		key := [16]byte(msg.Nonce)
		_, matchesQuery := fromRelay.pending[key]
		cur := e.waitingAuth[sender]
		matchesWait := cur != nil && cur.remote && bytes.Equal(cur.replyNonce, msg.Nonce)
		if !matchesQuery && !matchesWait {
			return
		}
		if msg.Status == w.AuthWaitStatus_AUTH_WAIT_READY {
			delete(e.relayAuthWait, fromRelay.route)
			delete(e.waitingAuth, sender)
			fromRelay.next = time.Time{}
			fromRelay.retryRegistration = time.Time{}
			clear(fromRelay.schedules)
			e.refresh(fromRelay, now)
			return
		}
		retry := e.timers.clampAuthWait(time.Duration(msg.RetryAfterMs) * time.Millisecond)
		nextAt := now.Add(retry)
		e.relayAuthWait[fromRelay.route] = nextAt
		e.recordWaitingAuth(sender, retry, nextAt, now, route{}, msg.Nonce, true)
		return
	}

	// Case 2: Peer-to-peer WaitingAuth (direct UDP or relayed Forward.inner).
	p := e.peers[sender]
	if p != nil && p.current.valid() {
		return
	}
	enrollMatch := len(msg.Nonce) == 16 && p != nil && len(p.nonce) == 16 && bytes.Equal(p.nonce, msg.Nonce)
	hsMatch := len(msg.Nonce) == 32 && p != nil && ((p.hs != nil && bytes.Equal(p.hs.nonce, msg.Nonce)) || bytes.Equal(p.lastHSNonce, msg.Nonce))
	cur := e.waitingAuth[sender]
	wakeupMatch := msg.Status == w.AuthWaitStatus_AUTH_WAIT_READY && cur != nil && cur.remote && bytes.Equal(cur.replyNonce, msg.Nonce)
	if !enrollMatch && !hsMatch && !wakeupMatch {
		return
	}
	if msg.Status == w.AuthWaitStatus_AUTH_WAIT_READY {
		delete(e.waitingAuth, sender)
		if p != nil {
			p.lastEnroll = time.Time{}
			p.lastTry = time.Time{}
			e.enroll(p)
			if p.hs == nil && p.key != nil && initiator(e.ID(), p.id) {
				e.startHandshake(p, p.primary)
			}
		}
		return
	}
	retry := e.timers.clampAuthWait(time.Duration(msg.RetryAfterMs) * time.Millisecond)
	nextAt := now.Add(retry)
	e.recordWaitingAuth(sender, retry, nextAt, now, route{}, msg.Nonce, true)
	if p != nil && !p.current.valid() {
		if p.hs != nil {
			p.lastHSNonce = append([]byte(nil), p.hs.nonce...)
			p.hs = nil
			p.pending = nil
		}
		p.lastEnroll = nextAt
		p.lastTry = nextAt
	}
}

// listenUDP binds [::] for both families, or for IPv4 alone where IPv6 is
// disabled.
func listenUDP(addr netip.AddrPort) (*net.UDPConn, error) {
	network := "udp4"
	if addr.Addr() == netip.IPv6Unspecified() {
		network = "udp"
	} else if addr.Addr().Is6() {
		network = "udp6"
	}
	socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(addr))
	if err != nil && network == "udp" && !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.EACCES) {
		any4 := netip.AddrPortFrom(netip.IPv4Unspecified(), addr.Port())
		return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(any4))
	}
	return socket, err
}

// reaches reports whether a UDP socket bound to local can send to ip.
func reaches(local netip.AddrPort, ip netip.Addr) bool {
	ip = ip.Unmap()
	return local.Addr().Unmap().Is4() == ip.Is4() || ip.Is4() && local.Addr() == netip.IPv6Unspecified()
}

func (e *Endpoint) LocalAddr() netip.AddrPort { return e.socket.LocalAddr().(*net.UDPAddr).AddrPort() }

func (e *Endpoint) signal() { close(e.changed); e.changed = make(chan struct{}) }
func (e *Endpoint) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	for _, p := range e.peers {
		if p.current.valid() {
			e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_CLOSE, []byte{0}))
		}
	}
	e.closed = true
	close(e.events)
	e.cancel()
	e.socket.Close()
	for _, p := range e.peers {
		p.current = nil
		clear(p.outbound)
		p.contact = nil
		p.ek = nil
		p.failStreams(net.ErrClosed)
	}
	e.signal()
	e.mu.Unlock()
	e.wg.Wait()
	return e.store.lock.Close()
}

func (e *Endpoint) forgetPeer(id ID) {
	delete(e.peers, id)
	for _, r := range e.relays {
		delete(r.schedules, id)
	}
}

func (e *Endpoint) peerFor(id ID, pinned bool) *peer {
	if id == e.local.id || id == (ID{}) {
		return nil
	}
	if p := e.peers[id]; p != nil {
		p.pinned = p.pinned || pinned
		return p
	}
	if len(e.peers) >= e.maxPeers {
		return nil
	}
	// A fresh starting ID prevents a restarted peer from aliasing a live
	// stream or a recent close on the other endpoint.
	first := binary.BigEndian.Uint64(random(8)) &^ 1
	if initiator(e.local.id, id) {
		first |= 1
	} else if first == 0 {
		first = 2
	}
	p := &peer{targets: targets{}, id: id, pinned: pinned, closed: make(map[uint64]closedStream), synTokens: maxStreams,
		lastRefill: time.Now(), lastHeard: time.Now(), nonce: random(16), routes: make(map[route]time.Time),
		challenges: make(map[route]challenge), streams: make(map[uint64]*Conn), nextID: first}
	p.floor, p.err = e.store.loadFloor(id)
	e.peers[id] = p
	return p
}

// Dial opens a reliable bidirectional stream. Direct UDP endpoints are supplied
// separately from the identity. The context covers both the session and stream handshakes.
func (e *Endpoint) Dial(ctx context.Context, address string, port uint16, direct ...string) (net.Conn, error) {
	if port == 0 {
		return nil, errors.New("invalid virtual port")
	}
	p, err := e.Connect(ctx, address, direct...)
	if err != nil {
		return nil, err
	}
	return e.dialPort(ctx, p, port)
}

// Connect establishes an authenticated session for messages or later streams.
func (e *Endpoint) Connect(ctx context.Context, address string, direct ...string) (ID, error) {
	d, err := parseDestination(address, direct)
	if err != nil {
		return ID{}, err
	}
	if err = ctx.Err(); err != nil {
		return ID{}, err
	}
	if d.id == e.ID() {
		return ID{}, errors.New("cannot dial self")
	}
	if e.relayOnly && len(direct) > 0 {
		return ID{}, errors.New("direct addresses disabled in relay-only mode")
	}
	for t := range d.targets {
		if ip, err := netip.ParseAddr(t.host); err == nil && !e.relayOnly && t.kind == "direct" && !reaches(e.LocalAddr(), ip) {
			return ID{}, errors.New("direct address and UDP listener use different address families")
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ID{}, net.ErrClosed
	}
	if dec := e.authDecision(d.id); dec.Kind == AuthDeny {
		return ID{}, ErrPeerForbidden
	} else if dec.Kind == AuthWaiting {
		now := time.Now()
		retry, nextAt := e.resolveAuthWait(dec.NextRequestAt, now)
		e.recordWaitingAuth(d.id, retry, nextAt, now, route{}, nil, false)
	}
	if d.contact == nil {
		p := e.peers[d.id]
		if p == nil || !p.pinned || p.ek == nil {
			return ID{}, errContactRequired
		}
	}
	p := e.peerFor(d.id, false)
	if p == nil {
		return ID{}, errors.New("peer limit reached")
	}
	startDisconnects := p.disconnects
	p.waiters++
	defer func() {
		p.waiters--
		if !p.pinned && p.waiters == 0 && p.current == nil {
			clear(p.outbound)
			e.forgetPeer(p.id)
			e.reconfigure()
		}
	}()
	if p.current.valid() {
		clear(d.secret)
		d.secret = nil
	}
	p.apply(d, e.relayOnly)
	if len(d.targets) > 0 {
		e.reconfigure()
	}
	if !p.current.valid() {
		e.discover(p)
		e.enroll(p)
	}
	for !p.current.valid() {
		if e.closed {
			return ID{}, net.ErrClosed
		}
		if e.authDecision(d.id).Kind == AuthDeny {
			return ID{}, ErrPeerForbidden
		}
		if p.disconnects != startDisconnects {
			return ID{}, ErrDisconnected
		}
		if p.err != nil {
			return ID{}, p.err
		}
		if err = e.waitContext(ctx); err != nil {
			return ID{}, err
		}
	}
	return d.id, nil
}

func (e *Endpoint) waitContext(ctx context.Context) error {
	ch := e.changed
	e.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-ch:
	}
	e.mu.Lock()
	return ctx.Err()
}

func (e *Endpoint) dialPort(ctx context.Context, id ID, port uint16) (net.Conn, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, net.ErrClosed
	}
	p := e.peers[id]
	if p == nil || !p.current.valid() {
		return nil, ErrDisconnected
	}
	if len(p.streams) >= maxStreams {
		return nil, errors.New("stream limit reached")
	}
	stream := e.newConn(p, p.nextID, port, true)
	p.nextID += 2
	stream.sendOpen()
	for !stream.open && stream.err == nil {
		if err := e.waitContext(ctx); err != nil {
			stream.abort(err, true)
			return nil, err
		}
	}
	if stream.err != nil {
		return nil, stream.err
	}
	return stream, nil
}

func (e *Endpoint) receive() {
	e.receiveUDP(e.socket.ReadFromUDPAddrPort)
}

func (e *Endpoint) receiveUDP(read func([]byte) (int, netip.AddrPort, error)) {
	for {
		var b [coverDatagram + 1]byte
		n, addr, err := read(b[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if datagramError(err) {
				// Only that datagram failed and it is consumed. Read the next one.
				if e.ctx.Err() != nil {
					return
				}
				continue
			}
			select {
			case <-e.ctx.Done():
				return
			case <-time.After(e.timers.udpRetryDelay()):
				continue
			}
		}
		// A socket for both families reports IPv4 senders as ::ffff:a.b.c.d.
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		// Take the mesh packet out of its QUIC short header.
		raw, reply := e.cover.incoming(addr, b[:n], time.Now())
		if reply != nil {
			// Answer a greeting like a QUIC server, or a probe.
			e.socket.WriteToUDPAddrPort(reply, addr)
		}
		if len(raw) == 0 || len(raw) > mtu {
			continue
		}
		e.ingest(route{addr: addr}, raw)
	}
}

func (e *Endpoint) ingest(path route, raw []byte) {
	pkt := packet(raw)
	if pkt == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if pkt.RelaysReply != nil {
		e.handleRelaysReply(path, pkt.RelaysReply, time.Now())
		return
	}
	if !path.tcp && pkt.Challenge != nil && e.handleCommunityProbeChallenge(path.addr, pkt.Challenge, time.Now()) {
		return
	}
	var report *w.Forward
	if relay := e.relays[path]; relay != nil {
		if path.tcp {
			relay.health = 0
			if pkt.Forward != nil {
				relay.health = 1
			}
		}
		if pkt.Forward == nil {
			e.relayPacket(relay, pkt)
			return
		}
		f := pkt.Forward
		report = f
		if len(f.Circuit) != 16 || f.Ttl > 4 {
			return
		}
		path.circuit = [16]byte(f.Circuit)
		if !path.relayed() {
			return
		}
		raw = f.Inner
		pkt = packet(raw)
		if pkt == nil {
			return
		}
	} else if path.tcp || e.relayOnly {
		return
	}
	switch {
	case pkt.WaitingAuth != nil:
		e.handleWaitingAuth(path, nil, pkt.WaitingAuth)
	case pkt.Record != nil:
		e.receiveRecord(path, pkt.Record, raw, report)
	case pkt.Probe != nil || pkt.Cookie != nil || pkt.Fragment != nil:
		e.handshakePacket(path, pkt)
	default:
		e.enrollment(path, pkt)
	}
}

func (e *Endpoint) run() {
	ticker := time.NewTicker(e.timers.TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-ticker.C:
			e.mu.Lock()
			if e.closed {
				e.mu.Unlock()
				return
			}
			e.flushEvents()
			e.reapWaitingAuth(now)
			if now.Sub(e.refill) >= time.Second {
				e.budget = 64
				e.refill = now
			}
			for k, a := range e.fragments {
				if now.Sub(a.start) > 5*time.Second {
					delete(e.fragments, k)
				}
			}
			for _, r := range e.relays {
				e.refresh(r, now)
			}
			e.tickCommunityRelays(now)
			for _, p := range e.peers {
				e.tick(p, now)
				for _, s := range p.streams {
					s.tick(now)
				}
			}
			e.mu.Unlock()
		}
	}
}

func (e *Endpoint) send(r route, p *w.Packet) { e.transmit(r, p.Marshal()) }
func (e *Endpoint) transmit(r route, raw []byte) bool {
	if e.closed || !r.addr.IsValid() || len(raw) == 0 {
		return false
	}
	forward := r.relayed()
	if forward {
		raw = (&w.Packet{Forward: &w.Forward{Ttl: 4, Circuit: r.circuit[:], Inner: raw}}).Marshal()
		r.circuit = [16]byte{}
		if e.relays[r] == nil {
			return false
		}
	} else if e.relayOnly && e.relays[r] == nil {
		return false
	}
	if len(raw) > mtu {
		return false
	}
	if r.tcp {
		if relay := e.relays[r]; relay != nil {
			select {
			case relay.out <- raw:
				if forward && relay.health == 0 {
					relay.health = 1
				}
				return true
			default:
			}
		}
		return false
	}
	// Every datagram leaves under a QUIC short header, after a greeting when
	// the flow is new, and in two parts while the path is not known to carry
	// a full one.
	greeting, packets := e.cover.outgoing(r.addr, raw, time.Now())
	if greeting != nil {
		e.socket.WriteToUDPAddrPort(greeting, r.addr)
	}
	sent := len(packets) > 0
	for _, packet := range packets {
		if _, err := e.socket.WriteToUDPAddrPort(packet, r.addr); err != nil {
			sent = false
		}
	}
	return sent
}
