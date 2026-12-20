package ncmesh

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func waitFor(t *testing.T, ctx context.Context, f func() bool) {
	t.Helper()
	for !f() {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func event(t *testing.T, ctx context.Context, e *Endpoint, kind EventKind) Event {
	t.Helper()
	for {
		select {
		case v, ok := <-e.Events():
			if !ok {
				t.Fatal("endpoint closed")
			}
			if v.Kind == kind {
				return v
			}
		case <-ctx.Done():
			t.Fatalf("waiting for event %d: %v", kind, ctx.Err())
		}
	}
}

func TestDNS(t *testing.T) {
	a := netip.MustParseAddr("127.0.0.1")
	b := netip.MustParseAddr("127.0.0.2")
	v6 := netip.IPv6Loopback()
	e := testPeer(t, Config{})
	e.mu.Lock()
	defer e.mu.Unlock()
	var err error
	e.names, err = relayNames([]string{"udp://ONE.test:443", "two.test:443", "one.test:443"}, nil, e.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	p := e.peerFor(ID{1}, true)
	if err = p.targets.add("one.test:9999", "direct"); err != nil {
		t.Fatal(err)
	}
	e.reconfigure()
	e.applyAnswers("one.test", []netip.Addr{a, b, b, v6})
	e.applyAnswers("two.test", []netip.Addr{b})
	e.updateRoutes()
	if len(e.answers["one.test"]) != 3 || len(e.relays) != 2 || len(p.routes) != 2 {
		t.Fatal("answer set or family filtering")
	}
	e.applyAnswers("one.test", nil)
	e.applyAnswers("one.test", []netip.Addr{{}, netip.IPv4Unspecified()})
	if len(e.answers["one.test"]) != 3 {
		t.Fatal("lost last good answer")
	}
	p.primary = route{addr: netip.AddrPortFrom(b, 9999)}
	e.applyAnswers("one.test", []netip.Addr{a})
	e.updateRoutes()
	if len(e.relays) != 2 || len(p.routes) != 1 || p.primary.addr.IsValid() {
		t.Fatal("shared relay or retired direct address")
	}
	e.applyAnswers("two.test", []netip.Addr{a})
	e.updateRoutes()
	if len(e.relays) != 1 {
		t.Fatal("stale relay")
	}
	e.names = targets{}
	e.reconfigure()
	if len(e.answers) != 1 || len(e.relays) != 0 {
		t.Fatal("stale name")
	}
	for _, bad := range []string{"127.0.0.1:0", "0.0.0.0:80", "1.2.3.400:1", "-bad.test:123", "not a name:10", "a..test:1", "[::1]:90"} {
		if _, err := relayNames([]string{bad}, nil, e.LocalAddr()); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, raw := range []string{"127.0.0.1:1", "10.0.0.2:1", "169.254.169.254:1", "100.73.0.2:1", "[fe80::1]:1", "[::1]:2"} {
		if safeHint(netip.MustParseAddrPort(raw), netip.MustParseAddrPort("192.0.2.20:1"), true) {
			t.Errorf("unsafe relay candidate %s", raw)
		}
	}
}

func TestPrivateAddressAndReopen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dirA, dirB := t.TempDir(), t.TempDir()
	a := testPeer(t, Config{StateDir: dirA})
	b := testPeer(t, Config{StateDir: dirB})
	address := b.PrivateAddress(true)
	if _, err := a.Connect(ctx, address); err != nil {
		t.Fatal(err)
	}
	// The address keeps working for more peers.
	third := testPeer(t, Config{})
	if _, err := third.Connect(ctx, address); err != nil {
		t.Fatal(err)
	}
	// A public ID alone never pairs.
	fourth := testPeer(t, Config{})
	if _, err := fourth.Connect(ctx, b.ShareableAddress(true)); !errors.Is(err, errContactRequired) {
		t.Fatalf("paired with a public ID: %v", err)
	}
	if err := a.ClosePeer(b.ID(), 42); err != nil {
		t.Fatal(err)
	}
	if event(t, ctx, b, PeerClosed).Reason != 42 {
		t.Fatal("close reason")
	}
	a.Close()
	b.Close()
	aa := testPeer(t, Config{StateDir: dirA})
	bb := testPeer(t, Config{StateDir: dirB})
	if aa.ID() != a.ID() || bb.ID() != b.ID() || !bytes.Equal(aa.PublicKey(), a.PublicKey()) {
		t.Fatal("identity changed")
	}
	roundTrip(t, aa, bb, 1, strings.Replace(bb.LocalAddr().String(), "127.0.0.1", "localhost", 1))
}

func TestMessageRekeyAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	a := testPeer(t, Config{})
	b := testPeer(t, Config{Peers: []PeerConfig{{PublicKey: a.ContactKeys()}}})
	l, err := b.Listen(77)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	context.AfterFunc(ctx, func() { l.Close() })
	c, err := a.Dial(ctx, testShare(t, b), 77, b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	until, _ := ctx.Deadline()
	d.SetDeadline(until)
	before := event(t, ctx, b, PeerConnected)
	if !before.Peer.Connected || before.Peer.Transport != Direct {
		t.Fatal("status")
	}
	if err = a.SendBatch(b.ID(), [][]byte{{1}, nil}); err == nil {
		t.Fatal("accepted empty message")
	}
	if err = a.SendMessage(b.ID(), make([]byte, 8193)); err == nil {
		t.Fatal("excess payload")
	}
	data := random(8192)
	if err = a.SendBatch(b.ID(), [][]byte{data, {2}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(event(t, ctx, b, MessageReceived).Payload, data) || !bytes.Equal(event(t, ctx, b, MessageReceived).Payload, []byte{2}) {
		t.Fatal("message order or contents")
	}
	for _, local := range []*Endpoint{a, b} {
		remote := b
		if local == b {
			remote = a
		}
		sid := func() []byte {
			local.mu.Lock()
			defer local.mu.Unlock()
			p := local.peers[remote.ID()]
			if p.current == nil {
				return nil
			}
			return p.current.sid
		}
		old := sid()
		if err = local.RekeyPeer(remote.ID()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, ctx, func() bool { return len(sid()) != 0 && !bytes.Equal(sid(), old) })
		if _, err = c.Write([]byte("X")); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(d, data[:1]); err != nil || data[0] != 'X' {
			t.Fatal("stream after rekey", err)
		}
		// Both ends stop probing once the peer confirms the stream.
		waitFor(t, ctx, func() bool {
			for _, s := range []*Conn{c.(*Conn), d.(*Conn)} {
				s.e.mu.Lock()
				confirmed := !s.confirmPeer && s.err == nil
				s.e.mu.Unlock()
				if !confirmed {
					return false
				}
			}
			return true
		})
	}
	if err = b.ClosePeer(a.ID(), 7); err != nil {
		t.Fatal(err)
	}
	if event(t, ctx, a, PeerClosed).Reason != 7 {
		t.Fatal("close reason")
	}
	if _, err = c.Read(data); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("read after peer close: %v", err)
	}

	// A Rust client restarts its stream counter when it restarts its mux.
	// Reuse the same ID before the old session's final ACK cache would expire.
	a.mu.Lock()
	a.peers[b.ID()].nextID = c.(*Conn).id
	a.mu.Unlock()
	fresh, err := a.Dial(ctx, b.Address(), 77, b.LocalAddr().String())
	if err != nil {
		t.Fatal("reusing stream ID after close:", err)
	}
	defer fresh.Close()
	incoming, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer incoming.Close()
	incoming.SetDeadline(until)
	if _, err := fresh.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(incoming, data[:4]); err != nil || string(data[:4]) != "next" {
		t.Fatal("replacement stream", err)
	}
}

// The client restarts while the server still holds its session. The server's
// idle stream must fail without waiting for the session to expire.
func TestRestartBeforeExpiry(t *testing.T) {
	for _, first := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		dir := t.TempDir()
		a, b := testPeer(t, Config{StateDir: dir}), testPeer(t, Config{})
		for initiator(a.ID(), b.ID()) != first {
			b.Close()
			b = testPeer(t, Config{})
		}
		l, err := b.Listen(77)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		context.AfterFunc(ctx, func() { l.Close() })
		until, _ := ctx.Deadline()
		open := func(a *Endpoint) net.Conn {
			t.Helper()
			c, err := a.Dial(ctx, testShare(t, b), 77, b.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			d, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			d.SetDeadline(until)
			if _, err := c.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(d, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			return d
		}
		old := open(a)
		listen := a.LocalAddr().String()
		// Exit without sending a close.
		a.mu.Lock()
		a.peers[b.ID()].current = nil
		a.mu.Unlock()
		a.Close()

		a = testPeer(t, Config{StateDir: dir, Listen: listen})
		if !first {
			// Only the server can start a handshake in this role.
			if err := b.RekeyPeer(a.ID()); err != nil {
				t.Fatal(err)
			}
		}
		fresh := open(a)
		if _, err := old.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("stream of the old process: %v", err)
		}
		fresh.SetReadDeadline(time.Now())
		if _, err := fresh.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("new stream: %v", err)
		}
	}
}

// An idle peer stays connected because it answers pings. A silent one loses
// its session and streams long before the session would expire.
func TestSilentPeerTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	a, b := testPeer(t, Config{}), testPeer(t, Config{})
	l, err := b.Listen(77)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	context.AfterFunc(ctx, func() { l.Close() })
	if _, err := a.Dial(ctx, testShare(t, b), 77, b.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	d, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// Look silent for a minute, as after a suspend. The peer still answers.
	b.mu.Lock()
	p := b.peers[a.ID()]
	sid := p.current.sid
	p.lastAlive = time.Now().Add(-time.Minute)
	b.mu.Unlock()
	d.SetReadDeadline(time.Now().Add(b.timers.PeerTimeout + time.Second))
	if _, err := d.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("idle stream: %v", err)
	}
	b.mu.Lock()
	same := p.current != nil && bytes.Equal(p.current.sid, sid)
	b.mu.Unlock()
	if !same {
		t.Fatal("idle peer lost its session")
	}
	// Exit without sending a close.
	a.mu.Lock()
	a.peers[b.ID()].current = nil
	a.mu.Unlock()
	a.Close()
	start := time.Now()
	d.SetReadDeadline(time.Time{})
	context.AfterFunc(ctx, func() { d.SetReadDeadline(time.Now()) })
	if _, err := d.Read(make([]byte, 1)); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("stream of a silent peer: %v", err)
	}
	if took := time.Since(start); took > b.timers.PeerTimeout+time.Second {
		t.Fatalf("noticed a silent peer after %v", took)
	}
	if event(t, ctx, b, PeerClosed).Peer.ID != a.ID() {
		t.Fatal("close event")
	}
}

func TestChunkReassembly(t *testing.T) {
	s := session{}
	data := random(8192)
	for _, i := range []int{4, 5, 0, 3, 7, 2, 6, 1} {
		part := encodeChunk(12, data, i)
		if s.join(44, part) != nil {
			t.Fatal("wrong record accepted")
		}
		got := s.join(uint64(12+i), part)
		if i != 1 && got != nil || i == 1 && !bytes.Equal(got, data) {
			t.Fatal("reassembly")
		}
	}
}

func TestLoss(t *testing.T) {
	// Forward traffic only through this socket. Lose an M2 fragment and a
	// stream record, then duplicate a ciphertext during recovery.
	a := testPeer(t, Config{DisableDirectUpgrade: true})
	b := testPeer(t, Config{DisableDirectUpgrade: true})
	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	type faults struct{ flight, stream, duplicate bool }
	result := make(chan faults, 1)
	go func() {
		var f faults
		defer func() { result <- f }()
		seen := newCover(Timers{})
		for {
			var raw [coverDatagram]byte
			n, from, err := proxy.ReadFromUDPAddrPort(raw[:])
			if err != nil {
				return
			}
			dst := a.LocalAddr()
			if from == dst {
				dst = b.LocalAddr()
			}
			// Look inside a short header, and join the two parts of a
			// packet: losing the second part loses the packet. Greetings,
			// first parts, probes and their answers pass as they are.
			inner, _ := seen.incoming(from, raw[:n], time.Now())
			v := packet(inner)
			if v == nil {
				proxy.WriteToUDPAddrPort(raw[:n], dst)
				continue
			}
			size := n
			n = len(inner)
			if !f.flight && v.Fragment != nil && v.Fragment.Flight == 2 {
				f.flight = true
				continue
			}
			if v.Record != nil && v.Record.RecordType == 3 && n > 950 {
				if !f.stream {
					f.stream = true
					continue
				}
				if !f.duplicate {
					proxy.WriteToUDPAddrPort(raw[:size], dst)
					f.duplicate = true
				}
			}
			proxy.WriteToUDPAddrPort(raw[:size], dst)
		}
	}()
	roundTrip(t, a, b, 1, proxy.LocalAddr().String())
	proxy.Close()
	if f := <-result; f != (faults{true, true, true}) {
		t.Fatalf("faults not applied %+v", f)
	}
}

// Losing an EnrollPush while the initiator already started M1 must retry
// enrollment within ~700 ms rather than waiting 12 s for the handshake to expire.
func TestEnrollPushLossRecoversWhileInitiating(t *testing.T) {
	a := testPeer(t, Config{DisableDirectUpgrade: true})
	b := testPeer(t, Config{DisableDirectUpgrade: true})
	for !initiator(a.ID(), b.ID()) {
		b.Close()
		b = testPeer(t, Config{DisableDirectUpgrade: true})
	}
	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	dropped := make(chan bool, 1)
	go func() {
		lost, sawM1 := false, false
		defer func() { dropped <- lost && sawM1 }()
		seen := newCover(Timers{})
		for {
			var raw [coverDatagram]byte
			n, from, err := proxy.ReadFromUDPAddrPort(raw[:])
			if err != nil {
				return
			}
			dst := a.LocalAddr()
			if from == dst {
				dst = b.LocalAddr()
			}
			inner, _ := seen.incoming(from, raw[:n], time.Now())
			if v := packet(inner); v != nil {
				if v.Fragment != nil && v.Fragment.Flight == w.Flight_FLIGHT_M1 {
					sawM1 = true
				}
				// Drop the first chunk of every initial EnrollPush until M1 is
				// already in flight, so the peer lacks our key while p.hs != nil.
				if !sawM1 && v.EnrollPush != nil && v.EnrollPush.Part == firstSealed {
					lost = true
					continue
				}
			}
			proxy.WriteToUDPAddrPort(raw[:n], dst)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := a.Connect(ctx, testShare(t, b), proxy.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	proxy.Close()
	if !<-dropped {
		t.Fatal("EnrollPush drop not triggered")
	}
}

func TestRuntimeRelays(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	udp, tcp := rustRelay(t, ctx)
	a := testPeer(t, Config{RelayOnly: true})
	b := testPeer(t, Config{RelayOnly: true})
	if err := a.SetRelays([]string{udp}, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRelay(udp, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Connect(ctx, testShare(t, b)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.ShareableAddress(true), "direct=") {
		t.Fatal("direct hint in relay-only URI")
	}
	for _, e := range []*Endpoint{a, b} {
		e.mu.Lock()
		for _, p := range e.peers {
			for path := range p.routes {
				if !path.relayed() {
					t.Error("direct peer probe in relay-only mode")
				}
			}
		}
		e.mu.Unlock()
	}
	if err := a.SetRelays(nil, []string{tcp}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, func() bool { s, _ := a.PeerStatus(b.ID()); return s.Transport == RelayedTCP })
	roundTrip(t, a, b, 3)
}

func TestRelayUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	udp, _ := rustRelay(t, ctx)
	a := testPeer(t, Config{Relays: []string{delayedUDP(t, udp)}})
	b := testPeer(t, Config{Relays: []string{udp}})
	if _, err := a.Connect(ctx, testShare(t, b)); err != nil {
		t.Fatal(err)
	}
	if first := event(t, ctx, a, PeerConnected).Peer; first.Transport != Relayed || len(first.RelayHops) != 1 {
		t.Fatal("expected relay bootstrap with its one-hop report")
	}
	waitFor(t, ctx, func() bool { s, _ := a.PeerStatus(b.ID()); return s.Transport == Direct })
	if direct, _ := a.PeerStatus(b.ID()); len(direct.RelayHops) != 0 {
		t.Fatal("stale relay after direct upgrade")
	}
	for _, e := range []*Endpoint{a, b} {
		// Simulate network policy dropping all direct traffic.
		e.mu.Lock()
		e.relayOnly = true
		e.mu.Unlock()
	}
	waitFor(t, ctx, func() bool { s, _ := a.PeerStatus(b.ID()); return s.Transport == Relayed })
	roundTrip(t, a, b, 2)
}

func FuzzWire(f *testing.F) {
	f.Add([]byte{0x08, 0x00, 0x12, 0xff})
	f.Add((&w.Packet{Forward: &w.Forward{Circuit: make([]byte, 16), Inner: []byte{0x80}}}).Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > mtu {
			return
		}
		p := packet(b)
		if p != nil && !slices.Equal(p.Marshal(), b) && !slices.Equal(append([]byte{8, 0}, p.Marshal()...), b) {
			t.Fatal("packet changed")
		}
		_ = readSegment(b)
		_ = new(session).join(0, b)
	})
}

func TestIdleRegistrationRetriesOnce(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	addr := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	e := testPeer(t, Config{Relays: []string{addr.String()}, Timers: Timers{DiscoveryFastInterval: time.Second, DiscoveryKeepaliveInterval: time.Minute}})
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.relays[route{addr: addr}]
	if len(r.pending) != 1 {
		t.Fatal("missing initial registration")
	}
	due := r.retryRegistration
	e.refresh(r, due.Add(-time.Millisecond))
	if len(r.pending) != 1 {
		t.Fatal("early retry")
	}
	e.refresh(r, due)
	e.refresh(r, due.Add(time.Second))
	if len(r.pending) != 2 {
		t.Fatal("expected exactly one retry")
	}
	e.refresh(r, r.next)
	due = r.retryRegistration
	for nonce := range r.pending {
		e.relayPacket(r, &w.Packet{Peers: &w.Peers{Nonce: nonce[:], Circuit: make([]byte, 16), Peer: make([]byte, 48)}})
	}
	e.refresh(r, due)
	if len(r.pending) != 0 {
		t.Fatal("acknowledged registration retried")
	}
}

func TestDiscoveryPreservesProbeDeadline(t *testing.T) {
	active := route{addr: netip.MustParseAddrPort("192.0.2.1:443"), circuit: [16]byte{1}}
	direct := route{addr: netip.MustParseAddrPort("192.0.2.2:2345")}
	relay := route{addr: active.addr, circuit: [16]byte{2}}
	now := time.Now()
	p := peer{samples: measurements{enabled: true, next: now.Add(pathSampleInterval)}, routes: make(map[route]time.Time)}
	m := &p.samples
	p.addRoute(direct, now.Add(time.Minute))
	if m.next.After(now) {
		t.Fatal("first candidate should wake an idle sampler")
	}
	if got, ok := m.nextAlternate(active, []route{direct}, 1); !ok || got != direct {
		t.Fatal("expected a direct challenger")
	}
	var responder measurements
	for round := range 2 {
		a, b := random(16), random(16)
		m.next = now.Add(pathSampleInterval)
		m.pair = [2]pathProbe{{path: active, nonce: a, sent: now}, {path: direct, nonce: b, sent: now}}
		if !responder.allowPong(now.Add(time.Millisecond)) || !responder.allowPong(now.Add(35*time.Millisecond)) {
			t.Fatal("second pair was sent before the peer could reply")
		}
		m.echo(direct, b, now.Add(2*time.Millisecond))
		m.candidatesChanged()
		if m.next != now.Add(pathSampleInterval) {
			t.Fatal("in-flight sample interrupted")
		}
		end := now.Add(70 * time.Millisecond)
		winner, ok := m.echo(active, a, end)
		if round == 1 {
			if !ok || winner != direct {
				t.Fatal("missing confirmation")
			}
			break
		}
		p.addRoute(relay, now.Add(time.Minute))
		if ok || m.next != end.Add(pathConfirmInterval) {
			t.Fatal("new relay interrupted the confirmation interval")
		}
		if got, ok := m.nextAlternate(active, []route{direct, relay}, 1); !ok || got != direct {
			t.Fatal("confirmation used another candidate")
		}
		now = m.next
	}
}

func TestIndependentProbeRotation(t *testing.T) {
	active := route{addr: netip.MustParseAddrPort("192.0.2.1:443"), circuit: [16]byte{42}}
	direct := route{addr: netip.MustParseAddrPort("192.0.2.2:2345")}
	paths := []route{direct}
	for id := 1; id <= 16; id++ {
		paths = append(paths, route{addr: active.addr, circuit: [16]byte{byte(id)}})
	}
	var m measurements
	for _, relay := range paths[1:] {
		for _, want := range []route{direct, relay} {
			if got, ok := m.nextAlternate(active, paths, 1); !ok || got != want {
				t.Fatal("direct and relay candidates must rotate independently")
			}
		}
	}
	m.confirming = [2]route{active, direct}
	if got, ok := m.nextAlternate(active, paths[1:], 0); !ok || got != paths[1] || m.confirming != [2]route{} {
		t.Fatal("retired direct path remained eligible for confirmation")
	}
	if _, ok := m.nextAlternate(active, nil, 0); ok {
		t.Fatal("no paths to measure")
	}
}

func TestPairedPathMeasurements(t *testing.T) {
	active := route{addr: netip.MustParseAddrPort("192.0.2.1:443"), circuit: [16]byte{1}}
	alternate := route{addr: netip.MustParseAddrPort("192.0.2.2:443")}
	now := time.Now()
	m := measurements{}
	for round := range 2 {
		a, b := random(16), random(16)
		m.pair = [2]pathProbe{{path: active, nonce: a, sent: now}, {path: alternate, nonce: b, sent: now}}
		if _, ok := m.echo(alternate, a, now.Add(time.Millisecond)); ok || m.pair[1].rtt != 0 {
			t.Fatal("nonce accepted from another path")
		}
		if _, ok := m.echo(active, a, now.Add(30*time.Millisecond)); ok {
			t.Fatal("single sample was sufficient")
		}
		path, ok := m.echo(alternate, b, now.Add(5*time.Millisecond))
		if ok != (round == 1) || ok && path != alternate {
			t.Fatal("paired result")
		}
		now = now.Add(time.Second)
	}
}

func TestMalformedPackets(t *testing.T) {
	raw := (&w.Packet{Probe: &w.Probe{Nonce: random(32), Commitment: random(48), Padding: make([]byte, 71)}}).Marshal()
	if packet(raw) == nil || packet(append([]byte{8, 0}, raw...)) == nil {
		t.Fatal("version zero")
	}
	for _, bad := range [][]byte{append([]byte{8, 1}, raw...), append(bytes.Clone(raw), raw...), raw[:len(raw)-1], make([]byte, 1201), {0xff, 0xff}, {8, 0}} {
		if packet(bad) != nil {
			t.Fatal("accepted malformed packet")
		}
	}
}

// An address holder can seal an introduction naming any sender. It must not
// replace the key of a peer that is still being dialed.
func TestIntroductionKeepsDialedKey(t *testing.T) {
	a := testPeer(t, Config{})
	b := testPeer(t, Config{DisableAutoConnect: true})
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	target, err := parseDestination(b.PrivateAddress(false), nil)
	if err != nil {
		t.Fatal(err)
	}
	introduce := func(ek *mlkem.EncapsulationKey768) {
		nonce := random(16)
		keys := append(bytes.Clone(a.local.public), ek.Bytes()...)
		box := target.contact.seal(nonce, a.ID(), b.ID(), keys)
		for i := range introParts {
			push := &w.EnrollPush{Sender: a.local.id[:], Nonce: nonce, Part: firstSealed + w.SealedPart(i),
				Chunk: box[i*introPartSize : (i+1)*introPartSize]}
			push.Tag = sealedTag(target.secret, push, b.ID())
			b.receiveSealed(route{}, push)
		}
	}
	real := a.local.dk.EncapsulationKey()
	b.mu.Lock()
	defer b.mu.Unlock()
	introduce(real)
	p := b.peers[a.ID()]
	if p == nil || p.pinned || !bytes.Equal(p.ek.Bytes(), real.Bytes()) {
		t.Fatal("introduction was not accepted")
	}
	introduce(other.EncapsulationKey())
	if !bytes.Equal(p.ek.Bytes(), real.Bytes()) {
		t.Fatal("a later introduction replaced the key")
	}
	p.ek, p.contact = nil, &contact{p.key, real}
	introduce(other.EncapsulationKey())
	if p.ek != nil {
		t.Fatal("an introduction replaced the dialed contact")
	}
}

func TestWrongContactDoesNotPair(t *testing.T) {
	a := testPeer(t, Config{})
	b := testPeer(t, Config{})
	address := b.PrivateAddress(true)
	dest, err := parseDestination(address, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	// A valid but unissued share for the same signing identity.
	if dest.id != b.ID() || dest.contact == nil {
		t.Fatal("missing verification key")
	}
	b.mu.Lock()
	invalid := b.share(true, privateAddress(b.local.public, other.EncapsulationKey().Bytes()))
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err = a.Connect(ctx, invalid); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if len(b.AllStatuses()) != 0 {
		t.Fatal("invalid address created an authorized peer")
	}
	retry, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if _, err = a.Connect(retry, address); err != nil {
		t.Fatal("invalid attempt blocked the valid address", err)
	}
}

// Add 15 ms in each direction without changing the forwarded packets.
func delayedUDP(t *testing.T, server string) string {
	t.Helper()
	target := netip.MustParseAddrPort(server)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	go func() {
		var client netip.AddrPort
		for {
			var data [coverDatagram]byte
			n, from, err := sock.ReadFromUDPAddrPort(data[:])
			if err != nil {
				return
			}
			dst := target
			if from == target {
				dst = client
			} else {
				if client.IsValid() && from != client {
					continue
				}
				client = from
			}
			time.AfterFunc(15*time.Millisecond, func() { sock.WriteToUDPAddrPort(data[:n], dst) })
		}
	}()
	return sock.LocalAddr().String()
}

func TestEqualACKRecordOrder(t *testing.T) {
	e := &Endpoint{changed: make(chan struct{})}
	p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn)}
	c := e.newConn(p, 1, 1, true)
	c.open = true
	receive := func(s *session, number uint64, advertised uint32) {
		payload := (&w.Stream{Protocol: protocol, StreamId: 1, Flags: ack, Sequence: 1, AckNext: 1, Window: advertised}).Marshal()
		chunk := &w.Chunk{Channel: w.Channel_CHANNEL_CHUNK, Base: number, Total: uint32(len(payload)), Payload: payload}
		e.receiveData(p, s, route{}, number, chunk.Marshal())
	}
	receive(p.current, 11, 0)
	receive(p.current, 10, window)
	if c.peerWindow != 0 {
		t.Error("old ACK reopened a newer closed window")
	}
	receive(p.current, 13, window)
	receive(p.current, 12, 0)
	if c.peerWindow != window {
		t.Error("old ACK closed a newer open window")
	}
	old := p.current
	p.current = &session{sid: []byte{2}}
	receive(p.current, 0, 3)
	receive(old, 14, 0)
	if c.peerWindow != 3 {
		t.Error("retired session replaced the current window")
	}
}

func TestLossScoring(t *testing.T) {
	var loss probeLoss
	for i, want := range []uint32{0, 31, 61, 57, 53} {
		loss.observe(i == 0 || i > 2)
		if got := loss.scoreMS(0); got != want {
			t.Fatalf("step %d got %v", i, got)
		}
	}
	relay := route{addr: netip.MustParseAddrPort("192.0.2.1:443"), circuit: [16]byte{1}}
	direct := route{addr: netip.MustParseAddrPort("192.0.2.2:2345")}
	for _, paths := range [][2]route{{direct, relay}, {relay, direct}} {
		m := measurements{}
		now := time.Now()
		for i := range 5 {
			a, b := random(16), random(16)
			m.pair = [2]pathProbe{{path: paths[0], nonce: a, sent: now}, {path: paths[1], nonce: b, sent: now}}
			if i != 2 {
				m.echo(paths[0], a, now.Add(10*time.Millisecond))
			}
			delay := 10 * time.Millisecond
			if i >= 2 {
				delay = 20 * time.Millisecond
			}
			path, ok := m.echo(paths[1], b, now.Add(delay))
			if ok != (i == 4) || ok && path != paths[1] {
				t.Fatalf("wrong path choice at round %d", i)
			}
			now = now.Add(3 * time.Second)
			m.expireRound(now)
		}
	}
}

// A responsive direct link can lose the paired comparison to a quicker relay.
func TestFasterRelayBeatsDirect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	udp, _ := rustRelay(t, ctx)
	cfg := Config{DisableDirectUpgrade: true, Timers: Timers{
		DirectDeadTimeout: time.Minute, DiscoveryKeepaliveInterval: 500 * time.Millisecond,
	}}
	a := testPeer(t, cfg)

	b := testPeer(t, cfg)
	slow := delayedUDP(t, b.LocalAddr().String())
	if _, err := a.Connect(ctx, testShare(t, b), slow); err != nil {
		t.Fatal(err)
	}
	if got := event(t, ctx, a, PeerConnected).Peer; got.Transport != Direct || got.Endpoint.String() != slow {
		t.Fatalf("expected direct bootstrap, got %v", got.Transport)
	}
	for _, p := range []*Endpoint{a, b} {
		if err := p.AddRelay(udp, false); err != nil {
			t.Fatal(err)
		}
	}
	if got := event(t, ctx, a, PeerMigrated).Peer; got.Transport != Relayed {
		t.Fatalf("expected faster relay, got %v", got.Transport)
	}
	roundTrip(t, a, b, 19)
}
