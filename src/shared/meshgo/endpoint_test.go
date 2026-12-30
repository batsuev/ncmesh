package ncmesh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func testPeer(t *testing.T, c Config) *Endpoint {
	t.Helper()
	if c.StateDir == "" {
		c.StateDir = t.TempDir()
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:0"
	}
	e, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func testShare(t *testing.T, b *Endpoint) string {
	t.Helper()
	return b.PrivateAddress(false)
}

func roundTrip(t *testing.T, a, b *Endpoint, port uint16, addrs ...string) {
	t.Helper()
	l, err := b.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	addr := b.Address()
	a.mu.Lock()
	paired := a.peers[b.ID()] != nil && a.peers[b.ID()].pinned
	a.mu.Unlock()
	if !paired {
		addr = testShare(t, b)
	}
	left, err := a.Dial(ctx, addr, port, addrs...)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	right, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	if right.RemoteAddr().(Addr).ID != a.ID() {
		t.Fatal("wrong authenticated remote ID")
	}
	left.SetDeadline(time.Now().Add(5 * time.Second))
	right.SetDeadline(time.Now().Add(5 * time.Second))
	data := random(350000)
	done := make(chan error, 1)
	go func() { _, err := left.Write(data); done <- err }()
	got := make([]byte, len(data))
	if _, err = io.ReadFull(right, got); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil || !bytes.Equal(got, data) {
		t.Fatalf("transfer: %v", err)
	}
	if _, err = right.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(left, got[:2]); err != nil || string(got[:2]) != "ok" {
		t.Fatalf("reply: %v", err)
	}
	left.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
	if _, err = left.Read(got); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
	left.SetReadDeadline(time.Now().Add(time.Second))
	right.Close()
	if _, err = left.Read(got); err != io.EOF {
		t.Fatalf("expected FIN, got %v", err)
	}
}

func TestDirect(t *testing.T) {
	a := testPeer(t, Config{})
	b := testPeer(t, Config{})
	roundTrip(t, a, b, PortNormFS, b.LocalAddr().String())
	roundTrip(t, b, a, PortWeb)
}

func TestIdentityAndShutdown(t *testing.T) {
	dir := t.TempDir()
	a := testPeer(t, Config{StateDir: dir})
	if b, err := Open(Config{StateDir: dir}); err == nil {
		b.Close()
		t.Fatal("second writer")
	}
	l, err := a.Listen(1)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := l.Accept(); result <- err }()
	a.Close()
	if err = <-result; !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	reopened := testPeer(t, Config{StateDir: dir})
	if a.ID() != reopened.ID() {
		t.Fatal("identity changed")
	}
	id, err := ParseAddress(a.Address())
	if id != a.ID() || err != nil {
		t.Fatal("Mesh URI")
	}
	if _, err = ParseAddress(a.Address() + "?direct=bad"); err == nil {
		t.Fatal("accepted hints")
	}
}

func TestRejectStandaloneSeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "identity.seed"), make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if e, err := Open(Config{StateDir: dir}); err == nil {
		e.Close()
		t.Fatal("accepted signing-only store")
	}
	for _, name := range []string{".crypto_seed", "identity.pub"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("changed the signing-only store")
		}
	}
}

func TestPrivateContactFormat(t *testing.T) {
	issuer := testPeer(t, Config{})
	uri := issuer.PrivateAddress(false)
	encoded := strings.TrimPrefix(uri, "ncmesh://")
	for _, old := range []string{"mesh://" + encoded, issuer.Address() + "?invite=unused", issuer.Address() + "?token=unused"} {
		if _, err := parseDestination(old, nil); err == nil {
			t.Fatal("accepted retired address format")
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != 3147 || len(encoded) != 4196 {
		t.Fatal("wrong private address encoding")
	}
	defer clear(raw)
	d, err := parseDestination(uri, nil)
	if err != nil || d.id != issuer.ID() || d.contact == nil || !bytes.Equal(d.contact.verify.Bytes(), issuer.PublicKey()) {
		t.Fatal("private address did not identify issuer")
	}
	if _, err := parsePin(issuer.PublicKey()); err == nil {
		t.Fatal("accepted signing-only pin")
	}
	raw[1] = 2
	if _, err := parseDestination(base64.RawURLEncoding.EncodeToString(raw), nil); err == nil {
		t.Fatal("accepted an unknown contact version")
	}
	raw[1] = 1
	clear(raw[len(raw)-len(d.contact.ek.Bytes()):])
	if _, err := parseDestination(base64.RawURLEncoding.EncodeToString(raw), nil); err == nil {
		t.Fatal("accepted empty encapsulation key")
	}
}

func TestDenied(t *testing.T) {
	a, b := testPeer(t, Config{}), testPeer(t, Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := a.Dial(ctx, b.Address(), 1, b.LocalAddr().String()); !errors.Is(err, errContactRequired) {
		t.Fatal(err)
	}
}

func TestAllowPeerHookAndDisconnectPeer(t *testing.T) {
	var allowB atomic.Bool
	allowB.Store(false)

	a := testPeer(t, Config{})
	b := testPeer(t, Config{
		AllowPeer: func(id ID) AuthDecision {
			return AllowIf(id != a.ID() || allowB.Load())
		},
	})

	// DisconnectPeer on an unknown peer is idempotent.
	if err := b.DisconnectPeer(ID{0x55}, 1); err != nil {
		t.Fatalf("DisconnectPeer unknown peer failed: %v", err)
	}

	// Outbound connect hook rejects locally before dialing.
	a.SetAllowPeer(func(id ID) AuthDecision { return AllowIf(id != b.ID()) })
	if _, err := a.Connect(t.Context(), testShare(t, b), b.LocalAddr().String()); !errors.Is(err, ErrPeerForbidden) {
		t.Fatalf("expected ErrPeerForbidden on outbound connect, got %v", err)
	}
	a.SetAllowPeer(nil)

	// Inbound connect hook on b blocks a from enrolling/connecting.
	shortCtx, cancelShort := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancelShort()
	if _, err := a.Connect(shortCtx, testShare(t, b), b.LocalAddr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout while b forbids a, got %v", err)
	}
	if st, ok := b.PeerStatus(a.ID()); ok && st.Connected {
		t.Fatalf("forbidden peer unexpectedly connected")
	}

	// Allow a on b and open two concurrent streams.
	allowB.Store(true)
	l1, err := b.Listen(21)
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := b.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	c1, err := a.Dial(ctx, testShare(t, b), 21, b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	s1, err := l1.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	c2, err := a.Dial(ctx, testShare(t, b), 22, b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	s2, err := l2.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	if _, err := c1.Write([]byte("hi1")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(s1, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("hi2")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(s2, buf); err != nil {
		t.Fatal(err)
	}

	// Ban a on b and break all connections with a.
	allowB.Store(false)
	if err := b.DisconnectPeer(a.ID(), 9); err != nil {
		t.Fatal(err)
	}
	if st, ok := b.PeerStatus(a.ID()); ok && st.Connected {
		t.Fatalf("peer still connected after DisconnectPeer")
	}

	// Both streams on b and a must break immediately.
	s1.SetReadDeadline(time.Now().Add(3 * time.Second))
	s2.SetReadDeadline(time.Now().Add(3 * time.Second))
	c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	for name, conn := range map[string]net.Conn{"s1": s1, "s2": s2, "c1": c1, "c2": c2} {
		if _, err := conn.Read(buf); err == nil {
			t.Fatalf("stream %s did not break after DisconnectPeer", name)
		}
	}

	// Banned peer cannot reconnect even with previously saved keys.
	retryCtx, cancelRetry := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancelRetry()
	if _, err := a.Connect(retryCtx, testShare(t, b), b.LocalAddr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected banned peer reconnect to fail, got %v", err)
	}
	if st, ok := b.PeerStatus(a.ID()); ok && st.Connected {
		t.Fatalf("banned peer reconnected unexpectedly")
	}
}

func TestResponderRedialsByIDAfterDisconnect(t *testing.T) {
	a, b := testPeer(t, Config{}), testPeer(t, Config{})
	if !initiator(a.ID(), b.ID()) {
		a, b = b, a
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := b.Connect(ctx, testShare(t, a), a.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	// Both sides must have committed the pairing before disconnecting.
	select {
	case ev := <-a.Events():
		if ev.Kind != PeerConnected {
			t.Fatalf("unexpected event: %v", ev.Kind)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := b.DisconnectPeer(a.ID(), 1); err != nil {
		t.Fatal(err)
	}
	if err := a.DisconnectPeer(b.ID(), 1); err != nil {
		t.Fatal(err)
	}
	// Only the responder dials. Its enrollment probe must wake the initiator.
	if _, err := b.Connect(ctx, a.Address(), a.LocalAddr().String()); err != nil {
		t.Fatalf("redial with saved contact: %v", err)
	}
}

func TestHalfCloseAndBackpressure(t *testing.T) {
	a := testPeer(t, Config{})
	b := testPeer(t, Config{})
	l, err := b.Listen(11)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	context.AfterFunc(ctx, func() { l.Close() })
	c, err := a.Dial(ctx, testShare(t, b), 11, b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	limit, _ := ctx.Deadline()
	d.SetDeadline(limit)
	c.SetDeadline(limit)
	c.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
	data := random(2 * window * segmentSize)
	n, err := c.Write(data)
	if n == 0 || n > window*segmentSize || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("missing backpressure after %d bytes: %v", n, err)
	}
	c.SetWriteDeadline(limit)
	if err = c.(*Conn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(data); !errors.Is(err, net.ErrClosed) {
		t.Fatal("write after FIN")
	}
	got, err := io.ReadAll(d)
	if err != nil || !bytes.Equal(data[:n], got) {
		t.Fatal("partial transfer", err)
	}
	if _, err = io.WriteString(d, "ok"); err != nil {
		t.Fatal(err)
	}
	if err = d.(*Conn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "ok" {
		t.Fatal("half close", err)
	}
}

func TestIPv6(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	probe.Close()
	a := testPeer(t, Config{Listen: "[::1]:0"})
	b := testPeer(t, Config{Listen: "[::1]:0"})
	roundTrip(t, a, b, 1, b.LocalAddr().String())
}

func TestUDPReadErrorBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e := &Endpoint{ctx: ctx}
		start := time.Now()
		calls := 0
		e.receiveUDP(func([]byte) (int, netip.AddrPort, error) {
			if time.Since(start) != time.Duration(calls)*e.timers.udpRetryDelay() {
				t.Fatal("immediate or delayed retry")
			}
			calls++
			if calls == 3 {
				cancel()
			}
			return 0, netip.AddrPort{}, errors.New("temporary read failure")
		})
		if calls != 3 || time.Since(start) != 2*e.timers.udpRetryDelay() {
			t.Fatal("cancel did not interrupt retry")
		}
		e.ctx = context.Background()
		e.receiveUDP(func([]byte) (int, netip.AddrPort, error) {
			calls++
			if calls > 4 {
				t.Fatal("retried a closed socket")
			}
			return 0, netip.AddrPort{}, net.ErrClosed
		})
	})
}

func TestUnspecifiedIPv6ListenerServesBothFamilies(t *testing.T) {
	a := testPeer(t, Config{Listen: "[::]:0"})
	hosts := []string{"127.0.0.1"}
	if !a.LocalAddr().Addr().Is4() {
		hosts = append(hosts, "[::1]")
	}
	for _, host := range hosts {
		b := testPeer(t, Config{Listen: host + ":0"})
		roundTrip(t, a, b, 1, b.LocalAddr().String())
		c := testPeer(t, Config{Listen: host + ":0"})
		roundTrip(t, c, a, 2, netip.AddrPortFrom(c.LocalAddr().Addr(), a.LocalAddr().Port()).String())
	}
}

func TestAddCommunityRelaysGuardsAndPreservesSeeds(t *testing.T) {
	seedUDP := "127.0.0.1:47620"
	seedTCP := "127.0.0.1:443"
	e := testPeer(t, Config{
		Listen:    "127.0.0.1:0",
		Relays:    []string{seedUDP},
		TCPRelays: []string{seedTCP},
	})

	// 1. Rejects non-global / special / port-0 addresses by default.
	rejected, err := e.AddCommunityRelays([]CommunityRelay{
		{Addr: netip.MustParseAddrPort("127.0.0.1:47621"), TCP: false},
		{Addr: netip.MustParseAddrPort("10.0.0.5:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("192.168.1.5:443"), TCP: true},
		{Addr: netip.MustParseAddrPort("100.64.1.2:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("169.254.1.2:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("198.51.100.1:0"), TCP: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rejected != 0 {
		t.Fatalf("expected 0 non-global relays admitted, got %d", rejected)
	}

	// 2. Enforces /24 diversity and maxCommunityUDPRelays() == 4.
	udpAdded, err := e.AddCommunityRelays([]CommunityRelay{
		{Addr: netip.MustParseAddrPort("198.51.100.1:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("198.51.100.2:47620"), TCP: false}, // same /24
		{Addr: netip.MustParseAddrPort("198.51.101.1:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("198.51.102.1:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("198.51.103.1:47620"), TCP: false},
		{Addr: netip.MustParseAddrPort("198.51.104.1:47620"), TCP: false}, // over cap
	})
	if err != nil {
		t.Fatal(err)
	}
	if udpAdded != e.timers.maxCommunityUDPRelays() {
		t.Fatalf("expected %d UDP community relays, got %d", e.timers.maxCommunityUDPRelays(), udpAdded)
	}

	// 3. Enforces /24 + /48 diversity and maxCommunityTCPRelays() == 2.
	tcpAdded, err := e.AddCommunityRelays([]CommunityRelay{
		{Addr: netip.MustParseAddrPort("[2001:db8:1::1]:443"), TCP: true},
		{Addr: netip.MustParseAddrPort("[2001:db8:1::2]:443"), TCP: true}, // same /48
		{Addr: netip.MustParseAddrPort("[2001:db8:2::1]:443"), TCP: true},
		{Addr: netip.MustParseAddrPort("[2001:db8:3::1]:443"), TCP: true}, // over cap
	})
	if err != nil {
		t.Fatal(err)
	}
	if tcpAdded != e.timers.maxCommunityTCPRelays() {
		t.Fatalf("expected %d TCP community relays, got %d", e.timers.maxCommunityTCPRelays(), tcpAdded)
	}

	// 4. Pinned seeds remain intact alongside community relays.
	e.mu.Lock()
	if e.relays[route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}] == nil {
		e.mu.Unlock()
		t.Fatal("pinned UDP seed was displaced")
	}
	if e.relays[route{addr: netip.MustParseAddrPort(seedTCP), tcp: true}] == nil {
		e.mu.Unlock()
		t.Fatal("pinned TCP seed was displaced")
	}
	if e.relays[route{addr: netip.MustParseAddrPort("198.51.100.1:47620"), tcp: false}] == nil {
		e.mu.Unlock()
		t.Fatal("admitted community UDP relay missing")
	}
	if e.relays[route{addr: netip.MustParseAddrPort("198.51.100.2:47620"), tcp: false}] != nil {
		e.mu.Unlock()
		t.Fatal("same-/24 duplicate community UDP relay should not be present")
	}
	e.mu.Unlock()

	// 5. SetCommunityRelays rotates out offline relays for fresh online ones
	//    without touching pinned seeds.
	freshUDP := netip.MustParseAddrPort("198.51.110.1:47620")
	freshTCP := netip.MustParseAddrPort("[2001:db8:10::1]:443")
	kept, err := e.SetCommunityRelays([]CommunityRelay{
		{Addr: freshUDP, TCP: false},
		{Addr: freshTCP, TCP: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if kept != 2 {
		t.Fatalf("expected 2 community relays after rotation, got %d", kept)
	}
	e.mu.Lock()
	if e.relays[route{addr: netip.MustParseAddrPort("198.51.100.1:47620"), tcp: false}] != nil {
		e.mu.Unlock()
		t.Fatal("retired community UDP relay should have been removed")
	}
	if e.relays[route{addr: freshUDP, tcp: false}] == nil || e.relays[route{addr: freshTCP, tcp: true}] == nil {
		e.mu.Unlock()
		t.Fatal("fresh community relays missing after rotation")
	}
	if e.relays[route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}] == nil || e.relays[route{addr: netip.MustParseAddrPort(seedTCP), tcp: true}] == nil {
		e.mu.Unlock()
		t.Fatal("pinned seeds were displaced during rotation")
	}
	e.mu.Unlock()

	// 6. Clearing community relays still preserves pinned seeds.
	cleared, err := e.SetCommunityRelays(nil)
	if err != nil || cleared != 0 {
		t.Fatalf("expected 0 after clear, got %d (%v)", cleared, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.relays[route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}] == nil || e.relays[route{addr: netip.MustParseAddrPort(seedTCP), tcp: true}] == nil {
		t.Fatal("pinned seeds were displaced on clear")
	}
}

func TestCommunityProbeAndPickHysteresisAndTimeout(t *testing.T) {
	seedUDP := "127.0.0.1:47620"
	e := testPeer(t, Config{
		Listen:                "127.0.0.1:0",
		Relays:                []string{seedUDP},
		EnableCommunityRelays: true,
	})

	now := time.Now()
	put := func(s string, rtt uint32) netip.AddrPort {
		ap := netip.MustParseAddrPort(s)
		e.communityCatalog[communityKey{addr: ap, tcp: false}] = &communityCandidate{
			addr:       ap,
			rttMS:      rtt,
			hasRTT:     true,
			lastProbed: now,
			lastSeen:   now,
		}
		return ap
	}

	e.mu.Lock()
	a120 := put("198.51.100.1:47620", 120)
	a90 := put("198.51.101.1:47620", 90)
	put("198.51.102.1:47620", 80)
	put("198.51.103.1:47620", 60)
	e.reconcileCommunityRelays(now)
	if len(e.communityUDP) != 4 {
		e.mu.Unlock()
		t.Fatalf("expected 4 UDP relays, got %d", len(e.communityUDP))
	}

	// Marginal challenger (115ms vs worst 120ms) is ignored by hysteresis.
	a115 := put("198.51.104.1:47620", 115)
	e.reconcileCommunityRelays(now)
	if slices.Contains(e.communityUDP, a115) {
		e.mu.Unlock()
		t.Fatal("marginal challenger should not displace active relay")
	}

	// Much faster challenger (25ms vs worst 120ms) wins and swaps out 120ms.
	a25 := put("198.51.105.1:47620", 25)
	e.reconcileCommunityRelays(now)
	if !slices.Contains(e.communityUDP, a25) || slices.Contains(e.communityUDP, a120) {
		e.mu.Unlock()
		t.Fatalf("expected 25ms challenger to displace 120ms relay: %v", e.communityUDP)
	}

	// Probe timeout evicts a90 while preserving pinned seed.
	e.communityProbes[communityProbeKey{addr: a90, nonce: [16]byte{9}}] = now
	e.tickCommunityRelays(now.Add(e.timers.communityProbeTimeout() + 10*time.Millisecond))
	if slices.Contains(e.communityUDP, a90) {
		e.mu.Unlock()
		t.Fatal("timed-out community relay should have been evicted")
	}
	if e.relays[route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}] == nil {
		e.mu.Unlock()
		t.Fatal("pinned seed was displaced")
	}
	e.mu.Unlock()
}

func TestCommunityRelaysCappedInHintsOrder(t *testing.T) {
	seedUDP := "127.0.0.1:47620"
	e := testPeer(t, Config{
		Listen: "127.0.0.1:0",
		Relays: []string{seedUDP},
	})
	c1 := netip.MustParseAddrPort("198.51.100.1:47620")
	c2 := netip.MustParseAddrPort("198.51.101.1:47620")
	c3 := netip.MustParseAddrPort("198.51.102.1:47620")
	n, err := e.AddCommunityRelays([]CommunityRelay{
		{Addr: c1, TCP: false},
		{Addr: c2, TCP: false},
		{Addr: c3, TCP: false},
	})
	if err != nil || n != 3 {
		t.Fatalf("expected 3 community relays admitted, got %d (%v)", n, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.timers.maxHintCommunityRelays() != 2 {
		t.Fatalf("unexpected hint cap: %d", e.timers.maxHintCommunityRelays())
	}
	if !e.isPinnedSeedRoute(route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}) {
		t.Fatal("pinned seed route not recognized")
	}
	if e.isPinnedSeedRoute(route{addr: c1, tcp: false}) {
		t.Fatal("community relay must not be classified as pinned seed")
	}
}

func TestRelaysReplyMACAndTCPFailureRotation(t *testing.T) {
	seedUDP := "127.0.0.1:47620"
	e := testPeer(t, Config{
		Listen:                "127.0.0.1:0",
		Relays:                []string{seedUDP},
		EnableCommunityRelays: true,
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	seedRoute := route{addr: netip.MustParseAddrPort(seedUDP), tcp: false}
	tok := [16]byte{0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42}
	nonce := [16]byte{0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17}

	enc := func(s string) []byte {
		ap := netip.MustParseAddrPort(s)
		return (&w.Endpoint{Ip: ap.Addr().AsSlice(), Port: uint32(ap.Port())}).Marshal()
	}
	t1 := netip.MustParseAddrPort("198.51.100.1:443")
	t2 := netip.MustParseAddrPort("198.51.101.1:443")
	t3 := netip.MustParseAddrPort("198.51.102.1:443")
	tcpRaw := [][]byte{enc(t1.String()), enc(t2.String()), enc(t3.String())}

	// 1. Forged MAC must be rejected.
	e.communityDirReqs[communityDirKey{relay: seedRoute, nonce: nonce}] = communityDirReq{sent: now, token: tok}
	e.handleRelaysReply(seedRoute, &w.RelaysReply{
		Nonce: nonce[:],
		Tcp:   tcpRaw[:1],
		Mac:   bytes.Repeat([]byte{0xff}, 16),
	}, now)
	if len(e.communityCatalog) != 0 {
		t.Fatalf("forged RelaysReply MAC must be rejected, got %d entries", len(e.communityCatalog))
	}

	// 2. Valid MAC admits all 3 TCP candidates and activates top 2.
	e.communityDirReqs[communityDirKey{relay: seedRoute, nonce: nonce}] = communityDirReq{sent: now, token: tok}
	mac := relaysReplyMAC(tok, nonce, nil, tcpRaw, nil, nil)
	e.handleRelaysReply(seedRoute, &w.RelaysReply{
		Nonce: nonce[:],
		Tcp:   tcpRaw,
		Mac:   mac[:],
	}, now)
	if !slices.Equal(e.communityTCP, []netip.AddrPort{t1, t2}) {
		t.Fatalf("expected [t1 t2], got %v", e.communityTCP)
	}

	// 3. Failure on t1 rotates t1 out in favor of healthy t3.
	e.communityCatalog[communityKey{addr: t1, tcp: true}].failures = 1
	e.reconcileCommunityRelays(now)
	if slices.Contains(e.communityTCP, t1) || !slices.Contains(e.communityTCP, t2) || !slices.Contains(e.communityTCP, t3) {
		t.Fatalf("expected failed t1 to rotate out for t3, got %v", e.communityTCP)
	}
}

func copyDirWithoutLock(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0700); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == ".store.lock" {
			continue
		}
		sp := filepath.Join(src, entry.Name())
		dp := filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			copyDirWithoutLock(t, sp, dp)
			continue
		}
		data, err := os.ReadFile(sp)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dp, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDuplicateIdentityLiveSessionProtectedAndSilentTakeover(t *testing.T) {
	// Part 1: live session is protected from a cloned duplicate on a different port.
	s1Dir := t.TempDir()
	s1 := testPeer(t, Config{StateDir: s1Dir})
	c := testPeer(t, Config{})
	for !initiator(s1.ID(), c.ID()) {
		c.Close()
		c = testPeer(t, Config{})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if _, err := s1.Connect(ctx, testShare(t, c), c.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	if err := s1.SendMessage(c.ID(), []byte("alive-before")); err != nil {
		t.Fatal(err)
	}
	waitMsg := func(ep *Endpoint, want string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case ev := <-ep.Events():
				if ev.Kind == MessageReceived && string(ev.Payload) == want {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for message %q", want)
			}
		}
	}
	waitMsg(c, "alive-before")
	statusBefore, _ := c.PeerStatus(s1.ID())

	s2Dir := t.TempDir()
	copyDirWithoutLock(t, s1Dir, s2Dir)
	s2 := testPeer(t, Config{StateDir: s2Dir})
	if s2.ID() != s1.ID() {
		t.Fatalf("cloned store produced different ID")
	}

	shortCtx, cancelShort := context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer cancelShort()
	_, _ = s2.Connect(shortCtx, c.Address(), c.LocalAddr().String())

	// Responder C must have emitted PeerDuplicateDetected and kept floor intact.
	dupSeen := false
	deadline := time.After(3 * time.Second)
	for !dupSeen {
		select {
		case ev := <-c.Events():
			if ev.Kind == PeerDuplicateDetected && ev.Peer.ID == s1.ID() && ev.DuplicateEndpoint == s2.LocalAddr() {
				dupSeen = true
			}
		case <-deadline:
			t.Fatal("expected PeerDuplicateDetected event on live session")
		}
	}
	statusAfter, _ := c.PeerStatus(s1.ID())
	if !statusAfter.Connected || statusAfter.Floor != statusBefore.Floor {
		t.Fatalf("live session floor/state disrupted: before=%+v after=%+v", statusBefore, statusAfter)
	}
	if err := s1.SendMessage(c.ID(), []byte("alive-after")); err != nil {
		t.Fatal(err)
	}
	waitMsg(c, "alive-after")
	s2.Close()
	s1.Close()
	c.Close()

	// Part 2: past DuplicateGuard (silent session), takeover succeeds and notifies old path with CloseReasonSessionReplaced.
	s1Dir2 := t.TempDir()
	s1b := testPeer(t, Config{StateDir: s1Dir2})
	cb := testPeer(t, Config{Timers: Timers{DuplicateGuard: time.Nanosecond}})
	for !initiator(s1b.ID(), cb.ID()) {
		cb.Close()
		cb = testPeer(t, Config{Timers: Timers{DuplicateGuard: time.Nanosecond}})
	}
	if _, err := s1b.Connect(ctx, testShare(t, cb), cb.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	s2Dir2 := t.TempDir()
	copyDirWithoutLock(t, s1Dir2, s2Dir2)
	s2b := testPeer(t, Config{StateDir: s2Dir2})
	if _, err := s2b.Connect(ctx, cb.Address(), cb.LocalAddr().String()); err != nil {
		t.Fatalf("expected silent takeover to succeed: %v", err)
	}
	deadline2 := time.After(5 * time.Second)
	for {
		select {
		case ev := <-s1b.Events():
			if ev.Kind == PeerClosed && ev.Peer.ID == cb.ID() && ev.Reason == CloseReasonSessionReplaced {
				return
			}
		case <-deadline2:
			t.Fatal("expected old session to receive CloseReasonSessionReplaced")
		}
	}
}

func TestWaitingAuthWireAndImmediateWakeup(t *testing.T) {
	var approved atomic.Bool
	b := testPeer(t, Config{
		AllowPeer: func(ID) AuthDecision {
			if approved.Load() {
				return AllowAuth()
			}
			return WaitingAuth()
		},
	})
	a := testPeer(t, Config{})

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()

	shareB := testShare(t, b)
	connectErr := make(chan error, 1)
	go func() {
		_, err := a.Connect(ctx, shareB, b.LocalAddr().String())
		connectErr <- err
	}()

	// A should receive WaitingAuth over the wire with the default 2s retry interval.
	deadline := time.After(4 * time.Second)
	var gotWait Event
	for {
		select {
		case ev := <-a.Events():
			if ev.Kind == PeerWaitingAuth && ev.Peer.ID == b.ID() {
				gotWait = ev
				goto waited
			}
		case err := <-connectErr:
			t.Fatalf("Connect returned before WaitingAuth: %v", err)
		case <-deadline:
			t.Fatal("timed out waiting for PeerWaitingAuth event on A")
		}
	}
waited:
	if gotWait.RetryAfter != 2*time.Second {
		t.Fatalf("RetryAfter = %v, want 2s", gotWait.RetryAfter)
	}
	stA, ok := a.PeerStatus(b.ID())
	if !ok || stA.Connected || stA.State != StateWaitingAuth || stA.NextAuthRetry <= 0 || stA.NextAuthRetry > 2*time.Second {
		t.Fatalf("unexpected A PeerStatus while waiting: ok=%v st=%+v", ok, stA)
	}
	stB, ok := b.PeerStatus(a.ID())
	if !ok || stB.Connected || stB.State != StateWaitingAuth || stB.NextAuthRetry <= 0 || stB.NextAuthRetry > 2*time.Second {
		t.Fatalf("unexpected B PeerStatus while waiting: ok=%v st=%+v", ok, stB)
	}

	// Approve on B and trigger immediate wakeup -> A connects well before 2s timer.
	wakeStart := time.Now()
	approved.Store(true)
	b.NotifyAuthUpdated(a.ID())

	select {
	case err := <-connectErr:
		if err != nil {
			t.Fatalf("Connect failed after wakeup: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("expected immediate wakeup to complete well before 2s default fallback")
	}
	if elapsed := time.Since(wakeStart); elapsed >= 1500*time.Millisecond {
		t.Fatalf("wakeup took %v, expected < 1.5s", elapsed)
	}
	stDone, ok := a.PeerStatus(b.ID())
	if !ok || !stDone.Connected || stDone.State != StateConnected || stDone.NextAuthRetry != 0 {
		t.Fatalf("unexpected A PeerStatus after connect: ok=%v st=%+v", ok, stDone)
	}

	// Unauthenticated WaitingAuth injected while connected must be ignored.
	bid := b.ID()
	a.mu.Lock()
	a.handleWaitingAuth(route{addr: b.LocalAddr()}, nil, &w.WaitingAuth{
		Nonce:        make([]byte, 32),
		Peer:         bid[:],
		RetryAfterMs: 5000,
		Status:       w.AuthWaitStatus_AUTH_WAIT_PENDING,
	})
	a.mu.Unlock()
	if stAfter, _ := a.PeerStatus(b.ID()); !stAfter.Connected || stAfter.State != StateConnected {
		t.Fatalf("forged WaitingAuth disrupted connected peer: %+v", stAfter)
	}
}
