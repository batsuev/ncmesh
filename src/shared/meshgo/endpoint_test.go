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
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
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
		AllowPeer: func(id ID) bool {
			return id != a.ID() || allowB.Load()
		},
	})

	// DisconnectPeer on an unknown peer is idempotent.
	if err := b.DisconnectPeer(ID{0x55}, 1); err != nil {
		t.Fatalf("DisconnectPeer unknown peer failed: %v", err)
	}

	// Outbound connect hook rejects locally before dialing.
	a.SetAllowPeer(func(id ID) bool { return id != b.ID() })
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
