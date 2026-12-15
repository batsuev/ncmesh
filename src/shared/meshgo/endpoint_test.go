package ncmesh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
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

func roundTrip(t *testing.T, a, b *Endpoint, port uint16, addrs ...string) {
	t.Helper()
	l, err := b.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	left, err := a.Dial(ctx, b.Address(), port, addrs...)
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
	b := testPeer(t, Config{AllowPeers: []ID{a.ID()}})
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

func TestDenied(t *testing.T) {
	a, b := testPeer(t, Config{}), testPeer(t, Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := a.Dial(ctx, b.Address(), 1, b.LocalAddr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestHalfCloseAndBackpressure(t *testing.T) {
	a := testPeer(t, Config{})
	b := testPeer(t, Config{AllowPeers: []ID{a.ID()}})
	l, err := b.Listen(11)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	context.AfterFunc(ctx, func() { l.Close() })
	c, err := a.Dial(ctx, b.Address(), 11, b.LocalAddr().String())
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
	b := testPeer(t, Config{Listen: "[::1]:0", AllowPeers: []ID{a.ID()}})
	roundTrip(t, a, b, 1, b.LocalAddr().String())
}
