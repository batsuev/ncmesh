// Exercise path selection using only the public Go API and loopback UDP.
package sim_test

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ncmesh "github.com/norma-core/ncmesh/src/shared/meshgo"
)

func TestLossyPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	open := func() *ncmesh.Endpoint {
		t.Helper()
		peer, err := ncmesh.Open(ncmesh.Config{
			StateDir: t.TempDir(), Listen: "127.0.0.1:0",
			// A dead-path timeout must never explain a switch in this test.
			Timers: ncmesh.Timers{DirectDeadTimeout: time.Minute, DirectKeepaliveInterval: 500 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		return peer
	}
	a := open()
	b := open()

	// Bootstrap through a forwarding socket. Each peer also advertises its
	// own loopback address, providing a second, clean path to the same peer.
	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	var drop atomic.Bool
	var dropped atomic.Int32
	go func() {
		var buf [2048]byte
		for {
			n, src, err := proxy.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			dst := a.LocalAddr()
			if src == dst {
				dst = b.LocalAddr()
			} else if src != b.LocalAddr() {
				continue
			}
			if drop.Load() {
				dropped.Add(1)
				continue
			}
			if _, err = proxy.WriteToUDPAddrPort(buf[:n], dst); err != nil {
				return
			}
		}
	}()
	listener, err := b.Listen(17)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	context.AfterFunc(ctx, func() { listener.Close() })
	share, err := b.CreateInvite(time.Minute, true, false)
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.Dial(ctx, share, 17, proxy.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	deadline, _ := ctx.Deadline()
	out.SetDeadline(deadline)
	in.SetDeadline(deadline)
	exchange := func(msg string) {
		t.Helper()
		if _, err := io.WriteString(out, msg); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, len(msg))
		if _, err := io.ReadFull(in, data); err != nil || string(data) != msg {
			t.Fatalf("received %q, %v", data, err)
		}
	}
	exchange("before")
	// Drop a full probe interval. Restore the original path before the
	// next comparison, so both candidates can complete two fresh rounds.
	drop.Store(true)
	time.Sleep(3500 * time.Millisecond)
	drop.Store(false)
	status, _ := a.PeerStatus(b.ID())
	if dropped.Load() == 0 || status.Endpoint.String() != proxy.LocalAddr().String() {
		t.Fatalf("expected a live impaired path, got %v", status.Endpoint)
	}
	exchange("restored")
	for {
		select {
		case event := <-a.Events():
			if event.Kind == ncmesh.PeerMigrated && event.Peer.Endpoint == b.LocalAddr() {
				exchange("after")
				return
			}
		case <-ctx.Done():
			t.Fatal("no switch to the clean path")
		}
	}
}
