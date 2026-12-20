package ncmesh

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func TestReportedClientTransport(t *testing.T) {
	for _, test := range []struct {
		wire w.ClientTransport
		mask uint32
		want RelayTransport
	}{
		{w.ClientTransport_CLIENT_TRANSPORT_WEBRTC, 2, RelayWebRTC},
		{w.ClientTransport_CLIENT_TRANSPORT_UDP, 2, RelayUDP},
		{w.ClientTransport_CLIENT_TRANSPORT_TCP, 3, RelayTCP},
		{0, 3, RelayTCP},
		{0, 2, RelayUnknown},
		{99, 2, RelayUnknown},
		{w.ClientTransport_CLIENT_TRANSPORT_WEBRTC, 3, ""},
		{w.ClientTransport_CLIENT_TRANSPORT_TCP, 2, ""},
		{w.ClientTransport_CLIENT_TRANSPORT_UDP, 3, ""},
	} {
		f := w.Forward{Ttl: 2, Via: []byte("aaaaaaaa" + "bbbbbbbb"), ClientTransport: test.wire, TcpMask: test.mask}
		got := reportedHops(&f)
		if test.want == "" {
			if got != nil {
				t.Fatalf("accepted conflicting report %+v", test)
			}
			continue
		}
		if len(got) != 2 || got[0].Incoming != test.want || got[1].Incoming != RelayTCP {
			t.Fatalf("report %+v: got %+v", test, got)
		}
	}
}

// The far end accepts every TCP write but sends nothing. Use virtual
// time and require a fresh registration when the socket is replaced.
func TestSilentTCPRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := route{addr: netip.MustParseAddrPort("127.0.0.1:1234"), tcp: true}
		r := &relay{route: path, scope: map[ID]bool{{}: true}, pending: make(map[[16]byte]lookup)}
		e := &Endpoint{relays: map[route]*relay{path: r}}
		if err := e.timers.defaults(); err != nil {
			t.Fatal(err)
		}
		var previous [16]byte
		for _, active := range []bool{true, false} {
			client, remote := net.Pipe()
			start := time.Now()
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.pump(context.Background(), r, client)
			}()
			reader := bufio.NewReader(remote)
			readHello := func() [16]byte {
				t.Helper()
				b, err := readTLSFrame(reader)
				if err != nil {
					t.Fatal(err)
				}
				p := packet(b)
				if p == nil || p.Hello == nil {
					t.Fatal("missing relay hello")
				}
				return [16]byte(p.Hello.Nonce)
			}
			nonce := readHello()
			if nonce == previous {
				t.Fatal("reused old registration")
			}
			previous = nonce
			if active {
				dataPath := path
				dataPath.circuit[0] = 1
				e.mu.Lock()
				e.transmit(dataPath, []byte("test"))
				e.mu.Unlock()
				if b, err := readTLSFrame(reader); err != nil || packet(b).Forward == nil {
					t.Fatal("missing forward")
				}
				for range e.timers.tcpHealthProbes() {
					readHello()
				}
			}
			<-done
			remote.Close()
			want := e.timers.tcpReadTimeout()
			if active {
				want = 4 * e.timers.tcpHealthInterval()
			}
			if time.Since(start) != want || len(r.pending) != 1 || r.out != nil {
				t.Fatal("unexpected TCP timeout or stale registration state")
			}
		}
	})
}

func discoveryEndpoint(t *testing.T) (*Endpoint, *relay) {
	t.Helper()
	path := route{addr: netip.MustParseAddrPort("127.0.0.1:1234"), tcp: true}
	r := &relay{route: path, scope: map[ID]bool{{}: true}, pending: make(map[[16]byte]lookup), out: make(chan []byte, 64)}
	e := &Endpoint{relays: map[route]*relay{path: r}, peers: make(map[ID]*peer)}
	if err := e.timers.defaults(); err != nil {
		t.Fatal(err)
	}
	return e, r
}

func TestDiscoveryBackoffPerTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, r := discoveryEndpoint(t)
		now := time.Now()
		fast := e.timers.DiscoveryFastInterval
		a := &peer{id: ID{1}, auto: true}
		b := &peer{id: ID{2}, auto: true, current: &session{created: now}, lastHeard: now}
		e.peers[a.id], e.peers[b.id] = a, b
		for tick, want := range []int{2, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1} {
			before := len(r.out)
			if tick != 0 {
				<-time.After(fast)
			}
			b.lastHeard = time.Now()
			e.refresh(r, b.lastHeard)
			if sent := len(r.out) - before; sent != want {
				t.Fatalf("tick %d sent %d hellos, want %d", tick, sent, want)
			}
		}
		if r.schedules[b.id].last != now {
			t.Fatal("offline target accelerated another peer")
		}
		e.discover(a)
		if len(r.out) != 6 {
			t.Fatal("repeated discovery bypassed backoff")
		}
		// A new scoped relay can immediately serve the same peer.
		other := &relay{route: route{addr: netip.MustParseAddrPort("127.0.0.1:1235"), tcp: true},
			scope: map[ID]bool{a.id: true}, pending: make(map[[16]byte]lookup), out: make(chan []byte, 1)}
		e.relays[other.route] = other
		other.out <- []byte{1}
		e.discover(a)
		if len(other.pending) != 0 || len(other.schedules) != 0 {
			t.Fatal("a full send queue spent a retry")
		}
		<-other.out
		e.discover(a)
		if len(other.pending) != 1 || len(r.out) != 6 {
			t.Fatal("new relay lost its turn or reset another relay")
		}
		e.forgetPeer(a.id)
		e.refresh(other, other.next)
		if len(other.schedules)+len(other.pending) != 0 {
			t.Fatal("removed peer retained discovery state")
		}
	})
}

func TestDiscoveryChallengeConsumedOnce(t *testing.T) {
	e, r := discoveryEndpoint(t)
	e.refresh(r, time.Now())
	if len(r.out) != 1 {
		t.Fatal("missing initial hello")
	}
	h := packet(<-r.out).Hello
	c := &w.Challenge{Node: h.Node, Nonce: h.Nonce, Generation: make([]byte, 8), Tag: make([]byte, 48)}
	e.relayPacket(r, &w.Packet{Challenge: c})
	e.relayPacket(r, &w.Packet{Challenge: c})
	if len(r.out) != 1 || packet(<-r.out).Bind == nil {
		t.Fatal("expected one bind per challenge nonce")
	}
	e.relayPacket(r, &w.Packet{Peers: &w.Peers{Nonce: h.Nonce, Peer: make([]byte, 48), Circuit: make([]byte, 16)}})
	if len(r.pending) != 0 || !r.retryRegistration.IsZero() {
		t.Fatal("bind lost the matching Peers response")
	}
	r.pending[[16]byte(h.Nonce)] = lookup{start: time.Now().Add(-e.timers.queryTTL())}
	e.relayPacket(r, &w.Packet{Challenge: c})
	if len(r.out) != 0 {
		t.Fatal("accepted expired challenge between refreshes")
	}
}

func TestRelayHandoverTokenEcho(t *testing.T) {
	e, r := discoveryEndpoint(t)
	e.refresh(r, time.Now())
	h := packet(<-r.out).Hello
	tok := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	gen := []byte{0xc0, 0, 0, 0, 0, 0, 0, 1}
	e.relayPacket(r, &w.Packet{Challenge: &w.Challenge{Node: h.Node, Nonce: h.Nonce, Generation: gen, Tag: make([]byte, 48)}})
	first := packet(<-r.out).Bind
	if first == nil || len(first.Token) != 0 {
		t.Fatal("initial bind must not include a token")
	}
	e.relayPacket(r, &w.Packet{Peers: &w.Peers{Nonce: h.Nonce, Peer: make([]byte, 48), Circuit: make([]byte, 16), Token: tok}})
	if r.token != [16]byte(tok) {
		t.Fatal("did not retain handover token from Peers")
	}
	// Next bind includes token when bit 62 is set, and omits it on older relays.
	n2 := [16]byte{0x22}
	r.pending[n2] = lookup{start: time.Now()}
	e.relayPacket(r, &w.Packet{Challenge: &w.Challenge{Node: h.Node, Nonce: n2[:], Generation: gen, Tag: make([]byte, 48)}})
	second := packet(<-r.out).Bind
	if second == nil || string(second.Token) != string(tok) {
		t.Fatal("did not echo handover token when relay advertised support")
	}
	n3 := [16]byte{0x33}
	r.pending[n3] = lookup{start: time.Now()}
	oldGen := []byte{0x80, 0, 0, 0, 0, 0, 0, 1}
	e.relayPacket(r, &w.Packet{Challenge: &w.Challenge{Node: h.Node, Nonce: n3[:], Generation: oldGen, Tag: make([]byte, 48)}})
	third := packet(<-r.out).Bind
	if third == nil || len(third.Token) != 0 {
		t.Fatal("sent handover token to relay without bit 62")
	}
}
