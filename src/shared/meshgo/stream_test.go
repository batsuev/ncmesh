package ncmesh

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func TestResetBeforeAcceptReleasesBacklog(t *testing.T) {
	e := &Endpoint{changed: make(chan struct{}), listeners: make(map[uint16]*listener)}
	l, err := e.Listen(PortWeb)
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
	open := func(id uint64) *Conn {
		s := e.newConn(p, id, PortWeb, false)
		e.receiveSegment(p, &w.Stream{StreamId: id, Flags: ack, AckNext: 1, Window: window}, p.current, id)
		if s.err != nil {
			t.Fatalf("opening stream %d: %v", id, s.err)
		}
		return s
	}
	first := open(1)
	for id := uint64(2); id <= uint64(e.timers.acceptBacklog())+1; id++ {
		open(id)
		e.receiveSegment(p, &w.Stream{StreamId: id, Flags: rst}, p.current, id)
	}
	second := open(uint64(e.timers.acceptBacklog()) + 2)
	for _, want := range []*Conn{first, second} {
		if got, err := l.Accept(); err != nil || got != want {
			t.Fatalf("wrong accept order for stream %d: %v", want.id, err)
		}
	}
	a, b := open(1000), open(1001)
	if err := l.Close(); err != nil || a.err == nil || b.err == nil {
		t.Fatalf("listener did not abort all pending streams: %v", err)
	}
	if first.err != nil || second.err != nil {
		t.Fatal("listener close aborted an accepted stream")
	}
}

func TestStreamWindowProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Endpoint{changed: make(chan struct{})}
		p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
		timeout := e.timers.streamStallTimeout()
		for i, mode := range []string{"blocked", "sent", "fin", "reopen", "idle"} {
			s := e.newConn(p, uint64(i+1), 1, true)
			s.open = true
			if mode == "sent" {
				s.queueSegment(dataFlag|ack, []byte{1})
			}
			s.peerWindow = 0
			if mode == "fin" {
				if err := s.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			if mode == "blocked" || mode == "reopen" {
				go func() { _, err := s.Write([]byte{1}); done <- err }()
				synctest.Wait()
			}
			tick := func() {
				e.mu.Lock()
				defer e.mu.Unlock()
				s.tick(time.Now())
			}
			advertise := func(next, size uint32, record uint64) {
				e.mu.Lock()
				defer e.mu.Unlock()
				s.acknowledge(&w.Stream{AckNext: next, Window: size}, p.current, record)
			}
			tick()
			<-time.After(timeout / 2) // virtual time inside synctest
			advertise(1, 0, 1)
			synctest.Wait()
			<-time.After(timeout/2 - time.Millisecond)
			tick()
			if mode == "sent" && s.probeDelay != 2*e.timers.windowProbeInterval() {
				t.Fatal("unchanged window reset the probe delay")
			}
			if s.err != nil {
				t.Fatalf("%s timed out early", mode)
			}
			if mode == "reopen" {
				advertise(1, window, 2)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				advertise(2, window, 3)
			}
			<-time.After(time.Millisecond)
			tick()
			if mode == "idle" || mode == "reopen" {
				if s.err != nil || len(s.sent) != 0 {
					t.Fatalf("%s retired without stalled traffic", mode)
				}
				if mode == "idle" && !s.lastProbe.IsZero() {
					t.Fatal("probed idle stream")
				}
			} else if !errors.Is(s.err, os.ErrDeadlineExceeded) || p.streams[s.id] != nil {
				t.Fatalf("%s did not time out and release its stream", mode)
			}
			if mode == "blocked" && !errors.Is(<-done, os.ErrDeadlineExceeded) {
				t.Fatal("blocked write did not receive timeout")
			}
		}
	})
}

func TestStreamTrunkSegmentSize(t *testing.T) {
	if window != 64 || sendSegmentSize != 936 || segmentSize != 984 {
		t.Fatalf("unexpected stream limits: window=%d send=%d max=%d", window, sendSegmentSize, segmentSize)
	}
	e := &Endpoint{changed: make(chan struct{})}
	p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
	s := e.newConn(p, 1, 1, true)
	s.open = true

	// Outbound write splits into trunk-fitting 936-byte segments while keeping
	// the 64-segment 0.4.0-compatible wire window intact.
	s.peerWindow = window
	s.cwnd = window
	payload := make([]byte, sendSegmentSize*3+17)
	n, err := s.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("write failed: n=%d err=%v", n, err)
	}
	if len(s.sent) != 4 {
		t.Fatalf("expected 4 segments, got %d", len(s.sent))
	}
	for seq := uint32(1); seq <= 3; seq++ {
		if len(s.sent[seq].data) != sendSegmentSize {
			t.Fatalf("segment %d len=%d want %d", seq, len(s.sent[seq].data), sendSegmentSize)
		}
	}
	if len(s.sent[4].data) != 17 {
		t.Fatalf("final segment len=%d want 17", len(s.sent[4].data))
	}
}

func TestStreamStopsResendingOnceRoundTripIsKnown(t *testing.T) {
	const (
		segments  = 16 * window
		changeAt  = 4 * window
		settledAt = 8 * window
	)
	for _, test := range []struct {
		name       string
		start, end time.Duration
	}{
		{"fast route", 70 * time.Millisecond, 70 * time.Millisecond},
		{"slow route", 370 * time.Millisecond, 370 * time.Millisecond},
		{"fast route turns slow", 70 * time.Millisecond, 370 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := route{addr: netip.MustParseAddrPort("192.0.2.1:443"), tcp: true}
				link := make(chan []byte, 4*window)
				e := &Endpoint{changed: make(chan struct{}), relays: map[route]*relay{path: {route: path, out: link}}}
				if err := e.timers.defaults(); err != nil {
					t.Fatal(err)
				}
				root, sid := random(48), random(16)
				p := &peer{primary: path, current: newSession(root, sid, true), streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
				remote := newSession(root, sid, false)
				s := e.newConn(p, 1, 1, true)
				s.open = true
				written := make(chan error, 1)
				go func() { _, err := s.Write(make([]byte, segments*sendSegmentSize)); written <- err }()

				type reply struct {
					at   time.Time
					next uint32
				}
				var replies []reply
				sends := make(map[uint32]int)
				received, acknowledged, record := uint32(1), uint32(1), uint64(0)
				for acknowledged <= segments {
					synctest.Wait()
					for len(link) > 0 {
						raw := <-link
						sealed := packet(raw).Record
						plain, ok := remote.open(sealed, raw)
						if !ok {
							t.Fatal("receiver could not open a record")
						}
						v := readSegment(remote.join(sealed.Number, plain))
						sends[v.Sequence]++
						received = max(received, v.Sequence+1)
						roundTrip := test.start
						if v.Sequence > changeAt {
							roundTrip = test.end
						}
						replies = append(replies, reply{time.Now().Add(roundTrip), received})
					}
					<-time.After(e.timers.TickInterval)
					e.mu.Lock()
					for len(replies) > 0 && !time.Now().Before(replies[0].at) {
						acknowledged = replies[0].next
						s.acknowledge(&w.Stream{AckNext: acknowledged, Window: window}, p.current, record)
						record++
						replies = replies[1:]
					}
					s.tick(time.Now())
					err := s.err
					e.mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				resent := 0
				for sequence, count := range sends {
					if sequence > settledAt && count > 1 {
						resent++
					}
				}
				if resent != 0 {
					t.Errorf("resent %d of %d packets on a loss-free link after the round trip settled at %v", resent, segments-settledAt, test.end)
				}
			})
		})
	}
}
