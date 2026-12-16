package ncmesh

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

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
