package ncmesh

import (
	"context"
	"slices"
	"testing"
	"time"
)

func fillEvents(e *Endpoint) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for len(e.events) < cap(e.events) {
		e.events <- Event{Kind: MessageReceived}
	}
}

func TestWaitingEventsKeepTheLastSessionBoundary(t *testing.T) {
	e := testPeer(t, Config{MaxPeers: 3, Timers: Timers{TickInterval: time.Hour}})
	fillEvents(e)
	e.mu.Lock()
	defer e.mu.Unlock()
	a, b, c := e.peerFor(ID{1}, false), e.peerFor(ID{2}, false), e.peerFor(ID{3}, false)
	for round := range 1000 {
		e.emit(b, PeerMigrated, nil, 0)
		e.emit(a, PeerClosed, nil, byte(round))
		e.emit(a, PeerConnected, nil, 0)
		e.emit(a, PeerMigrated, nil, 0)
		e.emit(c, PeerClosed, nil, 9)
		e.emit(a, MessageReceived, []byte{1}, 0)
	}
	if len(e.unsent) != 3 {
		t.Fatalf("%d peers waiting", len(e.unsent))
	}
	// A new peer replaces only the entry of a forgotten one.
	e.forgetPeer(c.id)
	d := e.peerFor(ID{4}, false)
	e.emit(d, PeerConnected, nil, 0)

	// A later message cannot take a free place ahead of a waiting change.
	<-e.events
	e.emit(a, MessageReceived, []byte{2}, 0)
	for range cap(e.events) - 1 {
		<-e.events
	}
	type change struct {
		id     ID
		kind   EventKind
		reason byte
	}
	var got []change
	take := func() {
		for len(e.events) > 0 {
			v := <-e.events
			got = append(got, change{v.Peer.ID, v.Kind, v.Reason})
		}
	}
	take()
	e.flushEvents()
	take()
	want := []change{{b.id, PeerMigrated, 0}, {a.id, PeerClosed, 231}, {a.id, PeerConnected, 0}, {d.id, PeerConnected, 0}}
	if !slices.Equal(got, want) || len(e.unsent) != 0 {
		t.Fatalf("got %v, want %v", got, want)
	}
	e.emit(a, MessageReceived, []byte{3}, 0)
	if v := <-e.events; v.Kind != MessageReceived || v.Payload[0] != 3 {
		t.Fatalf("messages did not resume: %v", v)
	}
}

func TestFullEventQueueKeepsSessionChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hub, first, second := testPeer(t, Config{}), testPeer(t, Config{}), testPeer(t, Config{})
	fillEvents(hub)
	address, err := hub.CreateInvite(time.Minute, false, true)
	if err != nil {
		t.Fatal(err)
	}
	connected := func(p *Endpoint, want bool) func() bool {
		return func() bool { s, ok := hub.PeerStatus(p.ID()); return ok && s.Connected == want }
	}
	connect := func(p *Endpoint) {
		t.Helper()
		if _, err := p.Connect(ctx, address); err != nil {
			t.Fatal(err)
		}
		waitFor(t, ctx, connected(p, true))
	}
	connect(first)
	connect(second)
	if err := hub.ClosePeer(first.ID(), 5); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, func() bool { s, ok := first.PeerStatus(hub.ID()); return ok && !s.Connected })
	connect(first)

	// The queue stayed full until now. The tick delivers the changes.
	for range cap(hub.events) {
		if v := <-hub.Events(); v.Kind != MessageReceived {
			t.Fatalf("lost a queued message: %v", v)
		}
	}
	seen := map[ID][]EventKind{}
	for n := 0; n < 3; {
		select {
		case v := <-hub.Events():
			if v.Kind != PeerMigrated {
				seen[v.Peer.ID] = append(seen[v.Peer.ID], v.Kind)
				n++
			}
		case <-ctx.Done():
			t.Fatalf("missing changes: %v", seen)
		}
	}
	if !slices.Equal(seen[first.ID()], []EventKind{PeerClosed, PeerConnected}) ||
		!slices.Equal(seen[second.ID()], []EventKind{PeerConnected}) {
		t.Fatalf("unexpected changes: %v", seen)
	}
}
