//go:build cgo && mesh_c_test

package ncmesh

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/norma-core/ncmesh/src/shared/meshgo/internal/cref"
	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func TestCHandshake(t *testing.T) {
	a, b := random(32), random(32)
	ca, cb := fromSeed(a), fromSeed(b)
	if !initiator(ca.id, cb.id) {
		a, b = b, a
		ca, cb = cb, ca
	}
	pa, pb := new(mldsa65.PublicKey), new(mldsa65.PublicKey)
	if pa.UnmarshalBinary(ca.public) != nil || pb.UnmarshalBinary(cb.public) != nil {
		t.Fatal("keys")
	}
	t.Run("GoInitiates", func(t *testing.T) {
		c := cref.New(b, ca.public, ca.dk.EncapsulationKey().Bytes())
		if c.ID() != cb.id {
			t.Fatal("wrong Mesh ID")
		}
		h, err := initiate(ca, cb.id, 1)
		if err != nil {
			t.Fatal(err)
		}
		if c.M2(h.body, 2) != nil {
			t.Fatal("C accepted replayed M1")
		}
		m2 := c.M2(h.body, 1)
		if len(m2) != 4537 {
			t.Fatalf("C rejected M1 of length %d", len(h.body))
		}
		bad := bytes.Clone(m2)
		bad[len(bad)-1] ^= 1
		if h.acceptM2(ca, pb, bad) == nil {
			t.Fatal("Go accepted invalid M2")
		}
		if err = h.acceptM2(ca, pb, m2); err != nil {
			t.Fatal("M2", err)
		}
		m4 := c.M4(h.body)
		if !h.acceptM4(m4) {
			t.Fatal("M3/M4")
		}
		compareTraffic(t, c, h, false)
	})
	t.Run("CInitiates", func(t *testing.T) {
		c := cref.New(a, cb.public, cb.dk.EncapsulationKey().Bytes())
		raw := c.M1()
		if len(raw) != 3562 {
			t.Fatal("C initiation")
		}
		m, i, ok := readM1(cb.id, c.Nonce(), raw)
		if !ok {
			t.Fatal("Go rejected C M1")
		}
		h, err := respond(cb, pa, ca.dk.EncapsulationKey(), m, i)
		if err != nil {
			t.Fatal(err)
		}
		m3 := c.M3(h.body)
		if len(m3) != 3425 {
			t.Fatal("C rejected Go M2")
		}
		if err = h.acceptM3(pa, m3); err != nil {
			t.Fatal("M3", err)
		}
		if !c.Finish(h.body) {
			t.Fatal("C rejected Go M4")
		}
		compareTraffic(t, c, h, true)
	})
}

func compareTraffic(t *testing.T, c *cref.Side, h *handshake, fromA bool) {
	t.Helper()
	local := newSession(h.root, h.sid, fromA)
	remote := newSession(h.root, h.sid, !fromA)
	// Give each wrong key the target's public session ID, sender and
	// sequence. Rejection must leave the genuine record usable.
	other := newSession(random(len(h.root)), random(len(h.sid)), fromA)
	other.sid = h.sid
	reverse := newSession(h.root, h.sid, fromA)
	reverse.tx = local.rx
	for kind := range 9 {
		for _, size := range []int{0, 1, 31, 32, 33, 1043, 1044} {
			payload := random(size)
			seq := uint64(20000 + kind*2000 + size)
			local.sent = seq
			raw := local.seal(w.RecordType(kind), payload)
			ref := c.Seal(fromA, uint8(kind), seq, payload)
			if !bytes.Equal(raw, ref) {
				t.Fatalf("record type %d length %d disagrees", kind, size)
			}
			if raw == nil {
				continue
			}
			receiver := newSession(h.root, h.sid, !fromA)
			for _, wrong := range []*session{other, reverse} {
				wrong.sent = seq
				foreign := wrong.seal(w.RecordType(kind), payload)
				if _, ok := receiver.open(packet(foreign).Record, foreign); ok || c.Open(fromA, foreign) != nil {
					t.Fatalf("accepted record type %d length %d with unrelated traffic key", kind, size)
				}
			}
			plain, ok := receiver.open(packet(ref).Record, ref)
			opened := c.Open(fromA, raw)
			if !ok || opened == nil || !bytes.Equal(plain, payload) || !bytes.Equal(opened, payload) {
				t.Fatalf("open type %d length %d", kind, size)
			}
			raw[len(raw)-1] ^= 1
			if c.Open(fromA, raw) != nil {
				t.Fatal("C accepted modified record")
			}
		}
	}
	var replay cref.Replay
	replay.Init()
	for _, n := range []uint64{0, 1, 1, 4, 3, 2, 1025, 0, 1, 1024, 10000, 9999, recordLimit - 1} {
		msg := random(37 + int(n%900))
		raw := c.Seal(fromA, 3, n, msg)
		local.sent = n
		if !bytes.Equal(raw, local.seal(3, msg)) {
			t.Fatalf("record %d differs", n)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		if _, ok := remote.open(packet(bad).Record, bad); ok {
			t.Fatal("modified tag")
		}
		got, ok := remote.open(packet(raw).Record, raw)
		if ok != replay.Accept(n) || ok && !bytes.Equal(got, msg) {
			t.Fatalf("record/replay %d", n)
		}
	}
}

func TestCStreamGrammar(t *testing.T) {
	for flags := range 256 {
		for _, port := range []uint32{0, 1, 65536} {
			for _, seq := range []uint32{0, 1, maxSegments, maxSegments + 1} {
				for _, n := range []int{0, 1, 936, 984, 985} {
					for _, wsize := range []uint32{0, 64, 65} {
						seg := w.Stream{Protocol: protocol, Flags: uint32(flags), StreamId: 17, Port: port, Sequence: seq, Window: wsize, Payload: make([]byte, n)}
						if flags&ack != 0 {
							seg.AckNext = 1
						}
						encoded := seg.Marshal()
						if (readSegment(encoded) != nil) != cref.StreamOK(encoded) {
							t.Fatalf("stream grammar mismatch flags=%d port=%d seq=%d payload=%d window=%d", flags, port, seq, n, wsize)
						}
					}
				}
			}
		}
	}
}

func TestCTCPFrames(t *testing.T) {
	check := func(prefix []byte) {
		want := cref.TCPLength(prefix)
		data, err := readFrame(bufio.NewReader(bytes.NewReader(append(bytes.Clone(prefix), make([]byte, mtu)...))))
		if (err == nil) != (want > 0) || len(data) != want {
			t.Fatalf("prefix %x Go %d C %d", prefix, len(data), want)
		}
	}
	for n := range mtu + 2 {
		check(binary.AppendUvarint(nil, uint64(n)))
	}
	for _, prefix := range [][]byte{{0x85, 0}, {0x80, 0x80}, {0xff, 0xff}, {0xff, 0x7f}} {
		check(prefix)
	}
}

func TestCFragmentGrammar(t *testing.T) {
	for flight := range 6 {
		for index := range 7 {
			for _, n := range []int{0, 112, 425, 537, 749, 999, 1000, 1001} {
				for _, tagged := range []bool{false, true} {
					v := &w.Fragment{Flight: w.Flight(flight), Index: uint32(index), Nonce: make([]byte, 32), Commitment: make([]byte, 48), Payload: make([]byte, n)}
					if tagged {
						v.Generation = make([]byte, 8)
						v.Tag = make([]byte, 48)
					}
					raw := (&w.Packet{Fragment: v}).Marshal()
					if validFragment(v) != cref.FragmentOK(raw) {
						t.Fatalf("flight %d index %d payload %d tagged %t", flight, index, n, tagged)
					}
				}
			}
		}
	}
}

func TestCInviteAndChunks(t *testing.T) {
	secret, nonce, sender, target := random(32), random(16), random(48), random(48)
	for i := range introParts {
		chunk := random(introPartSize)
		push := &w.EnrollPush{Sender: sender, Nonce: nonce, Part: firstSealed + w.SealedPart(i), Chunk: chunk}
		tag := sealedTag(secret, push, ID(target))
		if !bytes.Equal(tag, cref.IntroTag(secret, nonce, sender, target, byte(i), chunk)) {
			t.Fatalf("C and Go disagree on sealed fragment %d", i)
		}
		if bytes.Equal(tag, cref.IntroTag(secret, nonce, target, sender, byte(i), chunk)) {
			t.Fatal("C accepted reversed roles")
		}
	}
	for _, size := range []int{1, 1024, 1025, 2049, 8191, 8192} {
		msg := random(size)
		for _, base := range []uint64{0, 99, recordLimit - 8} {
			for i := 0; i*1024 < size; i++ {
				if !bytes.Equal(encodeChunk(base, msg, i), cref.Data(base, msg, i)) {
					t.Fatalf("size %d index %d base %d", size, i, base)
				}
			}
		}
	}
}

func TestCPathScoring(t *testing.T) {
	// Cover every loss state, both outcomes, saturation and both edges of
	// the hysteresis interval for every representable advertised cost.
	check := func(n uint32) {
		for _, received := range []bool{false, true} {
			state := probeLoss(n)
			state.observe(received)
			if uint32(state) != cref.LossUpdate(n, received) {
				t.Fatalf("loss=%d received=%t", n, received)
			}
		}
		for _, rtt := range []uint32{0, 1, 55, 9499, 9500, 9999, 10000, ^uint32(0)} {
			if probeLoss(n).scoreMS(rtt) != cref.PathScore(rtt, n) {
				t.Fatalf("loss=%d rtt=%d", n, rtt)
			}
		}
		bound := uint32(uint64(n) * 85 / 100)
		for _, alt := range []uint32{0, n, n - 8, n - 7, bound, bound + 1, ^uint32(0)} {
			if pathWins(n, alt) != cref.PathWins(n, alt) {
				t.Fatalf("active=%d alternate=%d", n, alt)
			}
		}
	}
	for n := range uint32(10001) {
		check(n)
	}
	check(^uint32(0))
}
