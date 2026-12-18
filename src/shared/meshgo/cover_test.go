package ncmesh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInitialKeysMatchRFC9001(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	key, iv, hp := initialKeys(dcid, false)
	if !bytes.Equal(key, unhex(t, "1f369613dd76d5467730efcbe3b1a22d")) ||
		!bytes.Equal(iv, unhex(t, "fa044b2f42a3fd3b46fb255c")) ||
		!bytes.Equal(hp, unhex(t, "9f50449e04a0e810283a1e9933adedd2")) {
		t.Fatal("client keys differ from RFC 9001")
	}
	key, iv, hp = initialKeys(dcid, true)
	if !bytes.Equal(key, unhex(t, "cf3a5331653c364c88f0f379b6067e37")) ||
		!bytes.Equal(iv, unhex(t, "0ac1493ca1905853b0bba03e")) ||
		!bytes.Equal(hp, unhex(t, "c206b8d9b9f0f37644430b490eeaa314")) {
		t.Fatal("server keys differ from RFC 9001")
	}
}

// A filter can decrypt the greeting and read the server name from it.
func TestGreetingOpens(t *testing.T) {
	dcid := bytes.Repeat([]byte{7}, coverCID)
	packet := quicGreeting(dcid, "relay.example")
	if len(packet) != greetingLen {
		t.Fatalf("greeting is %d bytes", len(packet))
	}
	if kind, _ := uncover(packet); kind != coverGreeting {
		t.Fatal("greeting not recognized")
	}
	key, iv, hp := initialKeys(dcid, false)
	at := 7 + coverCID + coverCID + 1 + 2
	protect, _ := aes.NewCipher(hp)
	var mask [16]byte
	protect.Encrypt(mask[:], packet[at+4:at+20])
	head := bytes.Clone(packet[:at+1])
	head[0] ^= mask[0] & 0x0f
	head[at] ^= mask[1]
	if head[0] != 0xc0 || head[at] != 0 {
		t.Fatal("header protection differs")
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	plain, err := aead.Open(nil, iv, packet[at+1:], head)
	if err != nil {
		t.Fatal(err)
	}
	if plain[0] != 0x06 || plain[1] != 0 || plain[4] != 1 ||
		!bytes.Contains(plain, []byte("relay.example")) || !bytes.Contains(plain, []byte("\x02h3")) {
		t.Fatal("no ClientHello in the greeting")
	}
}

func TestEveryMeshPacketStartReadsAsPlain(t *testing.T) {
	for field := 1; field <= 40; field++ {
		tag := field<<3 | 2
		if field == 1 {
			tag = field << 3
		}
		b := []byte{byte(tag), 1, 0, 0, 0, 0}
		if tag >= 0x80 {
			b = []byte{byte(tag&0x7f) | 0x80, byte(tag >> 7), 1, 0, 0, 0}
		}
		if kind, inner := uncover(b); kind != coverPlain || !bytes.Equal(inner, b) {
			t.Fatalf("field %d read as cover", field)
		}
	}
}

func TestShortHeaderRoundTrips(t *testing.T) {
	for fill := range 256 {
		inner := bytes.Repeat([]byte{byte(fill)}, 40)
		kind, got := uncover(shortHeader(uint64(fill)<<56, inner))
		if kind != coverInner || !bytes.Equal(got, inner) {
			t.Fatalf("fill %d", fill)
		}
	}
	full := bytes.Repeat([]byte{0x2a}, mtu)
	if b := shortHeader(1, full); len(b) != coverDatagram {
		t.Fatal("wrong size")
	} else if kind, _ := uncover(b[:coverOverhead]); kind != coverInvalid {
		t.Fatal("empty cover accepted")
	}
}

func TestCoverFlows(t *testing.T) {
	var timers Timers
	c := newCover(timers)
	addr := func(port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)
	}
	now := time.Now()
	idle := timers.coverFlowIdle()
	plain := []byte{0x12, 3, 1, 2, 3}

	// A flow opens with a greeting and repeats it after a pause.
	greeting, packets := c.outgoing(addr(1), plain, now)
	if kind, inner := uncover(packets[0]); greeting == nil || len(packets) != 1 || kind != coverInner || !bytes.Equal(inner, plain) {
		t.Fatal("first packet")
	}
	if greeting, _ = c.outgoing(addr(1), plain, now.Add(idle-1)); greeting != nil {
		t.Fatal("greeting on a live flow")
	}
	if greeting, _ = c.outgoing(addr(1), plain, now.Add(2*idle)); greeting == nil {
		t.Fatal("no greeting after a pause")
	}
	// A packet from the other side keeps the flow open too.
	c.incoming(addr(1), shortHeader(1, plain), now.Add(3*idle-1))
	if greeting, _ = c.outgoing(addr(1), plain, now.Add(4*idle-2)); greeting != nil {
		t.Fatal("greeting after a received packet")
	}

	// A plain packet is dropped. Neither its sender nor an address that
	// never answers is ever sent one.
	if got, _ := c.incoming(addr(2), plain, now); got != nil {
		t.Fatal("plain packet read")
	}
	if len(c.flows) != 1 {
		t.Fatal("a plain packet opened a flow")
	}
	for _, later := range []time.Duration{0, time.Second, time.Minute, time.Hour} {
		for _, port := range []uint16{2, 3} {
			_, packets = c.outgoing(addr(port), plain, now.Add(later))
			if kind, inner := uncover(packets[0]); len(packets) != 1 || kind != coverInner || !bytes.Equal(inner, plain) {
				t.Fatal("a plain packet was sent")
			}
		}
	}

	// A greeting is answered like a server answers it, once.
	request := quicGreeting(bytes.Repeat([]byte{9}, coverCID), "")
	_, reply := c.incoming(addr(4), request, now)
	if len(reply) != greetingLen || !bytes.Equal(reply[6:6+coverCID], request[7+coverCID:7+2*coverCID]) {
		t.Fatal("no reply to a greeting")
	}
	if _, again := c.incoming(addr(4), reply, now); again != nil {
		t.Fatal("answered a reply")
	}
	// A greeting that crossed ours is not answered either.
	c.outgoing(addr(5), plain, now)
	if _, crossed := c.incoming(addr(5), request, now); crossed != nil {
		t.Fatal("answered a crossing greeting")
	}

	// The table and the greeting rate are bounded.
	sent := 0
	later := now.Add(2 * time.Hour)
	for port := range 2 * timers.coverFlows() {
		if greeting, _ = c.outgoing(addr(uint16(port)), plain, later); greeting != nil {
			sent++
		}
	}
	if len(c.flows) != timers.coverFlows() || len(c.order) != len(c.flows) || sent != timers.coverGreetingsPerSecond() {
		t.Fatalf("flows=%d order=%d greetings=%d", len(c.flows), len(c.order), sent)
	}
}

// acceptTLS answers tlsConnect the way a relay does.
func acceptTLS(conn io.ReadWriter) error {
	hello, err := readTLSRecord(conn, tlsHandshake, 2048)
	if err != nil {
		return err
	}
	if len(hello) != 512 || hello[0] != 1 || hello[38] != 32 {
		return errInvalid
	}
	out := tlsRecord(nil, tlsHandshake, 3, append([]byte{2, 0, 0, 40}, random(40)...))
	out = tlsRecord(out, tlsCipherSpec, 3, []byte{1})
	if _, err = conn.Write(tlsRecord(out, tlsData, 3, random(2500))); err != nil {
		return err
	}
	if _, err = readTLSRecord(conn, tlsCipherSpec, 1); err != nil {
		return err
	}
	_, err = readTLSRecord(conn, tlsData, tlsFinishedLen)
	return err
}

func TestTLSFrames(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- acceptTLS(server) }()
	if err := tlsConnect(client, Timers{}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{5, 127, 128, mtu} {
		frame := bytes.Repeat([]byte{0x5a}, n)
		got, err := readTLSFrame(bufio.NewReader(bytes.NewReader(tlsFrame(frame))))
		if err != nil || !bytes.Equal(got, frame) {
			t.Fatalf("frame of %d bytes: %v", n, err)
		}
	}
	// A wrong type, an empty record, and a record with two frames in it.
	for _, bad := range [][]byte{
		{0x16, 3, 3, 0, 6, 5, 1, 2, 3, 4, 5},
		{0x17, 3, 3, 0, 0},
		{0x17, 3, 3, 0, 12, 5, 1, 2, 3, 4, 5, 5, 1, 2, 3, 4, 5},
	} {
		if _, err := readTLSFrame(bufio.NewReader(bytes.NewReader(bad))); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestCoverPathSize(t *testing.T) {
	var timers Timers
	addr := func(port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)
	}
	large := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		b[0] = 0x0a
		return b
	}
	now := time.Now()
	send := func(c *cover, to uint16, packet []byte, at time.Duration) [][]byte {
		_, packets := c.outgoing(addr(to), packet, now.Add(at))
		return packets
	}
	read := func(c *cover, from uint16, datagram []byte, at time.Duration) []byte {
		inner, _ := c.incoming(addr(from), datagram, now.Add(at))
		return inner
	}

	// A small packet goes whole and brings no probe.
	a, b := newCover(timers), newCover(timers)
	small := large(coverBase - coverOverhead)
	if sent := send(a, 2, small, 0); len(sent) != 1 || !bytes.Equal(read(b, 1, sent[0], 0), small) {
		t.Fatal("small packet")
	}
	// A large one goes in two parts until a probe is answered.
	for _, n := range []int{coverBase - coverOverhead + 1, 1001, mtu} {
		a, b := newCover(timers), newCover(timers)
		packet := large(n)
		sent := send(a, 2, packet, 0)
		if len(sent) != 3 || len(sent[0]) > coverBase || len(sent[1]) > coverBase || len(sent[2]) != coverDatagram {
			t.Fatalf("%d: %d datagrams", n, len(sent))
		}
		if read(b, 1, sent[0], 1) != nil || !bytes.Equal(read(b, 1, sent[1], 1), packet) || len(b.halves) != 0 {
			t.Fatal("parts in order")
		}
		again := send(a, 2, packet, 2)
		if len(again) != 2 || read(b, 1, again[1], 3) != nil || !bytes.Equal(read(b, 1, again[0], 3), packet) {
			t.Fatal("parts out of order")
		}
		// A probe cut short on the way shows nothing.
		if _, answer := b.incoming(addr(1), sent[2][:coverBase], now); answer != nil {
			t.Fatal("answered a short probe")
		}
		_, answer := b.incoming(addr(1), sent[2], now)
		if len(answer) != coverProbeLen {
			t.Fatal("no answer to a probe")
		}
		// A guessed answer, or the right one from another address, is ignored.
		guess := bytes.Clone(answer)
		guess[len(guess)-1] ^= 1
		a.incoming(addr(2), guess, now)
		a.incoming(addr(3), answer, now)
		if len(send(a, 2, packet, 4)) != 2 {
			t.Fatal("a wrong answer opened the path")
		}
		a.incoming(addr(2), answer, now)
		whole := send(a, 2, packet, 5)
		if len(whole) != 1 || !bytes.Equal(read(b, 1, whole[0], 5), packet) {
			t.Fatal("still in parts after the answer")
		}
	}

	// Unanswered probes back off.
	a, b = newCover(timers), newCover(timers)
	packet := large(mtu)
	wait := timers.coverProbeWait()
	var probes []time.Duration
	for i := range 6000 {
		at := time.Duration(i) * 100 * time.Millisecond
		if len(send(a, 2, packet, at)) == 3 {
			probes = append(probes, at)
		}
	}
	if len(probes) >= 20 || probes[1]-probes[0] != wait || probes[2]-probes[1] != 2*wait || probes[3]-probes[2] != 4*wait {
		t.Fatalf("probes at %v", probes)
	}
	// Once answered, the path is probed again while large packets go, and
	// packets go in parts again when the probes get no answer.
	at := 10*time.Minute + timers.coverProbeWaitMax()
	sent := send(a, 2, packet, at)
	_, answer := b.incoming(addr(1), sent[2], now.Add(at))
	a.incoming(addr(2), answer, now.Add(at))
	if len(send(a, 2, packet, at+timers.coverProbeAgain()-1)) != 1 {
		t.Fatal("probed too early")
	}
	if len(send(a, 2, []byte{0x0a, 1}, at+10*timers.coverProbeAgain())) != 1 {
		t.Fatal("a small packet brought a probe")
	}
	at += timers.coverProbeAgain()
	for range timers.coverProbeMisses() {
		if sent = send(a, 2, packet, at); len(sent) != 2 || len(sent[1]) != coverDatagram {
			t.Fatal("no probe on a confirmed path")
		}
		at += wait
	}
	if sent = send(a, 2, packet, at); len(sent) != 3 || len(sent[0]) > coverBase {
		t.Fatal("did not go back to parts")
	}

	// First parts are bounded, and bad parts are dropped.
	a, b = newCover(timers), newCover(timers)
	for i := range 3 * timers.coverHalves() {
		read(b, 1, send(a, 2, packet, time.Duration(i))[0], 0)
	}
	if len(b.halves) != timers.coverHalves() || len(b.halfOrder) > timers.coverHalves() {
		t.Fatalf("halves=%d order=%d", len(b.halves), len(b.halfOrder))
	}
	sent = send(a, 2, packet, 0)
	third := bytes.Clone(sent[1])
	third[coverOverhead+3] = 2
	late := timers.coverPartWait()
	if read(b, 1, sent[0], 0) != nil || read(b, 1, sent[0], 0) != nil ||
		read(b, 1, sent[1][:coverOverhead+partHeader], 0) != nil || read(b, 1, third, 0) != nil ||
		read(b, 9, sent[1], 0) != nil || read(b, 1, sent[1], late) != nil {
		t.Fatal("a bad part completed a packet")
	}
	if !bytes.Equal(read(b, 1, sent[0], late), packet) {
		t.Fatal("the packet was not joined")
	}
	for _, kind := range []byte{coverProbeAck, coverProbe} {
		if read(b, 1, shortHeader(1, []byte{kind, 1, 2, 3}), 0) != nil {
			t.Fatal("a stray probe or answer was read as a packet")
		}
	}
}
