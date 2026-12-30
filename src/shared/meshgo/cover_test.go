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

func TestCoverRejectsInvalidLengths(t *testing.T) {
	c := newCover(Timers{})
	addr := netip.MustParseAddrPort("192.0.2.1:1")
	now := time.Now()
	for _, size := range []int{mtu + 1, 0} {
		if greeting, packets := c.outgoing(addr, make([]byte, size), now); greeting != nil || len(packets) != 0 {
			t.Fatalf("sent datagrams for size %d", size)
		}
	}
	full := bytes.Repeat([]byte{0x2a}, mtu)
	greeting, packets := c.outgoing(addr, full, now)
	if greeting == nil || len(packets) == 0 || !bytes.Equal(packets[0][coverOverhead:], full) {
		t.Fatal("expected a fresh flow and the complete packet")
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
	greets := func(at time.Time) bool {
		greeting, _ := c.outgoing(addr(1), plain, at)
		return greeting != nil
	}
	if greets(now.Add(10 * time.Millisecond)) {
		t.Fatal("greeting on a live flow")
	}
	// Nothing comes back: the greeting may be lost, and a filter that wants
	// one first would then pass nothing. It goes again, after twice as long
	// each time and at most the idle time.
	at, gap := now, timers.coverGreetingRetry()
	for range 8 {
		if greets(at.Add(gap - 1)) {
			t.Fatal("greeting repeated early")
		}
		if at = at.Add(gap); !greets(at) {
			t.Fatal("unanswered greeting not repeated")
		}
		gap = min(2*gap, idle)
	}
	// A packet from the other side ends that.
	c.incoming(addr(1), shortHeader(1, plain), at.Add(1))
	if greets(at.Add(idle)) || greets(at.Add(2*idle-1)) {
		t.Fatal("greeting after a received packet")
	}
	// A flow that was idle opens with a greeting again, and the wait for
	// an answer starts short again.
	at = at.Add(3 * idle)
	if !greets(at) || greets(at.Add(timers.coverGreetingRetry()-1)) || !greets(at.Add(timers.coverGreetingRetry())) {
		t.Fatal("greeting after a pause")
	}
	// A packet from the other side keeps the flow open too.
	c.incoming(addr(1), shortHeader(1, plain), at.Add(idle))
	if greets(at.Add(2*idle - 1)) {
		t.Fatal("greeting on a flow kept open")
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

	// Senders are not authenticated. Their flows fill a small table of
	// their own and leave the flows this side opened alone.
	before := len(c.flows)
	for port := range 4 * timers.coverStrangers() {
		c.incoming(addr(uint16(10_000+port)), shortHeader(1, plain), now)
	}
	if len(c.flows) != before || c.flows[addr(1)] == nil {
		t.Fatal("senders changed the flows of this side")
	}
	if len(c.strangers) != timers.coverStrangers() || len(c.strangerOrder) != len(c.strangers) {
		t.Fatalf("strangers=%d order=%d", len(c.strangers), len(c.strangerOrder))
	}
	// A sender that this side then sends to becomes one of its flows.
	last := addr(uint16(10_000 + 4*timers.coverStrangers() - 1))
	c.outgoing(last, plain, now)
	if c.flows[last] == nil || c.strangers[last] != nil {
		t.Fatal("a flow this side sends on stayed with the strangers")
	}

	// Replies have a budget of their own: greetings from outside do not use
	// up the one for this side's greetings, and they are bounded too.
	later := now.Add(time.Hour)
	replied := 0
	for port := range 2 * timers.coverGreetingsPerSecond() {
		if _, reply = c.incoming(addr(uint16(20_000+port)), request, later); reply != nil {
			replied++
		}
	}
	if replied != timers.coverGreetingsPerSecond() {
		t.Fatalf("replies=%d", replied)
	}
	if greeting, _ = c.outgoing(addr(30_000), plain, later); greeting == nil {
		t.Fatal("replies used up the greetings")
	}

	// The table and the greeting rate are bounded.
	sent := 0
	later = now.Add(2 * time.Hour)
	for port := range 2 * timers.coverFlows() {
		if greeting, _ = c.outgoing(addr(uint16(port)), plain, later); greeting != nil {
			sent++
		}
	}
	if len(c.flows) != timers.coverFlows() || len(c.order) != len(c.flows) || sent != timers.coverGreetingsPerSecond() {
		t.Fatalf("flows=%d order=%d greetings=%d", len(c.flows), len(c.order), sent)
	}
	// A flow that the budget refused a greeting gets it with a later packet.
	refused := addr(uint16(2*timers.coverFlows() - 1))
	if greeting, _ = c.outgoing(refused, plain, later.Add(time.Second)); greeting == nil {
		t.Fatal("no greeting once the budget allows one")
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
	if !bytes.Equal(hello[39:71], tcpCoverTag(hello[6:38])) {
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
	wantTag := "d4c2d69eedb5590cf678b558653dbf220e19c6f66d1fbef0e58d59f6ee55052f"
	if got := hex.EncodeToString(tcpCoverTag(bytes.Repeat([]byte{0x42}, 32))); got != wantTag {
		t.Fatalf("tcpCoverTag mismatch: got %s want %s", got, wantTag)
	}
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

	// carry takes datagrams from a (port 1) to b (port 2) over a path that
	// drops those longer than limit, and the answers back.
	carry := func(a, b *cover, sent [][]byte, limit int, at time.Duration) {
		for _, datagram := range sent {
			if len(datagram) > limit {
				continue
			}
			if _, answer := b.incoming(addr(1), datagram, now.Add(at)); answer != nil {
				a.incoming(addr(2), answer, now.Add(at))
			}
		}
	}
	packet := large(mtu)
	wait, retry, again := timers.coverProbeWait(), timers.coverProbeRetry(), timers.coverProbeAgain()
	// narrowPair returns two ends of a path that carries only the base
	// size, once a has found that out. A new path is taken at its word
	// after one pair of probes.
	narrowPair := func() (a, b *cover) {
		a, b = newCover(timers), newCover(timers)
		sent := send(a, 2, packet, 0)
		if len(sent) != 3 || len(sent[0]) != coverDatagram || len(sent[1]) != coverDatagram || len(sent[2]) != coverProbeLen {
			t.Fatalf("first large packet: %d datagrams", len(sent))
		}
		carry(a, b, sent, coverBase, 1)
		return a, b
	}

	// A small packet goes whole and brings no probe.
	a, b := newCover(timers), newCover(timers)
	small := large(coverBase - coverOverhead)
	if sent := send(a, 2, small, 0); len(sent) != 1 || !bytes.Equal(read(b, 1, sent[0], 0), small) {
		t.Fatal("small packet")
	}
	// A large one goes whole too, and its probes are answered.
	sent := send(a, 2, packet, 0)
	if len(sent) != 3 || !bytes.Equal(read(b, 1, sent[0], 0), packet) {
		t.Fatal("large packet on a new path")
	}
	carry(a, b, sent[1:], coverDatagram, 1)
	if len(send(a, 2, packet, again)) != 1 {
		t.Fatal("probed too early")
	}
	if len(send(a, 2, []byte{0x0a, 1}, 10*again)) != 1 {
		t.Fatal("a small packet brought a probe")
	}
	if len(send(a, 2, packet, 10*again)) != 3 {
		t.Fatal("a full path is not probed again")
	}

	// On a narrow path a large packet goes in two parts.
	for _, n := range []int{coverBase - coverOverhead + 1, 1001, mtu} {
		a, b := narrowPair()
		packet := large(n)
		sent := send(a, 2, packet, retry)
		if len(sent) != 2 || len(sent[0]) > coverBase || len(sent[1]) > coverBase {
			t.Fatalf("%d: %d datagrams", n, len(sent))
		}
		if read(b, 1, sent[0], retry) != nil || !bytes.Equal(read(b, 1, sent[1], retry), packet) || len(b.halves) != 0 {
			t.Fatal("parts in order")
		}
		// The other side takes the path for narrow in its direction too.
		if back := send(b, 1, packet, retry); len(back) < 2 || len(back[0]) > coverBase {
			t.Fatal("the other side still sends whole")
		}
		sent = send(a, 2, packet, retry+1)
		if read(b, 1, sent[1], retry+1) != nil || !bytes.Equal(read(b, 1, sent[0], retry+1), packet) {
			t.Fatal("parts out of order")
		}
		// The path is probed again, and an answer that reports a full
		// datagram ends the splitting.
		sent = send(a, 2, packet, retry+wait)
		if len(sent) != 4 {
			t.Fatalf("%d datagrams, want two parts and two probes", len(sent))
		}
		full, short := sent[2], sent[3]
		// A probe cut short on the way is answered as a short one.
		_, cut := b.incoming(addr(1), full[:coverBase], now.Add(retry+wait))
		_, low := b.incoming(addr(1), short, now.Add(retry+wait))
		_, answer := b.incoming(addr(1), full, now.Add(retry+wait))
		if len(answer) != coverProbeLen || !bytes.Equal(cut, low) || bytes.Equal(answer, low) {
			t.Fatal("answers to probes")
		}
		// A guessed answer, or the right one from another address, is ignored.
		guess := bytes.Clone(answer)
		guess[coverOverhead+1] ^= 1
		a.incoming(addr(2), guess, now)
		a.incoming(addr(3), answer, now)
		a.incoming(addr(2), low, now)
		if len(send(a, 2, packet, retry+wait+1)) != 2 {
			t.Fatal("a wrong answer opened the path")
		}
		// The right one counts even when it is late.
		a.incoming(addr(2), answer, now.Add(time.Minute))
		whole := send(a, 2, packet, time.Minute)
		if len(whole) != 1 || !bytes.Equal(read(b, 1, whole[0], time.Minute), packet) {
			t.Fatal("still in parts after the answer")
		}
	}

	// A path that loses packets is not taken for a narrow one: pairs with
	// no answer back off and change nothing.
	a, b = newCover(timers), newCover(timers)
	var probes []time.Duration
	for i := range 6000 {
		at := time.Duration(i) * 100 * time.Millisecond
		sent := send(a, 2, packet, at)
		if len(sent[0]) != coverDatagram {
			t.Fatalf("in parts at %v", at)
		}
		if len(sent) == 3 {
			probes = append(probes, at)
		}
	}
	if len(probes) >= 50 || probes[1]-probes[0] != wait || probes[2]-probes[1] != 2*wait || probes[3]-probes[2] != 4*wait {
		t.Fatalf("probes at %v", probes)
	}
	// Nor is a settled path after one low answer.
	at := 10*time.Minute + timers.coverProbeWaitMax()
	for round := range 20 {
		limit := coverDatagram
		if round%2 == 1 {
			limit = coverBase
		}
		sent := send(a, 2, packet, at)
		if len(sent[0]) != coverDatagram {
			t.Fatalf("in parts in round %d", round)
		}
		carry(a, b, sent[1:], limit, at+1)
		at += again
	}
	// A path in doubt is probed with small packets too.
	sent = send(a, 2, packet, at)
	carry(a, b, sent[2:], coverDatagram, at+1)
	if flow := a.flows[addr(2)]; flow.low != 1 || len(send(a, 2, []byte{0x0a, 1}, at+2)) != 1 {
		t.Fatal("one low answer")
	}
	if sent = send(a, 2, []byte{0x0a, 1}, at+retry); len(sent) != 3 {
		t.Fatal("no probe with a small packet on a path in doubt")
	}
	carry(a, b, sent[1:2], coverDatagram, at+retry+1)
	if a.flows[addr(2)].low != 0 || len(send(a, 2, packet, at+retry+2)) != 1 {
		t.Fatal("a full answer did not settle the doubt")
	}
	// An address that large packets reach reports them, so losing the
	// full probes alone shows nothing.
	a, b = newCover(timers), newCover(timers)
	at = 0
	for round := range 20 {
		sent := send(a, 2, packet, at)
		if round%2 == 0 {
			carry(a, b, sent[:1], coverDatagram, at)
		}
		carry(a, b, sent[1:], coverBase, at)
		if a.flows[addr(2)].low != 0 {
			t.Fatalf("round %d counted as low", round)
		}
		at += timers.coverLargeSeen()/2 - 1
	}

	// A path of a size in between keeps what fits whole.
	a, b = newCover(timers), newCover(timers)
	fits := large(800)
	for i := range 40 {
		at := time.Duration(i) * 100 * time.Millisecond
		carry(a, b, send(a, 2, fits, at), 1072, at)
		carry(a, b, send(a, 2, packet, at), 1072, at)
	}
	if got := a.flows[addr(2)].limit; got != coverOverhead+len(fits) {
		t.Fatalf("limit %d", got)
	}
	if sent = send(a, 2, packet, 4*time.Second); len(send(a, 2, fits, 4*time.Second)) != 1 || len(sent) < 2 || len(sent[0]) > coverBase {
		t.Fatal("sizes on a path in between")
	}

	// A narrow path is probed less and less often.
	a, b = narrowPair()
	probes = nil
	for i := range 6000 {
		at := retry + time.Duration(i)*100*time.Millisecond
		sent := send(a, 2, packet, at)
		if len(sent[0]) > coverBase {
			t.Fatalf("whole at %v", at)
		}
		if len(sent) == 4 {
			probes = append(probes, at)
			carry(a, b, sent[2:], coverBase, at+1)
		}
	}
	if n := len(probes); n >= 50 || probes[n-1]-probes[n-2] != timers.coverProbeWaitMax() {
		t.Fatalf("probes at %v", probes)
	}

	// First parts are bounded, and bad parts are dropped.
	a, b = narrowPair()
	for range 3 * timers.coverHalves() {
		read(b, 1, send(a, 2, packet, retry)[0], retry)
	}
	if len(b.halves) != timers.coverHalves() || len(b.halfOrder) > timers.coverHalves() {
		t.Fatalf("halves=%d order=%d", len(b.halves), len(b.halfOrder))
	}
	sent = send(a, 2, packet, retry)
	third := bytes.Clone(sent[1])
	third[coverOverhead+3] = 2
	late := retry + timers.coverPartWait()
	if read(b, 1, sent[0], retry) != nil || read(b, 1, sent[0], retry) != nil ||
		read(b, 1, sent[1][:coverOverhead+partHeader], retry) != nil || read(b, 1, third, retry) != nil ||
		read(b, 9, sent[1], retry) != nil || read(b, 1, sent[1], late) != nil {
		t.Fatal("a bad part completed a packet")
	}
	if !bytes.Equal(read(b, 1, sent[0], late), packet) {
		t.Fatal("the packet was not joined")
	}
	for _, kind := range []byte{coverProbeAck, coverProbe} {
		if inner, answer := b.incoming(addr(1), shortHeader(1, []byte{kind, 1, 2, 3}), now); inner != nil || answer != nil {
			t.Fatal("a stray probe or answer was read as a packet")
		}
	}
}
