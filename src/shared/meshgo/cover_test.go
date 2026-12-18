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
	greeting, packet, _ := c.outgoing(addr(1), plain, now)
	if kind, inner := uncover(packet); greeting == nil || kind != coverInner || !bytes.Equal(inner, plain) {
		t.Fatal("first packet")
	}
	if greeting, _, _ = c.outgoing(addr(1), plain, now.Add(idle-1)); greeting != nil {
		t.Fatal("greeting on a live flow")
	}
	if greeting, _, _ = c.outgoing(addr(1), plain, now.Add(2*idle)); greeting == nil {
		t.Fatal("no greeting after a pause")
	}
	// A packet from the other side keeps the flow open too.
	c.incoming(addr(1), shortHeader(1, plain), now.Add(3*idle-1))
	if greeting, _, _ = c.outgoing(addr(1), plain, now.Add(4*idle-2)); greeting != nil {
		t.Fatal("greeting after a received packet")
	}

	// An address is answered in the form it last used.
	if got, _ := c.incoming(addr(2), plain, now); !bytes.Equal(got, plain) {
		t.Fatal("plain packet not read")
	}
	if greeting, packet, _ = c.outgoing(addr(2), plain, now); greeting != nil || !bytes.Equal(packet, plain) {
		t.Fatal("plain sender answered with cover")
	}
	c.incoming(addr(2), shortHeader(1, plain), now)
	if _, packet, _ = c.outgoing(addr(2), plain, now); bytes.Equal(packet, plain) {
		t.Fatal("cover sender answered plain")
	}

	// A silent address gets the plain packet too, until it answers.
	wait := timers.coverPlainAfter()
	if _, _, also := c.outgoing(addr(3), plain, now); also {
		t.Fatal("plain copy on a new flow")
	}
	if _, _, also := c.outgoing(addr(3), plain, now.Add(wait)); !also {
		t.Fatal("no plain copy for a silent address")
	}
	c.incoming(addr(3), shortHeader(1, plain), now.Add(wait))
	if _, _, also := c.outgoing(addr(3), plain, now.Add(100*wait)); also {
		t.Fatal("plain copy after an answer")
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
	later := now.Add(time.Hour)
	for port := range 2 * timers.coverFlows() {
		if greeting, _, _ = c.outgoing(addr(uint16(port)), plain, later); greeting != nil {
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
