package ncmesh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"hash/maphash"
	"io"
	"net/netip"
	"sync"
	"time"
)

// Mesh traffic has the shape of QUIC on UDP and of TLS 1.3 on TCP, so a
// passive filter that allows HTTPS lets it through. The shape hides nothing
// and authenticates nothing: the mesh session inside does both.
//
// UDP. A flow opens with a real QUIC v1 Initial packet (RFC 9001), which a
// filter can decrypt and read a ClientHello from. The other side answers
// with its own Initial. Every mesh packet then
// follows a QUIC short header: [first byte][8-byte connection ID][packet].
//
// TCP. The client sends a ClientHello, reads the relay's reply and sends what
// looks like its Finished. Each mesh frame then travels in one
// application-data record.
//
// Plain mesh packets are still read, and an address that sends them is
// answered the same way. An address that never answers the cover gets the
// plain packet as well, and a relay that fails the TLS handshake is dialed
// plainly next. So peers and relays older than the cover keep working. Keep the bytes in step
// with src/shared/mesh/rust/cover.rs.
const (
	coverCID       = 8
	coverOverhead  = 1 + coverCID
	coverDatagram  = mtu + coverOverhead
	greetingLen    = 1200
	tlsHandshake   = 0x16
	tlsCipherSpec  = 0x14
	tlsData        = 0x17
	tlsFinishedLen = 53
)

// Limits of the cover. Keep in step with Rust's settings::Cover.
func (Timers) coverServerName() string        { return "mesh.normacore.dev" }
func (Timers) coverFlowIdle() time.Duration   { return 25 * time.Second }
func (Timers) coverPlainAfter() time.Duration { return time.Second }
func (Timers) coverFlows() int                { return 1024 }
func (Timers) coverGreetingsPerSecond() int   { return 256 }
func (Timers) coverHelloMax() int             { return 2048 }
func (Timers) coverFlightMax() int            { return 4096 }

var quicV1Salt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

var tlsCipherSuites = []byte{
	0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9,
	0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
}

type coverKind uint8

const (
	coverPlain coverKind = iota
	coverInner
	coverGreeting
	coverInvalid
)

// uncover tells cover from a plain mesh packet by the first two bytes. A mesh
// packet starts with a protobuf tag: its low three bits are 0 or 2, and the
// second byte of a two-byte tag is never zero.
func uncover(b []byte) (coverKind, []byte) {
	if len(b) == 0 {
		return coverInvalid, nil
	}
	first := b[0]
	if first&0x80 != 0 && len(b) > 1 && b[1] == 0 {
		return coverGreeting, nil
	}
	if first&0xc0 == 0x40 && first&7 != 0 && first&7 != 2 {
		if len(b) <= coverOverhead {
			return coverInvalid, nil
		}
		return coverInner, b[coverOverhead:]
	}
	return coverPlain, b
}

func shortHeader(cid uint64, inner []byte) []byte {
	// The low bits of a real first byte are encrypted, so they vary.
	vary := inner[len(inner)-1] ^ inner[len(inner)/2]
	first := 0x40 | vary&0x3f
	if first&7 == 0 || first&7 == 2 {
		first |= 1
	}
	out := make([]byte, 0, coverOverhead+len(inner))
	out = append(out, first)
	out = binary.BigEndian.AppendUint64(out, cid)
	return append(out, inner...)
}

type coverFlow struct {
	last, opened time.Time
	plain, heard bool
	// greeted is when a greeting or a reply last went to this address.
	greeted time.Time
}

// cover is the state of one UDP socket: which addresses a flow is open with,
// and which of them speak without cover. The table forgets its oldest
// address first.
type cover struct {
	mu          sync.Mutex
	timers      Timers
	seed        maphash.Seed
	flows       map[netip.AddrPort]*coverFlow
	order       []netip.AddrPort
	budgetStart time.Time
	budgetUsed  int
}

func newCover(t Timers) *cover {
	return &cover{timers: t, seed: maphash.MakeSeed(), flows: map[netip.AddrPort]*coverFlow{}}
}

// spend limits greetings, which are large, to a rate per second.
func (c *cover) spend(now time.Time) bool {
	if now.Sub(c.budgetStart) >= time.Second {
		c.budgetStart, c.budgetUsed = now, 0
	}
	if c.budgetUsed >= c.timers.coverGreetingsPerSecond() {
		return false
	}
	c.budgetUsed++
	return true
}

// touch records activity and returns how long the flow was idle. A new flow
// reports ok false.
func (c *cover) touch(addr netip.AddrPort, now time.Time) (flow *coverFlow, idle time.Duration, ok bool) {
	if flow = c.flows[addr]; flow != nil {
		idle = now.Sub(flow.last)
		flow.last = now
		return flow, idle, true
	}
	if len(c.flows) >= c.timers.coverFlows() {
		delete(c.flows, c.order[0])
		c.order = append(c.order[:0], c.order[1:]...)
	}
	flow = &coverFlow{last: now, opened: now}
	c.flows[addr] = flow
	c.order = append(c.order, addr)
	return flow, 0, false
}

// incoming reads one datagram and returns the mesh packet in it, or the
// reply to send when it is a greeting.
func (c *cover) incoming(src netip.AddrPort, b []byte, now time.Time) (inner, reply []byte) {
	kind, inner := uncover(b)
	if kind == coverInvalid {
		return nil, nil
	}
	c.mu.Lock()
	flow, _, _ := c.touch(src, now)
	flow.plain = kind == coverPlain
	flow.heard = true
	// Answer like a server, unless this side opened the flow too. That also
	// keeps a reply from being answered.
	answer := kind == coverGreeting && len(b) >= greetingLen &&
		(flow.greeted.IsZero() || now.Sub(flow.greeted) >= c.timers.coverFlowIdle()) && c.spend(now)
	if answer {
		flow.greeted = now
	}
	c.mu.Unlock()
	if answer {
		reply = quicGreetingReply(b)
	}
	return inner, reply
}

// outgoing returns the datagrams that carry one mesh packet to dst: a
// greeting when the flow is new or was idle, then the packet. alsoPlain asks
// for the packet as it is too: the address has not answered the cover, so
// it may be a peer or relay older than the cover.
func (c *cover) outgoing(dst netip.AddrPort, inner []byte, now time.Time) (greeting, packet []byte, alsoPlain bool) {
	if len(inner) == 0 {
		return nil, nil, false
	}
	c.mu.Lock()
	flow, idle, known := c.touch(dst, now)
	if flow.plain {
		c.mu.Unlock()
		return nil, inner, false
	}
	greet := (!known || idle >= c.timers.coverFlowIdle()) && c.spend(now)
	if greet {
		flow.greeted = now
	}
	alsoPlain = !flow.heard && now.Sub(flow.opened) >= c.timers.coverPlainAfter()
	c.mu.Unlock()
	cid := maphash.Comparable(c.seed, dst)
	if greet {
		greeting = quicGreeting(binary.BigEndian.AppendUint64(nil, cid), c.timers.coverServerName())
	}
	return greeting, shortHeader(cid, inner), alsoPlain
}

// block appends body behind a big-endian length of width bytes.
func block(out []byte, width int, body []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(body)))
	return append(append(out, n[4-width:]...), body...)
}

func extension(out []byte, kind uint16, body []byte) []byte {
	return block(binary.BigEndian.AppendUint16(out, kind), 2, body)
}

// clientHello builds a TLS 1.3 ClientHello handshake message. quic carries
// the source connection ID for the QUIC transport parameters.
func clientHello(name string, session, quic []byte) []byte {
	var ext []byte
	if name != "" {
		entry := block([]byte{0}, 2, []byte(name))
		ext = extension(ext, 0x0000, block(nil, 2, entry))
	}
	// Groups: x25519, secp256r1, secp384r1.
	ext = extension(ext, 0x000a, []byte{0, 6, 0, 0x1d, 0, 0x17, 0, 0x18})
	alpn := "\x02h2\x08http/1.1"
	if quic != nil {
		alpn = "\x02h3"
	}
	ext = extension(ext, 0x0010, block(nil, 2, []byte(alpn)))
	ext = extension(ext, 0x000d, []byte{0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1})
	share := block([]byte{0, 0x1d}, 2, random(32))
	ext = extension(ext, 0x0033, block(nil, 2, share))
	ext = extension(ext, 0x002d, []byte{1, 1})
	ext = extension(ext, 0x002b, []byte{2, 3, 4})
	if quic != nil {
		params := []byte{
			0x01, 4, 0x80, 0x00, 0x75, 0x30, // max_idle_timeout
			0x03, 2, 0x45, 0xc0, // max_udp_payload_size
			0x04, 4, 0x80, 0xf0, 0x00, 0x00, // initial_max_data
			0x05, 4, 0x80, 0x60, 0x00, 0x00, // stream data, local
			0x06, 4, 0x80, 0x60, 0x00, 0x00, // stream data, remote
			0x07, 4, 0x80, 0x60, 0x00, 0x00, // stream data, one way
			0x08, 2, 0x40, 0x64, // streams, both ways
			0x09, 2, 0x40, 0x67, // streams, one way
			0x0f, // initial_source_connection_id
		}
		ext = extension(ext, 0x0039, block(params, 1, quic))
	} else {
		ext = extension(ext, 0x0017, nil)
		ext = extension(ext, 0xff01, []byte{0})
		ext = extension(ext, 0x000b, []byte{1, 0})
		ext = extension(ext, 0x0023, nil)
		// Pad the message to 512 bytes, as browsers do.
		fixed := 4 + 2 + 32 + 1 + len(session) + 2 + len(tlsCipherSuites) + 2 + 2
		ext = extension(ext, 0x0015, make([]byte, max(0, 512-fixed-len(ext)-4)))
	}
	body := append([]byte{3, 3}, random(32)...)
	body = block(body, 1, session)
	body = block(body, 2, tlsCipherSuites)
	body = append(body, 1, 0)
	body = block(body, 2, ext)
	return block([]byte{1}, 3, body)
}

func hkdfLabel(secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = block(info, 1, []byte("tls13 "+label))
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

// initialKeys derives the keys anyone can derive for the Initial packets of
// a connection (RFC 9001, section 5.2).
func initialKeys(dcid []byte, server bool) (key, iv, hp []byte) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		panic(err)
	}
	side := "client in"
	if server {
		side = "server in"
	}
	secret := hkdfLabel(initial, side, 32)
	return hkdfLabel(secret, "quic key", 16), hkdfLabel(secret, "quic iv", 12), hkdfLabel(secret, "quic hp", 16)
}

// initialPacket builds one Initial packet that fills a datagram. frames is
// its payload before padding.
func initialPacket(key, iv, hp, dcid, scid, frames []byte) []byte {
	header := []byte{0xc0, 0, 0, 0, 1}
	header = block(header, 1, dcid)
	header = block(header, 1, scid)
	header = append(header, 0)
	// Length covers a one-byte packet number, the payload and the tag.
	at := len(header) + 2
	plainLen := greetingLen - at - 1 - 16
	if plainLen < len(frames) {
		return nil
	}
	header = binary.BigEndian.AppendUint16(header, uint16(0x4000|(1+plainLen+16)))
	header = append(header, 0)
	plain := make([]byte, plainLen)
	copy(plain, frames)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	out := aead.Seal(header, iv, plain, header)
	// Header protection: the mask comes from the bytes after where a
	// four-byte packet number would end.
	protect, err := aes.NewCipher(hp)
	if err != nil {
		return nil
	}
	var mask [16]byte
	protect.Encrypt(mask[:], out[at+4:at+20])
	out[0] ^= mask[0] & 0x0f
	out[at] ^= mask[1]
	return out
}

func cryptoFrame(message []byte) []byte {
	frame := binary.BigEndian.AppendUint16([]byte{0x06, 0}, uint16(0x4000|len(message)))
	return append(frame, message...)
}

// quicGreeting builds the Initial packet that opens a flow, as a QUIC client
// sends it.
func quicGreeting(dcid []byte, name string) []byte {
	scid := random(coverCID)
	key, iv, hp := initialKeys(dcid, false)
	return initialPacket(key, iv, hp, dcid, scid, cryptoFrame(clientHello(name, nil, scid)))
}

// serverHello builds a TLS 1.3 ServerHello handshake message.
func serverHello(session []byte) []byte {
	ext := extension(nil, 0x002b, []byte{3, 4})
	ext = extension(ext, 0x0033, block([]byte{0, 0x1d}, 2, random(32)))
	body := append([]byte{3, 3}, random(32)...)
	body = block(body, 1, session)
	body = append(body, 0x13, 0x01, 0)
	body = block(body, 2, ext)
	return block([]byte{2}, 3, body)
}

// quicGreetingReply builds the Initial packet a QUIC server answers request
// with. It is no larger than the request, so it cannot amplify traffic to a
// forged address.
func quicGreetingReply(request []byte) []byte {
	if len(request) < greetingLen || !bytes.Equal(request[1:5], []byte{0, 0, 0, 1}) {
		return nil
	}
	dcidLen := int(request[5])
	if dcidLen < 1 || dcidLen > 20 {
		return nil
	}
	dcid := request[6 : 6+dcidLen]
	scidLen := int(request[6+dcidLen])
	if scidLen > 20 {
		return nil
	}
	scid := request[7+dcidLen : 7+dcidLen+scidLen]
	// An ACK of packet 0, then the ServerHello.
	frames := append([]byte{0x02, 0, 0, 0, 0}, cryptoFrame(serverHello(nil))...)
	key, iv, hp := initialKeys(dcid, true)
	return initialPacket(key, iv, hp, scid, dcid, frames)
}

func tlsRecord(out []byte, kind, version byte, body []byte) []byte {
	return block(append(out, kind, 3, version), 2, body)
}

func readTLSRecord(r io.Reader, kind byte, limit int) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != kind || header[1] != 3 || n == 0 || n > limit {
		return nil, errInvalid
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// tlsConnect opens a TCP connection the way a TLS 1.3 client does.
func tlsConnect(conn io.ReadWriter, t Timers) error {
	hello := clientHello(t.coverServerName(), random(32), nil)
	if _, err := conn.Write(tlsRecord(nil, tlsHandshake, 1, hello)); err != nil {
		return err
	}
	if _, err := readTLSRecord(conn, tlsHandshake, t.coverHelloMax()); err != nil {
		return err
	}
	if _, err := readTLSRecord(conn, tlsCipherSpec, 1); err != nil {
		return err
	}
	if _, err := readTLSRecord(conn, tlsData, t.coverFlightMax()); err != nil {
		return err
	}
	out := tlsRecord(nil, tlsCipherSpec, 3, []byte{1})
	_, err := conn.Write(tlsRecord(out, tlsData, 3, random(tlsFinishedLen)))
	return err
}

// tlsFrame wraps one relay frame as an application-data record that holds
// [varint len][frame].
func tlsFrame(data []byte) []byte {
	body := append(binary.AppendUvarint(nil, uint64(len(data))), data...)
	return tlsRecord(make([]byte, 0, 5+len(body)), tlsData, 3, body)
}

// readTLSFrame reads the next frame written by tlsFrame.
func readTLSFrame(r *bufio.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != tlsData || header[1] != 3 || header[2] != 3 || n < 6 || n > 2+mtu {
		return nil, errInvalid
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	data, err := readFrame(bufio.NewReaderSize(bytes.NewReader(body), 16))
	if err != nil {
		return nil, err
	}
	if prefix := len(binary.AppendUvarint(nil, uint64(len(data)))); prefix+len(data) != n {
		return nil, errInvalid
	}
	return data, nil
}
