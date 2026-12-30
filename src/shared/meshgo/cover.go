package ncmesh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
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
// Path size. A path may not carry a full datagram. With a packet that needs
// more than coverBase bytes goes, now and then, a pair of probes with one
// nonce: [3][nonce, 8 bytes][padding], once in a full datagram and once in a
// short one. Each is answered with [5][nonce][size, 2 bytes]: the size of the
// largest datagram that came from that address lately, the probe included. A
// path is narrower than was thought when pairs in a row report less: one that
// only loses packets still delivers some large ones. A packet that does not
// fit the size so found goes as two parts, each under its own short header:
// [1][packet number, 2 bytes][0 or 1][half of the mesh packet], until an
// answer reports a full datagram. A mesh packet never starts with 1, 3 or 5.
//
// TCP. The client sends a ClientHello, reads the relay's reply and sends what
// looks like its Finished. Each mesh frame then travels in one
// application-data record.
//
// Nothing sends or reads a plain mesh packet: a datagram without the cover
// is dropped. Keep the bytes in step
// with src/shared/mesh/rust/cover.rs.
const (
	coverCID      = 8
	coverOverhead = 1 + coverCID
	coverDatagram = mtu + coverOverhead
	greetingLen   = 1200
	coverPart     = 1
	coverProbe    = 3
	coverProbeAck = 5
	partHeader    = 4
	coverNonce    = 8
	// coverBase is the largest datagram sent over a path found to be narrow.
	coverBase = coverOverhead + partHeader + mtu/2
	// coverProbeLen is the length of a short probe and of an answer to
	// either probe.
	coverProbeLen  = coverOverhead + 1 + coverNonce + 2
	tlsHandshake   = 0x16
	tlsCipherSpec  = 0x14
	tlsData        = 0x17
	tlsFinishedLen = 53
	tcpCoverTagKey = "ncmesh-tcp-cover-v1"
)

// Limits of the cover. Keep in step with Rust's settings::Cover.
func (Timers) coverServerName() string           { return "mesh.normacore.dev" }
func (Timers) coverFlowIdle() time.Duration      { return 25 * time.Second }
func (Timers) coverFlows() int                   { return 1024 }
func (Timers) coverGreetingsPerSecond() int      { return 256 }
func (Timers) coverGreetingRetry() time.Duration { return time.Second }
func (Timers) coverStrangers() int               { return 256 }
func (Timers) coverProbeWait() time.Duration     { return time.Second }
func (Timers) coverProbeWaitMax() time.Duration  { return 15 * time.Second }
func (Timers) coverProbeAgain() time.Duration    { return 5 * time.Second }
func (Timers) coverProbeRetry() time.Duration    { return 250 * time.Millisecond }
func (Timers) coverNarrowPairs() int             { return 2 }
func (Timers) coverLargeSeen() time.Duration     { return 3 * time.Second }
func (Timers) coverPartWait() time.Duration      { return 5 * time.Second }
func (Timers) coverHalves() int                  { return 64 }
func (Timers) coverHelloMax() int                { return 2048 }
func (Timers) coverFlightMax() int               { return 4096 }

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
	last time.Time
	// greeted is when a greeting or a reply last went to this address.
	greeted time.Time
	// heard says something arrived from this address since then. Until then
	// the greeting may be lost, and it goes again after greetGap.
	heard    bool
	greetGap time.Duration
	// limit is the largest datagram sent whole. A path is taken to carry a
	// full one until probes show otherwise.
	limit int
	// sure says an answer has settled limit. Until one has, a single low
	// answer is believed, and so is the other side when it sends parts.
	sure bool
	// nonce is that of the latest pair of probes, sent at probed. waiting
	// says the pair still waits for an answer.
	nonce   uint64
	probed  time.Time
	waiting bool
	// low counts pairs in a row that reported less than limit, and lowTop
	// is the most that any of them reported.
	low    int
	lowTop int
	// probeGap is the wait between pairs that settle nothing, and nextProbe
	// the earliest time for the next pair.
	probeGap  time.Duration
	nextProbe time.Time
	// top is the largest datagram this address sent lately, at topAt.
	top   int
	topAt time.Time
	// nextPart numbers the next packet sent in parts.
	nextPart uint16
}

type halfKey struct {
	addr   netip.AddrPort
	number uint16
}

// coverHalf is the first half of a mesh packet to arrive, kept until the
// other does.
type coverHalf struct {
	index byte
	at    time.Time
	data  []byte
}

// cover is the state of one UDP socket: which addresses a flow is open with,
// and which of them speak without cover. The table forgets its oldest
// address first.
type cover struct {
	mu     sync.Mutex
	timers Timers
	seed   maphash.Seed
	// flows has one flow for each address this side has sent to.
	flows map[netip.AddrPort]*coverFlow
	order []netip.AddrPort
	// strangers holds the flows of addresses that only sent to this side so
	// far. A sender is not authenticated, so a flood of them must not push
	// out the flows in use: these have a small table of their own, and a
	// flow moves to flows when this side first sends to its address.
	strangers     map[netip.AddrPort]*coverFlow
	strangerOrder []netip.AddrPort
	// halves holds first halves by sender and packet number. Senders are not
	// authenticated, so it is small and apart from the flows.
	halves    map[halfKey]coverHalf
	halfOrder []halfKey
	// greetings and replies are the budgets of the current second. Replies
	// answer senders that are not authenticated, so they have their own and
	// cannot use up the one for greetings.
	greetings coverBudget
	replies   coverBudget
}

type coverBudget struct {
	start time.Time
	used  int
}

func newCover(t Timers) *cover {
	return &cover{
		timers: t, seed: maphash.MakeSeed(),
		flows: map[netip.AddrPort]*coverFlow{}, strangers: map[netip.AddrPort]*coverFlow{},
		halves: map[halfKey]coverHalf{},
	}
}

// spend limits greetings or replies, which are large, to a rate per second.
func (c *cover) spend(b *coverBudget, now time.Time) bool {
	if now.Sub(b.start) >= time.Second {
		b.start, b.used = now, 0
	}
	if b.used >= c.timers.coverGreetingsPerSecond() {
		return false
	}
	b.used++
	return true
}

// touch records activity and returns how long the flow was idle. A new flow
// reports ok false. sending says this side sends to addr: that makes the
// flow one of its own.
func (c *cover) touch(addr netip.AddrPort, now time.Time, sending bool) (flow *coverFlow, idle time.Duration, ok bool) {
	flow = c.flows[addr]
	if flow == nil {
		if flow = c.strangers[addr]; flow != nil && sending {
			delete(c.strangers, addr)
			c.own(addr, flow)
		}
	}
	if flow != nil {
		idle = now.Sub(flow.last)
		flow.last = now
		if !sending {
			flow.heard, flow.greetGap = true, c.timers.coverGreetingRetry()
		}
		return flow, idle, true
	}
	flow = &coverFlow{
		last: now, limit: coverDatagram, probeGap: c.timers.coverProbeWait(),
		heard: !sending, greetGap: c.timers.coverGreetingRetry(),
	}
	if sending {
		c.own(addr, flow)
		return flow, 0, false
	}
	// A key taken out earlier may still be in the queue, so bound the queue.
	if len(c.strangerOrder) >= c.timers.coverStrangers() {
		delete(c.strangers, c.strangerOrder[0])
		c.strangerOrder = append(c.strangerOrder[:0], c.strangerOrder[1:]...)
	}
	c.strangers[addr] = flow
	c.strangerOrder = append(c.strangerOrder, addr)
	return flow, 0, false
}

// own adds a flow that this side opened and forgets the oldest one when the
// table is full.
func (c *cover) own(addr netip.AddrPort, flow *coverFlow) {
	if len(c.flows) >= c.timers.coverFlows() {
		delete(c.flows, c.order[0])
		c.order = append(c.order[:0], c.order[1:]...)
	}
	c.flows[addr] = flow
	c.order = append(c.order, addr)
}

// join takes one part of a mesh packet and returns the packet once both
// parts are here. The caller holds the lock.
func (c *cover) join(src netip.AddrPort, part []byte, now time.Time) []byte {
	if len(part) <= 3 || part[2] > 1 || len(part)-3 > mtu/2 {
		return nil
	}
	key := halfKey{src, binary.BigEndian.Uint16(part)}
	index, data := part[2], part[3:]
	if half, ok := c.halves[key]; ok && half.index != index && now.Sub(half.at) < c.timers.coverPartWait() {
		delete(c.halves, key)
		if index == 1 {
			return append(half.data, data...)
		}
		return append(bytes.Clone(data), half.data...)
	}
	if _, ok := c.halves[key]; !ok {
		// A key taken out earlier may still be in the queue, so bound the queue.
		if len(c.halfOrder) >= c.timers.coverHalves() {
			delete(c.halves, c.halfOrder[0])
			c.halfOrder = append(c.halfOrder[:0], c.halfOrder[1:]...)
		}
		c.halfOrder = append(c.halfOrder, key)
	}
	c.halves[key] = coverHalf{index: index, at: now, data: bytes.Clone(data)}
	return nil
}

// incoming reads one datagram and returns the mesh packet in it, or the
// reply to send when it is a greeting or a probe.
func (c *cover) incoming(src netip.AddrPort, b []byte, now time.Time) (inner, reply []byte) {
	kind, inner := uncover(b)
	if kind == coverInvalid || kind == coverPlain {
		return nil, nil
	}
	c.mu.Lock()
	flow, _, _ := c.touch(src, now, false)
	// Answer like a server, unless this side opened the flow too. That also
	// keeps a reply from being answered.
	answer := kind == coverGreeting && len(b) >= greetingLen &&
		(flow.greeted.IsZero() || now.Sub(flow.greeted) >= c.timers.coverFlowIdle()) && c.spend(&c.replies, now)
	if answer {
		flow.greeted = now
	}
	if kind == coverInner {
		if len(b) >= flow.top || now.Sub(flow.topAt) >= c.timers.coverLargeSeen() {
			flow.top, flow.topAt = len(b), now
		}
		switch inner[0] {
		case coverPart:
			// The other side found the path narrow. Until this side has an
			// answer of its own, it takes that for both directions.
			if !flow.sure {
				flow.limit = coverBase
			}
			inner = c.join(src, inner[1:], now)
		case coverProbe:
			// The answer is as long as a short probe.
			if len(b) >= coverProbeLen {
				reply = bytes.Clone(b[:coverProbeLen-2])
				reply[coverOverhead] = coverProbeAck
				reply = binary.BigEndian.AppendUint16(reply, uint16(flow.top))
			}
			inner = nil
		case coverProbeAck:
			c.probeAnswered(flow, inner[1:], now)
			inner = nil
		}
	}
	c.mu.Unlock()
	if answer {
		reply = quicGreetingReply(b)
	}
	return inner, reply
}

// probeAnswered takes the answer to a probe: the nonce and the size of the
// largest datagram the other side saw. The caller holds the lock.
func (c *cover) probeAnswered(flow *coverFlow, answer []byte, now time.Time) {
	if len(answer) != coverNonce+2 || flow.probed.IsZero() || binary.BigEndian.Uint64(answer) != flow.nonce {
		return
	}
	top := min(max(int(binary.BigEndian.Uint16(answer[coverNonce:])), coverBase), coverDatagram)
	if top == coverDatagram {
		// Even late, after the pair was given up: a full datagram arrived.
		flow.limit, flow.sure, flow.waiting, flow.low = top, true, false, 0
		flow.probeGap = c.timers.coverProbeWait()
		flow.nextProbe = now.Add(c.timers.coverProbeAgain())
		return
	}
	if !flow.waiting {
		return
	}
	// A better answer to the same pair may still follow and undo this.
	flow.waiting = false
	if top >= flow.limit {
		// As narrow as it was: ask again later.
		flow.low = 0
		flow.nextProbe = c.backOff(flow)
		return
	}
	if flow.low == 0 || top > flow.lowTop {
		flow.lowTop = top
	}
	flow.low++
	if flow.sure && flow.low < c.timers.coverNarrowPairs() {
		flow.nextProbe = flow.probed.Add(c.timers.coverProbeRetry())
		return
	}
	flow.limit, flow.sure, flow.low = flow.lowTop, true, 0
	flow.nextProbe = c.backOff(flow)
}

// backOff returns when the next pair may go and doubles the wait after it.
func (c *cover) backOff(flow *coverFlow) time.Time {
	next := flow.probed.Add(flow.probeGap)
	flow.probeGap = min(flow.probeGap*2, c.timers.coverProbeWaitMax())
	return next
}

// probeDue decides whether a pair of probes goes out with a packet. The
// caller asks for a packet too large for the base size, and for any packet
// once the address has reported less than was thought. An address that only
// sent a short request is so never sent a large datagram. The caller holds
// the lock.
func (c *cover) probeDue(flow *coverFlow, now time.Time) bool {
	if flow.waiting {
		if now.Sub(flow.probed) < c.timers.coverProbeWait() {
			return false
		}
		// No answer at all: the path is lossy or dead, not narrow.
		flow.waiting = false
		flow.nextProbe = c.backOff(flow)
	}
	if now.Before(flow.nextProbe) {
		return false
	}
	var nonce [coverNonce]byte
	rand.Read(nonce[:])
	flow.nonce, flow.probed, flow.waiting = binary.BigEndian.Uint64(nonce[:]), now, true
	return true
}

// outgoing returns the datagrams that carry one mesh packet to dst: a
// greeting when the flow is new or was idle, then the packet, whole or in
// two parts, then a full and a short probe when a pair is due.
func (c *cover) outgoing(dst netip.AddrPort, inner []byte, now time.Time) (greeting []byte, packets [][]byte) {
	if len(inner) == 0 || len(inner) > mtu {
		return nil, nil
	}
	cid := maphash.Comparable(c.seed, dst)
	c.mu.Lock()
	flow, idle, known := c.touch(dst, now, true)
	// A flow opens with a greeting, and again after it was idle. A greeting
	// that nothing came back for may be lost, and a filter that wants one
	// first then passes nothing: it goes again, at a growing interval. One
	// that the budget refused goes with the next packet.
	flowIdle := c.timers.coverFlowIdle()
	due := flow.greeted.IsZero() || (known && idle >= flowIdle) ||
		(!flow.heard && now.Sub(flow.greeted) >= flow.greetGap)
	greet := due && c.spend(&c.greetings, now)
	if greet {
		if !flow.greeted.IsZero() && !flow.heard {
			flow.greetGap = min(2*flow.greetGap, flowIdle)
		}
		flow.greeted, flow.heard = now, false
	}
	large := coverOverhead+len(inner) > coverBase
	var probe []byte
	// A path in doubt is settled without waiting for a large packet.
	if (large || flow.low > 0) && c.probeDue(flow, now) {
		// Padding that looks like the ciphertext it stands for.
		probe = make([]byte, coverDatagram)
		rand.Read(probe)
		head := binary.BigEndian.AppendUint64([]byte{coverProbe}, flow.nonce)
		copy(probe, shortHeader(cid, append(head, probe[:2]...)))
	}
	split := coverOverhead+len(inner) > flow.limit
	number := flow.nextPart
	if split {
		flow.nextPart++
	}
	c.mu.Unlock()
	if greet {
		greeting = quicGreeting(binary.BigEndian.AppendUint64(nil, cid), c.timers.coverServerName())
	}
	if split {
		at := (len(inner) + 1) / 2
		for index, half := range [][]byte{inner[:at], inner[at:]} {
			part := binary.BigEndian.AppendUint16([]byte{coverPart}, number)
			packets = append(packets, shortHeader(cid, append(append(part, byte(index)), half...)))
		}
	} else {
		packets = append(packets, shortHeader(cid, inner))
	}
	if probe != nil {
		packets = append(packets, probe, probe[:coverProbeLen])
	}
	return greeting, packets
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

// tcpCoverTag derives the 32-byte ClientHello.legacy_session_id tag
// (HMAC-SHA256) that distinguishes native TCP cover clients from real TLS
// clients on the same port.
func tcpCoverTag(clientRandom []byte) []byte {
	tag, err := hkdf.Extract(sha256.New, clientRandom, []byte(tcpCoverTagKey))
	if err != nil {
		panic(err)
	}
	return tag
}

// clientHello builds a TLS 1.3 ClientHello handshake message. quic carries
// the source connection ID for the QUIC transport parameters.
func clientHello(name string, clientRandom, session, quic []byte) []byte {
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
	body := append([]byte{3, 3}, clientRandom...)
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
	return initialPacket(key, iv, hp, dcid, scid, cryptoFrame(clientHello(name, random(32), nil, scid)))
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
	clientRandom := random(32)
	hello := clientHello(t.coverServerName(), clientRandom, tcpCoverTag(clientRandom), nil)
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
