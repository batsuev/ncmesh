package ncmesh

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const (
	protocol        = 0x4e435301
	syn             = 1
	synACK          = 2
	dataFlag        = 4
	ack             = 8
	fin             = 16
	rst             = 32
	probe           = 64
	segmentSize     = 984
	sendSegmentSize = 936
	window          = 64
	maxSegments     = 1 << 30
	maxStreams      = 32
)

func readSegment(data []byte) *w.Stream {
	if len(data) > 1024 {
		return nil
	}
	s, ok := decode(data, w.NewStreamReader())
	if !ok || s.Protocol != protocol || s.StreamId == 0 || s.Window > window || s.Port > 65535 ||
		s.Sequence > maxSegments || s.AckNext > maxSegments || len(s.Payload) > segmentSize {
		return nil
	}
	if (s.Flags == dataFlag|ack) != (len(s.Payload) > 0) {
		return nil
	}
	switch s.Flags {
	case syn, synACK | ack:
		if s.Port == 0 || s.Sequence != 0 || s.Sack != 0 || (s.Flags == syn && s.AckNext != 0) || (s.Flags == synACK|ack && s.AckNext != 1) {
			return nil
		}
	case rst:
		if s.Sequence != 0 || s.AckNext != 0 || s.Port != 0 || s.Window != 0 || s.Sack != 0 {
			return nil
		}
	case ack, probe | ack:
		if s.Port != 0 {
			return nil
		}
	case dataFlag | ack, fin | ack:
		if s.Port != 0 || s.Sequence == 0 || s.Sequence >= maxSegments {
			return nil
		}
	default:
		return nil
	}
	return s
}

// Addr identifies a virtual service on a cryptographically authenticated peer.
type Addr struct {
	ID   ID
	Port uint16
}

func (a Addr) Network() string { return "ncmesh" }
func (a Addr) String() string  { return fmt.Sprintf("%s:%d", a.ID.Address(), a.Port) }

type listener struct {
	e       *Endpoint
	port    uint16
	pending list.List // *Conn in handshake completion order
	closed  bool
}

// Listen binds a virtual port on all authenticated connections allowed by Config.
func (e *Endpoint) Listen(port uint16) (net.Listener, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, net.ErrClosed
	}
	if port == 0 || e.listeners[port] != nil {
		return nil, errors.New("invalid or already bound virtual port")
	}
	l := &listener{e: e, port: port}
	e.listeners[port] = l
	return l, nil
}

func (l *listener) Addr() net.Addr { return Addr{l.e.ID(), l.port} }
func (l *listener) Close() error {
	e := l.e
	e.mu.Lock()
	defer e.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	l.closed = true
	delete(e.listeners, l.port)
	for l.pending.Len() != 0 {
		l.dequeue().abort(net.ErrClosed, true)
	}
	for _, p := range e.peers {
		for _, s := range p.streams {
			if s.listener == l && !s.open {
				s.abort(net.ErrClosed, true)
			}
		}
	}
	e.signal()
	return nil
}

func (l *listener) dequeue() *Conn {
	s := l.pending.Remove(l.pending.Front()).(*Conn)
	s.pending = nil
	return s
}

func (l *listener) Accept() (net.Conn, error) {
	e := l.e
	e.mu.Lock()
	defer e.mu.Unlock()
	for !l.closed && !e.closed {
		if l.pending.Len() != 0 {
			return l.dequeue(), nil
		}
		e.wait(time.Time{})
	}
	return nil, net.ErrClosed
}

type segment struct {
	flags    uint32
	data     []byte
	sent     time.Time
	attempts int
}

// Conn implements net.Conn. Each direction has an independent 64 segment
// selective-acknowledgment window. The endpoint lock protects all fields.
type Conn struct {
	cwnd                                     uint32
	srtt, rto                                time.Duration
	lastProgress                             time.Time
	writers                                  int
	probeDelay                               time.Duration
	confirmPeer                              bool // probe until the peer answers on a replacement session
	e                                        *Endpoint
	p                                        *peer
	id                                       uint64
	port                                     uint16
	listener                                 *listener
	pending                                  *list.Element // non-nil only while queued for Accept
	open, closed, writeClosed, eof           bool
	err                                      error
	sendNext, recvNext, peerACK, peerWindow  uint32
	windowSession                            []byte
	nextWindowRecord                         uint64
	sent                                     map[uint32]*segment
	reorder                                  map[uint32]*w.Stream
	queue                                    [][]byte
	openTime, lastOpen, lastProbe, closeTime time.Time
	readDeadline, writeDeadline              time.Time
}

func (e *Endpoint) newConn(p *peer, id uint64, port uint16, dial bool) *Conn {
	s := &Conn{cwnd: 16, rto: 120 * time.Millisecond, lastProgress: time.Now(), e: e, p: p, id: id, port: port, sendNext: 1, recvNext: 1, peerWindow: window, peerACK: 1,
		sent: make(map[uint32]*segment), reorder: make(map[uint32]*w.Stream), openTime: time.Now()}
	if !dial {
		s.listener = e.listeners[port]
	}
	p.streams[id] = s
	return s
}

func (s *Conn) LocalAddr() net.Addr                { return Addr{s.e.ID(), s.port} }
func (s *Conn) RemoteAddr() net.Addr               { return Addr{s.p.id, s.port} }
func (s *Conn) SetDeadline(t time.Time) error      { return s.deadline(t, true, true) }
func (s *Conn) SetReadDeadline(t time.Time) error  { return s.deadline(t, true, false) }
func (s *Conn) SetWriteDeadline(t time.Time) error { return s.deadline(t, false, true) }
func (s *Conn) deadline(t time.Time, read, write bool) error {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if read {
		s.readDeadline = t
	}
	if write {
		s.writeDeadline = t
	}
	s.e.signal()
	return nil
}

func (e *Endpoint) wait(deadline time.Time) {
	ch := e.changed
	e.mu.Unlock()
	if deadline.IsZero() {
		<-ch
	} else {
		select {
		case <-ch:
		case <-time.After(time.Until(deadline)):
		}
	}
	e.mu.Lock()
}

func (s *Conn) Read(dst []byte) (int, error) {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	for {
		if s.closed {
			return 0, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(dst) == 0 {
			return 0, nil
		}
		if len(s.queue) > 0 {
			n := copy(dst, s.queue[0])
			s.queue[0] = s.queue[0][n:]
			if len(s.queue[0]) == 0 {
				blocked := s.window() == 0
				s.queue[0] = nil
				s.queue = s.queue[1:]
				if blocked {
					s.send(ack, 0, nil)
				}
			}
			return n, nil
		}
		if s.err != nil {
			return 0, s.err
		}
		if s.eof {
			return 0, io.EOF
		}
		s.e.wait(s.readDeadline)
	}
}

func (s *Conn) window() uint32 { return window - uint32(len(s.queue)+len(s.reorder)) }
func (s *Conn) Write(data []byte) (int, error) {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	// A zero window can block the very first byte, before there is a
	// segment in sent. Keep the same deadline across wakes and writers.
	if len(data) != 0 {
		if s.writers == 0 && len(s.sent) == 0 {
			s.lastProgress = time.Now()
			s.probeDelay = 0
		}
		s.writers++
		defer func() { s.writers-- }()
	}
	n := 0
	for {
		if s.closed || s.writeClosed {
			return n, net.ErrClosed
		}
		if s.err != nil {
			return n, s.err
		}
		if n == len(data) {
			return n, nil
		}
		if s.sendNext >= maxSegments-1 {
			return n, errors.New("Mesh stream sequence exhausted")
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			return n, os.ErrDeadlineExceeded
		}
		if s.sendNext-s.peerACK >= min(s.cwnd, s.peerWindow) || len(s.sent) >= window {
			s.e.wait(s.writeDeadline)
			continue
		}
		count := min(len(data)-n, sendSegmentSize)
		s.queueSegment(dataFlag|ack, append([]byte(nil), data[n:n+count]...))
		n += count
	}
}

func (s *Conn) queueSegment(flags uint32, payload []byte) {
	seq := s.sendNext
	s.sendNext++
	if len(s.sent) == 0 {
		s.lastProgress = time.Now()
	}
	s.sent[seq] = &segment{flags, payload, time.Now(), 1}
	s.send(flags, seq, payload)
}

// CloseWrite sends FIN after all prior writes. The receive side stays open
// so request/response protocols can read a reply after sending EOF.
func (s *Conn) CloseWrite() error {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	if s.closed || s.writeClosed {
		return net.ErrClosed
	}
	if s.err != nil {
		return s.err
	}
	s.closeWrite()
	return nil
}

func (s *Conn) closeWrite() {
	s.writeClosed = true
	s.queueSegment(fin|ack, nil)
	s.e.signal()
}

func (s *Conn) Close() error {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	s.closed = true
	s.queue = nil
	s.closeTime = time.Now()
	if s.err == nil && !s.writeClosed {
		s.closeWrite()
	}
	s.e.signal()
	return nil
}

func (s *Conn) abort(err error, reset bool) {
	if s.err != nil {
		return
	}
	if s.pending != nil {
		s.listener.pending.Remove(s.pending)
		s.pending = nil
	}
	if reset {
		s.e.sendSegment(s.p, &w.Stream{StreamId: s.id, Flags: rst})
	}
	s.err = err
	s.retire(true)
	s.e.signal()
}

type closedStream struct {
	next  uint32
	until time.Time
	reset bool
}

// Keep the final ACK available when a FIN is retransmitted after close.
func (s *Conn) retire(reset bool) {
	p := s.p
	delete(p.streams, s.id)
	if len(p.closed) >= 64 {
		var oldest uint64
		for id, tomb := range p.closed {
			if oldest == 0 || tomb.until.Before(p.closed[oldest].until) {
				oldest = id
			}
		}
		delete(p.closed, oldest)
	}
	p.closed[s.id] = closedStream{s.recvNext, time.Now().Add(15 * time.Second), reset}
}

func (p *peer) admitStream() bool {
	if n := int(time.Since(p.lastRefill) / (50 * time.Millisecond)); n > 0 {
		p.synTokens = min(maxStreams, p.synTokens+n)
		p.lastRefill = p.lastRefill.Add(time.Duration(n) * 50 * time.Millisecond)
	}
	if p.synTokens == 0 {
		return false
	}
	p.synTokens--
	return true
}

func (p *peer) failStreams(err error) {
	for _, s := range p.streams {
		s.abort(err, false)
	}
}

func (e *Endpoint) sendSegment(p *peer, v *w.Stream) {
	if !p.current.valid() {
		return
	}
	v.Protocol = protocol
	payload := v.Marshal()
	chunk := &w.Chunk{Channel: w.Channel_CHANNEL_CHUNK, Base: p.current.sent, Total: uint32(len(payload)), Payload: payload}
	e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_DATA, chunk.Marshal()))
}

func (s *Conn) sendOpen() {
	s.lastOpen = time.Now()
	v := &w.Stream{StreamId: s.id, Port: uint32(s.port), Flags: syn, Window: window}
	if s.listener != nil {
		v.Flags = synACK | ack
		v.AckNext = 1
	}
	s.e.sendSegment(s.p, v)
}

func (s *Conn) send(flags, seq uint32, data []byte) {
	var sack uint64
	for n := range s.reorder {
		if n > s.recvNext {
			if bit := n - s.recvNext - 1; bit < 64 {
				sack |= 1 << bit
			}
		}
	}
	s.e.sendSegment(s.p, &w.Stream{StreamId: s.id, Flags: flags, Sequence: seq, AckNext: s.recvNext, Sack: sack, Window: s.window(), Payload: data})
}

func (s *Conn) sendProbe(now time.Time) {
	s.send(probe|ack, s.sendNext, nil)
	s.lastProbe = now
	s.probeDelay = min(s.e.timers.maxWindowProbeInterval(), max(s.e.timers.windowProbeInterval(), 2*s.probeDelay))
}

func (s *Conn) tick(now time.Time) {
	if !s.open {
		if now.Sub(s.openTime) > 12*time.Second {
			s.abort(os.ErrDeadlineExceeded, true)
		} else if now.Sub(s.lastOpen) > 250*time.Millisecond {
			s.sendOpen()
		}
		return
	}
	if s.closed && now.Sub(s.closeTime) >= s.e.timers.streamStallTimeout() {
		s.abort(net.ErrClosed, true)
		return
	}
	// An ACK keeps the stream after a rekey. A restarted peer does not know
	// the stream and replies with RST.
	if s.confirmPeer && now.Sub(s.lastProbe) >= s.probeDelay {
		s.sendProbe(now)
	}
	if len(s.sent) == 0 && s.writers == 0 {
		return
	}
	if now.Sub(s.lastProgress) >= s.e.timers.streamStallTimeout() {
		s.abort(os.ErrDeadlineExceeded, true)
		return
	}
	if s.peerWindow == 0 {
		if now.Sub(s.lastProbe) < s.probeDelay {
			return
		}
		s.sendProbe(now)
		return
	}
	// Retransmit only the oldest expired segment per tick and double RTO
	// (RFC 6298 section 5) so slow routes settle cleanly without Go-Back-N bursts.
	var oldest uint32
	for n, seg := range s.sent {
		delay := min(2*time.Second, s.rto<<min(seg.attempts-1, 6))
		if now.Sub(seg.sent) < delay {
			continue
		}
		if oldest == 0 || n < oldest {
			oldest = n
		}
	}
	if oldest != 0 {
		seg := s.sent[oldest]
		seg.sent = now
		seg.attempts++
		s.send(seg.flags, oldest, seg.data)
		s.rto = min(2*time.Second, 2*s.rto)
		s.cwnd = max(4, s.cwnd/2)
	}
}

// Apply cumulative ACKs and the 64 SACK bits. Retransmitted segments do not
// yield an unambiguous RTT measurement.
func (s *Conn) acknowledge(v *w.Stream, source *session, number uint64) {
	if v.AckNext < s.peerACK || v.AckNext > s.sendNext {
		return
	}
	now := time.Now()
	if v.AckNext > s.peerACK {
		s.lastProgress = now
	}
	s.peerACK = v.AckNext
	// A stale advertisement can still carry useful ACKs or data. Track the
	// newest window per stream, with record numbering restarting on rekey.
	if source == s.p.current && (number >= s.nextWindowRecord || !bytes.Equal(source.sid, s.windowSession)) {
		if v.Window > 0 {
			s.probeDelay = 0
		}
		s.windowSession = source.sid
		s.nextWindowRecord = number + 1
		s.peerWindow = v.Window
	}
	highest := v.AckNext
	var sample time.Duration
	var sampled uint32
	for n, seg := range s.sent {
		if n < v.AckNext {
			if seg.attempts == 1 && n > sampled {
				sample = max(time.Millisecond, now.Sub(seg.sent))
				sampled = n
			}
			s.cwnd = min(window, s.cwnd+1)
			delete(s.sent, n)
		} else if n > v.AckNext && n-v.AckNext-1 < 64 && v.Sack&(1<<(n-v.AckNext-1)) != 0 {
			highest = max(highest, n)
			delete(s.sent, n)
		}
	}
	if sample > 0 {
		if s.srtt == 0 {
			s.srtt = sample
		} else {
			s.srtt = (7*s.srtt + sample) / 8
		}
		s.rto = min(2*time.Second, max(35*time.Millisecond, 3*s.srtt))
	}
	for n, seg := range s.sent {
		if highest >= n+3 && now.Sub(seg.sent) >= max(10*time.Millisecond, s.rto/2) {
			seg.sent = now
			seg.attempts++
			s.send(seg.flags, n, seg.data)
		}
	}
	s.e.signal()
}

func (e *Endpoint) receiveSegment(p *peer, v *w.Stream, source *session, number uint64) {
	id := v.StreamId
	s := p.streams[id]
	if s == nil {
		if tomb, ok := p.closed[id]; ok {
			if !tomb.reset && v.Flags&(syn|synACK|dataFlag|fin) != 0 {
				e.sendSegment(p, &w.Stream{StreamId: id, Flags: ack, AckNext: tomb.next, Window: window})
			}
			return
		}
		if v.Flags != syn {
			if v.Flags != rst && v.Flags != ack {
				e.sendSegment(p, &w.Stream{StreamId: id, Flags: rst})
			}
			return
		}
		port := uint16(v.Port)
		if e.listeners[port] == nil || len(p.streams) >= maxStreams || ((id&1) == 1) != initiator(p.id, e.ID()) || !p.admitStream() {
			e.sendSegment(p, &w.Stream{StreamId: id, Flags: rst})
			return
		}
		s = e.newConn(p, id, port, false)
	}
	switch v.Flags {
	case rst:
		s.abort(errors.New("Mesh stream reset by peer"), false)
		return
	case syn:
		if s.listener != nil && v.Port == uint32(s.port) {
			s.sendOpen()
		}
		return
	case synACK | ack:
		if s.listener != nil || v.Port != uint32(s.port) {
			return
		}
		s.open = true
		s.send(ack, 1, nil)
		e.signal()
	default:
		if !s.open {
			if s.listener == nil || v.AckNext != 1 {
				return
			}
			if s.listener.pending.Len() >= e.timers.acceptBacklog() {
				s.abort(errors.New("accept backlog full"), true)
				return
			}
			s.open = true
			s.pending = s.listener.pending.PushBack(s)
			e.signal()
		}
	}
	if source == p.current {
		s.confirmPeer = false
	}
	s.acknowledge(v, source, number)
	if v.Flags == ack|probe {
		s.send(ack, s.sendNext, nil)
	}
	if v.Flags&(dataFlag|fin) != 0 {
		n := v.Sequence
		if !s.eof && n >= s.recvNext && n-s.recvNext < window && s.window() > 0 {
			s.reorder[n] = v
			for {
				head := s.reorder[s.recvNext]
				if head == nil {
					break
				}
				delete(s.reorder, s.recvNext)
				s.recvNext++
				if head.Flags&fin != 0 {
					s.eof = true
					break
				}
				if !s.closed {
					s.queue = append(s.queue, head.Payload)
				}
			}
			e.signal()
		}
		s.send(ack, s.sendNext, nil)
	}
	if s.writeClosed && s.eof && len(s.sent) == 0 {
		s.retire(false)
	}
}
