package ncmesh

import (
	"errors"
	"net"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const MaxMessageSize = 8192

type partial struct {
	expires time.Time
	buf     []byte
	mask    uint8
}

// SendMessage queues an encrypted best-effort datagram. The receiver needs
// every chunk within three seconds. Use Dial when delivery must be reliable.
func (e *Endpoint) SendMessage(id ID, data []byte) error {
	return e.SendBatch(id, [][]byte{data})
}

// SendBatch validates the entire batch before allocating record numbers.
func (e *Endpoint) SendBatch(id ID, messages [][]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	p := e.peers[id]
	if p == nil || !p.current.valid() || !p.primary.addr.IsValid() {
		return ErrDisconnected
	}
	count := 0
	for _, data := range messages {
		if len(data) == 0 || len(data) > MaxMessageSize {
			return errors.New("message size must be 1..8192 bytes")
		}
		count += (len(data) + 1023) / 1024
	}
	if p.current.sent+uint64(count) > recordLimit {
		return ErrDisconnected
	}
	for _, data := range messages {
		base := p.current.sent
		for i := 0; i*1024 < len(data); i++ {
			e.transmit(p.primary, p.current.seal(w.RecordType_RECORD_DATA, encodeChunk(base, data, i)))
		}
	}
	return nil
}

func encodeChunk(base uint64, data []byte, index int) []byte {
	m := w.Chunk{Channel: w.Channel_CHANNEL_CHUNK, Base: base, Index: uint32(index), Total: uint32(len(data)), Payload: data[index*1024 : min((index+1)*1024, len(data))]}
	return m.Marshal()
}

func (s *session) join(n uint64, raw []byte) []byte {
	m, ok := decode(raw, w.NewChunkReader())
	if !ok || m.Channel != w.Channel_CHANNEL_CHUNK || m.Total == 0 || m.Total > MaxMessageSize || m.Base >= recordLimit || m.Index >= 8 || m.Base+uint64(m.Index) != n {
		return nil
	}
	count := (m.Total + 1023) / 1024
	if m.Base+uint64(count) > recordLimit || m.Index >= count || len(m.Payload) != int(min(uint32(1024), m.Total-1024*m.Index)) {
		return nil
	}
	if count == 1 {
		return m.Payload
	}
	now := time.Now()
	for k, a := range s.partial {
		if !now.Before(a.expires) {
			delete(s.partial, k)
		}
	}
	if s.partial == nil {
		s.partial = make(map[uint64]*partial)
	}
	a := s.partial[m.Base]
	if a == nil {
		if len(s.partial) >= 16 {
			return nil
		}
		a = &partial{expires: now.Add(3 * time.Second), buf: make([]byte, m.Total)}
		s.partial[m.Base] = a
	}
	if len(a.buf) != int(m.Total) {
		return nil
	}
	copy(a.buf[1024*m.Index:], m.Payload)
	a.mask |= 1 << m.Index
	if a.mask != 1<<count-1 {
		return nil
	}
	delete(s.partial, m.Base)
	return a.buf
}
