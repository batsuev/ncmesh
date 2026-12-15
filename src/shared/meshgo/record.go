package ncmesh

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
	"golang.org/x/crypto/chacha20poly1305"
)

const recordLimit = 1 << 24

type traffic struct {
	aead cipher.AEAD
	iv   [12]byte
}

func newTraffic(root, sid []byte, dir string) traffic {
	aead, err := chacha20poly1305.New(derive(root, "traffic-"+dir, sid)[:32])
	if err != nil {
		panic(err)
	}
	return traffic{aead, [12]byte(derive(root, "iv-"+dir, sid))}
}

func (t traffic) nonce(num uint64) []byte {
	binary.BigEndian.PutUint64(t.iv[4:], binary.BigEndian.Uint64(t.iv[4:])^num)
	return t.iv[:]
}

type session struct {
	partial       map[uint64]*partial
	sid           []byte
	role          w.Sender
	tx, rx        traffic
	sent, highest uint64
	seen          [1024]uint64
	created       time.Time
	failures      int
}

func newSession(root, sid []byte, first bool) *session {
	s := &session{sid: sid, role: w.Sender_SENDER_INITIATOR, created: time.Now(), tx: newTraffic(root, sid, "A-to-B"), rx: newTraffic(root, sid, "B-to-A")}
	if !first {
		s.tx, s.rx = s.rx, s.tx
		s.role = w.Sender_SENDER_RESPONDER
	}
	return s
}

func (s *session) valid() bool {
	return s != nil && s.sent < recordLimit && s.failures < 1<<20 && time.Since(s.created) < 180*time.Second
}

// The C record API passes raw control values. Their protobuf encoding is
// authenticated inside the record, just like a data payload.
func validRecord(kind w.RecordType, sender w.Sender, n int) bool {
	switch kind {
	case w.RecordType_RECORD_READY:
		return sender == w.Sender_SENDER_INITIATOR && n == 0
	case w.RecordType_RECORD_READY_ACK, w.RecordType_RECORD_REKEY_REQUEST:
		return sender == w.Sender_SENDER_RESPONDER && n == 0
	case w.RecordType_RECORD_DATA:
		return n > 0 && n <= 1043
	case w.RecordType_RECORD_PATH_CHALLENGE, w.RecordType_RECORD_PATH_RESPONSE:
		return n == 32
	case w.RecordType_RECORD_CLOSE:
		return n == 1
	}
	return false
}

func (s *session) seal(kind w.RecordType, plain []byte) []byte {
	if !s.valid() || !validRecord(kind, s.role, len(plain)) {
		return nil
	}
	switch kind {
	case w.RecordType_RECORD_PATH_CHALLENGE, w.RecordType_RECORD_PATH_RESPONSE:
		plain = (&w.RecordControl{Nonce: plain}).Marshal()
	case w.RecordType_RECORD_CLOSE:
		plain = (&w.RecordControl{Reason: plain}).Marshal()
	}
	rec := &w.Record{RecordType: kind, Sender: s.role, Session: s.sid, Number: s.sent, Sealed: make([]byte, len(plain)+16)}
	raw := (&w.Packet{Record: rec}).Marshal()
	header := raw[:len(raw)-len(rec.Sealed)]
	result := s.tx.aead.Seal(header, s.tx.nonce(s.sent), plain, header)
	s.sent++
	return result
}

func (s *session) open(r *w.Record, raw []byte) ([]byte, bool) {
	return s.openLimited(r, raw, nil)
}

func (s *session) openLimited(r *w.Record, raw []byte, budget *uint64) ([]byte, bool) {
	if !s.valid() || !bytes.Equal(r.Session, s.sid) || r.Sender != 3-s.role || r.RecordType < 1 || r.RecordType > 7 ||
		len(r.Sealed) < 16 || len(r.Sealed) > 1131 || !bytes.HasSuffix(raw, r.Sealed) {
		return nil, false
	}
	n := r.Number
	if n >= recordLimit || n+1024 <= s.highest || s.seen[n%1024] == n+1 {
		return nil, false
	}
	if budget != nil {
		if *budget == 0 {
			return nil, false
		}
		*budget--
	}
	plain, err := s.rx.aead.Open(nil, s.rx.nonce(n), r.Sealed, raw[:len(raw)-len(r.Sealed)])
	if err != nil {
		s.failures++
		return nil, false
	}
	switch r.RecordType {
	case w.RecordType_RECORD_PATH_CHALLENGE, w.RecordType_RECORD_PATH_RESPONSE, w.RecordType_RECORD_CLOSE:
		control, ok := decode(plain, w.NewRecordControlReader())
		if !ok {
			return nil, false
		}
		if r.RecordType == w.RecordType_RECORD_CLOSE {
			if len(control.Nonce) != 0 {
				return nil, false
			}
			plain = control.Reason
		} else {
			if len(control.Reason) != 0 {
				return nil, false
			}
			plain = control.Nonce
		}
	}
	if !validRecord(r.RecordType, r.Sender, len(plain)) {
		return nil, false
	}
	s.highest = max(s.highest, n)
	s.seen[n%1024] = n + 1
	return plain, true
}
