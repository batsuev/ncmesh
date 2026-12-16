//go:build cgo && mesh_c_test

// Package cref exposes the independent C reference only for differential tests.
package cref

/*
#cgo CFLAGS: -I${SRCDIR}/../../../mesh/include
#cgo LDFLAGS: ${SRCDIR}/../../../mesh/build/libmesh.a ${SRCDIR}/../../../mesh/build/awslc/crypto/libcrypto.a -lpthread
#include <mesh/mesh.h>
#include <mesh/crypto.h>

static int open_record(uint8_t *out, const uint8_t *data, uint32_t len,
                       const mesh_traffic *t, const uint8_t *sid, uint8_t dir) {
    mesh_record rec;
    if (mesh_record_open(out, 1200, &rec, data, len, t->key[dir], t->iv[dir], sid,
                         dir, MESH_SESSION_RECORDS) != MESH_OK) return -1;
    return rec.plaintext_len;
}
static int fragment_valid(const uint8_t *data, uint32_t len) {
    mesh_fragment f;
    return mesh_fragment_decode(data, len, &f) == MESH_OK;
}
*/
import "C"
import "unsafe"

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(&b[0])
}

type Side struct {
	seed  [32]byte
	pk    [1952]byte
	other [1952]byte
	id    [48]byte
	pair  C.mesh_pair
	a     C.mesh_initiator
	b     C.mesh_responder
}

func New(root, peer, peerEK []byte) *Side {
	s := new(Side)
	copy(s.other[:], peer)
	C.mesh_seed_derive(ptr(s.seed[:]), ptr(root))
	if C.mesh_crypto_sign_public_key(ptr(s.pk[:]), ptr(s.seed[:])) != C.MESH_OK {
		panic("C public key")
	}
	C.mesh_identity(ptr(s.id[:]), ptr(s.pk[:]))
	var ek [1184]byte
	var dk [2400]byte
	defer clear(dk[:])
	if len(peerEK) != len(ek) || C.mesh_crypto_kem_identity(ptr(ek[:]), ptr(dk[:]), ptr(root)) != C.MESH_OK {
		panic("C encryption key")
	}
	if C.mesh_pair_init(&s.pair, ptr(s.pk[:]), ptr(peer), ptr(dk[:]), ptr(peerEK)) != C.MESH_OK {
		panic("C pair")
	}
	return s
}
func (s *Side) ID() [48]byte { return s.id }
func (s *Side) Nonce() []byte {
	return C.GoBytes(unsafe.Pointer(&s.a.na[0]), C.MESH_NONCE_SIZE)
}
func (s *Side) M1() []byte {
	if C.mesh_initiator_start(&s.a, &s.pair, ptr(s.seed[:]), 1) != C.MESH_OK {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(&s.a.m1[0]), C.MESH_M1_SIZE)
}
func (s *Side) M2(m []byte, floor uint64) []byte {
	var seq C.uint64_t
	if C.mesh_responder_m1(&s.b, &s.pair, ptr(s.seed[:]), ptr(s.other[:]), ptr(m), C.uint32_t(len(m)), C.uint64_t(floor), &seq) != C.MESH_OK {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(&s.b.m2[0]), C.MESH_M2_SIZE)
}
func (s *Side) M3(m []byte) []byte {
	if C.mesh_initiator_m2(&s.a, ptr(s.seed[:]), ptr(s.other[:]), ptr(m), C.uint32_t(len(m))) != C.MESH_OK {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(&s.a.m3[0]), C.MESH_M3_SIZE)
}
func (s *Side) M4(m []byte) []byte {
	if C.mesh_responder_m3(&s.b, ptr(s.other[:]), ptr(m), C.uint32_t(len(m))) != C.MESH_OK {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(&s.b.m4[0]), C.MESH_M4_SIZE)
}
func (s *Side) Finish(m []byte) bool {
	return C.mesh_initiator_m4(&s.a, ptr(m), C.uint32_t(len(m))) == C.MESH_OK
}
func (s *Side) traffic(fromA bool) (C.mesh_traffic, *C.uint8_t, C.uint8_t) {
	var traffic C.mesh_traffic
	var sid *C.uint8_t
	var dir C.uint8_t
	if fromA {
		sid = &s.a.sid[0]
		C.mesh_traffic_derive(&traffic, &s.a.root[0], sid)
	} else {
		sid = &s.b.sid[0]
		dir = 1
		C.mesh_traffic_derive(&traffic, &s.b.root[0], sid)
	}
	return traffic, sid, dir
}
func (s *Side) Open(fromA bool, data []byte) []byte {
	traffic, sid, dir := s.traffic(fromA)
	out := make([]byte, 1200)
	n := C.open_record(ptr(out), ptr(data), C.uint32_t(len(data)), &traffic, sid, dir)
	if n < 0 {
		return nil
	}
	return out[:n]
}
func (s *Side) Seal(fromA bool, kind uint8, num uint64, pt []byte) []byte {
	traffic, sid, dir := s.traffic(fromA)
	out := make([]byte, 1200)
	var n C.uint32_t
	if C.mesh_record_seal(ptr(out), 1200, &n, &traffic.key[dir][0], &traffic.iv[dir][0], sid, C.uint8_t(kind), dir, C.uint64_t(num), ptr(pt), C.uint32_t(len(pt)), C.MESH_SESSION_RECORDS) != C.MESH_OK {
		return nil
	}
	return out[:n]
}

type Replay struct{ r C.mesh_replay }

func (r *Replay) Init() { C.mesh_replay_init(&r.r) }
func (r *Replay) Accept(n uint64) bool {
	return C.mesh_replay_commit(&r.r, C.uint64_t(n), C.MESH_SESSION_RECORDS) == C.MESH_OK
}
func StreamOK(b []byte) bool {
	var h C.mesh_stream_header
	var offset C.uint32_t
	return C.mesh_stream_header_decode(ptr(b), C.uint32_t(len(b)), &h, &offset) == C.MESH_OK
}

func TCPLength(b []byte) int {
	return int(C.mesh_tcp_length(ptr(b), C.uint32_t(len(b))))
}
func FragmentOK(b []byte) bool {
	return C.fragment_valid(ptr(b), C.uint32_t(len(b))) != 0
}

func IntroTag(secret, nonce, sender, target []byte, part byte, chunk []byte) []byte {
	if len(secret) != 32 || len(nonce) != 16 || len(sender) != 48 || len(target) != 48 || len(chunk) != C.MESH_INTRO_PART_SIZE {
		panic("invalid introduction test input")
	}
	tag := make([]byte, 48)
	C.mesh_intro_tag(ptr(tag), ptr(secret), ptr(nonce), ptr(sender), ptr(target), C.uint8_t(part), ptr(chunk))
	return tag
}

func Data(base uint64, data []byte, index int) []byte {
	out := make([]byte, 1200)
	n := C.mesh_data_encode(ptr(out), C.uint64_t(base), ptr(data), C.uint32_t(len(data)), C.uint32_t(index), C.MESH_SESSION_RECORDS)
	return out[:n]
}

func LossUpdate(previous uint32, received bool) uint32 {
	var echo C.uint8_t
	if received {
		echo = 1
	}
	return uint32(C.mesh_path_loss_update(C.uint32_t(previous), echo))
}
func PathScore(rtt, loss uint32) uint32 {
	return uint32(C.mesh_path_score_ms(C.uint32_t(rtt), C.uint32_t(loss)))
}
func PathWins(active, alternate uint32) bool {
	return C.mesh_path_wins(C.uint32_t(active), C.uint32_t(alternate)) != 0
}
