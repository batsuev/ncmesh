package ncmesh

import (
	"encoding/binary"
	"testing"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func TestEnrollmentRejectsInvalidNonceBeforeAdmission(t *testing.T) {
	calls := 0
	e := &Endpoint{allowPeer: func(ID) AuthDecision {
		calls++
		return AllowIf(false)
	}}
	e.local.id = ID{2}
	local, remote := e.ID(), ID{1}
	path := route{}
	gen := binary.BigEndian.AppendUint64(nil, generation())
	check := func(nonce []byte, want int) {
		t.Helper()
		calls = 0
		tag := e.tag(path, gen, nonce, remote[:])
		e.enrollment(path, &w.Packet{EnrollProbe: &w.EnrollProbe{
			Nonce: nonce, Sender: remote[:], Target: local[:], Padding: make([]byte, 58),
		}})
		e.enrollment(path, &w.Packet{EnrollCookie: &w.EnrollCookie{
			Nonce: nonce, Sender: local[:], Target: remote[:], Generation: gen, Cookie: tag,
		}})
		e.enrollment(path, &w.Packet{EnrollPush: &w.EnrollPush{
			Nonce: nonce, Sender: remote[:], Generation: gen, Cookie: tag,
		}})
		if calls != want {
			t.Errorf("%d-byte nonce: admission called %d times, want %d", len(nonce), calls, want)
		}
	}
	for _, n := range []int{0, 15, 16, 17} {
		check(make([]byte, n), 0)
	}
	valid := make([]byte, 16)
	valid[15] = 1
	check(valid, 3)
}
