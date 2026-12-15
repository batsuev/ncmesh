package ncmesh

//go:generate go tool gremlinc -src ../../../protobufs/mesh -out internal -module github.com/norma-core/ncmesh/src/shared/meshgo/internal
//go:generate gofmt -w internal/wire

import (
	"bytes"
	"encoding/binary"
	"errors"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const mtu = 1200

var errInvalid = errors.New("invalid ncmesh packet")

// Nested Gremlin readers are lazy. Re-encoding checks the exact signed
// representation, including field order, lengths and duplicate fields.
func decode[T interface{ Marshal() []byte }](data []byte, reader interface {
	Unmarshal([]byte) error
	ToStruct() T
}) (out T, ok bool) {
	if len(data) == 0 || len(data) > 8192 {
		return
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if reader.Unmarshal(data) != nil {
		return
	}
	out = reader.ToStruct()
	return out, bytes.Equal(out.Marshal(), data)
}

func packet(data []byte) *w.Packet {
	if len(data) > mtu || len(data) == 0 {
		return nil
	}
	if bytes.HasPrefix(data, []byte{8, 0}) {
		data = data[2:]
	}
	tag, n := binary.Uvarint(data)
	if n <= 0 || tag&7 != 2 {
		return nil
	}
	l, k := binary.Uvarint(data[n:])
	if k <= 0 || l == 0 || l != uint64(len(data)-n-k) {
		return nil
	}
	p, valid := decode(data, w.NewPacketReader())
	if !valid || p.Version != 0 {
		return nil
	}
	return p
}
