package ncmesh

import (
	"errors"
	"syscall"
)

// wsaEMsgSize is WSAEMSGSIZE: Windows fails a UDP read when the datagram is larger
// than the buffer. The datagram is already consumed. Go disables the reset
// errors (SIO_UDP_CONNRESET, SIO_UDP_NETRESET) when it opens the socket.
const wsaEMsgSize = syscall.Errno(10040)

// datagramError reports a UDP read error that concerns one datagram, not the socket.
func datagramError(err error) bool {
	return errors.Is(err, wsaEMsgSize)
}
