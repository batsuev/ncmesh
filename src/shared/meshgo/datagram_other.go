//go:build !windows

package ncmesh

// datagramError reports a UDP read error that concerns one datagram, not the socket.
// Only Windows has such errors.
func datagramError(error) bool { return false }
