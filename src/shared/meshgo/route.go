package ncmesh

import "net/netip"

type route struct {
	addr    netip.AddrPort
	tcp     bool
	circuit [16]byte
}

func (r route) relayed() bool { return r.circuit != [16]byte{} }
func validEndpoint(ap netip.AddrPort) bool {
	a := ap.Addr()
	return a.IsValid() && !a.IsMulticast() && !a.IsUnspecified() && ap.Port() != 0
}
