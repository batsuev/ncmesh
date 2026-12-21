package ncmesh

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestWindowsDatagramErrorSkipsRetryDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e := &Endpoint{ctx: ctx}
		oversized := &os.SyscallError{Syscall: "wsarecvfrom", Err: wsaEMsgSize}
		calls := 0
		start := time.Now()
		e.receiveUDP(func([]byte) (int, netip.AddrPort, error) {
			calls++
			if calls == 3 {
				return 0, netip.AddrPort{}, net.ErrClosed
			}
			return 0, netip.AddrPort{}, oversized
		})
		if calls != 3 || !time.Now().Equal(start) {
			t.Fatalf("an oversized datagram paused receiving for %v", time.Since(start))
		}
	})
}
