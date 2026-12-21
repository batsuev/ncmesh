package ncmesh

import (
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestDatagramOversizedThenNextIsRead(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	send, err := net.DialUDP("udp4", nil, recv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	if _, err := send.Write(make([]byte, coverDatagram+100)); err != nil {
		t.Fatal(err)
	}
	if _, err := send.Write([]byte("small")); err != nil {
		t.Fatal(err)
	}
	recv.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [coverDatagram + 1]byte
	n, _, err := recv.ReadFromUDPAddrPort(b[:])
	if runtime.GOOS == "windows" {
		// WSAEMSGSIZE, as the standard library's own UDP tests expect on Windows.
		if !errors.Is(err, syscall.Errno(10040)) {
			t.Fatalf("oversized datagram: n=%d err=%v, want WSAEMSGSIZE", n, err)
		}
	} else if err != nil || n != len(b) {
		t.Fatalf("oversized datagram: n=%d err=%v, want a read cut to %d bytes", n, err, len(b))
	}
	n, _, err = recv.ReadFromUDPAddrPort(b[:])
	if err != nil || string(b[:n]) != "small" {
		t.Fatalf("next datagram: %q, %v", b[:n], err)
	}
}
