//go:build !windows

package ncmesh

import (
	"errors"
	"syscall"
	"testing"
)

func TestDatagramErrorIsWindowsOnly(t *testing.T) {
	for _, err := range []error{errors.New("temporary read failure"), syscall.Errno(10040), syscall.ECONNREFUSED} {
		if datagramError(err) {
			t.Fatalf("%v accepted outside Windows", err)
		}
	}
}
