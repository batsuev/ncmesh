//go:build unix && !linux && !darwin

package ncmesh

import "golang.org/x/sys/unix"

func renameNoReplace(string, string) error { return unix.ENOSYS }
