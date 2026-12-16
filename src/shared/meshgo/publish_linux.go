package ncmesh

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func renameNoReplace(from, to string) error {
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
}

// An unnamed inode disappears automatically on a crash before publication.
func publishUnnamed(path string, root []byte) (bool, error) {
	dir := filepath.Dir(path)
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return false, nil
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, root)
	if err != nil {
		return true, err
	}
	if n != len(root) {
		return true, unix.EIO
	}
	if err = unix.Fsync(fd); err != nil {
		return true, err
	}
	if err = unix.Linkat(fd, "", unix.AT_FDCWD, path, unix.AT_EMPTY_PATH); err != nil {
		if errors.Is(err, os.ErrExist) {
			return true, err
		}
		return false, nil
	}
	return true, syncDir(dir)
}
