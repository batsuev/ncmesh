//go:build unix

package ncmesh

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// Lock the directory itself, so a shared one gains no extra file. It reports
// false if the filesystem has no locks or another process keeps this one.
func lockSeedDir(dir string, attempts int) (unlock func(), locked bool) {
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return func() {}, false
	}
	for i := 1; ; i++ {
		err = lockFile(f)
		if err == nil {
			return func() { f.Close() }, true
		}
		if i >= attempts || !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			f.Close()
			return func() {}, false
		}
		time.Sleep(seedLockRetry())
	}
}

// Creators hold the directory lock while a named staging file exists.
func removeStaleSeeds(dir string) {
	if unlock, locked := lockSeedDir(dir, 1); locked {
		defer unlock()
		removeStaged(dir, stagedSeed.MatchString)
	}
}

func publishNoReplace(from, to string, locked bool) error {
	err := renameNoReplace(from, to)
	if err == nil || !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) &&
		!errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EPERM) {
		return err
	}
	if err = os.Link(from, to); err == nil || errors.Is(err, os.ErrExist) || !locked {
		return err
	}
	return publishLocked(from, to)
}

// Last resort for filesystems without an exclusive rename or hard links. The
// caller must hold the directory lock, which every mesh creator takes.
func publishLocked(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(from, to)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func openNoFollow(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
}

func ensureDir(dir string, kind directoryKind) error {
	if err := os.MkdirAll(dir, 0700); err != nil || kind == externalDir {
		return err
	}
	// MkdirAll accepts links to existing directories. Check the final
	// component before creating the lock or writing peer state.
	f, err := openNoFollow(filepath.Clean(dir), os.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	return f.Close()
}

func createPrivateTemp(dir string) (*os.File, error) { return os.CreateTemp(dir, ".mesh-*.tmp") }
