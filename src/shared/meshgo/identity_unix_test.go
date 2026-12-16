//go:build unix

package ncmesh

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOwnedStoreDirectoriesRejectSymlinks(t *testing.T) {
	for _, name := range []string{"state", "state/peers"} {
		t.Run(name, func(t *testing.T) {
			base, other := t.TempDir(), t.TempDir()
			link := filepath.Join(base, name)
			if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, link); err != nil {
				t.Fatal(err)
			}
			if s, _, err := openStore(filepath.Join(base, "state"), ""); err == nil {
				s.lock.Close()
				t.Fatal("accepted a symlinked state directory")
			}
			if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
				t.Fatal("unexpected access to the link target")
			}
		})
	}
}

func TestExistingSeedAndSharedDirectoryArePreserved(t *testing.T) {
	root, shared := t.TempDir(), t.TempDir()
	if err := os.Chmod(shared, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(shared, ".crypto_seed")
	want := bytes.Repeat([]byte{1}, 32)
	if err := os.WriteFile(path, want, 0600); err != nil {
		t.Fatal(err)
	}
	s, _, err := openStore(root, shared)
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatal("existing seed changed")
	}
	if info, err := os.Stat(shared); err != nil || info.Mode().Perm() != 0750 {
		t.Fatal("external directory permissions changed")
	}
}

// Exercises the path for filesystems without exclusive rename or links.
func TestLockedSeedPublicationHasOneWinner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".crypto_seed")
	var wg sync.WaitGroup
	var wins atomic.Int32
	begin := make(chan struct{})
	for i := range 16 {
		wg.Go(func() {
			<-begin
			root := bytes.Repeat([]byte{byte(i)}, 32)
			err := stageSeed(path, root, func(from, to string, locked bool) error {
				if !locked {
					t.Error("published without the directory lock")
				}
				return publishLocked(from, to)
			})
			if err == nil {
				wins.Add(1)
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, root) {
					t.Error("winning seed was replaced")
				}
			} else if !errors.Is(err, os.ErrExist) {
				t.Error(err)
			}
		})
	}
	close(begin)
	wg.Wait()
	if entries, err := os.ReadDir(dir); wins.Load() != 1 || err != nil || len(entries) != 1 {
		t.Fatalf("%d winners, %d files: %v", wins.Load(), len(entries), err)
	}
}

func TestInterruptedWritesAreRemoved(t *testing.T) {
	state, shared := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(state, "peers"), 0700); err != nil {
		t.Fatal(err)
	}
	seedTemp := filepath.Join(shared, "..crypto_seed.0123456789abcdef.tmp")
	stale := []string{
		filepath.Join(state, ".identity.pub.0123456789abcdef.tmp"),
		filepath.Join(state, ".mesh-12345.tmp"),
		filepath.Join(state, "peers", ".a.contact.0123456789abcdef.tmp"),
	}
	keep := []string{
		// Another store may use this state directory as its seed directory.
		filepath.Join(state, filepath.Base(seedTemp)),
		filepath.Join(state, ".mesh-notes.tmp"),
		filepath.Join(shared, ".mesh-12345.tmp"),
		filepath.Join(shared, "..crypto_seed.backup.tmp"),
	}
	for _, path := range append(append([]string{seedTemp}, stale...), keep...) {
		if err := os.WriteFile(path, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
			t.Fatal(err)
		}
	}
	open := func() {
		t.Helper()
		s, _, err := openStore(state, shared)
		if err != nil {
			t.Fatal(err)
		}
		s.lock.Close()
	}
	exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	// A creator is still publishing while it holds the directory lock.
	unlock, locked := lockSeedDir(shared, 1)
	if !locked {
		t.Fatal("seed directory lock unavailable")
	}
	open()
	if !exists(seedTemp) {
		t.Fatal("removed a live staging file")
	}
	unlock()
	open()
	for _, path := range append(stale, seedTemp) {
		if exists(path) {
			t.Errorf("left %s", filepath.Base(path))
		}
	}
	for _, path := range keep {
		if !exists(path) {
			t.Errorf("removed %s", filepath.Base(path))
		}
	}
}
