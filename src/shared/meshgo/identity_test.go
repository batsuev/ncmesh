package ncmesh

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentSeedPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".crypto_seed")
	var wg sync.WaitGroup
	begin := make(chan struct{})
	results := make([][]byte, 16)
	for i := range results {
		wg.Go(func() {
			<-begin
			b, err := loadSeed(path, filepath.Dir(path))
			if err != nil {
				t.Errorf("loadSeed: %v", err)
				return
			}
			results[i] = b
		})
	}
	close(begin)
	wg.Wait()
	for _, b := range results {
		if len(b) != 32 || !bytes.Equal(b, results[0]) {
			t.Fatal("inconsistent identity")
		}
	}
	dir := t.TempDir()
	if err := os.Symlink(path, filepath.Join(dir, ".store.lock")); err != nil {
		t.Skip(err)
	}
	if s, _, err := openStore(dir, dir); err == nil {
		s.lock.Close()
		t.Fatal("followed symlinked lock")
	}
}
