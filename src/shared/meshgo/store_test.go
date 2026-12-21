package ncmesh

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	storeHelperEnv     = "NCMESH_STORE_HELPER"
	storeHelperRootEnv = "NCMESH_STORE_HELPER_ROOT"
	storeHelperTimeout = 30 * time.Second
)

// Not a test of its own: the parent tests below re-execute this binary to run
// it. The helper exits when its stdin closes, so a parent that dies, or a
// failed test, never leaves it behind.
func TestHelperStoreProcess(t *testing.T) {
	mode := os.Getenv(storeHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	s, _, err := openStore(os.Getenv(storeHelperRootEnv), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	if mode == "sequences" {
		for range 5 {
			n, err := s.advance(ID{7}, 0)
			if err != nil {
				t.Fatal(err)
			}
			os.Stdout.WriteString("seq " + strconv.FormatUint(n, 10) + "\n")
		}
	}
	os.Stdout.WriteString("ready\n")
	bufio.NewReader(os.Stdin).ReadByte()
}

type storeHelper struct {
	cmd *exec.Cmd
	out *bufio.Scanner
}

func startStoreHelper(t *testing.T, mode, root string) *storeHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperStoreProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), storeHelperEnv+"="+mode, storeHelperRootEnv+"="+root)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return &storeHelper{cmd, bufio.NewScanner(stdout)}
}

// Reads helper output up to "ready". A hung helper is killed by the timer,
// which closes the pipe and ends the read.
func (h *storeHelper) lines(t *testing.T) []string {
	t.Helper()
	timer := time.AfterFunc(storeHelperTimeout, func() { h.cmd.Process.Kill() })
	defer timer.Stop()
	var got []string
	for h.out.Scan() {
		line := h.out.Text()
		if line == "ready" {
			return got
		}
		if strings.HasPrefix(line, "seq ") {
			got = append(got, strings.TrimPrefix(line, "seq "))
		}
	}
	t.Fatal("helper exited before it was ready")
	return nil
}

func (h *storeHelper) kill(t *testing.T) {
	t.Helper()
	if err := h.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	h.cmd.Wait()
}

func mustOpenStore(t *testing.T, root string) {
	t.Helper()
	s, _, err := openStore(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.lock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStoreSingleWriterInProcess(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	first, _, err := openStore(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if second, _, err := openStore(root, ""); err == nil {
		second.lock.Close()
		first.lock.Close()
		t.Fatal("a second store opened while the first was open")
	}
	if err = first.lock.Close(); err != nil {
		t.Fatal(err)
	}
	mustOpenStore(t, root)
}

func TestStoreLockReleasedWhenHolderIsKilled(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	h := startStoreHelper(t, "hold", root)
	h.lines(t)
	if s, _, err := openStore(root, ""); err == nil {
		s.lock.Close()
		t.Fatal("opened a store held by another process")
	}
	h.kill(t)
	mustOpenStore(t, root)
}

func TestStoreSequencesNotReusedAfterKill(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	h := startStoreHelper(t, "sequences", root)
	printed := h.lines(t)
	if len(printed) != 5 {
		t.Fatalf("helper reserved %d sequences, want 5", len(printed))
	}
	h.kill(t)
	s, _, err := openStore(root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	next, err := s.advance(ID{7}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range printed {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if next <= n {
			t.Fatalf("sequence %d reused after helper issued %d", next, n)
		}
	}
}

func TestStoreRustAndGoExcludeEachOther(t *testing.T) {
	node := os.Getenv("NCMESH_NODE")
	if node == "" {
		t.Skip("set NCMESH_NODE to a built mesh-node executable")
	}
	root := filepath.Join(t.TempDir(), "state")
	s, _, err := openStore(root, "")
	if err != nil {
		t.Fatal(err)
	}
	keygen := func() error { return exec.Command(node, "keygen", "--state-dir", root).Run() }
	if err := keygen(); err == nil {
		s.lock.Close()
		t.Fatal("mesh-node keygen succeeded while the Go store was open")
	}
	if err = s.lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := keygen(); err != nil {
		t.Fatalf("mesh-node keygen after the Go store closed: %v", err)
	}

	// Reverse direction: mesh-node run holds .store.lock until killed.
	cmd := exec.Command(node, "run", "--state-dir", root, "--listen", "127.0.0.1:0", "--print-address")
	cmd.Env = append(os.Environ(), "RUST_LOG=error")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	timer := time.AfterFunc(storeHelperTimeout, func() { cmd.Process.Kill() })
	reader := bufio.NewReader(stdout)
	ready := false
	for {
		line, readErr := reader.ReadString('\n')
		if strings.HasPrefix(line, "ADDRESS ") {
			ready = true
			break
		}
		if readErr != nil {
			break
		}
	}
	timer.Stop()
	if !ready {
		t.Fatal("mesh-node run exited before printing ADDRESS")
	}
	if held, _, err := openStore(root, ""); err == nil {
		held.lock.Close()
		t.Fatal("Go openStore succeeded while mesh-node run held the store lock")
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	mustOpenStore(t, root)
}
