package ncmesh

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The second stream is opened by Rust, on the same encrypted connection.
func TestRustPeer(t *testing.T) {
	python := os.Getenv("NCMESH_PYTHON")
	if python == "" {
		t.Skip("set NCMESH_PYTHON to the interpreter with ncmesh installed")
	}
	for _, mode := range []string{"direct", "udp", "tcp", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			var udp, tcp string
			cfg := Config{AllowAll: true, Listen: "127.0.0.1:0"}
			if mode != "direct" {
				udp, tcp = rustRelay(t, ctx)
				cfg.RelayOnly = mode != "upgrade"
				if mode == "upgrade" {
					cfg.Relays = []string{delayedUDP(t, udp)}
				} else if mode == "udp" {
					cfg.Relays = []string{udp}
				} else {
					cfg.TCPRelays = []string{tcp}
				}
			}
			a := testPeer(t, cfg)
			listener, err := a.Listen(18)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			context.AfterFunc(ctx, func() { listener.Close() })
			child := exec.CommandContext(ctx, python, "testdata/rust_peer.py", a.ID().String(), mode, udp)
			child.Stderr = os.Stderr
			output, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if child.ProcessState == nil {
					child.Process.Kill()
					child.Wait()
				}
			}()
			var uri, addr string
			if _, err = fmt.Fscanln(bufio.NewReader(output), &uri, &addr); err != nil {
				t.Fatal(err)
			}
			var direct []string
			if mode == "direct" {
				direct = []string{addr}
			}
			first, err := a.Dial(ctx, uri, 17, direct...)
			if err != nil {
				t.Fatal("dial:", err)
			}
			defer first.Close()
			deadline, _ := ctx.Deadline()
			first.SetDeadline(deadline)
			if mode == "upgrade" {
				if event(t, ctx, a, PeerConnected).Peer.Transport != Relayed {
					t.Fatal("expected a relayed connection before probing")
				}
				if event(t, ctx, a, PeerMigrated).Peer.Transport != Direct {
					t.Fatal("expected the direct path to win")
				}
			}
			request := random(65536)
			if _, err = first.Write(request); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(request))
			if _, err = io.ReadFull(first, got); err != nil || !bytes.Equal(request, got) {
				t.Fatal("echo:", err)
			}
			second, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			second.SetDeadline(deadline)
			if _, err = io.ReadFull(second, got[:100]); err != nil || !bytes.Equal(request[:100], got[:100]) {
				t.Fatal("reverse:", err)
			}
			if _, err = second.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(first, got[:4]); err != nil || string(got[:4]) != "done" {
				t.Fatal("completion:", err)
			}
			if _, err = first.Write([]byte("!")); err != nil {
				t.Fatal(err)
			}
			if err = child.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func rustRelay(t *testing.T, ctx context.Context, args ...string) (string, string) {
	t.Helper()
	bin := os.Getenv("NCMESH_RELAY")
	if bin == "" {
		t.Skip("set NCMESH_RELAY to a built mesh-relay executable")
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"--listen", "127.0.0.1:0", "--tcp-listen", "127.0.0.1:0", "--state-dir", t.TempDir()}, args...)...)
	cmd.Env = append(os.Environ(), "RUST_LOG=info")
	logs, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addresses := make(map[string]string)
	pattern := regexp.MustCompile(`listening on (UDP|TCP) (127\.0\.0\.1:[0-9]+)`)
	scan := bufio.NewScanner(logs)
	for scan.Scan() {
		if v := pattern.FindStringSubmatch(scan.Text()); v != nil {
			addresses[v[1]] = v[2]
		}
		if len(addresses) == 2 {
			go io.Copy(io.Discard, logs)
			return addresses["UDP"], addresses["TCP"]
		}
	}
	t.Fatal("no relay listeners")
	return "", ""
}

// Exercise both issuers with the actual mesh-node CLI and transfer eight
// chunks in each direction. Keep the child output private (it includes a token).
func TestRustInvitesAndDatagrams(t *testing.T) {
	node := os.Getenv("NCMESH_NODE")
	if node == "" {
		t.Skip("set NCMESH_NODE to a built mesh-node executable")
	}
	for _, issuer := range []string{"Rust", "Go"} {
		t.Run(issuer, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			local := testPeer(t, Config{})
			payload := strings.Repeat("x", MaxMessageSize)
			args := []string{"run", "--state-dir", t.TempDir(), "--listen", "127.0.0.1:0", "--send-message", payload, "--exit-after-messages", "1"}
			if issuer == "Rust" {
				udp, _ := rustRelay(t, ctx)
				args = append(args, "--print-invite", "--relay", udp)
			} else {
				invite, err := local.CreateInvite(time.Minute, true, true)
				if err != nil {
					t.Fatal(err)
				}
				args = append(args, "--connect", invite)
			}
			child := exec.CommandContext(ctx, node, args...)
			output, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if child.ProcessState == nil {
					child.Process.Kill()
					child.Wait()
				}
			}()
			scan := bufio.NewScanner(output)
			if issuer == "Rust" {
				if !scan.Scan() || !strings.HasPrefix(scan.Text(), "INVITE ") {
					t.Fatal("missing Rust invite")
				}
				if _, err = local.Connect(ctx, strings.TrimPrefix(scan.Text(), "INVITE ")); err != nil {
					t.Fatal(err)
				}
			}
			got := event(t, ctx, local, MessageReceived)
			if !bytes.Equal(got.Payload, []byte(payload)) {
				t.Fatal("Rust datagram mismatch")
			}
			if err = local.SendMessage(got.Peer.ID, got.Payload); err != nil {
				t.Fatal(err)
			}
			echoed := false
			for scan.Scan() {
				if strings.Contains(scan.Text(), "len=8192 text=\""+payload+"\"") {
					echoed = true
				}
			}
			if err = child.Wait(); err != nil || !echoed {
				t.Fatal("Rust failed to receive datagram", err)
			}
		})
	}
}

// A saved identity moves from Go to Rust and back with a new UDP port on
// every start. Both implementations must honor the same replay counters.
func TestRustStoreHandoff(t *testing.T) {
	node := os.Getenv("NCMESH_NODE")
	if node == "" {
		t.Skip("set NCMESH_NODE to a built mesh-node executable")
	}
	for _, goFirst := range []bool{true, false} {
		name := "GoInitiator"
		if !goFirst {
			name = "RustInitiator"
		}
		t.Run(name, func(t *testing.T) { handoff(t, node, goFirst) })
	}
}

func handoff(t *testing.T, node string, goFirst bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dirA, dirB := t.TempDir(), t.TempDir()
	a := testPeer(t, Config{StateDir: dirA, AllowAll: true})
	b := testPeer(t, Config{StateDir: dirB, AllowAll: true})
	if initiator(a.ID(), b.ID()) != goFirst {
		a, b = b, a
		dirA, dirB = dirB, dirA
	}
	dir := dirB
	roundTrip(t, a, b, 1, b.LocalAddr().String())
	if err := b.ClosePeer(a.ID(), 22); err != nil {
		t.Fatal(err)
	}
	if event(t, ctx, a, PeerClosed).Reason != 22 {
		t.Fatal("disconnect")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, node, "run", "--state-dir", dir, "--listen", "127.0.0.1:0", "--connect", a.ShareableAddress(true), "--send-message", "handoff", "--exit-after-messages", "1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	msg := event(t, ctx, a, MessageReceived)
	if msg.Peer.ID != b.ID() || string(msg.Payload) != "handoff" {
		t.Fatal("Rust identity or payload changed")
	}
	if err := a.SendMessage(b.ID(), []byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	event(t, ctx, a, PeerClosed)
	reopened := testPeer(t, Config{StateDir: dir})
	roundTrip(t, a, reopened, 1, reopened.LocalAddr().String())
}

func TestFederatedRelays(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	first, _ := rustRelay(t, ctx)
	second, _ := rustRelay(t, ctx, "--peer-relay", first)
	a := testPeer(t, Config{RelayOnly: true, Relays: []string{first}})
	b := testPeer(t, Config{RelayOnly: true, Relays: []string{second}, AllowPeers: []ID{a.ID()}})
	if _, err := a.Connect(ctx, b.Address()); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, a, b, 15)
	for _, p := range []*Endpoint{a, b} {
		status := p.AllStatuses()
		if len(status) != 1 || status[0].Transport != Relayed {
			t.Fatal("missing relayed connection")
		}
	}
}
