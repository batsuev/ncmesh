package ncmesh

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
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
			cfg := Config{Listen: "127.0.0.1:0"}
			if mode != "direct" {
				udp, tcp = rustRelay(t, ctx)
				cfg.RelayOnly = mode != "upgrade"
				if mode == "upgrade" {
					// Both peers advertise their relay. Keep the unshaped
					// upstream out of those hints so it cannot win the race.
					cfg.Relays = []string{delayedUDP(t, udp)}
					udp = delayedUDP(t, udp)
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
	return rustRelayWithTCP(t, ctx, "127.0.0.1:0", args...)
}

func rustRelayWithTCP(t *testing.T, ctx context.Context, tcp string, args ...string) (string, string) {
	t.Helper()
	bin := os.Getenv("NCMESH_RELAY")
	if bin == "" {
		t.Skip("set NCMESH_RELAY to a built mesh-relay executable")
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"--listen", "127.0.0.1:0", "--tcp-listen", tcp, "--state-dir", t.TempDir()}, args...)...)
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
	pattern := regexp.MustCompile(`listening on (UDP|TCP) ((?:127\.0\.0\.1|\[::1\]):[0-9]+)`)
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
// chunks in each direction. Keep the child output private (it includes a private contact).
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
	a := testPeer(t, Config{StateDir: dirA})
	b := testPeer(t, Config{StateDir: dirB})
	if initiator(a.ID(), b.ID()) != goFirst {
		a, b = b, a
		dirA, dirB = dirB, dirA
	}
	dir := dirB
	invite, err := b.CreateInvite(time.Minute, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Connect(ctx, invite); err != nil {
		t.Fatal(err)
	}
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
	for _, mode := range []string{"ip", "hostname"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			first, _ := rustRelay(t, ctx, "--no-relay-gossip")
			seed := first
			if mode == "hostname" {
				_, port, err := net.SplitHostPort(first)
				if err != nil {
					t.Fatal(err)
				}
				seed = net.JoinHostPort("localhost", port)
			}
			second, _ := rustRelay(t, ctx, "--no-relay-gossip", "--peer-relay", seed)
			checkFederatedStreams(t, ctx, first, second)
		})
	}
}

func TestSharedDNSRelayPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 bool
	for _, ip := range ips {
		v4 = v4 || ip.IP.Equal(net.IPv4(127, 0, 0, 1))
		v6 = v6 || ip.IP.Equal(net.IPv6loopback)
	}
	if !v4 || !v6 {
		t.Skip("requires IPv4 and IPv6 localhost answers")
	}

	// Each relay sees itself and its neighbor under one name and port.
	// Bind separate IPs on that port and leave gossip and direct paths off.
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	seed := net.JoinHostPort("localhost", port)
	first, _ := rustRelayWithTCP(t, ctx, net.JoinHostPort("127.0.0.1", port), "--no-relay-gossip", "--peer-tcp-relay", seed)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	second, _ := rustRelayWithTCP(t, ctx, net.JoinHostPort("::1", port), "--no-relay-gossip", "--peer-tcp-relay", seed)
	checkFederatedStreams(t, ctx, first, second)
}

func checkFederatedStreams(t *testing.T, ctx context.Context, first, second string) {
	t.Helper()
	if first == second {
		t.Fatal("expected distinct relay listeners")
	}
	a := testPeer(t, Config{RelayOnly: true, Relays: []string{first}})
	b := testPeer(t, Config{RelayOnly: true, Relays: []string{second}})
	if _, err := a.Connect(ctx, testShare(t, b)); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, a, b, 15)
	roundTrip(t, b, a, 16)
	for endpoint, want := range map[*Endpoint]string{a: first, b: second} {
		status := endpoint.AllStatuses()
		if len(status) != 1 || !status[0].Connected || status[0].Transport != Relayed || status[0].Endpoint.String() != want {
			t.Fatalf("expected a relayed session through %s", want)
		}
		hops := status[0].RelayHops
		if len(hops) != 2 || hops[0].ID == hops[1].ID || hops[0].TCP {
			t.Fatalf("missing or incorrect two-hop report: %+v", hops)
		}
		hops[0].ID = [8]byte{}
		if again := endpoint.AllStatuses()[0].RelayHops; len(again) != 2 || again[0].ID == [8]byte{} {
			t.Fatal("status aliased the live path")
		}
	}
}
