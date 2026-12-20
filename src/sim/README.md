# Mesh network simulator

Run these commands from the repository root on Linux. Start with `make test-sim`
to check the libraries and move a live TCP peer to another network and back.
The tests use disposable identities and internal container networks. They do
not contact public peers.

| What to check | Command |
| --- | --- |
| Isolated regressions, Rust library suites and TCP handover | `make test-sim` |
| List the registered tests without starting containers | `./src/sim/run_isolated.sh --list` |
| Isolated behavior regressions without the handover | `./src/sim/run_isolated.sh --regressions-only` |
| Only observer and receive window behavior | `SIM_CASES=observers,flow-control ./src/sim/run_isolated.sh --regressions-only` |
| Only the two-LAN handover | `./src/sim/run_isolated.sh --handover-only` |
| Slower mobile uplink with mandatory traffic shaping | `SIM_MOBILE_PROFILE=slow ./src/sim/run_isolated.sh --handover-only` |
| One open stream across a clean disconnect and a silent failure | `cargo test --locked -p mesh-test --test reconnect live_tcp_stream -- --nocapture` |
| Go path selection under loss | `go test -count=1 ./src/sim/go` |
| Six phases covering NAT, relay selection and firewall behavior | `./src/sim/run_sim.sh` |
| NAT kinds, faults, restarts, regions and IPv6 in network namespaces | [`./src/sim/netlab/run.sh`](netlab/README.md) |
| Interactive network with manually controlled peers | [Compose lab](#compose-lab) |

## Setup

Install Bash, Make, Python 3, the [workspace build tools](../../CONTRIBUTING.md)
and either Docker or Podman. The binaries are built on the host and run in
Linux containers of the same architecture. The engine needs internal bridge
networks, static IP addresses and permission to grant `NET_ADMIN` inside the
test containers. The larger lab also needs kernel support for nftables, NAT
and IP forwarding. The first build may download dependencies and a base image.

The handover tests default to Docker. To use Podman, run

```sh
CONTAINER_ENGINE=podman make test-sim
CONTAINER_ENGINE=podman SIM_MOBILE_PROFILE=slow ./src/sim/run_isolated.sh --handover-only
```

Use `./src/sim/run_isolated.sh --help` or `./src/sim/run_sim.sh --help`
to list options without starting a lab. A successful run exits with status
zero. Unknown options exit with status 2.

## Behavior regressions

`./src/sim/run_isolated.sh --regressions-only` runs the [listed Rust and Go tests](scripts/regressions.txt)
in a single disposable Linux container with only loopback, all capabilities
dropped and temporary state in memory. Cases use real sockets where needed
and controlled clocks or state transitions for ordering and capacity checks.
Each result lists its group, issue, test name and elapsed time. The runner
continues after failures and exits unsuccessfully for any failure, missing
or skipped test, or a case exceeding 45 seconds. It suppresses raw test logs.

| `SIM_CASES` group | Issue | Behavior and variation |
| --- | --- | --- |
| `observers` | #7 | Fill the message and observer queues separately. Check command progress and close order. Other peers connect, close and reconnect while either queue is stalled. |
| `discovery` | #8 | Check retries at capacity, relay additions, DNS changes, repeated challenges and expiry of unanswered registrations. |
| `enrollment` | #9 | Exercise simultaneous encrypted introductions, provisional expiry, inconsistent fragments, full capacity and failed persistence. Verify that retry keeps the original invite, addresses and TCP connector. |
| `shutdown` | #10 | Check EOF, interrupted writes, window recovery and a TCP handover with default and short keepalives. |
| `flow-control` | #11 | Check retransmission and SACK accounting, control bursts, FIN and window ordering across sessions. |
| `storage` | #12 | Check concurrent publication, Unix directory and file handling, shared directory permissions, FFI layouts, hub growth and encoding limits. |
| `trunks` | #13 | Check authenticated reassembly, exact charges for both frames, sequence continuity after rejection, queue capacity and bridge expiry. |
| `rekey` | #14 | Check the signed relay ID and path cookie, forwarded handshakes, simultaneous dials, independent replay windows, sequence exhaustion, restart and transport preference. |
| `federation` | #15 | Check key expiry, relay rotation, direct neighbors on a full graph, new registrations during refresh and maintenance with logging off. |
| `workers` | #16 | Check UDP read backoff, accept retries, connector cleanup, server cancellation, idle shutdown, CLI exit under traffic and silent TCP recovery. |

`SIM_CASES` accepts a comma-separated selection of group names or issue numbers
with `--list` and `--regressions-only`. The default is `all`. Each group runs
once, even if selected by both name and number. For native debugging, use the test name after
the binary name in the output, for example

```sh
cargo test --locked -p ncmesh --lib stalled_observer_does_not_stop_a_second_peer
cargo test --locked -p ncmesh --lib equal_ack_window_updates_follow_authenticated_record_order
(cd src/shared/meshgo && GOWORK=off CGO_ENABLED=0 go test -count=1 -run '^TestEqualACKRecordOrder$' .)
```

These are bounded behavior checks. Native Windows tests verify directory ACLs.
The [workspace checks and proofs](../../CONTRIBUTING.md) cover other platforms,
bindings, sanitizers and symbolic protocol properties separately.

### Adding a regression

Add a line to [regressions.txt](scripts/regressions.txt) with the issue number,
group, test binary and exact test name, separated by whitespace. Use the
existing group for related tests. Each new group needs a unique name and issue
number.

To list and run the observer and receive window tests together, use

```sh
SIM_CASES=7,flow-control ./src/sim/run_isolated.sh --list
SIM_CASES=7,flow-control ./src/sim/run_isolated.sh --regressions-only
```

## TCP handover

`make test-sim` runs `./src/sim/run_isolated.sh`. The script copies freshly
built debug binaries into temporary containers. The library tests run with
networking disabled. The handover uses two internal LANs, `10.194.1.0/24`
and `10.194.2.0/24`. Only the mobile peer gets `NET_ADMIN`. Nothing publishes
a port to the host. The script removes its containers, networks and any
temporary image it built on exit.

| Option | Effect |
| --- | --- |
| `--list` | Validate the list and print the selection without building or starting containers. |
| `--handover-only` | Skip the behavior groups and library tests. |
| `--regressions-only` | Run the selected behavior groups and exit before creating LANs. |
| `CONTAINER_ENGINE` | Select the engine executable. Defaults to `docker`. |
| `SIM_IMAGE` | Reuse a local runtime image. The script still copies in the current binaries and test helper. |
| `SIM_MOBILE_PROFILE=mobile` | Default. Apply 90 ms uplink delay with 20 ms jitter and a 512 kbit/s rate limit. If the kernel lacks netem, report the skipped shaping and still check the route change and MTU. |
| `SIM_MOBILE_PROFILE=slow` | Require 300 ms uplink delay with 50 ms jitter and a 128 kbit/s rate limit. Fail if shaping cannot be applied. |

Both profiles set a 1,280-byte MTU. When shaping is available the queue
holds up to 32 packets. The script reads the active interface settings back.
These are synthetic uplink profiles. They do not model a specific carrier,
VPN client, radio handoff or downlink.

Build the reusable runtime once to avoid rebuilding it on every run.

```sh
docker build --target runtime -t mesh-sim-runtime:local src/sim
SIM_IMAGE=mesh-sim-runtime:local ./src/sim/run_isolated.sh --handover-only
```

### What a pass means

1. A fixed peer and a mobile peer exchange messages through one TCP relay
   with default timers. A separate direct TCP echo socket carries 8 KiB.
2. Both interfaces stay up while the mobile peer loses its old route. A
   direct dial times out during the outage. The new route becomes usable
   while the mesh peer has a TCP connection attempt in progress.
3. A fresh direct socket reaches the same destination from the new IP and
   echoes 8 KiB. The old socket cannot complete an exchange. A local write
   may still succeed on that socket.
4. The mobile peer loses the second interface and returns to the first LAN.
   On each switch, the test checks the kernel-selected source, an established
   TCP connection, path events on both peers, and delivery in both directions.
   It then requires 24 more messages each way on a stable socket. Both peer
   processes and the original mesh session must survive.

The final line is `TCP handover and return completed without a restart`.
The direct dial and echo times start when the route is restored. The
two-way delivery time includes the simulated outage, checking the old
socket, container commands and waiting for four new messages per peer.
Use the loopback stream test in the table for separate reconnect and
application delivery timings with 10 s and 500 ms discovery intervals.

### Reading connection events

`mesh-node run --observe-paths` adds `PATH active tcp-relay hops=...` and
`PATH closed` lines from `MeshService::start_observed`. The active event
can repeat after authenticated data arrives on a replacement TCP socket,
even if the relay and circuit stay the same. A change in the relay-reported
hop list can also produce an update. Use the socket and delivery checks to
distinguish the two. The loopback test compares each endpoint's latest
event with its peer status and verifies the bytes on the same stream.

## Six-phase lab

Run `./src/sim/run_sim.sh` to build release binaries, stage them in
`src/sim/.bin/` and start 12 containers on five internal subnets.
Reserve `172.28.0.0/24` for the WAN and `10.42.1.0/24` through `10.42.4.0/24`
for the LANs. Run one copy at a time. The lab uses fixed `msim-*` container
names and `msim_*` network names. It stops on a collision and cleans up
resources it created.

| Option | Effect |
| --- | --- |
| `--skip-build` or `SKIP_CARGO_BUILD=1` | Reuse `target/release/mesh-node` and `target/release/mesh-relay`. The image is still built. |
| `--keep` or `KEEP_SIM=1` | Keep the lab on success or failure. The script prints cleanup commands for that run. |
| `CONTAINER_ENGINE` | Use the specified executable. Otherwise prefer Podman, then Docker. |
| `IMAGE_TAG` | Tag the built image. Defaults to `mesh-sim:latest`. |

```sh
cargo build --locked --release -p mesh-node -p mesh-relay
CONTAINER_ENGINE=podman ./src/sim/run_sim.sh --skip-build --keep
```

| Phase | Expected result |
| --- | --- |
| 0 | Separate private LANs cannot ping each other. The corporate peer reaches TCP port 443 while its UDP probe gets no response. |
| 1 | Two peers on one LAN enroll and upgrade to direct UDP. |
| 2 | Two NATed peers establish a direct WAN path. After the path is cut, delivery resumes via the relay. |
| 3 | The LTE gateway uses randomized NAT mappings. The peer migrates from the slower relay to the faster one. |
| 4 | A TCP-only corporate peer exchanges messages with a UDP peer behind the LTE gateway. |
| 5 | Peers exchange messages under simulated loss and jitter. Relay counters confirm rate limiting. |

Phases 1 and 2 start on the delayed relay so a working direct path can
win two successive measurements by at least 8 ms and 15 percent. The
suite checks path events and eventual delivery. Some phases use shorter
timers, so compare recovery time using the default handover test instead.

Use a kernel with `tc netem` for the full suite. The Python fallback
delays TCP data and can drop UDP datagrams. It changes the UDP source
seen by the relay, so it cannot reproduce every NAT or TCP behavior.

## Compose lab

Use this smaller interactive topology to inspect a running setup. It shares
subnet ranges with the six-phase lab. Stop that lab first.

```sh
cargo build --locked --release -p mesh-node -p mesh-relay
mkdir -p src/sim/.bin
cp target/release/mesh-node target/release/mesh-relay src/sim/.bin/
docker compose -f src/sim/compose.yaml config --quiet
docker compose -f src/sim/compose.yaml up --build -d
docker compose -f src/sim/compose.yaml ps
docker compose -f src/sim/compose.yaml down
```

To tune this lab, edit the service environment in [compose.yaml](compose.yaml).
Router `MODE` accepts `cone`, `symmetric-cgnat` or `udp-blocked`. Relay options
include `DELAY_MS`, `JITTER_MS`, `LOSS_PCT`, `MAX_CIRCUIT_MBPS`,
`MAX_CIRCUIT_PPS`, `MAX_TOTAL_MBPS` and `MAX_TOTAL_PPS`.
The automated suite sets its own values in [run_sim.sh](run_sim.sh).

## Troubleshooting

- If a subnet or name is in use, check for a retained lab or overlapping VPN
  routes. Use the cleanup commands from the run you own.
- If the slow profile fails before switching, check for kernel `sch_netem`
  and permission to change the mobile container's interfaces. Check the
  reported shaping status before comparing results.
- If a handover stalls, locate the last successful step. A pending dial,
  an established socket, an authenticated path event and delivery measure
  different stages. Record the engine, profile, counts and timings.
- Keep state files and raw peer logs private. They can include invitations,
  identities and endpoint addresses. Share only redacted results.
