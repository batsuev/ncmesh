# mesh-netlab

NAT traversal and network fault test suite for the real `mesh-node` and `mesh-relay` release binaries, built on [`patchbay`](https://crates.io/crates/patchbay) (Linux network namespaces, kernel `nftables` NAT/firewalls, and `tc netem`).

## Running

All tests are opt-in and return immediately unless `MESH_NETLAB=1` is set, so `cargo test --workspace` works everywhere with no extra tools or permissions.

From macOS (runs inside a privileged Linux Docker container using OrbStack / Docker Desktop) or directly on Linux:

```bash
# Run the full suite sequentially and report every failure
src/sim/netlab/run.sh --no-fail-fast -- --test-threads=1

# Run a single test binary or test case
src/sim/netlab/run.sh --test smoke
src/sim/netlab/run.sh --test connectivity
src/sim/netlab/run.sh --test connectivity easy_easy_direct
src/sim/netlab/run.sh --test faults
src/sim/netlab/run.sh --test lifecycle
src/sim/netlab/run.sh --test simulator
src/sim/netlab/run.sh --test access
src/sim/netlab/run.sh --test topology
src/sim/netlab/run.sh --test filtering
src/sim/netlab/run.sh --test storage
src/sim/netlab/run.sh --test mobile
src/sim/netlab/run.sh --test webrtc

# Record the 9x9 NAT pair grid (81 ordered pairs, about 20 minutes) without failing on mismatches
MESH_NETLAB_GRID=record src/sim/netlab/run.sh --test grid -- --nocapture

# Asserting grid run (writes <CARGO_TARGET_DIR>/mesh-netlab/grid.md or target/mesh-netlab/grid.md)
src/sim/netlab/run.sh --test grid
```

Override the binaries under test with `MESH_NODE_BIN` and `MESH_RELAY_BIN` if needed (by default they are located next to the release target directory; build them with `cargo build --release --locked -p mesh-node -p mesh-relay`).

## Which Relays A Node Is Given

A node on a network that blocks UDP is given the UDP and the TCP relay. Every other node is given the UDP relay only, so it cannot start on the TCP relay by chance. This is deliberate: `mesh` does not move a session off the TCP relay once UDP works, and whether a session starts there is a race between two connections, so leaving it to chance made unrelated tests fail at random.

The consequence is that the check "used the TCP relay although its network does not block UDP" cannot fire in those tests. The behaviour is covered by tests that offer both relays on purpose, through `Plan::connect_offering_tcp_relay`:

| Test | Covers |
|---|---|
| `session_started_on_tcp_relay_reaches_direct` | UDP is blocked for both sides until the session is up on the TCP relay, then allowed; the pair must reach direct |
| `udp_block_then_unblock_mid_session` | the same after a direct session was pushed onto the TCP relay |
| `both_relays_offered_pair_goes_direct` | both relays offered on an open network, as a deployment would |

One gap remains. A node behind a UDP-blocking network prints an address that names its TCP relay, so a peer that dials that address learns the TCP relay even though it was not given one. In a pair with one such listener the dialer can still land on the TCP relay.

## Known Failures And Quarantine

A test that fails on every run for a known reason stays in the default run and fails CI until the reason is fixed. At present these are `offline_9s_starting_peer_keeps_the_session` and `offline_9s_accepting_peer_keeps_the_session` in `mobile`: the redial after about 7 s of silence replaces the live session.

A test that cannot pass yet carries `#[ignore = "quarantined: <reason>"]`: one that fails only on some runs, until the reason has a test that fails on every run, or one that waits for a feature. It keeps its full assertions and is left out of the default run. Run the quarantined tests with `-- --ignored`:

```bash
src/sim/netlab/run.sh --no-fail-fast -- --ignored --test-threads=1
```

No test is quarantined at present.

## Continuous Integration

`src/sim/netlab/ci.sh build <dir>` builds the peer, the relay and every test executable once. `src/sim/netlab/ci.sh run <dir> [--ignored] <suite>...` runs suites from that directory with no compiler present; `faults:1/2` runs the first half of a suite and `--ignored` runs the quarantined tests. The workflow builds once, runs the required suites as parallel jobs (failing on any failing test), and runs the quarantined tests and parallel trial as non-blocking jobs. The quarantined job reports and does not fail on a failing test: it puts a warning on the run for each test that still fails and a notice for each that passes and can leave quarantine. It fails only when the lab cannot run.

The `vm` job also runs `src/sim/netlab/ci.sh vm-image <dir>`, which packs the guest image described under "VM Tier", and sets `MESH_NETLAB_VM=1`.

## Linux Host Requirements

- Build prerequisites: `nasm`, `libclang-dev`, `linux-libc-dev`
- Runtime tools: `nftables` (`nft`), `iproute2` (`tc`), `uidmap` (`newuidmap` / `newgidmap` for `as_root()` nftables tests), and `conntrack` (NAT rebinding tests)
- Unprivileged user namespaces enabled:
  - `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (Ubuntu 24.04+)
  - `sudo sysctl -w kernel.unprivileged_userns_clone=1` (kernels that disable unprivileged userns by default)

On macOS, `run.sh` builds `src/sim/netlab/Dockerfile` and runs the suite inside a privileged container (`CONTAINER_ENGINE` defaults to `docker`; set `CONTAINER_ENGINE=podman` for Podman, verified on OrbStack / Docker Desktop).

## Lab Layout

`ncmesh` picks a path by measurement: an alternative replaces the active path only when its round trip plus loss penalty is at least 8 ms and 15% better, twice in a row. It also refuses `198.18.0.0/15` addresses as direct hints, and that is the range `patchbay` uses for its internet side. The lab is built for both:

- An `inet` router with `203.0.113.0/24` stands under the `patchbay` exchange. Every site, carrier and data centre router is attached to it, so every address a node learns is outside `198.18.0.0/15`.
- Routed subnets must be `/24` in `patchbay` 0.8.0. The data centre uses `192.0.2.0/24`; public sites and transit hops take `198.51.100.0/24` upwards and regions `198.51.110.0/24` to `198.51.112.0/24`. Only the first of those is a documentation range; all of them exist only inside the lab's namespaces.
- The data centre link adds `RELAY_DELAY_MS` (20 ms), so a relayed path is measurably slower than a direct one.
- Every router has the address of its bridge set when it is made. A Linux bridge otherwise takes the lowest address among its ports, so it would change when a later site joins, and routers already there would send to the old one until their neighbour entry expires: nothing they send arrives for up to a minute.
- `World::with_regions` adds three region routers with `REGION_DELAY_MS` (8, 32 and 88 ms) and puts the relay in the farthest one. `World::set_region_delay` changes a region's delay during a test.
- `World::dual_stack` keeps the plain `patchbay` layout, because its IPv6 range is accepted. IPv4 direct paths cannot form in that world. `World::add_nat64_site` wraps `RouterPreset::IspV6`, using `patchbay`'s built-in TUN-based RFC 6145/6146 SIIT translator for `64:ff9b::/96` with `nftables` masquerade on the router's IPv4 uplink (no external `tayga` binary needed).

## Path Vocabulary

| `Path` | `mesh-node` transport line |
|---|---|
| `Local` | `Direct(ip)` where `ip` is the peer's own LAN address |
| `Direct` | any other `Direct(ip)` |
| `Relay` | `Relayed { .. }` |
| `RelayTcp` | `RelayedTcp { .. }` |

## What Counts As A Failure

Paths are ordered `Local` < `Direct` < `Relay` < `RelayTcp`. On a pair whose network has not been disturbed, all of these fail a test:

| Rule | Check |
|---|---|
| A move to a worse path | `Node::assert_no_downgrades` |
| The expected path not held for `SETTLE_WINDOW` (10 s) | `Node::wait_stable` |
| A migration that stays in the same tier | `Node::assert_no_churn` |
| A second `CONNECTED` or any `CLOSED` line | `Node::assert_single_session` |
| A `WARN`, `ERROR` or panic line on stderr | `Node::assert_clean_logs` |
| Any use of the TCP relay by a node whose network does not block UDP | `Node::assert_no_tcp_relay` |
| Less than 90% of the test messages delivered, or a silence over 1 s, while the path is held | `Pair::check_flows` |

`Pair::hold` applies all of these to both nodes and reports every violation at once. Tests that inject a fault run the same checks first (`Pair::settle_on`), record any violation, and then carry on, so one run reports both the pre-fault state and what the fault did.

These hold in every phase of every test, including after a fault (`Pair::finish`, `Pair::observe`, `Pair::hold_from`):

- no node or relay exits unexpectedly, and no node prints a line the parser does not recognise (`Node::check_health`, `Relay::check_health`). This is polled while a test waits, so a crash ends the wait at once;
- no `ERROR` or panic line from a node or the relay (`Node::assert_no_errors`). Warnings are allowed after a fault.

After a fault, traffic is measured in both directions from the arrival times of the 250 ms test messages (`Node::flow`). `Pair::observe` fails when the longest silence or the delivered share is outside the bound:

| Bound | Value | Derived from |
|---|---|---|
| `RECOVERY_FAST` | 5 s | `--direct-keepalive-ms 500` + `--direct-dead-ms 1200`, with margin (relay failover and full UDP-block fallback allow `RECOVERY_DEFAULT` = 8 s for alternate relay/TCP recovery) |
| `RECOVERY_DEFAULT` | 8 s | below `Liveness::peer_timeout()` (10 s) so failover cannot pass by timing out and reconnecting |
| `DIRECT_RETURN` | 90 s | one-relay return to direct after an outage: WAN is sampled every 6 s, so two timed-out samples need ~11 clean samples (~66 s) to decay |
| `DIRECT_RETURN_TWO_RELAYS` | 180 s | two-relay return to direct (UDP + TCP relays): WAN gets a turn every 12 s (~130–160 s decay) |

Path choice is measured, so a test only expects a path when the lab makes it better by at least twice the switching threshold (8 ms and 15% of the round trip plus 1 ms per 0.2% of probe loss). `LOSS_MOVE` (60 s) and `LOSS_RETURN` (240 s) follow from the loss average, which moves by one sixteenth per sample. `LOSSY_HANDSHAKE_LIMIT` (25 s) leaves room for one `MESH_ATTEMPT_MS` / `discovery_keepalive_interval` (10 s) retry over a 10% loss relay.

A session is closed after 10 s of silence (`--peer-timeout-ms`), so a fault that silences a pair for longer ends in `CLOSED` and a reconnect, which the checks below report.

Both nodes and both directions are always checked, and the session must survive every fault without a `CLOSED` line or a reconnect. When a test expects a path to come back, it then holds that path for `SETTLE_WINDOW` with traffic flowing and no further path change.

## NAT Kinds

| `Kind` | Models | `patchbay` router configuration |
|---|---|---|
| `Public` | no NAT, public address | `RouterPreset::PublicV4` |
| `Open` | full-cone NAT | `Nat::Open` |
| `Easy` | port-restricted home NAT | `Nat::Moderate` |
| `EasyAf` | address-restricted NAT | `NatConfig` with `EndpointIndependent` mapping + `AddressDependent` filtering |
| `Hard` | symmetric NAT | `Nat::Strict` |
| `Cgnat` | carrier-grade NAT | `RouterPreset::IspCgnat` |
| `CgnatHard` | symmetric carrier NAT (LTE) | `RouterPreset::IspCgnatSymmetric` |
| `DoubleNat` | home NAT behind a carrier NAT | `Nat::Moderate` router with an `IspCgnat` upstream router |
| `UdpBlocked` | corporate network | `Nat::Moderate` + `Firewall::Corporate` (TCP 80/443, UDP 53 only) |

Every router uses `IpSupport::V4Only`.

## Tests

Where a test replaces a phase of the six-phase lab in `src/sim/run_sim.sh`, the phase is named.

### Connectivity (`tests/connectivity.rs`)

| Test | Covers |
|---|---|
| `easy_easy_direct` | two home NATs reach a direct path |
| `same_lan_local` | two peers on one LAN use their LAN addresses |
| `same_lan_cgnat_range_local` | the same on a LAN numbered from `100.64.0.0/10` |
| `hard_hard_relay` | two symmetric NATs stay on the relay |
| `easy_cgnat_hard_relay` | home NAT and symmetric carrier NAT stay on the relay (sim phase 3) |
| `public_relay_peer_direct` | a public peer and a home NAT go direct |
| `cgnat_double_nat_direct_either_dialer` | carrier NAT and double NAT go direct whichever side dials |
| `udp_blocked_uses_tcp_relay` | a UDP-blocked peer uses the TCP relay (sim phase 4) |
| `udp_blocked_easy_af_partner`, `udp_blocked_double_nat_partner`, `udp_blocked_dialer`, `udp_blocked_pair_tcp_relay` | the same with partners that can otherwise go direct, as dialer, and with both sides blocked |
| `no_direct_upgrade_stays_relayed` | `--no-direct-upgrade` keeps a pair on the relay |
| `no_direct_upgrade_same_lan_dials_local` | with the same flag, two peers on one LAN connect over the LAN from the first dial: the flag stops later upgrades, not a direct first dial |
| `relay_only_stays_relayed`, `relay_only_same_lan_stays_relayed` | `--relay-only` keeps a pair on the relay, also on one LAN |
| `host_firewall_pair_direct` | both hosts drop unsolicited inbound traffic |
| `host_firewall_listener_direct`, `host_firewall_dialer_direct`, `host_firewall_public_listener_direct` | only one host does |
| `host_firewall_hard_nat_relay` | host firewalls plus a symmetric NAT stay on the relay |
| `shared_cgnat_pair_relay` | two homes behind one carrier NAT that does not hairpin |
| `contact_pairing_over_tcp_relay` | both nodes provisioned with contact files (`keygen --out-contact`, `--peer`) on networks that only allow the TCP relay |
| `large_messages_small_mtu_direct`, `_relay`, `_tcp_relay` | 8000-byte messages over a 1280 MTU path |
| `large_messages_pmtu_blackhole_1280` | the same through a 1280 MTU hop that never reports its MTU |
| `large_messages_reported_mtu_1100` | a 1100 MTU hop that does report its MTU |
| `large_messages_pmtu_blackhole_1100` | a 1100 MTU hop that never reports its MTU. Mesh sends a large packet in two datagrams once probes show that full ones do not arrive |
| `steady_traffic_has_no_gaps` | 40 s of undisturbed traffic, both directions |
| `simultaneous_dial_makes_one_session` | both nodes are provisioned with each other's contact files (`--peer`) and dial each other simultaneously, ending with one session |
| `both_relays_offered_pair_goes_direct` | an ordinary pair given the UDP and the TCP relay, as a deployment would be, goes direct and never uses the TCP relay |
| `three_nodes_through_one_listener` | one listener, one direct and one relayed dialer; the listener's path to each named peer is checked for the expected tier, downgrades and churn |
| `losing_one_peer_does_not_disturb_the_other` | one dialer is killed; the other dialer and the listener's path to it keep their path, session and traffic |

### Access (`tests/access.rs`)

| Test | Covers |
|---|---|
| `public_address_alone_does_not_pair` | a third node dialling the listener's public address never connects and does not disturb the paired nodes |
| `private_address_admits_another_peer` | positive control: the same third node, built the same way, does connect with the listener's private address |

Pairs are made with the listener's permanent private address (`--print-address`, then `--connect`). In the rejection test `mesh-node` refuses the public address locally with "first pairing requires a private address", so the test accepts that exit (while still checking for malformed output or error/panic lines) and checks that the enrolled pair is undisturbed.

### Faults & Impairments (`tests/faults.rs`)

| Test | Covers |
|---|---|
| `direct_cut_falls_back_to_relay` | direct path cut, fast keepalive (sim phase 2b) |
| `direct_cut_default_timers` | the same cut at default timers |
| `cut_then_restore_returns_to_direct` | cut, then lift the cut |
| `relay_loss_keeps_direct_path` | relay dies under a direct pair |
| `relay_rtt_migration`, `tcp_relay_rtt_migration` | the active relay becomes 120 ms slower per round trip than the other; both ends move exactly once and stay (sim phase 3) |
| `relay_holds_between_equal_relays`, `tcp_relay_holds_between_equal_relays` | two equal relays; neither end moves |
| `relay_holds_through_half_the_switching_threshold`, `tcp_relay_holds_through_half_the_switching_threshold` | the active relay becomes 4 ms slower per round trip, half the 8 ms threshold; neither end moves across 15 hold rounds |
| `relay_failover`, `tcp_relay_failover` | active relay dies under a relayed pair |
| `relay_unreachable_for_one_side_moves_both` | only one side loses its route to the active relay; both must move to the other relay |
| `address_renewal_behind_nat_keeps_session`, `address_renewal_on_same_lan_keeps_session` | a node gets a new address on the same network |
| `rate_capped_link_carries_traffic_below_the_cap` | 256 kbit/s of traffic over links capped at 1 Mbit/s |
| `saturated_link_keeps_the_session` | 400 kbit/s of single-datagram messages offered over links capped at 128 kbit/s; only session survival and some delivery are required, the rest is printed |
| `udp_block_then_unblock_mid_session` | all UDP blocked for one side mid-session (falls back to the TCP relay), then allowed again (returns to direct) |
| `session_started_on_tcp_relay_reaches_direct` | all UDP blocked for both sides until the session is up on the TCP relay, then allowed; the pair must reach direct |
| `one_way_udp_blackhole_falls_back` | one side stops hearing the other on the direct path while the reverse direction still works |
| `nat_rebinding_keeps_session` | a symmetric NAT forgets its mappings while the interface stays up; the peer has a public address |
| `nat_rebinding_behind_two_nats_keeps_session` | the same with the peer behind its own NAT |
| `nat_rebinding_keeps_relayed_session` | the same on a relay-only pair |
| `direct_upgrade_over_slow_reordering_links` | direct path over 60 ms links with jitter, 5% reordering and 2% duplication, with a relay about 200 ms slower per round trip |
| `direct_upgrade_holds_when_one_direction_is_slow` | one peer sends over a 600 ms link and the relay is slower still, so direct is the better path; whichever side upgrades first, the other keeps sending through the relay for at least 600 ms, and the pair must still hold direct |
| `light_loss_stays_direct` | 3% loss each way on both peers' own links, which the relay path shares, with a relay about 240 ms slower per round trip; the pair must not leave direct |
| `heavy_loss_on_direct_moves_to_relay_and_back` | 30% loss on the direct path only; both ends move to the UDP relay within `LOSS_MOVE`, hold it, and return to direct within `LOSS_RETURN` after the loss ends |
| `lossy_relay_carries_traffic` | 10% loss both ways on the relay link, delivery measured (sim phase 5) |
| `link_flap_recovers` | 3 s link loss |
| `roam_to_other_network`, `roam_fast_keepalive` | interface replugged to another site |
| `roam_between_two_interfaces` | second interface with 50 ms latency, first one dropped, direct within 30 s |
| `idle_direct_survives_nat_timeout`, `idle_relay_survives_nat_timeout` | one message per 35 s through NATs with a 30 s UDP timeout |
| `idle_tcp_relay_survives_nat_timeout` | the same over the TCP relay through NATs with a 30 s TCP idle timeout |

### Topology (`tests/topology.rs`)

| Test | Covers |
|---|---|
| `cross_region_pair_direct` | direct path between two regions with the relay in a third, farther one |
| `cross_region_pair_relayed` | relay-only pair across regions |
| `nearest_relay_is_chosen` | two relays, one in the pair's region; both ends settle on it after at most one move |
| `region_reroute_keeps_session` | the route between two regions becomes 175 ms longer per round trip and then recovers |
| `full_mesh_of_eight_nodes` | 8 nodes, 28 sessions, two relays; every node's path to every other node is checked for direct, downgrades, churn and traffic |
| `dual_stack_homes_direct` | dual-stack homes (IPv4 NAT, IPv6 firewall), relay reached over IPv4; the direct path must be IPv6 |
| `dual_stack_homes_with_ipv6_relay_direct` | the same with the relay reached only over IPv6; the direct path must be IPv6 |
| `ipv6_only_node_and_dual_stack_home_direct`, `ipv6_only_pair_direct` | IPv6-only nodes behind a firewall; the direct path must be IPv6 |

IPv6 tests start nodes with `--listen [::]:0` and the relay on `[::]`.

### Lifecycle (`tests/lifecycle.rs`)

| Test | Covers |
|---|---|
| `restart_dialer_reconnects`, `restart_listener_reconnects`, `restart_both_reconnects` | a killed node restarts with its state and the pair reconnects |
| `restart_relayed_dialer_reconnects` | the same on a relay-only pair |
| `restart_tcp_relayed_each_side_reconnects` | a pair that can only use the TCP relay; the dialer is restarted, then the listener, and both rounds are checked, because only one of the two sides may start a handshake |
| `restart_dialer_with_relay_down_uses_known_address` | restart while the relay is down, peer has a public address |
| `graceful_restart_reconnects` | `SIGTERM`, then restart |
| `restart_of_contact_paired_node_reconnects` | a node paired through contact files restarts and reconnects |
| `restart_with_public_address_reconnects_from_stored_keys` | a dialer restarts with only the listener's public address and reconnects from stored keys |
| `graceful_shutdown_notifies_peer` | `SIGTERM` exits cleanly and the peer reports one `CLOSED` with reason 0 within 2 s |

A restarted node must reach the expected path with no downgrade, no same-tier churn and no use of the TCP relay (unless its network blocks UDP). The node that kept running may fall back once while its peer is away; a second downgrade, churn or TCP relay use after the restart is a failure.

### Mobile behaviour (`tests/mobile.rs`)

| Test | Covers |
|---|---|
| `mobile_link_pair_goes_direct` | a `Cgnat` and `Easy` pair with `MOBILE_LINK` (90 ms latency, 20 ms jitter, 512 kbit/s) on one peer reaches and holds a direct path |
| `short_freeze_keeps_the_session` | a `FREEZE_SHORT` (5 s) `SIGSTOP` on one peer keeps the session on both direct (returning to direct within `DIRECT_RETURN`) and relay-only pairs, with delivery resuming within `RECOVERY_FAST` |
| `long_freeze_behind_a_short_nat_timeout_recovers` | the handshake-starting peer behind a 30 s NAT UDP timeout is frozen for `FREEZE_LONG` (40 s); the unfrozen peer closes the session, and after thaw both reconnect and return to direct |
| `long_freeze_of_the_accepting_side_recovers` | the same `FREEZE_LONG` (40 s) freeze behind a 30 s NAT UDP timeout on the handshake-accepting peer |
| `doze_cycles_keep_delivering_in_every_awake_window` | a relay-only pair undergoes `DOZE_CYCLES` (4) cycles of `DOZE_ASLEEP` (25 s) frozen and `DOZE_AWAKE` (5 s) thawed, delivering both ways in every awake window and holding relay afterward |
| `offline_6s_starting_peer_keeps_the_session`, `offline_6s_accepting_peer_keeps_the_session` | peer-b goes offline (`set_offline`) for `OFFLINE_SHORT` (6 s), moves to another `Easy` site and comes back online, once as the side that starts handshakes and once as the side that accepts them; both keep the session, delivery resumes within `RECOVERY_DEFAULT` and both return to direct at the new site's uplink |
| `offline_9s_starting_peer_keeps_the_session`, `offline_9s_accepting_peer_keeps_the_session` | the same with `OFFLINE_KEEP_LIMIT` (9 s); both fail today because of the redial timing |
| `offline_15s_closes_and_reconnects`, `offline_60s_closes_and_reconnects` | the same move after `OFFLINE_CLOSE` (15 s) or `OFFLINE_LONG` (60 s); both sides close during the gap, reconnect and return to direct at the new site's uplink |
| `both_peers_roam_at_once` | both peers are replugged to fresh `Easy` sites at the same moment; delivery continues within `RECOVERY_DEFAULT`, the session survives, and both return to direct reporting each other's new uplink |
| `roam_during_the_first_handshake` | peer-b starts behind a 100 ms link delay and is replugged to another `Easy` site (with no extra delay) after sending its first packet while neither side has connected; both reach `CONNECTED` with one session, direct to peer-b's new uplink |
| `mobile_link_relayed_pair_roams` | a UDP-relayed `CgnatHard` and `Easy` pair with `MOBILE_LINK` on peer-a replugs peer-a to a second `CgnatHard` site with `MOBILE_LINK` re-applied; delivery resumes within `RECOVERY_DEFAULT`, the session survives, both stay on `Path::Relay` for `SETTLE_WINDOW`, and neither uses the TCP relay |
| `delay_spike_does_not_drop_the_session` | a direct pair and a relay-only pair survive a `RADIO_SPIKE` (4 s) bidirectional `RADIO_SPIKE_MS` (2,500 ms) delay spike on peer-b without losing the session; delivery resumes within `RECOVERY_FAST` of restore, the direct pair returns to and holds `Path::Direct`, and the relay pair sees no same-tier churn |
| `handover_blackout_does_not_drop_the_session` | a direct pair survives a `HANDOVER_BLACKOUT` (3 s) full UDP block on peer-b's site router; delivery resumes within `RECOVERY_FAST` of restore, the session survives, and both return to and hold `Path::Direct` |
| `first_packet_after_idle_is_late` | a direct pair sending one message every 35 s sees 20 s of quiet, then 1,500 ms bidirectional latency on peer-b for 2 s, then 40 s more; asserts the pair stays undisturbed on `Path::Direct` (currently fails: both peers downgrade `Direct -> Relayed` and back) |
| `deep_uplink_queue_keeps_the_session` | peer-b sends 1,024-byte messages every 20 ms through a 128 kbit/s egress cap with `netem limit 200` (patchbay's child `tbf` keeps `lat 400ms`) for 30 s; asserts no `CLOSED`, at least 100 messages delivered, and return to `Path::Direct` after clearing the cap |
| `asymmetric_link_goes_direct` | peer-b with 128 kbit/s egress, 4,000 kbit/s ingress, and 60 ms latency each way reaches and holds `Path::Direct` |
| `idle_session_stays_within_its_packet_budget` | silent (`send_interval_ms: 3_600_000`) direct and relay-only pairs settle, wait 15 s, then measure egress over `IDLE_WINDOW` (60 s); budgets are `IDLE_DIRECT_MAX_PACKETS` (150) and `IDLE_RELAY_MAX_PACKETS` (120). Observed: direct 123–126 packets (23,294–23,660 B) per peer; relay-only 62–94 packets (10,606–16,010 B) per peer |
| `nat64_phone_reaches_an_ipv4_peer_through_the_relay` | peer-a on an IPv6-only NAT64 site using `nat64(relay_v4)` and peer-b on an IPv4-only `Home` site using `relay_v4` connect and hold `Path::Relay` for `SETTLE_WINDOW` with zero churn |
| `nat64_phone_goes_direct_to_a_dual_stack_peer` | peer-a on an IPv6-only NAT64 site and peer-b on a dual-stack `Home` site reach and hold a direct IPv6 path on both sides within `DIRECT_RETURN` |
| `roam_from_ipv4_wifi_to_nat64_cellular` | peer-a starts on an IPv4-only `Home` site with both `relay_v4` and `nat64(relay_v4)`, settles on `Path::Relay` with an IPv4-only peer-b, then replugs to a NAT64 site; delivery resumes within `RECOVERY_DEFAULT`, the session survives, and both hold `Path::Relay` |

An offline gap of up to 9 s must keep the session: no new `CONNECTED`, no `CLOSED`, and delivery back within `RECOVERY_DEFAULT`. From about 9 to 11 s either outcome is allowed if the peers recover. Over 11 s both peers close during the gap, then reconnect. A peer that really restarted has lost its session and must still be offered a new one on time, about 7 s into the silence. **The 9 s limit does not hold today, so the two 9 s tests fail:** the side that starts handshakes offers a new one about 7 s into the silence, and it replaces the live session when the peer returns. The 6 s tests fail the same way in some runs, when delivery takes more than about 1 s to come back after the move.

### Storage (`tests/storage.rs`)

A node's state directory is mounted as a 256 KiB `tmpfs` inside that node's own mount namespace (`PairOpts::state_fs_a` / `state_fs_b`, `StateFs`). The test fills it until writes fail with `ENOSPC`, frees it, or remounts it read-only. Other nodes and the host do not see the mount.

`mesh` writes to the state directory while running: the node that starts a handshake reserves sequence numbers in batches of 64, and the node that accepts a handshake saves a sequence floor before answering. Only the node with the lower id starts handshakes, so each test rebuilds its pair until the node with the blocked disk holds the wanted role.

| Test | Covers |
|---|---|
| `statefs_fill_and_free`, `statefs_read_only_and_back`, `statefs_is_private_to_its_device` | the state filesystem itself: full means a 1-byte write fails, read-only means `EROFS`, and neither leaks to another node or to the host |
| `pair_with_state_fs_connects_and_keeps_identity_across_restart` | a node on the private filesystem pairs, restarts and keeps its identity |
| `accepting_node_with_full_disk_refuses_handshakes_until_space_returns` | the accepting node's disk is full and its peer restarts: no session for 20 s, the node logs that it could not save its sequence floor, and the pair reconnects once space is freed, with no restart of the full node |
| `starting_node_with_full_disk_reconnects_from_its_reserved_numbers` | the handshake-starting node's disk is full and its peer restarts: the pair reconnects while the disk is still full |
| `full_disk_on_accepting_node_ends_the_session_at_its_limit_and_recovers` | nothing but the full disk: messages flow until the session is 165 s old, the rekey cannot complete, the session is gone by 202 s (limit 180 s), and the pair recovers once space is freed |
| `node_start_on_read_only_state_exits_with_a_clear_error` | a node started on a read-only state directory exits non-zero and names the read-only filesystem |
| `keygen_on_full_disk_fails_cleanly` | `keygen` fails on a full disk without a panic, and succeeds on the same directory once space is freed |

### VM Tier (`tests/vm_selftest.rs`, `tests/machine.rs`)

These tests run `mesh-node` as the only program in a QEMU/KVM guest with its own kernel, for events a shared kernel cannot produce: power loss, suspend and wall-clock changes. They run only when `MESH_NETLAB_VM=1`, on x86-64 Linux with `/dev/kvm`; they do not run in Docker on macOS.

`PairOpts::vm_a` / `vm_b` put a node in a guest. The harness bridges the device's interface to a tap inside the device's namespace and gives the guest the device's address and MAC, so NAT, relays and every assertion work unchanged. The guest's first two serial ports carry the node's stdout and stderr into the usual line parser; a third carries shell commands; QMP drives suspend and wake. The state directory is an ext4 image on a `virtio` disk, so killing QEMU loses whatever the guest had not yet written to the disk; writes the guest issued without a flush survive, unlike on a drive with a volatile cache. If the image does not mount, the guest powers off instead of starting the node. `Node::restart` on a guest node is therefore a power cut.

`src/sim/netlab/ci.sh vm-image <dir>` downloads the stock Ubuntu `linux-image-virtual` kernel (nothing is installed) and packs `busybox-static`, `vm/init`, `mesh-node` and its libraries into `<dir>/vm`. `ci.sh run` exports `MESH_VM_KERNEL` and `MESH_VM_INITRD` when that directory exists. Needs `qemu-system-x86`, `busybox-static`, `cpio` and `e2fsprogs`, and `/dev/kvm` readable by the test user.

| Test | Covers |
|---|---|
| `vm_boots_and_reaches_the_lab_router_and_relay` | the guest pings its router and opens TCP to the relay through the site's NAT |
| `vm_clock_is_set_at_boot_and_stepped_while_running` | the guest clock starts at the requested date and follows a step |
| `vm_power_cut_drops_unsynced_writes` | after a cut, a synced 64 KiB file is intact and an unsynced one is not |
| `vm_suspend_advances_guest_uptime` | a 10 s suspend adds at least 9 s to guest uptime (the guest counts sleep from a clock with one-second steps), and the network works after wake |
| `vm_pair_goes_direct`, `vm_node_and_process_node_go_direct` | guest nodes behave like process nodes: same path, same output |
| `power_cut_after_connect_reconnects_with_same_identity`, `power_cut_on_accepting_node_reconnects` | after one warm-up cut, power is cut 0, 50, 200, 1000 and 3000 ms after each fresh connect; the node comes back with the same identity and the pair reconnects. One test per handshake role. The accepting-role test cannot see a sequence floor that was lost in the cut |
| `power_cut_during_keygen_leaves_a_usable_state` | 20 fresh disks; power is cut 0, 3, ... 57 ms after `keygen` starts; a normal start on each disk then prints its address and logs no error. The test prints how many of the three key files each cut left; it does not require a cut to land mid-write |
| `suspend_shorter_than_peer_timeout_keeps_session` | a 5 s suspend: messages resume within 2 s of wake, and 5 s later neither side has closed the session or set up a new one |
| `suspend_longer_than_peer_timeout_reconnects` | a 30 s suspend: the peer closes the session, then accepts a new one after wake and messages flow both ways |
| `suspend_past_session_limit_reconnects` | a 200 s suspend, past the 180 s session limit: the pair reconnects after wake |
| `short_suspend_on_a_direct_path_keeps_the_session` | a 5 s suspend on a direct pair: messages resume within 2 s of wake, neither side closes the session or starts a new one over the next 5 s, and both remain on the direct path |
| `long_suspend_on_a_direct_path_reconnects` | a 30 s suspend on a direct pair: the peer closes the session, reconnects after wake with messages both ways, and both reach the direct path within `DIRECT_RETURN` |
| `long_suspend_of_the_accepting_node_reconnects` | a 30 s suspend of the handshake-accepting peer on a relay-only pair and on a direct pair: the peer closes the session and reconnects after wake, and the direct pair reaches the direct path within `DIRECT_RETURN` |
| `suspend_then_wake_on_another_network` | a 30 s suspend during which the guest's interface is replugged to another `Easy` site; after wake the guest takes the new address and default route, the pair reconnects with messages both ways, peer-b reports the new site's uplink, and both reach the direct path within `DIRECT_RETURN` |
| `wall_clock_step_does_not_disturb_session` | the clock moves a day forward, then two days back; the direct session holds for 20 s after each step with no `CLOSED` |
| `nodes_with_skewed_clocks_connect` | one guest boots in 2001 and one in 2040; the pair goes direct |

The first three suspend tests use a relay-only pair and give the suspended node the handshake-starting role, so the known direct-path and restart failures cannot affect them; the remaining four suspend tests cover direct paths, the accepting role, and waking on another network. Reconnect bounds in this tier are `EXPECT_TIMEOUT`: they measure whether state survives, not how fast a pair reconnects.

### Simulator Sanity (`tests/simulator.rs`)

These run no mesh code. They prove the simulated network behaves as named, so a mesh result can be trusted (sim phase 0).

| Test | Proves |
|---|---|
| `udp_blocked_site_blocks_udp_and_allows_tcp_443` | `UdpBlocked` drops UDP, including to the relay port, and passes TCP 443 |
| `nat_filtering_matches_kind` | after one outbound packet, `Open` accepts any host, `EasyAf` any port of the contacted host, `Easy` and `Hard` neither |
| `configured_udp_timeout_expires_mappings` | `SiteOpts::udp_timeouts` really expires a mapping, which the idle tests rely on |
| `nat_flush_changes_hard_mapping` | flushing NAT state changes a symmetric NAT's mapping, which the rebinding test relies on |
| `regions_add_latency_that_can_change` | regions add the stated latency and `set_region_delay` changes it |
| `relay_link_is_measurably_slower_than_direct` | the DC link adds `RELAY_DELAY_MS` so direct peer-to-peer RTT is measurably lower than peer-to-relay RTT |
| `udp_loss_fault_drops_and_restores` | `install_udp_loss` drops packets at the configured rate and `remove_udp_loss` restores delivery |
| `pmtu_blackhole_drops_large_datagrams_silently` | a narrow hop drops large datagrams with and without reporting its MTU, as configured |
| `configured_tcp_timeout_expires_connections` | `SiteOpts::tcp_timeout` really expires an idle TCP connection |
| `rate_cap_limits_throughput` | a rate cap limits delivered bytes |
| `address_renewal_changes_the_lan_address` | renewal gives a new address that still reaches the internet |
| `ipv6_sites_route_filter_and_punch` | IPv6 sites route untranslated, drop unsolicited inbound, and open for simultaneous sends |
| `nat_mapping_matches_kind` | easy kinds keep one mapping per socket, hard kinds change it per destination, `Public` does not translate |
| `easy_nat_drops_unsolicited_inbound` | port-restricted filtering is enforced |
| `private_lans_are_isolated` | one site cannot reach another site's private addresses |
| `shared_carrier_nat_cannot_be_punched` | two homes behind one carrier NAT share its address and cannot hole-punch, so relay is the correct path |
| `dpi_capability_probe` | host kernel and `nftables` support NFQUEUE forwarding, raw sockets, TUN, and `tc` policing inside router namespaces |
| `dpi_non_tls_443_requires_real_tls_and_filters_sni` | border DPI enforces real TLS 1.2/1.3 ClientHello framing on TCP 443 (rejecting plaintext and fake TLS headers) and filters blocked SNI |
| `dpi_quic_only_443_decrypts_initial_and_filters_sni` | border DPI cryptographically decrypts RFC 9001 QUIC v1 Initial packets (HKDF + header protection + AES-128-GCM) on UDP 443, rejects forged QUIC headers, and filters SNI |
| `dpi_flow_budget_udp_penalty_and_ip_ban_self_test` | border DPI enforces per-flow reply-byte budgets, sliding per-IP UDP-to-TCP penalties, and directional IP bans on plain sockets |
| `frozen_node_sends_nothing_and_resumes` | `Node::freeze` stops a peer's egress (aside from kernel ICMPv6 MLDv2/RS) and delivery for 3 s, and `Node::thaw` restores delivery within `RECOVERY_FAST` |
| `egress_count_follows_sent_packets` | `fault::egress_count` reads `/proc/net/dev` inside the device namespace and tracks sent UDP packets and bytes |
| `offline_device_passes_nothing_and_returns` | `fault::set_offline` stops UDP probes from receiving replies and `fault::set_online` restores reachability |
| `nat64_site_reaches_an_ipv4_host` | a device on `World::add_nat64_site` has no IPv4 address, fails sending to plain IPv4, reaches an IPv4-only host via `nat64(ip)` from the site's IPv4 uplink, and receives the reply |

### Stateful & Cryptographic Border Filtering (`tests/filtering.rs`)

These run an in-process NFQUEUE border DPI thread (`src/dpi/`) on `world.dc` to test `mesh-node` and `mesh-relay` under stateful and cryptographic network filtering policies.

| Test | Covers |
|---|---|
| `tcp_relay_on_443_under_non_tls_rule` | TCP relay on port 443 under a real TLS ClientHello filter; the pair connects |
| `non_tls_443_rejects_no_tcp_relay_next_to_an_alt_port` | TCP relays on 443 and on `8443` under the TLS filter; the pair settles on either and the filter rejects no flow |
| `quic_only_443_keeps_udp_relay_on_443` | UDP relay on 443 under a filter that decrypts the QUIC v1 Initial; the pair stays on UDP 443 and does not need the TCP relay |
| `quic_only_443_rejects_no_udp_relay_next_to_an_alt_port` | UDP relays on 443 and on `47620` under the QUIC filter; the pair settles on either and the filter rejects no flow |
| `port_443_strict_dpi_rejects_no_relay` | TCP 443 (`non_tls_443`) and UDP 443 (`quic_only_443`) filtered at once; the pair settles on a UDP relay and the filter rejects no flow |
| `banned_remote_relay_fails_over_to_local_relay` | directional IP ban on remote relay subnet; pair fails over to a local unbanned relay |
| `only_relay_banned_recovers_when_unbanned` | sole relay banned during startup, then unbanned; pair connects cleanly after lift |
| `tcp_only_ban_does_not_disturb_udp_session` | TCP-only directional ban on the relay subnet leaves an active UDP relay session undisturbed |
| `mid_session_ban_onset_and_fail_open_leaves_no_stuck_state` | live policy updates across ban onset, fail-open lift, and re-ban leave one healthy session |
| `tcp_relay_survives_16kb_flow_budget_without_stalls` | single TCP relay under a 16 KB per-flow reply budget; learns the cap on the first stall and rotates with circuit hand-over without further stalls |
| `tcp_relay_under_16kb_budget_moves_to_clean_relay` | failover from a faster 16 KB budgeted TCP relay to a slower clean TCP relay |
| `udp_relay_under_25_packet_budget_moves_to_local_relay` | failover from a 25-packet budgeted UDP relay to a clean local UDP relay |
| `udp_flow_budget_recovers_by_rebinding` | single UDP relay under a 25-packet per-flow budget; rebinds source port with circuit hand-over and learns the packet cap |
| `direct_to_remote_peer_under_packet_budget_falls_back_to_relay` | direct UDP path to a remote peer frozen by a 25-packet budget falls back cleanly to a local relay |
| `tcp_relay_accept_then_drop_is_treated_as_dead` | TCP relay that accepts SYN/SYN-ACK and drops client payload is treated as dead; pair moves to backup |
| `udp_starvation_95pct_stays_on_tcp_relay_without_flapping` | 95% UDP starvation pushes session onto TCP relay and holds it without flapping |
| `udp_penalty_fails_over_to_second_relay_address` | sliding UDP-triggered per-IP penalty on one relay address fails over to a second relay IP |
| `udp_penalty_on_single_relay_recovers_after_udp_backoff` | any UDP to the relay address blocks that address for 8 s, TCP included; the pair holds UDP back and connects over the TCP relay |
| `udp_hello_signature_falls_back_to_tcp_relay` | border signature filter dropping mesh UDP handshake openers falls back to TCP relay |
| `direct_probe_signature_keeps_relay_path` | border signature filter dropping direct peer probes keeps the session stable on the relay |

### WebRTC Relay (`tests/webrtc.rs`)

These drive `mesh-relay --webrtc-listen` from an in-namespace WebRTC data-channel client (`src/webrtc_client.rs`, matching `src/bindings/browser/webrtc-relay.mjs`) across kernel NATs, `tc netem` impairments, narrow MTUs, IPv6, NAT rebinding, and border DPI policies.

| Test | Covers |
|---|---|
| `webrtc_nat_traversal_across_nat_kinds` | Outbound WebRTC relay connectivity, WAN address reporting, `RelayTrace` transport tags, and full-size 1,200 B `UDP_CAP` forwarding behind `Easy`, `Hard`, `CgnatHard`, and `DoubleNat` to a `Hard`-NAT UDP peer and a `UdpBlocked` TCP-443 peer |
| `webrtc_handshake_and_data_survive_loss_and_jitter` | Deterministic single-packet outbound and inbound DTLS handshake drops under 15 ms ± 5 ms jitter (single connect attempt, both `nft` drop counters verified == 1), followed by sustained 5% bidirectional loss + jitter on `bind` and 25 bidirectional 800 B datagrams (`>= 17/25` each way) |
| `webrtc_narrow_mtu_1100_passes_small_frames` | WebRTC handshake and 900 B inner datagram forwarding over an 1,100 B transit MTU hop |
| `webrtc_narrow_mtu_1100_full_size_datagram` | Full-size 1,200 B `UDP_CAP` datagrams sent by `mesh-relay` (`UDP peer -> mesh-relay -> WebRTC client`) over a genuine L3 reported 1,100 B transit MTU hop: verifies the initial `> 1100 B` relay packet triggers ICMP Fragmentation Needed (`relay_oversize >= 1`, `dc_frag_needed >= 1`) and subsequent datagrams recover via IPv4 PMTU fragmentation (`>= 3/5` delivered) |
| `webrtc_full_size_datagram_over_ipv6_mtu_1280` | Dual-stack IPv6 WebRTC relay over a verified 1,280 B IPv6 MTU site (positive control: 1,000 B IPv6 UDP passes while 1,298 B IPv6 UDP is dropped with ICMPv6 Packet Too Big); full-size 1,200 B `UDP_CAP` mesh datagram crosses both ways with zero IPv6 packets > 1,280 B |
| `webrtc_nat_rebinding_drops_pinned_port_and_recovers_on_reconnect` | Flushing `conntrack` on a `Hard` NAT rebinds the existing socket's external port (verified via `conntrack -L` and a surgical `nft` counter on `world.dc` matching only `site_a` WAN IP + `sport != before_ext_port` → relay WebRTC port); the relay's pinned-address guard drops the stale datagram and a fresh WebRTC reconnect resumes forwarding |
| `webrtc_udp_blocked_fails_while_tcp_control_succeeds` | `UdpBlocked` firewall times out WebRTC over UDP while TCP 443 to the same relay succeeds as positive control |
| `webrtc_passes_plaintext_mesh_opener_dpi_filter` | Border opener DPI blocks plaintext UDP relay `HELLO` (positive control, `opener_blocked >= 1`) while DTLS-encapsulated WebRTC passes |
| `webrtc_flow_budget_recovers_on_rebind_and_second_relay` | 24-packet per-flow UDP budget freezes a WebRTC flow (`budget_blocked >= 1`); rebinding a fresh source port recovers and failing over to a clean second relay sustains continuous traffic |
| `webrtc_on_udp_443_blocked_by_quic_only_443_dpi_falls_back_to_alt_port` | Cryptographic QUIC-v1-only DPI on UDP 443 rejects WebRTC (`quic_rejected >= 1`) while WebRTC on alternate port 47621 passes |
| `webrtc_roam_to_another_network_recovers_on_reconnect` | Replugging a WebRTC client behind `Easy` NAT to a second `Easy` site silences the old connection within `WEBRTC_BLOCKED_TIMEOUT`; a fresh WebRTC connection from the new site binds with the same node ID, reports the new site's uplink IP, resumes bidirectional forwarding (up to 1,200 B `UDP_CAP`), and the relay's logged `webrtc_conns` drops from 2 back to 1 within 20 s (`is` `RECENT_BINDING_REQUEST` 15 s + 3 s idle poll + 2 s margin; observed ~15.6 s) |

### Harness Self-Tests (`tests/harness.rs`, `tests/unrecognised.rs`, `tests/smoke.rs`)

`unknown_transport_line_fails_the_wait_and_names_the_line` and `unknown_event_prefix_fails_the_wait_and_names_the_line` run a fake node that prints an unknown transport or an unknown stdout event prefix and prove the wait fails naming that line.

### NAT Pair Grid (`tests/grid.rs`)

`nat_grid` runs all 81 ordered pairs of `Kind::ALL`: rows listen, columns dial. `MESH_NETLAB_GRID=record` writes the observed table without failing on mismatches.

Every cell is pinned. A hard NAT facing `Public`, `Open` or `EasyAf` is expected to go direct, because the hard side can reach the other side's stable address.

Expected path for every pair (listener path / dialer path):

| listens \ dials | public | open | easy | easy-af | hard | cgnat | cgnat-hard | double-nat | udp-blocked |
|---|---|---|---|---|---|---|---|---|---|
| public | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay-tcp |
| open | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay-tcp |
| easy | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay | direct / direct | relay / relay | direct / direct | relay / relay-tcp |
| easy-af | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay-tcp |
| hard | direct / direct | direct / direct | relay / relay | direct / direct | relay / relay | relay / relay | relay / relay | relay / relay | relay / relay-tcp |
| cgnat | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay | direct / direct | relay / relay | direct / direct | relay / relay-tcp |
| cgnat-hard | direct / direct | direct / direct | relay / relay | direct / direct | relay / relay | relay / relay | relay / relay | relay / relay | relay / relay-tcp |
| double-nat | direct / direct | direct / direct | direct / direct | direct / direct | relay / relay | direct / direct | relay / relay | direct / direct | relay / relay-tcp |
| udp-blocked | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay | relay-tcp / relay-tcp |
 Both sides must be settled at the same moment before a cell is read. Each cell also records downgrades, same-tier churn, reconnects, a traffic gap while settled, use of the TCP relay on a network that does not block UDP, node/relay health failures, and warning/error lines; any of them is a mismatch in asserting mode.

## Not Covered

- A state directory that turns read-only under a running node: the kernel refuses the remount while the node holds its lock file open, and `tmpfs` has no forced read-only mode. The full-disk tests cover the same failed-write paths.
- A handshake replayed against a sequence floor lost in a power cut: needs packet capture and injection.
- Guest nodes with contact files or IPv6 listeners, and Windows or macOS guests.
- Port mapping (NAT-PMP, PCP, UPnP): `mesh` has no implementation.
- Direct paths through a hairpinning carrier NAT: `patchbay` 0.8.0 does not deliver a hole punch between two homes behind one carrier NAT even with `hairpin(true)`, checked with plain UDP sockets and no mesh code.
- Stream traffic through `mesh-node proxy`: needs a station on the far side to accept streams, and no mesh binary provides one.
- The single-use invite replay test of the earlier suite: private addresses are permanent, so there is nothing to replay.
- The relay rate-cap probe of the six-phase lab (`src/sim/run_sim.sh`).
