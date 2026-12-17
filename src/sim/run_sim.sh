#!/usr/bin/env bash
set -euo pipefail

# Automated multi-subnet Docker / Podman E2E network simulation for NormaCore mesh.
#
# Topology (5 isolated `--internal` bridge subnets — zero host/loopback shortcuts):
#   msim_wan      (172.28.0.0/24): relay-fast (.10), relay-slow (.11, +45ms), relay-lossy (.12, 10% loss)
#   msim_lan_a    (10.42.1.0/24) : peer-a1 (.10), peer-a2 (.11) behind router-a (.2 / WAN .2, Cone NAT)
#   msim_lan_b    (10.42.2.0/24) : peer-b1 (.10) behind router-b (.2 / WAN .3, Cone NAT + mid-session cut)
#   msim_lan_lte  (10.42.3.0/24) : peer-lte (.10) behind router-lte (.2 / WAN .4, Symmetric LTE CGNAT)
#   msim_lan_corp (10.42.4.0/24) : peer-corp (.10) behind router-corp (.2 / WAN .5, 100% UDP-blocked FW)

SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SIM_DIR}/../.." && pwd)"

SKIP_CARGO_BUILD="${SKIP_CARGO_BUILD:-0}"
KEEP_SIM="${KEEP_SIM:-0}"
for arg in "$@"; do
    case "$arg" in
        --help|-h)
            echo "Usage: $0 [--skip-build] [--keep]"
            echo "  --skip-build    Reuse target/release binaries (SKIP_CARGO_BUILD=1)"
            echo "  --keep          Keep the lab after exit (KEEP_SIM=1)"
            echo "  CONTAINER_ENGINE=podman|docker  IMAGE_TAG=mesh-sim:latest"
            exit 0 ;;
        --skip-build) SKIP_CARGO_BUILD=1 ;;
        --keep) KEEP_SIM=1 ;;
        *)
            echo "Usage: $0 [--skip-build] [--keep]" >&2
            exit 2
            ;;
    esac
done

if [[ -n "${CONTAINER_ENGINE:-}" ]]; then
    ENGINE="$CONTAINER_ENGINE"
elif command -v podman >/dev/null 2>&1; then
    ENGINE="podman"
elif command -v docker >/dev/null 2>&1; then
    ENGINE="docker"
else
    echo "ERROR: neither podman nor docker found on PATH" >&2
    exit 1
fi

IMAGE_TAG="${IMAGE_TAG:-mesh-sim:latest}"
NETS=()
CONTAINERS=()

# Add a resource to the cleanup list only after successful creation.
# A name collision must leave the other lab untouched.
create_net() {
    local net=$1
    shift
    "$ENGINE" network create --internal "$@" "$net" >/dev/null
    NETS+=("$net")
}

create_container() {
    local name=$1 id
    shift
    id=$("$ENGINE" create --name "$name" "$@")
    CONTAINERS+=("$id")
}

start_container() {
    create_container "$@"
    "$ENGINE" start "$1" >/dev/null
}

log() {
    printf '\033[1;34m[mesh-sim]\033[0m %s\n' "$*"
}

pass() {
    printf '\033[1;32m  [PASS]\033[0m %s\n' "$*"
}

fail() {
    printf '\033[1;31m  [FAIL]\033[0m %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ "${KEEP_SIM:-0}" == "1" ]]; then
        log "Kept this lab for inspection. To remove its resources after inspection run"
        if (( ${#CONTAINERS[@]} )); then echo "$ENGINE rm -f ${CONTAINERS[*]}"; fi
        if (( ${#NETS[@]} )); then echo "$ENGINE network rm ${NETS[*]}"; fi
        return
    fi
    if (( ${#CONTAINERS[@]} )); then
        "$ENGINE" kill "${CONTAINERS[@]}" >/dev/null 2>&1 || true
        "$ENGINE" rm -f "${CONTAINERS[@]}" >/dev/null || true
    fi
    for net in "${NETS[@]}"; do
        "$ENGINE" network rm "$net" >/dev/null || true
    done
}
trap cleanup EXIT

wait_for_file_in_container() {
    local ctr="$1"
    local file="$2"
    local timeout_tenths="${3:-80}"
    for _ in $(seq 1 "$timeout_tenths"); do
        if "$ENGINE" exec "$ctr" test -f "$file" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    fail "timed out waiting for ${file} inside ${ctr}"
}

wait_for_log_pattern() {
    local ctr="$1"
    local file="$2"
    local pattern="$3"
    local timeout_tenths="${4:-120}"
    for _ in $(seq 1 "$timeout_tenths"); do
        if "$ENGINE" exec "$ctr" grep -qE "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    # Do not dump peer logs containing private addresses or identities on a timeout.
    "$ENGINE" exec "$ctr" awk '/^(CONNECTED|MIGRATED|MESSAGE|CLOSED|PATH) / {n[$1]++} END {for(k in n) print k,n[k]}' "$file" >&2 || true
    fail "timed out waiting for pattern '${pattern}' in ${ctr}:${file}"
}

wait_for_relay_ready() {
    local ctr="$1"
    for _ in $(seq 1 80); do
        if "$ENGINE" logs "$ctr" 2>&1 | grep -q "mesh-relay listening on"; then
            return 0
        fi
        sleep 0.1
    done
    fail "timed out waiting for ${ctr} startup"
}

# 1. Build release binaries & stage lean Docker build context
if [[ "${SKIP_CARGO_BUILD:-0}" != "1" ]]; then
    log "Building release mesh-node and mesh-relay binaries..."
    (cd "$REPO_ROOT" && cargo build --locked --release -p mesh-node -p mesh-relay)
fi

mkdir -p "${SIM_DIR}/.bin"
cp "${REPO_ROOT}/target/release/mesh-node" "${SIM_DIR}/.bin/mesh-node"
cp "${REPO_ROOT}/target/release/mesh-relay" "${SIM_DIR}/.bin/mesh-relay"

log "Building container image ${IMAGE_TAG} via ${ENGINE}..."
"$ENGINE" build -q -t "$IMAGE_TAG" "$SIM_DIR" >/dev/null

# 2. Create 5 isolated internal bridge networks
log "Creating 5 isolated container subnets (WAN + 2 Cone LANs + Symmetric LTE CGNAT + UDP-Blocked Corp)..."
create_net msim_wan --subnet 172.28.0.0/24 --gateway 172.28.0.1
create_net msim_lan_a --subnet 10.42.1.0/24 --gateway 10.42.1.1
create_net msim_lan_b --subnet 10.42.2.0/24 --gateway 10.42.2.1
create_net msim_lan_lte --subnet 10.42.3.0/24 --gateway 10.42.3.1
create_net msim_lan_corp --subnet 10.42.4.0/24 --gateway 10.42.4.1

# 3. Launch open relays on msim_wan
start_container msim-relay-fast \
    --cap-add=NET_ADMIN \
    --network msim_wan --ip 172.28.0.10 \
    -e UDP_PORT=47620 -e TCP_PORT=443 \
    -e MAX_CIRCUIT_MBPS=20 -e MAX_CIRCUIT_PPS=2500 \
    -e MAX_TOTAL_MBPS=100 -e MAX_TOTAL_PPS=10000 \
    -e STATS_INTERVAL_SECS=1 \
    "$IMAGE_TAG" /usr/local/share/mesh-sim/relay.sh >/dev/null

start_container msim-relay-slow \
    --cap-add=NET_ADMIN \
    --network msim_wan --ip 172.28.0.11 \
    -e UDP_PORT=47620 -e TCP_PORT=443 \
    -e DELAY_MS=45 \
    -e MAX_CIRCUIT_MBPS=20 -e MAX_TOTAL_MBPS=100 \
    -e STATS_INTERVAL_SECS=1 \
    "$IMAGE_TAG" /usr/local/share/mesh-sim/relay.sh >/dev/null

start_container msim-relay-lossy \
    --cap-add=NET_ADMIN \
    --network msim_wan --ip 172.28.0.12 \
    -e UDP_PORT=47620 \
    -e DELAY_MS=15 -e JITTER_MS=5 -e LOSS_PCT=10 \
    -e MAX_CIRCUIT_MBPS=1 -e MAX_CIRCUIT_PPS=25 \
    -e STATS_INTERVAL_SECS=1 \
    "$IMAGE_TAG" /usr/local/share/mesh-sim/relay.sh >/dev/null

wait_for_relay_ready msim-relay-fast
wait_for_relay_ready msim-relay-slow
wait_for_relay_ready msim-relay-lossy

# 4. Launch multi-homed kernel nftables NAT & firewall gateways
start_router() {
    local name="$1"
    local wan_ip="$2"
    local lan_net="$3"
    local lan_ip="$4"
    local mode="$5"

    create_container "$name" \
        --cap-add=NET_ADMIN \
        --sysctl net.ipv4.ip_forward=1 \
        --network msim_wan --ip "$wan_ip" \
        -e MODE="$mode" \
        "$IMAGE_TAG" /usr/local/share/mesh-sim/router.sh >/dev/null
    "$ENGINE" network connect --ip "$lan_ip" "$lan_net" "$name"
    "$ENGINE" start "$name" >/dev/null
    wait_for_file_in_container "$name" /state/router.ready 80
}

start_router msim-router-a    172.28.0.2 msim_lan_a    10.42.1.2 cone
start_router msim-router-b    172.28.0.3 msim_lan_b    10.42.2.2 cone
start_router msim-router-lte  172.28.0.4 msim_lan_lte  10.42.3.2 symmetric-cgnat
start_router msim-router-corp 172.28.0.5 msim_lan_corp 10.42.4.2 udp-blocked

# 5. Launch isolated endpoint containers pointing default route through their subnet's router
start_peer_host() {
    local name="$1"
    local lan_net="$2"
    local lan_ip="$3"
    local gw_ip="$4"

    start_container "$name" \
        --cap-add=NET_ADMIN \
        -e RUST_LOG=off \
        --network "$lan_net" --ip "$lan_ip" \
        "$IMAGE_TAG" bash -c "ip route replace default via ${gw_ip} && touch /state/peer.ready && exec sleep infinity" >/dev/null
    wait_for_file_in_container "$name" /state/peer.ready 50
}

start_peer_host msim-peer-a1   msim_lan_a    10.42.1.10 10.42.1.2
start_peer_host msim-peer-a2   msim_lan_a    10.42.1.11 10.42.1.2
start_peer_host msim-peer-b1   msim_lan_b    10.42.2.10 10.42.2.2
start_peer_host msim-peer-lte  msim_lan_lte  10.42.3.10 10.42.3.2
start_peer_host msim-peer-corp msim_lan_corp 10.42.4.10 10.42.4.2

log "Running 6 live multi-subnet verification phases..."

# ==============================================================================
# Phase 0: Subnet isolation & kernel nftables firewall verification
# ==============================================================================
if "$ENGINE" exec msim-peer-a1 ping -c 1 -W 1 10.42.2.10 >/dev/null 2>&1; then
    fail "Phase 0: private LAN 10.42.1.10 unexpectedly reached private LAN 10.42.2.10 directly!"
fi
# Verify msim-peer-corp can open TCP :443 to relay-fast, while UDP :47620 is 100% dropped by router-corp
"$ENGINE" exec msim-peer-corp python3 -c '
import socket, sys
from packet import Packet
from relay import Hello
s = socket.create_connection(("172.28.0.10", 443), timeout=2.0)
s.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(0.4)
hello = Packet(hello=Hello(node=b"\x11" * 48, nonce=b"\x22" * 16, padding=bytes(58))).encode()
u.sendto(hello, ("172.28.0.10", 47620))
try:
    u.recvfrom(2048)
    sys.exit("UDP unexpectedly bypassed router-corp udp-blocked firewall!")
except socket.timeout:
    pass
'
pass "Phase 0: Verified strict private-subnet isolation & kernel nftables 100% UDP block on corporate LAN"

# ==============================================================================
# Use the delayed relay for phases 1 and 2. A sub-millisecond relay
# cannot lose by the required 8 ms even when direct UDP is working.
# Phase 1: Tier 0 Same-LAN Private IP Upgrade (`10.42.1.10 <-> 10.42.1.11`)
# ==============================================================================
"$ENGINE" exec -d msim-peer-a1 bash -c \
    'mesh-node run --observe-paths --state-dir /state/p1 --name lan-station --relay 172.28.0.11:47620 --print-address --send-message tier0-from-a1 --send-interval-ms 150 > /state/p1.log 2>&1'

wait_for_log_pattern msim-peer-a1 /state/p1.log '^ADDRESS ncmesh://' 80
P1_ADDRESS="$("$ENGINE" exec msim-peer-a1 awk '/^ADDRESS / {print $2; exit}' /state/p1.log | tr -d '\r')"

"$ENGINE" exec -d msim-peer-a2 bash -c \
    "mesh-node run --observe-paths --state-dir /state/p1 --relay 172.28.0.11:47620 --connect '${P1_ADDRESS}' --send-message tier0-from-a2 --send-interval-ms 150 > /state/p1.log 2>&1"

wait_for_log_pattern msim-peer-a1 /state/p1.log 'MESSAGE .*tier0-from-a2' 80
wait_for_log_pattern msim-peer-a2 /state/p1.log 'Direct\(10\.42\.1\.10:' 80
wait_for_log_pattern msim-peer-a1 /state/p1.log 'Direct\(10\.42\.1\.11:' 80
for peer in msim-peer-a1 msim-peer-a2; do
    wait_for_log_pattern "$peer" /state/p1.log '^PATH active direct ' 80
    "$ENGINE" exec "$peer" pkill -TERM mesh-node
done
pass "Phase 1: Tier 0 same-LAN private IP upgrade (10.42.1.10 <-> 10.42.1.11 via encrypted Hints, zero NAT hairpin)"

# ==============================================================================
# Phase 2: Tier 1 Cross-WAN Simultaneous Kernel NAT Hole-Punching + Mid-Session NAT Cut Fallback
# ==============================================================================
"$ENGINE" exec -d msim-peer-a1 bash -c \
    'mesh-node run --observe-paths --state-dir /state/p2 --name wan-station --relay 172.28.0.11:47620 --print-address --direct-keepalive-ms 500 --direct-dead-ms 1200 --discovery-keepalive-ms 700 --send-message tier1-from-a1 --send-interval-ms 250 > /state/p2.log 2>&1'
wait_for_log_pattern msim-peer-a1 /state/p2.log '^ADDRESS ncmesh://' 80
P2_SHARE="$("$ENGINE" exec msim-peer-a1 awk '/^ADDRESS / {print $2; exit}' /state/p2.log | tr -d '\r')"
P2_SHARE="${P2_SHARE%%[@?#]*}"


"$ENGINE" exec -d msim-peer-b1 bash -c \
    "mesh-node run --observe-paths --state-dir /state/p2 --relay 172.28.0.11:47620 --connect '${P2_SHARE}' --direct-keepalive-ms 500 --direct-dead-ms 1200 --discovery-keepalive-ms 700 --send-message tier1-from-b1 --send-interval-ms 250 > /state/p2.log 2>&1"

# Step 2a: Both NATed peers must hole-punch directly across WAN (172.28.0.2 <-> 172.28.0.3)!
wait_for_log_pattern msim-peer-b1 /state/p2.log 'MIGRATED .*Direct\(172\.28\.0\.2:' 120
wait_for_log_pattern msim-peer-a1 /state/p2.log 'MIGRATED .*Direct\(172\.28\.0\.3:' 120
for peer in msim-peer-a1 msim-peer-b1; do
    wait_for_log_pattern "$peer" /state/p2.log '^PATH active direct ' 80
done
pass "Phase 2a: Tier 1 cross-WAN simultaneous kernel nf_conntrack UDP hole-punching (172.28.0.2 <-> 172.28.0.3)"

# Step 2b: Cut direct WAN UDP on router-b mid-session and verify seamless fallback to relay-slow!
"$ENGINE" exec msim-router-b /usr/local/share/mesh-sim/router.sh cut-peer 172.28.0.2 >/dev/null
wait_for_log_pattern msim-peer-b1 /state/p2.log 'MIGRATED .*Relayed \{ relay: 172\.28\.0\.11:47620' 120
# Require the new path and subsequent delivery in the same event log.
for peer in msim-peer-a1 msim-peer-b1; do
    "$ENGINE" exec "$peer" bash -c '
        for _ in {1..120}; do
            if awk "/^PATH active direct / {direct=1} /^PATH active udp-relay / && direct {fallback=1}
                /^MESSAGE / && fallback {delivered=1} END {exit !delivered}" /state/p2.log; then exit 0; fi
            sleep 0.1
        done
        exit 1' || fail "No observed relay fallback with delivery on $peer"
done

"$ENGINE" exec msim-peer-a1 pkill -TERM mesh-node || true
"$ENGINE" exec msim-peer-b1 pkill -TERM mesh-node || true
"$ENGINE" exec msim-router-b /usr/local/share/mesh-sim/router.sh restore-peer 172.28.0.2 >/dev/null
pass "Phase 2b: Mid-session kernel NAT blackout detected; delivery resumed over the Tier-2 relay"

# ==============================================================================
# Phase 3: Strict Symmetric LTE CGNAT (`masquerade fully-random`) + Multi-Relay RTT Migration
# ==============================================================================
"$ENGINE" exec -d msim-peer-lte bash -c \
    'mesh-node run --observe-paths --state-dir /state/p3 --name lte-station --relay 172.28.0.11:47620 --relay 172.28.0.10:47620 --print-address --discovery-keepalive-ms 600 --send-message lte-cgnat-payload --send-interval-ms 200 > /state/p3.log 2>&1'
wait_for_log_pattern msim-peer-lte /state/p3.log '^ADDRESS ncmesh://' 80
P3_SHARE="$("$ENGINE" exec msim-peer-lte awk '/^ADDRESS / {print $2; exit}' /state/p3.log | tr -d '\r')"
P3_SHARE="${P3_SHARE%%[@?#]*}"

# Traveler starts knowing ONLY relay-slow (172.28.0.11:47620) and uses a contact without relay hints.
"$ENGINE" exec -d msim-peer-b1 bash -c \
    "mesh-node run --observe-paths --state-dir /state/p3 --relay 172.28.0.11:47620 --connect '${P3_SHARE}' --discovery-keepalive-ms 600 --send-message traveler-to-lte --send-interval-ms 200 > /state/p3.log 2>&1"

wait_for_log_pattern msim-peer-b1 /state/p3.log 'CONNECTED .*Relayed \{ relay: 172\.28\.0\.11:47620' 60
wait_for_log_pattern msim-peer-b1 /state/p3.log 'MIGRATED .*Relayed \{ relay: 172\.28\.0\.10:47620' 60
if "$ENGINE" exec msim-peer-b1 grep -q 'Direct(' /state/p3.log; then
    fail "Phase 3: Symmetric LTE CGNAT unexpectedly allowed Direct UDP!"
fi
wait_for_log_pattern msim-peer-lte /state/p3.log 'MESSAGE .*traveler-to-lte' 60
for peer in msim-peer-lte msim-peer-b1; do
    wait_for_log_pattern "$peer" /state/p3.log '^PATH active udp-relay ' 60
    "$ENGINE" exec "$peer" pkill -TERM mesh-node
done
pass "Phase 3: Private contact paired over the slow relay under symmetric LTE CGNAT (.11, ~90ms) and migrated via in-band hints to fast relay (.10, ~1ms)"

# ==============================================================================
# Phase 4: 100% UDP-Blocked Corporate Firewall -> Tier-3 TCP (:443) <-> Tier-2 LTE CGNAT UDP
# ==============================================================================
"$ENGINE" exec -d msim-peer-lte bash -c \
    'mesh-node run --observe-paths --state-dir /state/p4 --name lte-edge --relay 172.28.0.10:47620 --print-address --send-message from-lte-udp --send-interval-ms 150 --exit-after-messages 4 > /state/p4.log 2>&1'

wait_for_log_pattern msim-peer-lte /state/p4.log '^ADDRESS ncmesh://' 80
P4_ADDRESS="$("$ENGINE" exec msim-peer-lte awk '/^ADDRESS / {print $2; exit}' /state/p4.log | tr -d '\r')"

# Corporate cockpit passes BOTH --relay (UDP, 100% dropped by router-corp!) and --tcp-relay (:443).
"$ENGINE" exec -d msim-peer-corp bash -c \
    "mesh-node run --observe-paths --state-dir /state/p4 --relay 172.28.0.10:47620 --tcp-relay 172.28.0.10:443 --connect '${P4_ADDRESS}' --send-message from-corp-tcp443 --send-interval-ms 150 --exit-after-messages 4 > /state/p4.log 2>&1"

wait_for_log_pattern msim-peer-corp /state/p4.log 'CONNECTED .*RelayedTcp \{ relay: 172\.28\.0\.10:443' 60
wait_for_log_pattern msim-peer-corp /state/p4.log 'MESSAGE .*from-lte-udp' 60
wait_for_log_pattern msim-peer-lte /state/p4.log 'CONNECTED .*Relayed \{ relay: 172\.28\.0\.10:47620' 60
wait_for_log_pattern msim-peer-lte /state/p4.log 'MESSAGE .*from-corp-tcp443' 60
wait_for_log_pattern msim-peer-corp /state/p4.log '^PATH active tcp-relay ' 60
wait_for_log_pattern msim-peer-lte /state/p4.log '^PATH active udp-relay ' 60
pass "Phase 4: 100% UDP-blocked corporate client enrolled & bridged Tier-3 TCP (:443) <-> Open Relay <-> Symmetric LTE CGNAT Tier-2 UDP"

# ==============================================================================
# Phase 5: Lossy/Jittery WAN (10% packet loss, 15±5ms jitter) + Open-Relay Bandwidth/PPS Cap
# ==============================================================================
"$ENGINE" exec -d msim-peer-lte bash -c \
    'mesh-node run --observe-paths --state-dir /state/p5 --name lossy-lte --relay 172.28.0.12:47620 --print-address --no-direct-upgrade --send-message survived-10pct-loss-lte --send-interval-ms 180 --exit-after-messages 3 > /state/p5.log 2>&1'
wait_for_log_pattern msim-peer-lte /state/p5.log '^ADDRESS ncmesh://' 80
P5_SHARE="$("$ENGINE" exec msim-peer-lte awk '/^ADDRESS / {print $2; exit}' /state/p5.log | tr -d '\r')"
P5_SHARE="${P5_SHARE%%[@?#]*}"


"$ENGINE" exec -d msim-peer-b1 bash -c \
    "mesh-node run --observe-paths --state-dir /state/p5 --relay 172.28.0.12:47620 --connect '${P5_SHARE}' --no-direct-upgrade --send-message survived-10pct-loss-b1 --send-interval-ms 180 --exit-after-messages 3 > /state/p5.log 2>&1"

wait_for_log_pattern msim-peer-b1 /state/p5.log 'MESSAGE .*survived-10pct-loss-lte' 100
wait_for_log_pattern msim-peer-lte /state/p5.log 'MESSAGE .*survived-10pct-loss-b1' 100

for peer in msim-peer-lte msim-peer-b1; do
    wait_for_log_pattern "$peer" /state/p5.log '^PATH active udp-relay ' 60
done

# Verify open-relay token-bucket rate-limit enforcement on relay-lossy (`MAX_CIRCUIT_PPS=25`)
"$ENGINE" exec msim-peer-b1 python3 -c '
import os, socket
from packet import Packet, PacketReader
from relay import Bind, EnrollProbe, Forward, Hello

RELAY = ("172.28.0.12", 47620)

def bind_circuit(tag_byte: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    nid = bytes([tag_byte]) * 48
    nonce = os.urandom(16)
    hello = Packet(hello=Hello(node=nid, nonce=nonce, padding=bytes(58))).encode()
    for _ in range(10):
        s.sendto(hello, RELAY)
        try:
            chal = PacketReader(memoryview(s.recvfrom(2048)[0])).get_challenge()
            if (chal.get_node() == nid
                    and chal.get_nonce() == nonce
                    and len(chal.get_generation()) == 8 and len(chal.get_tag()) == 48):
                break
        except socket.timeout:
            continue
    else:
        raise RuntimeError("relay challenge timeout")
    bind = Packet(bind=Bind(node=nid, nonce=nonce, generation=chal.get_generation(),
                            tag=chal.get_tag(), peer=bytes(48))).encode()
    for _ in range(10):
        s.sendto(bind, RELAY)
        try:
            peers = PacketReader(memoryview(s.recvfrom(2048)[0])).get_peers()
            if (peers.get_nonce() == nonce
                    and len(peers.get_circuit()) == 16):
                return s, peers.get_circuit(), nid
        except socket.timeout:
            continue
    raise RuntimeError("relay bind timeout")

sa, cid_a, id_a = bind_circuit(0x61)
sb, cid_b, id_b = bind_circuit(0x62)
inner = Packet(enroll_probe=EnrollProbe(nonce=b"\x77" * 16, sender=id_a, target=id_b,
                                      padding=bytes(58))).encode()
fwd = Packet(forward=Forward(ttl=4, circuit=cid_b, inner=inner)).encode()
for _ in range(220):
    sa.sendto(fwd, RELAY)
'
for _ in {1..30}; do
    LOSSY_REJECTED="$("$ENGINE" logs msim-relay-lossy 2>&1 | awk -F'rejected=' '/mesh-relay stats:/ {split($2,a," "); val=a[1]} END {print val+0}')"
    if (( LOSSY_REJECTED >= 20 )); then break; fi
    sleep 0.1
done
if (( LOSSY_REJECTED < 20 )); then
    fail "Phase 5: expected open-relay token bucket on msim-relay-lossy to throttle burst (got rejected=${LOSSY_REJECTED})"
fi
pass "Phase 5: Completed enrollment + fragmented signed-KEM handshake over 10%-loss/jitter WAN & verified open-relay token-bucket throttling (rejected=${LOSSY_REJECTED} excess burst packets)"

log "All 6 multi-subnet Docker/Podman simulation phases PASSED."
