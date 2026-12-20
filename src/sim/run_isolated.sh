#!/usr/bin/env bash
# Run local regressions and move a live peer between two isolated LANs.
set -eEuo pipefail
usage() {
    echo "Usage: $0 [--list|--handover-only|--regressions-only]"
    echo "  --list prints the selected tests without building or starting containers"
    echo "  SIM_CASES=7,flow-control selects groups with --list or --regressions-only (default all)"
    echo "  CONTAINER_ENGINE=docker|podman  SIM_IMAGE=<local runtime image>"
    echo "  SIM_MOBILE_PROFILE=mobile|slow (slow requires kernel netem)"
}
if (( $# > 1 )); then usage >&2; exit 2; fi
case "${1:-}" in
    --help|-h) usage; exit 0 ;;
    ""|--list|--handover-only|--regressions-only) ;;
    *) usage >&2; exit 2 ;;
esac
case "${SIM_MOBILE_PROFILE:-mobile}" in
    mobile|slow) ;;
    *) usage >&2; exit 2 ;;
esac
trap 'echo "Simulation stopped at line $LINENO" >&2' ERR
cd "$(dirname "$0")/../.."
regressions=src/sim/scripts/behavior_regressions.py
if [[ ${1:-} == --list ]]; then
    exec python3 "$regressions" --list -- "${SIM_CASES:-all}"
fi
if [[ ${1:-} != --regressions-only && -n ${SIM_CASES:-} ]]; then
    echo "SIM_CASES requires --list or --regressions-only" >&2
    exit 2
fi
if [[ ${1:-} != --handover-only ]]; then
    python3 "$regressions" --validate -- "${SIM_CASES:-all}"
fi
engine=${CONTAINER_ENGINE:-docker}
prefix="ncmesh-roam-$$-$RANDOM"
image=${SIM_IMAGE:-$prefix}
containers=()
networks=()
built=0
cleanup() {
    for id in "${containers[@]}"; do
        "$engine" kill "$id" >/dev/null 2>&1 || true
        "$engine" rm -f "$id" >/dev/null || true
    done
    for net in "${networks[@]}"; do "$engine" network rm "$net" >/dev/null || true; done
    if ((built)); then "$engine" image rm "$image" >/dev/null || true; fi
}
trap cleanup EXIT
cargo build --locked -p mesh-node -p mesh-relay
bin="$(pwd)/target/debug"
if [[ -z "${SIM_IMAGE:-}" ]]; then
    # Build just the simulator runtime. Copy the freshly built binaries
    # into the containers, even when reusing a local simulator image.
    "$engine" build -q --target runtime -t "$image" src/sim >/dev/null
    built=1
fi
if [[ ${1:-} != --handover-only ]]; then
    # Ask Cargo for the current executables so stale binaries in target/
    # cannot get selected. Only copy test programs into the isolated runner.
    tests=$(cargo test --locked --no-run --tests -p ncmesh -p mesh-relay -p mesh-node -p mesh-test --message-format=json-render-diagnostics |
        python3 "$regressions" --cargo-artifacts)
    (cd src/shared/meshgo && CGO_ENABLED=0 GOWORK=off go test -c -o "$bin/meshgo-tests" .)
    runner=$("$engine" run -d --network none --cap-drop=ALL --tmpfs /state:rw,nosuid,nodev,mode=0700 -e TMPDIR=/state \
        "$image" sleep infinity)
    containers+=("$runner")
    while IFS=$'\t' read -r name program; do
        "$engine" cp "$program" "$runner:/usr/local/bin/$name"
    done <<< "$tests"
    "$engine" cp "$bin/mesh-node" "$runner:/usr/local/bin/mesh-node"
    "$engine" cp "$bin/meshgo-tests" "$runner:/usr/local/bin/meshgo-tests"
    "$engine" cp "$regressions" "$runner:/usr/local/bin/behavior_regressions.py"
    "$engine" cp src/sim/scripts/regressions.txt "$runner:/usr/local/bin/regressions.txt"
    "$engine" exec -e NCMESH_TEST_NODE=/usr/local/bin/mesh-node "$runner" \
        python3 /usr/local/bin/behavior_regressions.py -- "${SIM_CASES:-all}"
    if [[ ${1:-} == --regressions-only ]]; then exit 0; fi
    for name in ncmesh mesh_relay; do "$engine" exec "$runner" "$name" --quiet; done
fi

for lan in 1 2; do
    net="$prefix-$lan"
    "$engine" network create --internal --subnet "10.194.$lan.0/24" "$net" >/dev/null
    networks+=("$net")
done
start_container() {
    local role=$1 ip=$2
    shift 2
    local id
    id=$("$engine" run -d --name "$prefix-$role" --network "$prefix-1" --ip "$ip" \
        --tmpfs /state:rw,nosuid,nodev,noexec,mode=0700 \
        "$@" "$image" sleep infinity)
    containers+=("$id")
    local binary=mesh-node
    if [[ $role == relay ]]; then binary=mesh-relay; fi
    "$engine" cp "$bin/$binary" "$id:/usr/local/bin/$binary"
}
start_container relay 10.194.1.10
start_container fixed 10.194.1.20
start_container mobile 10.194.1.30 --cap-add=NET_ADMIN
relay=$prefix-relay
fixed=$prefix-fixed
mobile=$prefix-mobile
"$engine" network connect --ip 10.194.2.10 "$prefix-2" "$relay"
# Keep copied programs outside /state. Docker cp can write beneath a tmpfs mount.
handover=/usr/local/bin/tcp_handover.py
for id in "$relay" "$mobile"; do
    "$engine" cp src/sim/scripts/tcp_handover.py "$id:$handover"
    "$engine" exec "$id" test -r "$handover" || {
        echo "Handover helper is unreadable in $id at $handover" >&2
        exit 1
    }
done
"$engine" exec -d "$relay" python3 "$handover" server >/dev/null
"$engine" exec -d "$relay" mesh-relay --tcp-listen 0.0.0.0:47621 >/dev/null
for peer in "$mobile" "$fixed"; do
    "$engine" exec "$peer" mesh-node keygen --state-dir /state --out-contact /state/local.contact >/dev/null
done
share_key() {
    "$engine" exec "$1" cat /state/local.contact | "$engine" exec -i "$2" sh -c 'umask 077; cat >/state/remote.contact'
}
share_key "$fixed" "$mobile"
share_key "$mobile" "$fixed"
for peer in "$mobile" "$fixed"; do
    "$engine" exec -d "$peer" sh -c '
        echo $$ >/state/pid
        exec mesh-node run --state-dir /state --peer /state/remote.contact --relay-only --observe-paths \
          --tcp-relay 10.194.1.10:47621 \
          --send-message handover --send-interval-ms 150 >/state/events 2>&1' >/dev/null
done
# Only return counters to the host. Peer metadata stays on the temporary mount.
messages() {
    "$engine" exec "$1" sh -c 'if [ ! -f /state/events ]; then echo 0; exit; fi
        kill -0 "$(cat /state/pid)" && awk "/^MESSAGE .*handover/{n++} END{print n+0}" /state/events'
}
path_events() {
    "$engine" exec "$1" awk '
        /^PATH active tcp-relay / { n++ }
        /^PATH / && !/^PATH active tcp-relay / { bad++ }
        /^CLOSED / { bad++ }
        /^CONNECTED / { sessions++ }
        END { if (bad || !n || sessions != 1) exit 1; print n }' /state/events
}
wait_delivery() {
    local sent=$1 received=$2 count=${3:-4} end=$((SECONDS+25))
    while ((SECONDS < end)); do
        local current_mobile current_fixed
        current_mobile=$(messages "$mobile")
        current_fixed=$(messages "$fixed")
        if (( current_mobile >= received+count && current_fixed >= sent+count )); then
            return
        fi
        sleep 0.25
    done
    echo "TCP handover failed to deliver in both directions" >&2
    exit 1
}
wait_delivery 0 0
echo "Connected over TCP on LAN 1"
"$engine" network connect --ip 10.194.2.30 "$prefix-2" "$mobile"
start_change() {
    before_mobile=$(path_events "$mobile")
    before_fixed=$(path_events "$fixed")
    start=$SECONDS
}
mobile_socket() {
    "$engine" exec "$mobile" ss -tnH state established dport = :47621 | awk '{print $3}'
}
check_path() {
    local source=$1 end=$((SECONDS+12))
    "$engine" exec "$mobile" ip route get 10.194.1.10 | grep -Fq "src $source"
    until "$engine" exec "$mobile" ss -tnH state established dport = :47621 | grep -Fq "$source:"; do
        if (( SECONDS >= end )); then echo 'Missing replacement mesh TCP connection' >&2; exit 1; fi
        sleep 0.1
    done
    # Take the baseline after the replacement socket is established so
    # messages from before the transition cannot satisfy the assertion.
    wait_delivery "$(messages "$fixed")" "$(messages "$mobile")"
    echo "Two-way delivery after $((SECONDS-start))s including the route change"
    # Check that the connection remains stable beyond the active TCP timeout.
    local established after_mobile after_fixed
    established=$(mobile_socket)
    [[ $established == "$source:"* ]]
    wait_delivery "$(messages "$fixed")" "$(messages "$mobile")" 24
    if [[ -z $established || $established != "$(mobile_socket)" ]]; then
        echo "Mobile TCP socket changed during the stability check" >&2
        exit 1
    fi
    after_mobile=$(path_events "$mobile")
    after_fixed=$(path_events "$fixed")
    # Mobile must confirm its replacement TCP socket; fixed keeps the same
    # circuit in-place via token hand-over (or migrates if the old slot closed).
    if (( after_mobile <= before_mobile || after_fixed < before_fixed )); then
        echo "Missing path events (mobile $before_mobile -> $after_mobile, fixed $before_fixed -> $after_fixed)" >&2
        exit 1
    fi
    echo "Confirmed mobile path update, stable socket and 24 further messages each way"
}
start_change
"$engine" exec "$mobile" python3 "$handover" switch "${SIM_MOBILE_PROFILE:-mobile}"
check_path 10.194.2.30
# Lose the serving interface entirely and return to the original LAN.
start_change
"$engine" exec "$mobile" ip rule del priority 100
"$engine" network disconnect "$prefix-2" "$mobile"
check_path 10.194.1.30
for peer in "$mobile" "$fixed"; do
    "$engine" exec "$peer" grep -q '^CONNECTED .*RelayedTcp' /state/events
done
echo "TCP handover and return completed without a restart"
