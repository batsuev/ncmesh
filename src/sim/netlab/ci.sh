#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  src/sim/netlab/ci.sh build <dir>
  src/sim/netlab/ci.sh run <dir> [--ignored] <suite>[:<part>/<parts>]...

build  Builds release mesh-node, mesh-relay and every mesh-netlab test
       executable and copies them into <dir>.
run    Runs the named suites from <dir> and fails after the last suite if any
       test failed. "faults:1/2" runs the first half of the faults suite.
       --ignored runs only the quarantined tests. NETLAB_THREADS sets how many
       tests run at once (default 1).

Linux only. The suites are the file names under src/sim/netlab/tests plus
mesh_netlab for the unit tests.
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

build() {
    local out="$1"
    mkdir -p "${out}/tests"
    out="$(cd "${out}" && pwd)"
    cd "${REPO_ROOT}"
    cargo build --release --locked -p mesh-node -p mesh-relay
    local target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
    command cp -f "${target_dir}/release/mesh-node" "${target_dir}/release/mesh-relay" "${out}/"
    local executable name count=0
    while read -r executable; do
        name="$(basename "${executable}")"
        command cp -f "${executable}" "${out}/tests/${name%-*}"
        count=$((count + 1))
    done < <(cargo test --color never --release --locked -p mesh-netlab --no-run 2>&1 \
        | tee /dev/stderr \
        | sed -n 's/^ *Executable .*(\(.*\))$/\1/p')
    if [[ "${count}" -eq 0 ]]; then
        echo "cargo reported no test executables" >&2
        exit 1
    fi
    ls "${out}/tests"
}

run() {
    local dir="$1"
    shift
    dir="$(cd "${dir}" && pwd)"
    local mode=()
    if [[ "${1:-}" == "--ignored" ]]; then
        mode=(--ignored)
        shift
    fi
    [[ $# -ge 1 ]] || { usage >&2; exit 2; }

    export MESH_NETLAB=1
    export MESH_NODE_BIN="${dir}/mesh-node"
    export MESH_RELAY_BIN="${dir}/mesh-relay"
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
    local failed=()
    local spec suite part parts bin
    for spec in "$@"; do
        suite="${spec%%:*}"
        bin="${dir}/tests/${suite}"
        if [[ ! -x "${bin}" ]]; then
            echo "no test executable for suite ${suite} in ${dir}/tests" >&2
            exit 2
        fi
        local names=()
        if [[ "${spec}" == *:* ]]; then
            part="${spec#*:}"
            parts="${part#*/}"
            part="${part%/*}"
            mapfile -t names < <("${bin}" --list --format terse "${mode[@]}" \
                | sed -n 's/: test$//p' \
                | awk -v part="${part}" -v parts="${parts}" '(NR - 1) % parts == part - 1')
            if [[ "${#names[@]}" -eq 0 ]]; then
                echo "== ${spec}: no tests"
                continue
            fi
            names=(--exact "${names[@]}")
        fi
        echo "== ${spec}"
        if ! "${bin}" --test-threads="${NETLAB_THREADS:-1}" "${mode[@]}" "${names[@]}"; then
            failed+=("${spec}")
        fi
    done
    if [[ "${#failed[@]}" -gt 0 ]]; then
        echo "failed: ${failed[*]}" >&2
        exit 1
    fi
}

case "${1:-}" in
    build)
        [[ $# -eq 2 ]] || { usage >&2; exit 2; }
        build "$2"
        ;;
    run)
        [[ $# -ge 3 ]] || { usage >&2; exit 2; }
        shift
        run "$@"
        ;;
    *)
        usage
        [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] || exit 2
        ;;
esac
