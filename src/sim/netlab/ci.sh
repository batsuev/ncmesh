#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  src/sim/netlab/ci.sh build <dir>
  src/sim/netlab/ci.sh vm-image <dir>
  src/sim/netlab/ci.sh run <dir> [--ignored] <suite>[:<part>/<parts>]...

build  Builds release mesh-node, mesh-relay and every mesh-netlab test
       executable and copies them into <dir>.
vm-image
       Downloads the stock Ubuntu virtual kernel and packs busybox, the
       guest init and <dir>/mesh-node with its libraries into
       <dir>/vm/vmlinuz and <dir>/vm/initrd.img. Needs busybox-static and cpio.
run    Runs the named suites from <dir> and fails after the last suite if any
       test failed. "faults:1/2" runs the first half of the faults suite.
       --ignored runs only the quarantined tests. NETLAB_THREADS sets how many
       tests run at once (default 1). The guest suites (machine, vm_selftest)
       need vm-image <dir> first.

Linux only. The suites are the file names under src/sim/netlab/tests plus
mesh_netlab for the unit tests.
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Suites that boot guests (mesh_netlab::vm_enabled).
VM_SUITES=(machine vm_selftest)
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

vm_image() {
    local dir="$1"
    dir="$(cd "${dir}" && pwd)"
    local node="${dir}/mesh-node"
    [[ -x "${node}" ]] || { echo "no mesh-node in ${dir}; run build first" >&2; exit 2; }
    local work="${dir}/vm"
    rm -rf "${work}"
    mkdir -p "${work}/deb" "${work}/root" "${work}/initrd/bin" "${work}/initrd/proc" \
        "${work}/initrd/sys" "${work}/initrd/dev" "${work}/initrd/state" "${work}/initrd/tmp"
    local version
    version="$(apt-cache depends linux-image-virtual \
        | grep -o 'linux-image-[0-9][^ ]*' | head -1 | sed 's/^linux-image-//' || true)"
    [[ -n "${version}" ]] || { echo "cannot resolve linux-image-virtual" >&2; exit 1; }
    (cd "${work}/deb" && apt-get download "linux-image-${version}")
    dpkg-deb -x "${work}/deb/linux-image-${version}"_*.deb "${work}/root"
    command cp -f "${work}/root/boot/vmlinuz-${version}" "${work}/vmlinuz"
    command cp -f "$(command -v busybox)" "${work}/initrd/bin/busybox"
    command cp -f "${node}" "${work}/initrd/bin/mesh-node"
    command cp -f "${SCRIPT_DIR}/vm/init" "${work}/initrd/init"
    chmod +x "${work}/initrd/init"
    local lib
    while read -r lib; do
        mkdir -p "${work}/initrd$(dirname "${lib}")"
        command cp -fL "${lib}" "${work}/initrd${lib}"
    done < <(ldd "${node}" | grep -o '/[^ ]*')
    (cd "${work}/initrd" && find . | cpio -o -H newc --quiet | gzip -1) > "${work}/initrd.img"
    rm -rf "${work}/deb" "${work}/root" "${work}/initrd"
    ls -l "${work}"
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
    # The suites whose tests return early, and so pass having run nothing, unless
    # MESH_NETLAB_VM=1. With the guest image present they always run.
    local vm_image=false
    if [[ -f "${dir}/vm/vmlinuz" && -f "${dir}/vm/initrd.img" ]]; then
        vm_image=true
        export MESH_VM_KERNEL="${dir}/vm/vmlinuz"
        export MESH_VM_INITRD="${dir}/vm/initrd.img"
        export MESH_NETLAB_VM=1
    fi
    local failed=()
    local spec suite part parts bin
    local log
    log="$(mktemp)"
    trap 'rm -f "${log}"' RETURN
    for spec in "$@"; do
        suite="${spec%%:*}"
        bin="${dir}/tests/${suite}"
        if [[ ! -x "${bin}" ]]; then
            echo "no test executable for suite ${suite} in ${dir}/tests" >&2
            exit 2
        fi
        if [[ " ${VM_SUITES[*]} " == *" ${suite} "* && "${vm_image}" != true ]]; then
            echo "suite ${suite} needs the guest image: run ci.sh vm-image ${dir} first" >&2
            exit 2
        fi
        local all_names=() names=()
        mapfile -t all_names < <("${bin}" --list --format terse "${mode[@]}" \
            | sed -n 's/: test$//p')
        if [[ "${#all_names[@]}" -eq 0 ]]; then
            if [[ "${#mode[@]}" -gt 0 ]]; then
                echo "== ${spec}: 0 ignored tests"
                continue
            fi
            echo "== ${spec}: expected tests, but --list returned 0" >&2
            failed+=("${spec}")
            continue
        fi
        if [[ "${spec}" == *:* ]]; then
            part="${spec#*:}"
            parts="${part#*/}"
            part="${part%/*}"
            mapfile -t names < <(printf '%s\n' "${all_names[@]}" \
                | awk -v part="${part}" -v parts="${parts}" '(NR - 1) % parts == part - 1')
            if [[ "${#names[@]}" -eq 0 ]]; then
                echo "== ${spec}: no tests in shard"
                continue
            fi
            names=(--exact "${names[@]}")
        fi
        echo "== ${spec}"
        : > "${log}"
        if ! "${bin}" --test-threads="${NETLAB_THREADS:-1}" "${mode[@]}" "${names[@]}" 2>&1 \
            | tee "${log}"; then
            failed+=("${spec}")
        elif grep -Eq '^test result: ok\. 0 passed; 0 failed;' "${log}"; then
            echo "== ${spec}: unexpectedly ran 0 tests" >&2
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
    vm-image)
        [[ $# -eq 2 ]] || { usage >&2; exit 2; }
        vm_image "$2"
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
