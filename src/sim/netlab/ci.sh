#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  src/sim/netlab/ci.sh build <dir>
  src/sim/netlab/ci.sh vm-image <dir>
  src/sim/netlab/ci.sh run <dir> [--ignored] [--expected-failures <file>] <suite>[:<part>/<parts>]...

build  Builds release mesh-node, mesh-relay and every mesh-netlab test
       executable and copies them into <dir>.
vm-image
       Downloads the stock Ubuntu virtual kernel and packs busybox, the
       guest init and <dir>/mesh-node with its libraries into
       <dir>/vm/vmlinuz and <dir>/vm/initrd.img. Needs busybox-static and cpio.
run    Runs the named suites from <dir> and fails after the last suite if any
       test failed. "faults:1/2" runs the first half of the faults suite.
       --ignored runs only the quarantined tests. --expected-failures <file>
       compares failed tests against `<suite>:<test>` entries in <file> and
       fails on any unexpected failure or unexpected pass. NETLAB_THREADS sets
       how many tests run at once (default 1).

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

extract_failed_tests() {
    awk '
        /^failures:$/ { in_list = 1; buf = ""; next }
        /^test result: / {
            if (in_list) {
                printf "%s", buf
            }
            in_list = 0
            next
        }
        in_list {
            if ($0 ~ /^    [^ ]+$/) {
                sub(/^    /, "")
                buf = buf $0 "\n"
            } else if ($0 != "") {
                in_list = 0
                buf = ""
            }
        }
    ' "$1"
}

run() {
    local dir="$1"
    shift
    dir="$(cd "${dir}" && pwd)"
    local mode=()
    local expected_file=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ignored)
                mode=(--ignored)
                shift
                ;;
            --expected-failures)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                expected_file="$2"
                shift 2
                ;;
            *)
                break
                ;;
        esac
    done
    [[ $# -ge 1 ]] || { usage >&2; exit 2; }

    declare -A expected=()
    if [[ -n "${expected_file}" ]]; then
        if [[ ! -f "${expected_file}" ]]; then
            echo "expected-failures file not found: ${expected_file}" >&2
            exit 2
        fi
        local line
        while IFS= read -r line; do
            line="${line%%#*}"
            line="${line#"${line%%[![:space:]]*}"}"
            line="${line%"${line##*[![:space:]]}"}"
            [[ -n "${line}" ]] && expected["${line}"]=1
        done < "${expected_file}"
    fi

    export MESH_NETLAB=1
    export MESH_NODE_BIN="${dir}/mesh-node"
    export MESH_RELAY_BIN="${dir}/mesh-relay"
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
    if [[ -f "${dir}/vm/vmlinuz" && -f "${dir}/vm/initrd.img" ]]; then
        export MESH_VM_KERNEL="${dir}/vm/vmlinuz"
        export MESH_VM_INITRD="${dir}/vm/initrd.img"
    fi
    local failed=()
    local expected_failed=()
    local unexpected_failed=()
    local unexpected_passed=()
    local crashed=()
    local spec suite part parts bin
    for spec in "$@"; do
        suite="${spec%%:*}"
        bin="${dir}/tests/${suite}"
        if [[ ! -x "${bin}" ]]; then
            echo "no test executable for suite ${suite} in ${dir}/tests" >&2
            exit 2
        fi
        local scheduled=()
        local names=()
        if [[ "${spec}" == *:* ]]; then
            part="${spec#*:}"
            parts="${part#*/}"
            part="${part%/*}"
            mapfile -t scheduled < <("${bin}" --list --format terse "${mode[@]}" \
                | sed -n 's/: test$//p' \
                | awk -v part="${part}" -v parts="${parts}" '(NR - 1) % parts == part - 1')
            if [[ "${#scheduled[@]}" -eq 0 ]]; then
                echo "== ${spec}: no tests"
                continue
            fi
            names=(--exact "${scheduled[@]}")
        else
            mapfile -t scheduled < <("${bin}" --list --format terse "${mode[@]}" \
                | sed -n 's/: test$//p')
        fi
        echo "== ${spec}"
        if [[ -z "${expected_file}" ]]; then
            if ! "${bin}" --test-threads="${NETLAB_THREADS:-1}" "${mode[@]}" "${names[@]}"; then
                failed+=("${spec}")
            fi
            continue
        fi
        local out_file rc=0
        out_file="$(mktemp)"
        if "${bin}" --test-threads="${NETLAB_THREADS:-1}" "${mode[@]}" "${names[@]}" 2>&1 | tee "${out_file}"; then
            rc=0
        else
            rc=$?
        fi
        if ! grep -q '^test result: ' "${out_file}"; then
            crashed+=("${spec} (exit ${rc})")
            rm -f "${out_file}"
            continue
        fi
        unset actual_failed
        declare -A actual_failed=()
        local t
        while IFS= read -r t; do
            [[ -n "${t}" ]] && actual_failed["${t}"]=1
        done < <(extract_failed_tests "${out_file}")
        rm -f "${out_file}"
        if [[ "${rc}" -ne 0 && "${#actual_failed[@]}" -eq 0 ]]; then
            crashed+=("${spec} (exit ${rc} with no failed test names)")
            continue
        fi
        for t in "${scheduled[@]}"; do
            local key="${suite}:${t}"
            if [[ -n "${actual_failed[${t}]+x}" ]]; then
                if [[ -n "${expected[${key}]+x}" ]]; then
                    expected_failed+=("${key}")
                else
                    unexpected_failed+=("${key}")
                fi
            elif [[ -n "${expected[${key}]+x}" ]]; then
                unexpected_passed+=("${key}")
            fi
        done
    done
    if [[ -n "${expected_file}" ]]; then
        if [[ "${#expected_failed[@]}" -gt 0 ]]; then
            echo "expected failures (${#expected_failed[@]}): ${expected_failed[*]}"
        fi
        local bad=0
        if [[ "${#crashed[@]}" -gt 0 ]]; then
            echo "crashed suites: ${crashed[*]}" >&2
            bad=1
        fi
        if [[ "${#unexpected_failed[@]}" -gt 0 ]]; then
            echo "unexpected failures: ${unexpected_failed[*]}" >&2
            bad=1
        fi
        if [[ "${#unexpected_passed[@]}" -gt 0 ]]; then
            echo "unexpected passes (remove from ${expected_file}): ${unexpected_passed[*]}" >&2
            bad=1
        fi
        if [[ "${bad}" -ne 0 ]]; then
            exit 1
        fi
        return 0
    fi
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
