#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: src/sim/netlab/run.sh [cargo test args...]

Builds release mesh-node and mesh-relay binaries and runs the mesh-netlab
integration suite inside Linux network namespaces. On non-Linux hosts it builds
src/sim/netlab/Dockerfile and runs inside a privileged container.

Environment variables:
  CONTAINER_ENGINE   Container CLI on non-Linux hosts (default: docker; e.g. podman)
  MESH_NETLAB_GRID   Set to "record" to write grid.md without failing on mismatches
  MESH_NODE_BIN      Override path to mesh-node binary
  MESH_RELAY_BIN     Override path to mesh-relay binary
  RUST_LOG           Forwarded to the test runner (mesh-node/mesh-relay pin info)
  RUST_BACKTRACE     Forwarded to the test runner

Examples:
  src/sim/netlab/run.sh --no-fail-fast -- --test-threads=1
  src/sim/netlab/run.sh --test connectivity
  src/sim/netlab/run.sh --test connectivity large_messages_pmtu_blackhole_1100 -- --ignored
EOF
    exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

if [[ "$(uname -s)" == "Linux" ]]; then
    cd "${REPO_ROOT}"
    cargo build --release --locked -p mesh-node -p mesh-relay
    MESH_NETLAB=1 cargo test --release --locked -p mesh-netlab "$@"
else
    CONTAINER_ENGINE="${CONTAINER_ENGINE:-docker}"
    IMAGE_TAG="ncmesh-netlab:latest"
    "${CONTAINER_ENGINE}" build -t "${IMAGE_TAG}" "${SCRIPT_DIR}"
    "${CONTAINER_ENGINE}" run --rm --privileged \
        -v "${REPO_ROOT}:/work" \
        -v ncmesh-netlab-cargo:/usr/local/cargo/registry \
        -e CARGO_TARGET_DIR=/work/target/netlab-linux \
        -e MESH_NETLAB=1 \
        -e MESH_NETLAB_GRID \
        -e MESH_NODE_BIN \
        -e MESH_RELAY_BIN \
        -e RUST_LOG \
        -e RUST_BACKTRACE \
        "${IMAGE_TAG}" \
        bash -c 'cargo build --release --locked -p mesh-node -p mesh-relay && cargo test --release --locked -p mesh-netlab "$@"' -- "$@"
fi
