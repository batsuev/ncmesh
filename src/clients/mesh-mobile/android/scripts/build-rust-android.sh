#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles ncmesh-vpn-core static libraries for Android ABIs and stages them under
# app/src/main/jniLibsStatic/<abi>/libncmesh_vpn_core.a for CMake/Gradle.
#
# Usage:
#   ./scripts/build-rust-android.sh [release|debug] [abi1,abi2,...]
# Example:
#   ./scripts/build-rust-android.sh release arm64-v8a
#   ./scripts/build-rust-android.sh release arm64-v8a,armeabi-v7a,x86_64

PROFILE="${1:-release}"
ABIS_CSV="${2:-arm64-v8a,armeabi-v7a,x86_64}"
ANDROID_API_LEVEL="${ANDROID_API_LEVEL:-26}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${ANDROID_DIR}/../../../.." && pwd)"

NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK_LATEST_HOME:-}}}"
if [[ -z "${NDK_HOME}" || ! -d "${NDK_HOME}" ]]; then
    echo "ERROR: Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT / ANDROID_NDK_LATEST_HOME) to an installed Android NDK." >&2
    exit 1
fi

HOST_OS="$(uname -s)"
case "${HOST_OS}" in
    Linux)  NDK_HOST_TAG="linux-x86_64" ;;
    Darwin) NDK_HOST_TAG="darwin-x86_64" ;;
    *)
        echo "ERROR: Unsupported host OS '${HOST_OS}' for NDK prebuilts." >&2
        exit 1
        ;;
esac

NDK_TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/${NDK_HOST_TAG}"
NDK_BIN="${NDK_TOOLCHAIN}/bin"
if [[ ! -d "${NDK_BIN}" ]]; then
    echo "ERROR: NDK toolchain bin directory not found: ${NDK_BIN}" >&2
    exit 1
fi

CARGO_PROFILE_ARGS=()
if [[ "${PROFILE}" == "release" ]]; then
    CARGO_PROFILE_ARGS+=(--release)
elif [[ "${PROFILE}" != "debug" ]]; then
    echo "ERROR: Profile must be 'release' or 'debug', got '${PROFILE}'." >&2
    exit 1
fi

IFS=',' read -r -a ABIS <<< "${ABIS_CSV}"
for abi in "${ABIS[@]}"; do
    abi="$(echo "${abi}" | tr -d '[:space:]')"
    [[ -z "${abi}" ]] && continue

    case "${abi}" in
        arm64-v8a)
            RUST_TARGET="aarch64-linux-android"
            CLANG_TRIPLE="aarch64-linux-android${ANDROID_API_LEVEL}"
            ENV_KEY="aarch64_linux_android"
            LINKER_KEY="AARCH64_LINUX_ANDROID"
            ;;
        armeabi-v7a)
            RUST_TARGET="armv7-linux-androideabi"
            CLANG_TRIPLE="armv7a-linux-androideabi${ANDROID_API_LEVEL}"
            ENV_KEY="armv7_linux_androideabi"
            LINKER_KEY="ARMV7_LINUX_ANDROIDEABI"
            ;;
        x86_64)
            RUST_TARGET="x86_64-linux-android"
            CLANG_TRIPLE="x86_64-linux-android${ANDROID_API_LEVEL}"
            ENV_KEY="x86_64_linux_android"
            LINKER_KEY="X86_64_LINUX_ANDROID"
            ;;
        *)
            echo "ERROR: Unsupported ABI '${abi}' (expected arm64-v8a, armeabi-v7a, x86_64)." >&2
            exit 1
            ;;
    esac

    echo "==> Building ncmesh-vpn-core (${PROFILE}) for ${abi} (${RUST_TARGET})..."
    rustup target add "${RUST_TARGET}"

    CLANG_BIN="${NDK_BIN}/${CLANG_TRIPLE}-clang"
    AR_BIN="${NDK_BIN}/llvm-ar"
    export ANDROID_NDK_ROOT="${NDK_HOME}"
    export "CC_${ENV_KEY}=${CLANG_BIN}"
    export "AR_${ENV_KEY}=${AR_BIN}"
    export "CARGO_TARGET_${LINKER_KEY}_LINKER=${CLANG_BIN}"
    export "BINDGEN_EXTRA_CLANG_ARGS_${ENV_KEY}=--sysroot=${NDK_TOOLCHAIN}/sysroot --target=${CLANG_TRIPLE}"

    (
        cd "${REPO_ROOT}"
        cargo build --locked --target "${RUST_TARGET}" "${CARGO_PROFILE_ARGS[@]}" -p ncmesh-vpn-core
    )

    SRC_LIB="${REPO_ROOT}/target/${RUST_TARGET}/${PROFILE}/libncmesh_vpn_core.a"
    DST_DIR="${ANDROID_DIR}/app/src/main/jniLibsStatic/${abi}"
    mkdir -p "${DST_DIR}"
    cp -f "${SRC_LIB}" "${DST_DIR}/libncmesh_vpn_core.a"
    echo "==> Staged ${DST_DIR}/libncmesh_vpn_core.a"
done
