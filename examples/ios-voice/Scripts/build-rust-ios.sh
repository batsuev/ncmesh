#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles libncmesh_voice_core.a for iOS device or iOS Simulator and stages it under
# Frameworks/<sdk>/libncmesh_voice_core.a for XcodeGen / xcodebuild.
#
# Usage:
#   ./Scripts/build-rust-ios.sh [debug|release] [iphonesimulator|iphoneos]

PROFILE="${1:-debug}"
SDK_NAME="${2:-iphonesimulator}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"

CARGO_PROFILE_ARGS=()
if [[ "${PROFILE}" == "release" ]]; then
    CARGO_PROFILE_ARGS+=(--release)
elif [[ "${PROFILE}" != "debug" ]]; then
    echo "ERROR: Profile must be 'debug' or 'release', got '${PROFILE}'." >&2
    exit 1
fi

case "${SDK_NAME}" in
    iphonesimulator)
        ARCH="$(uname -m)"
        if [[ "${ARCH}" == "arm64" ]]; then
            RUST_TARGET="aarch64-apple-ios-sim"
            CLANG_TARGET="arm64-apple-ios17.0-simulator"
        else
            RUST_TARGET="x86_64-apple-ios"
            CLANG_TARGET="x86_64-apple-ios17.0-simulator"
        fi
        ;;
    iphoneos)
        RUST_TARGET="aarch64-apple-ios"
        CLANG_TARGET="arm64-apple-ios17.0"
        ;;
    *)
        echo "ERROR: Unsupported SDK '${SDK_NAME}' (expected iphonesimulator or iphoneos)." >&2
        exit 1
        ;;
esac

IOS_SDK="$(xcrun --sdk "${SDK_NAME}" --show-sdk-path)"
TARGET_ENV_KEY="${RUST_TARGET//-/_}"

echo "==> Building ncmesh-voice-core (${PROFILE}) for ${RUST_TARGET} (${SDK_NAME})..."
rustup target add "${RUST_TARGET}"

export SDKROOT="${IOS_SDK}"
export IPHONEOS_DEPLOYMENT_TARGET="17.0"
export "BINDGEN_EXTRA_CLANG_ARGS_${TARGET_ENV_KEY}=--sysroot=${IOS_SDK} --target=${CLANG_TARGET}"

(
    cd "${REPO_ROOT}"
    cargo build --locked --target "${RUST_TARGET}" ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} -p ncmesh-voice-core
)

SRC_LIB="${REPO_ROOT}/target/${RUST_TARGET}/${PROFILE}/libncmesh_voice_core.a"
DST_DIR="${IOS_DIR}/Frameworks/${SDK_NAME}"
mkdir -p "${DST_DIR}"
cp -f "${SRC_LIB}" "${DST_DIR}/libncmesh_voice_core.a"
echo "==> Staged ${DST_DIR}/libncmesh_voice_core.a"
