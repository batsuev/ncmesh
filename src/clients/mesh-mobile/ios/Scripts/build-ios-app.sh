#!/usr/bin/env bash
set -euo pipefail

# Builds the Rust iOS static library, generates NcmeshIos.xcodeproj via XcodeGen,
# and builds the iOS app + Packet Tunnel Network Extension with xcodebuild.
#
# Usage:
#   ./Scripts/build-ios-app.sh [debug|release] [iphonesimulator|iphoneos]

PROFILE="${1:-debug}"
SDK_NAME="${2:-iphonesimulator}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

"${SCRIPT_DIR}/build-rust-ios.sh" "${PROFILE}" "${SDK_NAME}"

CONFIG="Debug"
if [[ "${PROFILE}" == "release" ]]; then
    CONFIG="Release"
fi

cd "${IOS_DIR}"
xcodegen generate

SIGN_ARGS=()
if [[ "${SDK_NAME}" == "iphonesimulator" ]]; then
    SIGN_ARGS+=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
fi

xcodebuild \
    -project NcmeshIos.xcodeproj \
    -scheme NcmeshIos \
    -configuration "${CONFIG}" \
    -sdk "${SDK_NAME}" \
    -derivedDataPath build/DerivedData \
    ${SIGN_ARGS[@]+"${SIGN_ARGS[@]}"} \
    build
