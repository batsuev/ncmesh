#!/usr/bin/env bash
set -euo pipefail

# Builds libncmesh_voice_core.a for iOS, generates NcmeshVoiceIos.xcodeproj via XcodeGen,
# and builds the native CallKit voice app with xcodebuild.
#
# Usage:
#   ./Scripts/build-ios-voice.sh [debug|release] [iphonesimulator|iphoneos]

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
    -project NcmeshVoiceIos.xcodeproj \
    -scheme NcmeshVoiceIos \
    -configuration "${CONFIG}" \
    -sdk "${SDK_NAME}" \
    -derivedDataPath build/DerivedData \
    ${SIGN_ARGS[@]+"${SIGN_ARGS[@]}"} \
    build
