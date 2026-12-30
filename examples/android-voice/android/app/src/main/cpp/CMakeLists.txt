cmake_minimum_required(VERSION 3.22.1)
project(ncmesh_voice_android C)

set(NCMESH_RUST_PROFILE "release" CACHE STRING "Cargo profile (release or debug)")

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../.." ABSOLUTE)
set(VOICE_HEADER_DIR "${REPO_ROOT}/examples/android-voice/rust/include")

if(ANDROID_ABI STREQUAL "arm64-v8a")
    set(RUST_TARGET "aarch64-linux-android")
elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
    set(RUST_TARGET "armv7-linux-androideabi")
elseif(ANDROID_ABI STREQUAL "x86_64")
    set(RUST_TARGET "x86_64-linux-android")
else()
    message(FATAL_ERROR "Unsupported ANDROID_ABI: ${ANDROID_ABI}")
endif()

set(STAGED_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibsStatic/${ANDROID_ABI}/libncmesh_voice_core.a")
set(TARGET_LIB "${REPO_ROOT}/target/${RUST_TARGET}/${NCMESH_RUST_PROFILE}/libncmesh_voice_core.a")

if(EXISTS "${STAGED_LIB}")
    set(NCMESH_VOICE_CORE_LIB "${STAGED_LIB}")
elseif(EXISTS "${TARGET_LIB}")
    set(NCMESH_VOICE_CORE_LIB "${TARGET_LIB}")
else()
    message(FATAL_ERROR
        "libncmesh_voice_core.a not found for ${ANDROID_ABI}.\n"
        "Run ./scripts/build-rust-android.sh ${NCMESH_RUST_PROFILE} ${ANDROID_ABI} first.")
endif()

add_library(ncmesh_voice_core STATIC IMPORTED)
set_target_properties(ncmesh_voice_core PROPERTIES IMPORTED_LOCATION "${NCMESH_VOICE_CORE_LIB}")

add_library(ncmesh_voice_android SHARED ncmesh_voice_jni.c)
target_include_directories(ncmesh_voice_android PRIVATE "${VOICE_HEADER_DIR}")
target_link_libraries(ncmesh_voice_android PRIVATE ncmesh_voice_core log m dl)
target_link_options(ncmesh_voice_android PRIVATE "-Wl,-z,max-page-size=16384")
