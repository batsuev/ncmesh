cmake_minimum_required(VERSION 3.22.1)
project(ncmesh_vpn_android C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

get_filename_component(NCMESH_VPN_INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../shared/vpn-core/include"
    ABSOLUTE
)
get_filename_component(NCMESH_REPO_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../.."
    ABSOLUTE
)
get_filename_component(NCMESH_STAGED_STATIC_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibsStatic/${ANDROID_ABI}"
    ABSOLUTE
)

if(NOT DEFINED NCMESH_RUST_PROFILE OR NCMESH_RUST_PROFILE STREQUAL "")
    set(NCMESH_RUST_PROFILE "release")
endif()

if(ANDROID_ABI STREQUAL "arm64-v8a")
    set(NCMESH_RUST_TARGET "aarch64-linux-android")
elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
    set(NCMESH_RUST_TARGET "armv7-linux-androideabi")
elseif(ANDROID_ABI STREQUAL "x86_64")
    set(NCMESH_RUST_TARGET "x86_64-linux-android")
elseif(ANDROID_ABI STREQUAL "x86")
    set(NCMESH_RUST_TARGET "i686-linux-android")
else()
    message(FATAL_ERROR "Unsupported Android ABI for ncmesh-vpn-core: ${ANDROID_ABI}")
endif()

set(NCMESH_CORE_LIB_STAGED "${NCMESH_STAGED_STATIC_DIR}/libncmesh_vpn_core.a")
set(NCMESH_CORE_LIB_CARGO "${NCMESH_REPO_ROOT}/target/${NCMESH_RUST_TARGET}/${NCMESH_RUST_PROFILE}/libncmesh_vpn_core.a")
set(NCMESH_CORE_LIB_CARGO_DEBUG "${NCMESH_REPO_ROOT}/target/${NCMESH_RUST_TARGET}/debug/libncmesh_vpn_core.a")

if(EXISTS "${NCMESH_CORE_LIB_STAGED}")
    set(NCMESH_CORE_STATIC_LIB "${NCMESH_CORE_LIB_STAGED}")
elseif(EXISTS "${NCMESH_CORE_LIB_CARGO}")
    set(NCMESH_CORE_STATIC_LIB "${NCMESH_CORE_LIB_CARGO}")
elseif(EXISTS "${NCMESH_CORE_LIB_CARGO_DEBUG}")
    set(NCMESH_CORE_STATIC_LIB "${NCMESH_CORE_LIB_CARGO_DEBUG}")
else()
    message(FATAL_ERROR
        "libncmesh_vpn_core.a not found for ABI ${ANDROID_ABI} (${NCMESH_RUST_TARGET}).\n"
        "Checked:\n"
        "  - ${NCMESH_CORE_LIB_STAGED}\n"
        "  - ${NCMESH_CORE_LIB_CARGO}\n"
        "  - ${NCMESH_CORE_LIB_CARGO_DEBUG}\n"
        "Run src/clients/mesh-mobile/android/scripts/build-rust-android.sh first."
    )
endif()

message(STATUS "Linking ncmesh-vpn-core static library: ${NCMESH_CORE_STATIC_LIB}")

add_library(ncmesh_vpn_core STATIC IMPORTED)
set_target_properties(ncmesh_vpn_core PROPERTIES
    IMPORTED_LOCATION "${NCMESH_CORE_STATIC_LIB}"
)

add_library(ncmesh_vpn_android SHARED
    ncmesh_jni.c
)

target_include_directories(ncmesh_vpn_android PRIVATE
    "${NCMESH_VPN_INCLUDE_DIR}"
)

target_compile_options(ncmesh_vpn_android PRIVATE
    -Wall
    -Wextra
    -Werror
)

find_library(ANDROID_LOG_LIB log)

target_link_libraries(ncmesh_vpn_android
    PRIVATE
    ncmesh_vpn_core
    ${ANDROID_LOG_LIB}
    m
    dl
)
