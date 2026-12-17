use std::path::{Path, PathBuf};
use std::{env, fs};

const C_SOURCES: &[&str] = &[
    "src/bytes.c",
    "src/control.c",
    "src/tuple.c",
    "src/wire.c",
    "src/flight.c",
    "src/keys.c",
    "src/handshake.c",
    "src/state.c",
    "src/session.c",
    "src/admission.c",
    "src/link.c",
    "src/hub.c",
    "src/relay.c",
    "src/enroll.c",
    "src/stream.c",
    "rust/ffi_check.c",
];

const NATIVE_BACKEND: &str = "src/backend_awslc.c";
const WASM_BACKEND: &str = "src/backend_wasm.c";

/// The AWS-LC primitives behind src/backend_wasm.c. Keep in sync with the Makefile.
const WASM_AWSLC: &[&str] = &[
    "crypto/fipsmodule/ml_kem/ml_kem.c",
    "crypto/fipsmodule/ml_dsa/ml_dsa.c",
    "crypto/fipsmodule/sha/keccak1600.c",
    "crypto/fipsmodule/sha/sha3.c",
    "crypto/fipsmodule/sha/sha512.c",
    "crypto/chacha/chacha.c",
    "crypto/poly1305/poly1305.c",
];
const AWSLC_RELEASE: &str = "aws-lc-sys-0.47.0";

const HEADERS: &[&str] = &[
    "include/mesh/mesh.h",
    "include/mesh/crypto.h",
    "src/internal.h",
    "src/pb.h",
    "src/control.h",
    "src/packets.h",
    "gremlin",
];

fn main() {
    for h in HEADERS {
        println!("cargo:rerun-if-changed={h}");
    }
    for src in C_SOURCES.iter().chain(&[NATIVE_BACKEND, WASM_BACKEND]) {
        println!("cargo:rerun-if-changed={src}");
    }

    let mut build = cc::Build::new();
    build.std("c11").include("include").warnings(true);
    if env::var("CARGO_CFG_TARGET_FAMILY").is_ok_and(|f| f.split(',').any(|f| f == "wasm")) {
        return build_wasm(build);
    }

    // Cargo exposes the links metadata under a versioned name. A path
    // dependency can be built outside this workspace, without our lockfile.
    let mut includes = env::vars_os().filter(|(name, _)| {
        name.to_str()
            .and_then(|s| s.strip_prefix("DEP_AWS_LC_"))
            .and_then(|s| s.strip_suffix("_INCLUDE"))
            .is_some_and(|version| {
                let mut parts = version.strip_prefix("FIPS_").unwrap_or(version).split('_');
                (0..3).all(|_| parts.next().is_some_and(|p| p.parse::<u32>().is_ok()))
                    && parts.all(|part| {
                        !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric())
                    })
            })
    });
    let (name, awslc_inc) = includes
        .next()
        .expect("missing aws-lc-sys include metadata");
    assert!(
        includes.next().is_none(),
        "ambiguous aws-lc-sys include metadata"
    );
    println!("cargo:rerun-if-env-changed={}", name.to_string_lossy());
    for dir in env::split_paths(&awslc_inc) {
        if !dir.as_os_str().is_empty() {
            build.include(dir);
        }
    }

    build.files(C_SOURCES).file(NATIVE_BACKEND);
    build.compile("mesh_c");
}

/// aws-lc-sys cannot build for a target without a C library. Compile the few
/// files we need from its source, which Cargo has already downloaded.
fn build_wasm(mut build: cc::Build) {
    println!("cargo:rerun-if-env-changed=AWSLC_SRC");
    println!("cargo:rerun-if-changed=wasm/include");
    let awslc = awslc_source();
    let include = awslc.join("include");
    build
        .define("OPENSSL_NO_ASM", None)
        // The peer runs on one thread. This only removes the locking code.
        .define(
            "OPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED",
            None,
        );
    for dir in [Path::new("wasm/include"), &include, &awslc] {
        build.flag("-isystem").flag(dir);
    }

    let mut crypto = build.clone();
    crypto
        .warnings(false)
        .flag("-include")
        .flag(awslc.join("crypto/fipsmodule/service_indicator/internal.h"))
        .files(WASM_AWSLC.iter().map(|f| awslc.join(f)));

    build.files(C_SOURCES).file(WASM_BACKEND);
    build.compile("mesh_c");
    // After mesh_c, which refers to it.
    crypto.compile("mesh_awslc");
}

fn awslc_source() -> PathBuf {
    if let Some(dir) = env::var_os("AWSLC_SRC") {
        return dir.into();
    }
    let home = env::var_os("CARGO_HOME").map_or_else(
        || env::home_dir().expect("no home directory").join(".cargo"),
        PathBuf::from,
    );
    fs::read_dir(home.join("registry/src"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|registry| registry.path().join(AWSLC_RELEASE).join("aws-lc"))
        .find(|dir| dir.is_dir())
        .unwrap_or_else(|| panic!("{AWSLC_RELEASE} not found. Run cargo fetch or set AWSLC_SRC"))
}
