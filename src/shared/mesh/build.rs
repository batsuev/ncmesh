use std::env;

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
    "src/backend_awslc.c",
    "rust/ffi_check.c",
];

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
    for src in C_SOURCES {
        println!("cargo:rerun-if-changed={src}");
    }

    let mut build = cc::Build::new();
    build.std("c11").include("include").warnings(true);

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

    for src in C_SOURCES {
        build.file(src);
    }

    build.compile("mesh_c");
}
