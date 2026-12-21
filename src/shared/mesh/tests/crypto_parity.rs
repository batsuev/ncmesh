//! Live bidirectional differential crypto parity between native
//! `backend_awslc.c` and WebAssembly `backend_wasm.c`.
//!
//! Marked `#[ignore]` so plain `cargo test` reports it as ignored rather than
//! silently passing without WASM. Run via `make test-wasm`, which builds
//! `build/wasm/crypto_parity.wasm` fresh and sets `MESH_WASM_CRYPTO`.
#![cfg(not(target_family = "wasm"))]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use ncmesh::{KEM_CT_SIZE, KEM_DK_SIZE, KEM_EK_SIZE, KEM_SS_SIZE, PublicKey, SIG_SIZE};

const MESH_OK: u32 = 0;
const MESH_REJECT: u32 = 1;
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(10);

unsafe extern "C" {
    fn mesh_crypto_sha384(out: *mut u8, data: *const u8, len: u32);
    fn mesh_crypto_sha384_2(out: *mut u8, a: *const u8, a_len: u32, b: *const u8, b_len: u32);
    fn mesh_crypto_hmac_sha384(
        out: *mut u8,
        key: *const u8,
        key_len: u32,
        data: *const u8,
        len: u32,
    );
    fn mesh_crypto_aead_seal(
        out: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: u32,
        pt: *const u8,
        len: u32,
    ) -> u32;
    fn mesh_crypto_aead_open(
        out: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: u32,
        ct: *const u8,
        len: u32,
    ) -> u32;
    fn mesh_crypto_kem_identity(ek: *mut u8, dk: *mut u8, root: *const u8) -> u32;
    fn mesh_crypto_kem_encaps(ct: *mut u8, ss: *mut u8, ek: *const u8) -> u32;
    fn mesh_crypto_kem_decaps(ss: *mut u8, ct: *const u8, dk: *const u8) -> u32;
    fn mesh_crypto_sign_public_key(pk: *mut u8, seed: *const u8) -> u32;
    fn mesh_crypto_sign(sig: *mut u8, seed: *const u8, msg: *const u8, len: u32) -> u32;
    fn mesh_crypto_verify(pk: *const u8, msg: *const u8, len: u32, sig: *const u8) -> u32;
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn json_str<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in {line}"))
        + needle.len();
    let end = line[start..].find('"').unwrap() + start;
    &line[start..end]
}

fn json_u32(line: &str, key: &str) -> u32 {
    let needle = format!("\"{key}\":");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in {line}"))
        + needle.len();
    let rest = &line[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().unwrap()
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            seed.wrapping_add((i as u8).wrapping_mul(31))
                .wrapping_add((i >> 8) as u8)
        })
        .collect()
}

struct WasmBridge {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<Result<String, String>>,
}

impl WasmBridge {
    fn start(wasm_path: &Path) -> Self {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/wasm_crypto_parity.mjs");
        let mut child = Command::new("node")
            .arg(&script)
            .arg("--bridge")
            .arg(wasm_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to launch Node WASM crypto parity bridge");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = stdout;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string()));
                        break;
                    }
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
        }
    }

    fn call(&mut self, req_json: &str) -> String {
        writeln!(self.stdin, "{req_json}").unwrap();
        self.stdin.flush().unwrap();
        match self.lines.recv_timeout(BRIDGE_TIMEOUT) {
            Ok(Ok(line)) => line,
            Ok(Err(err)) => panic!("WASM bridge read error: {err}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = self.child.kill();
                panic!("WASM bridge timed out after {BRIDGE_TIMEOUT:?}");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("WASM bridge exited unexpectedly");
            }
        }
    }
}

impl Drop for WasmBridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires MESH_WASM_CRYPTO from make test-wasm"]
fn native_and_wasm_crypto_backends_have_full_bidirectional_parity() {
    let wasm_path = PathBuf::from(
        std::env::var_os("MESH_WASM_CRYPTO")
            .expect("MESH_WASM_CRYPTO must point to a freshly built crypto_parity.wasm"),
    );
    assert!(
        wasm_path.is_file(),
        "MESH_WASM_CRYPTO does not exist: {}",
        wasm_path.display()
    );

    let mut wasm = WasmBridge::start(&wasm_path);

    // 1. SHA-384 and SHA-384-2 parity across block boundaries.
    for len in [0usize, 1, 15, 127, 128, 129, 300] {
        let data = pattern(len, 0x10);
        let mut native_out = [0u8; 48];
        unsafe { mesh_crypto_sha384(native_out.as_mut_ptr(), data.as_ptr(), len as u32) };
        let resp = wasm.call(&format!(
            r#"{{"op":"sha384","data":"{}"}}"#,
            hex_encode(&data)
        ));
        assert_eq!(
            hex_decode(json_str(&resp, "out")),
            native_out,
            "sha384 len={len}"
        );

        let split = len / 2;
        let (a, b) = data.split_at(split);
        let mut native_out2 = [0u8; 48];
        unsafe {
            mesh_crypto_sha384_2(
                native_out2.as_mut_ptr(),
                a.as_ptr(),
                a.len() as u32,
                b.as_ptr(),
                b.len() as u32,
            );
        }
        let resp2 = wasm.call(&format!(
            r#"{{"op":"sha384_2","a":"{}","b":"{}"}}"#,
            hex_encode(a),
            hex_encode(b)
        ));
        assert_eq!(
            hex_decode(json_str(&resp2, "out")),
            native_out2,
            "sha384_2 len={len}"
        );
    }

    // 2. HMAC-SHA-384 parity including keys > 128 B block size.
    for key_len in [0usize, 1, 32, 127, 128, 129, 200, 512] {
        let key = pattern(key_len, 0x33);
        let data = pattern(137, 0x77);
        let mut native_mac = [0u8; 48];
        unsafe {
            mesh_crypto_hmac_sha384(
                native_mac.as_mut_ptr(),
                key.as_ptr(),
                key.len() as u32,
                data.as_ptr(),
                data.len() as u32,
            );
        }
        let resp = wasm.call(&format!(
            r#"{{"op":"hmac_sha384","key":"{}","data":"{}"}}"#,
            hex_encode(&key),
            hex_encode(&data)
        ));
        assert_eq!(
            hex_decode(json_str(&resp, "out")),
            native_mac,
            "hmac_sha384 key_len={key_len}"
        );
    }

    // 3. ChaCha20-Poly1305 bidirectional seal/open + tamper wipe parity.
    let key = pattern(32, 0x51);
    let nonce = pattern(12, 0x61);
    for (aad_len, pt_len) in [(0, 0), (0, 17), (13, 0), (15, 16), (16, 17), (31, 1200)] {
        let aad = pattern(aad_len, 0x81);
        let pt = pattern(pt_len, 0x91);

        let mut native_ct = vec![0u8; pt_len + 16];
        let rc = unsafe {
            mesh_crypto_aead_seal(
                native_ct.as_mut_ptr(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad_len as u32,
                pt.as_ptr(),
                pt_len as u32,
            )
        };
        assert_eq!(rc, MESH_OK);

        let wasm_open = wasm.call(&format!(
            r#"{{"op":"aead_open","key":"{}","nonce":"{}","aad":"{}","ct":"{}"}}"#,
            hex_encode(&key),
            hex_encode(&nonce),
            hex_encode(&aad),
            hex_encode(&native_ct)
        ));
        assert_eq!(json_u32(&wasm_open, "rc"), MESH_OK);
        assert_eq!(hex_decode(json_str(&wasm_open, "out")), pt);

        let wasm_seal = wasm.call(&format!(
            r#"{{"op":"aead_seal","key":"{}","nonce":"{}","aad":"{}","pt":"{}"}}"#,
            hex_encode(&key),
            hex_encode(&nonce),
            hex_encode(&aad),
            hex_encode(&pt)
        ));
        assert_eq!(json_u32(&wasm_seal, "rc"), MESH_OK);
        let wasm_ct = hex_decode(json_str(&wasm_seal, "out"));
        assert_eq!(wasm_ct, native_ct);

        let mut native_pt = vec![0x55_u8; pt_len];
        let rc = unsafe {
            mesh_crypto_aead_open(
                native_pt.as_mut_ptr(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad_len as u32,
                wasm_ct.as_ptr(),
                pt_len as u32,
            )
        };
        assert_eq!(rc, MESH_OK);
        assert_eq!(native_pt, pt);

        // Tampered tag, ciphertext, and AAD must reject and wipe output on both backends.
        let mut tampered_tag = native_ct.clone();
        tampered_tag[pt_len + 15] ^= 0x01;
        let mut tamper_cases: Vec<(&'static str, Vec<u8>, Vec<u8>)> =
            vec![("tampered tag", aad.clone(), tampered_tag)];
        if pt_len > 0 {
            let mut tampered_ct = native_ct.clone();
            tampered_ct[0] ^= 0x01;
            tamper_cases.push(("tampered ct", aad.clone(), tampered_ct));
        }
        if aad_len > 0 {
            let mut tampered_aad = aad.clone();
            tampered_aad[0] ^= 0x01;
            tamper_cases.push(("tampered aad", tampered_aad, native_ct.clone()));
        }
        for (label, bad_aad, bad_ct) in tamper_cases {
            let mut native_bad = vec![0x55_u8; pt_len];
            let rc = unsafe {
                mesh_crypto_aead_open(
                    native_bad.as_mut_ptr(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    bad_aad.as_ptr(),
                    bad_aad.len() as u32,
                    bad_ct.as_ptr(),
                    pt_len as u32,
                )
            };
            assert_eq!(
                rc, MESH_REJECT,
                "Native accepted {label} (aad={aad_len}, pt={pt_len})"
            );
            assert_eq!(
                native_bad,
                vec![0u8; pt_len],
                "Native did not wipe output on {label} (aad={aad_len}, pt={pt_len})"
            );

            let wasm_bad = wasm.call(&format!(
                r#"{{"op":"aead_open","key":"{}","nonce":"{}","aad":"{}","ct":"{}"}}"#,
                hex_encode(&key),
                hex_encode(&nonce),
                hex_encode(&bad_aad),
                hex_encode(&bad_ct)
            ));
            assert_eq!(
                json_u32(&wasm_bad, "rc"),
                MESH_REJECT,
                "WASM accepted {label} (aad={aad_len}, pt={pt_len})"
            );
            assert_eq!(
                hex_decode(json_str(&wasm_bad, "out")),
                vec![0u8; pt_len],
                "WASM did not wipe output on {label} (aad={aad_len}, pt={pt_len})"
            );
        }
    }

    // 4. ML-KEM-768 deterministic identity parity, bidirectional encaps/decaps,
    //    implicit-rejection fallback parity on tampered ciphertexts, and invalid ek rejection.
    for seed_byte in [0x11_u8, 0xa5_u8] {
        let root = pattern(32, seed_byte);
        let mut native_ek = [0u8; KEM_EK_SIZE];
        let mut native_dk = [0u8; KEM_DK_SIZE];
        assert_eq!(
            unsafe {
                mesh_crypto_kem_identity(
                    native_ek.as_mut_ptr(),
                    native_dk.as_mut_ptr(),
                    root.as_ptr(),
                )
            },
            MESH_OK
        );

        let wasm_id = wasm.call(&format!(
            r#"{{"op":"kem_identity","root":"{}"}}"#,
            hex_encode(&root)
        ));
        assert_eq!(json_u32(&wasm_id, "rc"), MESH_OK);
        let wasm_ek = hex_decode(json_str(&wasm_id, "ek"));
        let wasm_dk = hex_decode(json_str(&wasm_id, "dk"));
        assert_eq!(wasm_ek, native_ek, "ML-KEM-768 identity ek mismatch");
        assert_eq!(wasm_dk, native_dk, "ML-KEM-768 identity dk mismatch");

        // WASM encaps -> Native decaps.
        let wasm_enc = wasm.call(&format!(
            r#"{{"op":"kem_encaps","ek":"{}"}}"#,
            hex_encode(&native_ek)
        ));
        assert_eq!(json_u32(&wasm_enc, "rc"), MESH_OK);
        let ct = hex_decode(json_str(&wasm_enc, "ct"));
        let wasm_ss = hex_decode(json_str(&wasm_enc, "ss"));
        let mut native_ss = [0u8; KEM_SS_SIZE];
        assert_eq!(
            unsafe {
                mesh_crypto_kem_decaps(native_ss.as_mut_ptr(), ct.as_ptr(), native_dk.as_ptr())
            },
            MESH_OK
        );
        assert_eq!(
            native_ss.as_slice(),
            wasm_ss.as_slice(),
            "WASM->Native KEM ss mismatch"
        );

        // Tampered ciphertext must produce the exact same implicit-rejection fallback
        // secret on both backends (and differ from the real shared secret).
        for flip_pos in [0usize, KEM_CT_SIZE / 2, KEM_CT_SIZE - 1] {
            let mut tampered_ct = ct.clone();
            tampered_ct[flip_pos] ^= 0x01;
            let mut native_fallback = [0u8; KEM_SS_SIZE];
            assert_eq!(
                unsafe {
                    mesh_crypto_kem_decaps(
                        native_fallback.as_mut_ptr(),
                        tampered_ct.as_ptr(),
                        native_dk.as_ptr(),
                    )
                },
                MESH_OK
            );
            let wasm_fallback_resp = wasm.call(&format!(
                r#"{{"op":"kem_decaps","ct":"{}","dk":"{}"}}"#,
                hex_encode(&tampered_ct),
                hex_encode(&wasm_dk)
            ));
            assert_eq!(json_u32(&wasm_fallback_resp, "rc"), MESH_OK);
            let wasm_fallback = hex_decode(json_str(&wasm_fallback_resp, "ss"));
            assert_eq!(
                wasm_fallback.as_slice(),
                native_fallback.as_slice(),
                "ML-KEM-768 implicit-rejection fallback secret diverged at flip_pos={flip_pos}"
            );
            assert_ne!(
                native_fallback.as_slice(),
                wasm_ss.as_slice(),
                "tampered ciphertext must not recover original shared secret"
            );
        }

        // Native encaps -> WASM decaps.
        let mut native_ct = [0u8; KEM_CT_SIZE];
        let mut native_ss2 = [0u8; KEM_SS_SIZE];
        assert_eq!(
            unsafe {
                mesh_crypto_kem_encaps(
                    native_ct.as_mut_ptr(),
                    native_ss2.as_mut_ptr(),
                    wasm_ek.as_ptr(),
                )
            },
            MESH_OK
        );
        let wasm_dec = wasm.call(&format!(
            r#"{{"op":"kem_decaps","ct":"{}","dk":"{}"}}"#,
            hex_encode(&native_ct),
            hex_encode(&wasm_dk)
        ));
        assert_eq!(json_u32(&wasm_dec, "rc"), MESH_OK);
        assert_eq!(
            hex_decode(json_str(&wasm_dec, "ss")),
            native_ss2,
            "Native->WASM KEM ss mismatch"
        );
    }

    // Invalid ML-KEM-768 encapsulation key (coefficients >= q=3329) must be rejected
    // and wipe `ss` on both backends.
    let bad_ek = [0xff_u8; KEM_EK_SIZE];
    let mut bad_ct = [0u8; KEM_CT_SIZE];
    let mut bad_ss = [0xaa_u8; KEM_SS_SIZE];
    assert_eq!(
        unsafe {
            mesh_crypto_kem_encaps(bad_ct.as_mut_ptr(), bad_ss.as_mut_ptr(), bad_ek.as_ptr())
        },
        MESH_REJECT,
        "Native accepted invalid ML-KEM-768 encapsulation key"
    );
    assert_eq!(
        bad_ss, [0u8; KEM_SS_SIZE],
        "Native did not wipe ss on invalid ek"
    );
    let wasm_bad_enc = wasm.call(&format!(
        r#"{{"op":"kem_encaps","ek":"{}"}}"#,
        hex_encode(&bad_ek)
    ));
    assert_eq!(
        json_u32(&wasm_bad_enc, "rc"),
        MESH_REJECT,
        "WASM accepted invalid ML-KEM-768 encapsulation key"
    );
    assert_eq!(
        hex_decode(json_str(&wasm_bad_enc, "ss")),
        vec![0u8; KEM_SS_SIZE],
        "WASM did not wipe ss on invalid ek"
    );

    // 5. ML-DSA-65 public key parity, bidirectional sign/verify, and negative checks
    //    (flipped sig, flipped msg, wrong valid pk, flipped pk, all-ff pk, bogus sigs).
    let sign_seed = pattern(32, 0xc3);
    let wrong_seed = pattern(32, 0xd4);
    let mut native_pk = [0u8; PublicKey::SIZE];
    let mut wrong_pk = [0u8; PublicKey::SIZE];
    assert_eq!(
        unsafe { mesh_crypto_sign_public_key(native_pk.as_mut_ptr(), sign_seed.as_ptr()) },
        MESH_OK
    );
    assert_eq!(
        unsafe { mesh_crypto_sign_public_key(wrong_pk.as_mut_ptr(), wrong_seed.as_ptr()) },
        MESH_OK
    );
    // In FIPS 204 ML-DSA-65 every 1952-byte string is a syntactically valid pk encoding
    // (10-bit t1 coefficients cover 0..1023), so all-0xff exercises a distinct wrong key.
    let all_ff_pk = [0xff_u8; PublicKey::SIZE];

    let wasm_pk_resp = wasm.call(&format!(
        r#"{{"op":"sign_public_key","seed":"{}"}}"#,
        hex_encode(&sign_seed)
    ));
    assert_eq!(json_u32(&wasm_pk_resp, "rc"), MESH_OK);
    let wasm_pk = hex_decode(json_str(&wasm_pk_resp, "pk"));
    assert_eq!(wasm_pk, native_pk, "ML-DSA-65 public key mismatch");

    let mut flipped_pk = native_pk;
    flipped_pk[PublicKey::SIZE / 2] ^= 0x01;
    let zero_sig = [0u8; SIG_SIZE];
    let ff_sig = [0xff_u8; SIG_SIZE];

    for msg_len in [0usize, 1, 64, 4096] {
        let msg = pattern(msg_len, 0x42);

        // WASM signs -> Native verifies.
        let wasm_sig_resp = wasm.call(&format!(
            r#"{{"op":"sign","seed":"{}","msg":"{}"}}"#,
            hex_encode(&sign_seed),
            hex_encode(&msg)
        ));
        assert_eq!(json_u32(&wasm_sig_resp, "rc"), MESH_OK);
        let wasm_sig = hex_decode(json_str(&wasm_sig_resp, "sig"));
        assert_eq!(wasm_sig.len(), SIG_SIZE);
        assert_eq!(
            unsafe {
                mesh_crypto_verify(
                    native_pk.as_ptr(),
                    msg.as_ptr(),
                    msg.len() as u32,
                    wasm_sig.as_ptr(),
                )
            },
            MESH_OK,
            "Native failed to verify WASM ML-DSA-65 signature (len={msg_len})"
        );

        // Native signs -> WASM verifies.
        let mut native_sig = [0u8; SIG_SIZE];
        assert_eq!(
            unsafe {
                mesh_crypto_sign(
                    native_sig.as_mut_ptr(),
                    sign_seed.as_ptr(),
                    msg.as_ptr(),
                    msg.len() as u32,
                )
            },
            MESH_OK
        );
        let ok = wasm.call(&format!(
            r#"{{"op":"verify","pk":"{}","msg":"{}","sig":"{}"}}"#,
            hex_encode(&wasm_pk),
            hex_encode(&msg),
            hex_encode(&native_sig)
        ));
        assert_eq!(
            json_u32(&ok, "rc"),
            MESH_OK,
            "WASM failed to verify Native ML-DSA-65 signature (len={msg_len})"
        );

        // Negative cases checked symmetrically on both Native and WASM.
        let mut flipped_sig = native_sig;
        flipped_sig[10] ^= 0x01;
        let mut flipped_msg = msg.clone();
        if !flipped_msg.is_empty() {
            flipped_msg[0] ^= 0x01;
        }

        type VerifyCase<'a> = (&'static str, &'a [u8], &'a [u8], &'a [u8]);
        let mut negative_cases: Vec<VerifyCase<'_>> = vec![
            ("flipped sig", &native_pk, &msg, &flipped_sig),
            ("wrong valid pk", &wrong_pk, &msg, &native_sig),
            ("flipped pk", &flipped_pk, &msg, &native_sig),
            ("all-ff pk", &all_ff_pk, &msg, &native_sig),
            ("all-zero sig", &native_pk, &msg, &zero_sig),
            ("all-ff sig", &native_pk, &msg, &ff_sig),
        ];
        if !flipped_msg.is_empty() {
            negative_cases.push(("flipped msg", &native_pk, &flipped_msg, &native_sig));
        }

        for (label, pk, m, sig) in negative_cases {
            assert_eq!(
                unsafe {
                    mesh_crypto_verify(pk.as_ptr(), m.as_ptr(), m.len() as u32, sig.as_ptr())
                },
                MESH_REJECT,
                "Native failed to reject {label} (msg_len={msg_len})"
            );
            let bad = wasm.call(&format!(
                r#"{{"op":"verify","pk":"{}","msg":"{}","sig":"{}"}}"#,
                hex_encode(pk),
                hex_encode(m),
                hex_encode(sig)
            ));
            assert_eq!(
                json_u32(&bad, "rc"),
                MESH_REJECT,
                "WASM failed to reject {label} (msg_len={msg_len})"
            );
        }
    }
}
