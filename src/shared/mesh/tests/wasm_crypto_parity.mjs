// Differential crypto parity and RNG fault-injection tests for backend_wasm.c.
//
// Modes:
//   1. Standalone tests: node --test tests/wasm_crypto_parity.mjs
//      (uses MESH_WASM_CRYPTO or build/wasm/crypto_parity.wasm).
//   2. JSON-lines bridge for native backend_awslc.c cross-testing:
//      node tests/wasm_crypto_parity.mjs --bridge <path/to/crypto_parity.wasm>
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const MESH_OK = 0;
const MESH_REJECT = 1;
const KEM_EK_SIZE = 1184;
const KEM_DK_SIZE = 2400;
const KEM_CT_SIZE = 1088;
const KEM_SS_SIZE = 32;
const SIGN_PK_SIZE = 1952;
const SIGN_SIG_SIZE = 3309;

function deterministicBytes(len, seed) {
  const out = Buffer.alloc(len);
  let state = (seed >>> 0) || 1;
  for (let i = 0; i < len; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    out[i] = (state >>> 24) & 0xff;
  }
  return out;
}

async function loadWasm(wasmPath) {
  let memory;
  const rng = { fail: false, calls: [] };
  const view = (at, len) => new Uint8Array(memory.buffer, at, len);
  const { instance } = await WebAssembly.instantiate(await readFile(wasmPath), {
    env: {
      mesh_wasm_random(at, len) {
        rng.calls.push(len);
        if (rng.fail) return 0;
        for (let i = 0; i < len; i += 65536) {
          crypto.getRandomValues(view(at + i, Math.min(65536, len - i)));
        }
        return 1;
      },
      mesh_test_write: (at, len) => process.stderr.write(Buffer.from(view(at, len))),
      mesh_test_exit: (code) => { throw new Error(`wasm exit(${code})`); },
    },
  });
  memory = instance.exports.memory;
  const exp = instance.exports;
  const base = exp.p_buf();
  const cap = exp.p_buf_len();

  function alloc(slices) {
    let off = 0;
    const offsets = [];
    for (const item of slices) {
      off = (off + 7) & ~7;
      const len = typeof item === 'number' ? item : item.length;
      if (off + len > cap) throw new RangeError('scratch overflow');
      if (typeof item !== 'number') {
        new Uint8Array(memory.buffer, base + off, len).set(item);
      }
      offsets.push(off);
      off += Math.max(len, 1);
    }
    return offsets;
  }

  const read = (off, len) => Buffer.from(new Uint8Array(memory.buffer, base + off, len));

  return {
    rng,
    sha384(data) {
      const [out, d] = alloc([48, data]);
      exp.p_sha384(out, d, data.length);
      return read(out, 48);
    },
    sha384_2(a, b) {
      const [out, ao, bo] = alloc([48, a, b]);
      exp.p_sha384_2(out, ao, a.length, bo, b.length);
      return read(out, 48);
    },
    hmacSha384(key, data) {
      const [out, k, d] = alloc([48, key, data]);
      exp.p_hmac_sha384(out, k, key.length, d, data.length);
      return read(out, 48);
    },
    aeadSeal(key, nonce, aad, pt) {
      const [out, k, n, a, p] = alloc([pt.length + 16, key, nonce, aad, pt]);
      const rc = exp.p_aead_seal(out, k, n, a, aad.length, p, pt.length);
      return { rc, out: read(out, pt.length + 16) };
    },
    aeadOpen(key, nonce, aad, ct, fillOut = 0x55) {
      const ptLen = ct.length - 16;
      const prefill = Buffer.alloc(ptLen, fillOut);
      const [out, k, n, a, c] = alloc([prefill, key, nonce, aad, ct]);
      const rc = exp.p_aead_open(out, k, n, a, aad.length, c, ptLen);
      return { rc, out: read(out, ptLen) };
    },
    equal(a, b) {
      assert.equal(a.length, b.length);
      const [ao, bo] = alloc([a, b]);
      return exp.p_equal(ao, bo, a.length);
    },
    wipe(buf) {
      const [o] = alloc([buf]);
      exp.p_wipe(o, buf.length);
      return read(o, buf.length);
    },
    random(n) {
      const [out] = alloc([Buffer.alloc(n, 0xaa)]);
      const rc = exp.p_random(out, n);
      return { rc, out: read(out, n) };
    },
    kemKeygen() {
      const [ek, dk] = alloc([Buffer.alloc(KEM_EK_SIZE, 0xaa), Buffer.alloc(KEM_DK_SIZE, 0xaa)]);
      const rc = exp.p_kem_keygen(ek, dk);
      return { rc, ek: read(ek, KEM_EK_SIZE), dk: read(dk, KEM_DK_SIZE) };
    },
    kemIdentity(root) {
      const [ek, dk, r] = alloc([KEM_EK_SIZE, KEM_DK_SIZE, root]);
      const rc = exp.p_kem_identity(ek, dk, r);
      return { rc, ek: read(ek, KEM_EK_SIZE), dk: read(dk, KEM_DK_SIZE) };
    },
    kemEncaps(ek) {
      const [ct, ss, e] = alloc([KEM_CT_SIZE, Buffer.alloc(KEM_SS_SIZE, 0xaa), ek]);
      const rc = exp.p_kem_encaps(ct, ss, e);
      return { rc, ct: read(ct, KEM_CT_SIZE), ss: read(ss, KEM_SS_SIZE) };
    },
    kemDecaps(ct, dk) {
      const [ss, c, d] = alloc([Buffer.alloc(KEM_SS_SIZE, 0xaa), ct, dk]);
      const rc = exp.p_kem_decaps(ss, c, d);
      return { rc, ss: read(ss, KEM_SS_SIZE) };
    },
    signPublicKey(seed) {
      const [pk, s] = alloc([SIGN_PK_SIZE, seed]);
      const rc = exp.p_sign_public_key(pk, s);
      return { rc, pk: read(pk, SIGN_PK_SIZE) };
    },
    sign(seed, msg) {
      const [sig, s, m] = alloc([Buffer.alloc(SIGN_SIG_SIZE, 0xaa), seed, msg]);
      const rc = exp.p_sign(sig, s, m, msg.length);
      return { rc, sig: read(sig, SIGN_SIG_SIZE) };
    },
    verify(pk, msg, sig) {
      const [p, m, s] = alloc([pk, msg, sig]);
      return exp.p_verify(p, m, msg.length, s);
    },
  };
}

const bridgeIdx = process.argv.indexOf('--bridge');
if (bridgeIdx !== -1) {
  const wasmPath = process.argv[bridgeIdx + 1];
  const wasm = await loadWasm(wasmPath);
  const hex = (b) => b.toString('hex');
  const unhex = (s) => Buffer.from(s, 'hex');
  for await (const line of createInterface({ input: process.stdin })) {
    if (!line.trim()) continue;
    const req = JSON.parse(line);
    let res;
    switch (req.op) {
      case 'sha384':
        res = { out: hex(wasm.sha384(unhex(req.data))) };
        break;
      case 'sha384_2':
        res = { out: hex(wasm.sha384_2(unhex(req.a), unhex(req.b))) };
        break;
      case 'hmac_sha384':
        res = { out: hex(wasm.hmacSha384(unhex(req.key), unhex(req.data))) };
        break;
      case 'aead_seal': {
        const r = wasm.aeadSeal(unhex(req.key), unhex(req.nonce), unhex(req.aad), unhex(req.pt));
        res = { rc: r.rc, out: hex(r.out) };
        break;
      }
      case 'aead_open': {
        const r = wasm.aeadOpen(unhex(req.key), unhex(req.nonce), unhex(req.aad), unhex(req.ct));
        res = { rc: r.rc, out: hex(r.out) };
        break;
      }
      case 'kem_identity': {
        const r = wasm.kemIdentity(unhex(req.root));
        res = { rc: r.rc, ek: hex(r.ek), dk: hex(r.dk) };
        break;
      }
      case 'kem_encaps': {
        const r = wasm.kemEncaps(unhex(req.ek));
        res = { rc: r.rc, ct: hex(r.ct), ss: hex(r.ss) };
        break;
      }
      case 'kem_decaps': {
        const r = wasm.kemDecaps(unhex(req.ct), unhex(req.dk));
        res = { rc: r.rc, ss: hex(r.ss) };
        break;
      }
      case 'sign_public_key': {
        const r = wasm.signPublicKey(unhex(req.seed));
        res = { rc: r.rc, pk: hex(r.pk) };
        break;
      }
      case 'sign': {
        const r = wasm.sign(unhex(req.seed), unhex(req.msg));
        res = { rc: r.rc, sig: hex(r.sig) };
        break;
      }
      case 'verify':
        res = { rc: wasm.verify(unhex(req.pk), unhex(req.msg), unhex(req.sig)) };
        break;
      default:
        throw new Error(`unknown op ${req.op}`);
    }
    process.stdout.write(`${JSON.stringify(res)}\n`);
  }
} else {
  const { default: test } = await import('node:test');
  const wasmPath = process.env.MESH_WASM_CRYPTO
    ?? fileURLToPath(new URL('../build/wasm/crypto_parity.wasm', import.meta.url));
  const wasm = await loadWasm(wasmPath);

  test('SHA-384 and HMAC-SHA-384 match Node OpenSSL across block boundaries', () => {
    for (const [idx, len] of [0, 1, 15, 64, 127, 128, 129, 255, 256, 1000].entries()) {
      const seed = 0x1000 + idx;
      const data = deterministicBytes(len, seed);
      const expected = crypto.createHash('sha384').update(data).digest();
      assert.deepEqual(wasm.sha384(data), expected, `sha384 len=${len} seed=${seed}`);
      const split = Math.floor(len / 3);
      assert.deepEqual(
        wasm.sha384_2(data.subarray(0, split), data.subarray(split)),
        expected,
        `sha384_2 len=${len} seed=${seed}`,
      );
    }
    // Exercise short, exact-block (128 B), and >128 B hashed-key HMAC paths.
    for (const keyLen of [0, 1, 32, 48, 127, 128, 129, 131, 200, 512]) {
      for (const dataLen of [0, 1, 64, 128, 257]) {
        const keySeed = 0x2000 + keyLen;
        const dataSeed = 0x3000 + dataLen;
        const key = deterministicBytes(keyLen, keySeed);
        const data = deterministicBytes(dataLen, dataSeed);
        const expected = crypto.createHmac('sha384', key).update(data).digest();
        assert.deepEqual(
          wasm.hmacSha384(key, data),
          expected,
          `hmac keyLen=${keyLen}(seed=${keySeed}) dataLen=${dataLen}(seed=${dataSeed})`,
        );
      }
    }
  });

  test('ChaCha20-Poly1305 matches Node OpenSSL and wipes output on tamper', () => {
    const key = deterministicBytes(32, 0x4001);
    const nonce = deterministicBytes(12, 0x4002);
    for (const aadLen of [0, 1, 15, 16, 17, 63]) {
      for (const ptLen of [0, 1, 15, 16, 17, 64, 1199, 1200]) {
        const aadSeed = 0x5000 + aadLen;
        const ptSeed = 0x6000 + ptLen;
        const aad = deterministicBytes(aadLen, aadSeed);
        const pt = deterministicBytes(ptLen, ptSeed);
        const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
        cipher.setAAD(aad);
        const expected = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]);

        const sealed = wasm.aeadSeal(key, nonce, aad, pt);
        assert.equal(sealed.rc, MESH_OK);
        assert.deepEqual(sealed.out, expected, `seal aad=${aadLen}(seed=${aadSeed}) pt=${ptLen}(seed=${ptSeed})`);

        const opened = wasm.aeadOpen(key, nonce, aad, sealed.out);
        assert.equal(opened.rc, MESH_OK);
        assert.deepEqual(opened.out, pt, `open aad=${aadLen}(seed=${aadSeed}) pt=${ptLen}(seed=${ptSeed})`);

        // Flip tag bit -> MESH_REJECT and output buffer wiped to 0.
        const badTag = Buffer.from(sealed.out);
        badTag[badTag.length - 1] ^= 0x01;
        const rejected = wasm.aeadOpen(key, nonce, aad, badTag, 0xaa);
        assert.equal(rejected.rc, MESH_REJECT);
        assert.deepEqual(rejected.out, Buffer.alloc(ptLen, 0));
      }
    }
  });

  test('mesh_crypto_equal and mesh_crypto_wipe behave accurately across boundaries', () => {
    assert.equal(wasm.equal(Buffer.alloc(0), Buffer.alloc(0)), 1);
    for (const len of [1, 15, 16, 32, 48]) {
      const a = deterministicBytes(len, 0x7000 + len);
      const b = Buffer.from(a);
      assert.equal(wasm.equal(a, b), 1, `equal len=${len}`);
      for (const pos of new Set([0, Math.floor(len / 2), len - 1])) {
        b[pos] ^= 0x01;
        assert.equal(wasm.equal(a, b), 0, `diff len=${len} pos=${pos}`);
        b[pos] ^= 0x01;
      }
      assert.deepEqual(wasm.wipe(a), Buffer.alloc(len, 0), `wipe len=${len}`);
    }
    assert.deepEqual(wasm.wipe(Buffer.alloc(0)), Buffer.alloc(0));
  });

  test('backend_wasm.c propagates host RNG failures for random, kem_keygen, and kem_encaps', () => {
    wasm.rng.calls.length = 0;
    wasm.rng.fail = false;

    const validKem = wasm.kemKeygen();
    assert.equal(validKem.rc, MESH_OK);

    // Inject host RNG failure: len=0 still succeeds; nonzero random, kem_keygen,
    // and kem_encaps must reject cleanly without leaving uncleaned secrets.
    wasm.rng.fail = true;
    try {
      assert.equal(wasm.random(0).rc, MESH_OK);
      assert.equal(wasm.random(32).rc, MESH_REJECT);
      assert.equal(wasm.random(70_000).rc, MESH_REJECT);

      const badKeygen = wasm.kemKeygen();
      assert.equal(badKeygen.rc, MESH_REJECT);
      // On RAND_bytes failure, key buffers must not contain partial/derived key material
      // (either left untouched at prefill 0xaa or explicitly zeroed to 0x00).
      const isUniform = (buf, byte) => buf.every((b) => b === byte);
      assert.ok(isUniform(badKeygen.ek, 0xaa) || isUniform(badKeygen.ek, 0x00), 'ek leaked key data');
      assert.ok(isUniform(badKeygen.dk, 0xaa) || isUniform(badKeygen.dk, 0x00), 'dk leaked key data');

      const badEncaps = wasm.kemEncaps(validKem.ek);
      assert.equal(badEncaps.rc, MESH_REJECT);
      assert.deepEqual(badEncaps.ss, Buffer.alloc(KEM_SS_SIZE, 0), 'ss must be wiped on RNG failure');
    } finally {
      wasm.rng.fail = false;
    }
  });

  // Assumes ML-DSA-65 signing is hedged (calls RAND_bytes); fails loudly if signing traps
  // or if RNG failure is not rejected.
  test('mesh_crypto_sign returns MESH_REJECT and wipes sig on host RNG failure', () => {
    const signSeed = deterministicBytes(32, 0x8001);
    const signMsg = deterministicBytes(64, 0x8002);
    wasm.rng.fail = true;
    try {
      const badSign = wasm.sign(signSeed, signMsg);
      assert.equal(badSign.rc, MESH_REJECT);
      assert.deepEqual(badSign.sig, Buffer.alloc(SIGN_SIG_SIZE, 0), 'sig must be wiped on RNG failure');
    } finally {
      wasm.rng.fail = false;
    }
  });
}
