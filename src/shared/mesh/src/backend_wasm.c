/* The primitives of mesh/crypto.h for WebAssembly. This uses the same AWS-LC
   release as backend_awslc.c, but calls its ML-KEM, ML-DSA, SHA-2, ChaCha20
   and Poly1305 code directly. The EVP layer would pull in most of the
   library, which needs a C runtime. Like backend_awslc.c, this file is
   trusted glue outside the proofs. */
#include <stdlib.h>
#include <string.h>

#include <openssl/chacha.h>
#include <openssl/mem.h>
#include <openssl/poly1305.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "crypto/fipsmodule/ml_dsa/ml_dsa.h"
#include "crypto/fipsmodule/ml_kem/ml_kem.h"

#include "mesh/crypto.h"

/* Fills the buffer from the host's secure generator. Nonzero on success. */
int mesh_wasm_random(uint8_t *out, size_t len);

/* AWS-LC's own hooks, normally provided by the rest of the library. */
int RAND_bytes(uint8_t *out, size_t len)
{
    return len == 0 || mesh_wasm_random(out, len) != 0;
}

void OPENSSL_cleanse(void *p, size_t n)
{
    if (n != 0) {
        memset(p, 0, n);
        __asm__ __volatile__("" : : "r"(p) : "memory");
    }
}

void mesh_crypto_sha384(uint8_t *out, const uint8_t *data, uint32_t len)
{
    mesh_crypto_sha384_2(out, data, len, NULL, 0);
}

void mesh_crypto_sha384_2(uint8_t *out, const uint8_t *a, uint32_t a_len,
                          const uint8_t *b, uint32_t b_len)
{
    SHA512_CTX ctx;
    if (SHA384_Init(&ctx) != 1 || (a_len != 0 && SHA384_Update(&ctx, a, a_len) != 1) ||
        (b_len != 0 && SHA384_Update(&ctx, b, b_len) != 1) || SHA384_Final(out, &ctx) != 1) {
        abort();
    }
    OPENSSL_cleanse(&ctx, sizeof ctx);
}

/* RFC 2104 over SHA-384 (48 bytes) or SHA-512 (64 bytes). */
static void hmac(uint8_t *out, size_t out_len, const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t len)
{
    const int sha384 = out_len == SHA384_DIGEST_LENGTH;
    uint8_t block[SHA512_CBLOCK] = {0};
    uint8_t inner[SHA512_DIGEST_LENGTH];
    SHA512_CTX ctx;
    int ok = 1;

    if (key_len > sizeof block) {
        ok &= (sha384 ? SHA384_Init(&ctx) : SHA512_Init(&ctx));
        ok &= SHA512_Update(&ctx, key, key_len);
        ok &= sha384 ? SHA384_Final(block, &ctx) : SHA512_Final(block, &ctx);
    } else if (key_len != 0) {
        memcpy(block, key, key_len);
    }
    for (size_t i = 0; i < sizeof block; i++) {
        block[i] ^= 0x36;
    }
    ok &= sha384 ? SHA384_Init(&ctx) : SHA512_Init(&ctx);
    ok &= SHA512_Update(&ctx, block, sizeof block);
    if (len != 0) {
        ok &= SHA512_Update(&ctx, data, len);
    }
    ok &= sha384 ? SHA384_Final(inner, &ctx) : SHA512_Final(inner, &ctx);
    for (size_t i = 0; i < sizeof block; i++) {
        block[i] ^= 0x36 ^ 0x5c;
    }
    ok &= sha384 ? SHA384_Init(&ctx) : SHA512_Init(&ctx);
    ok &= SHA512_Update(&ctx, block, sizeof block);
    ok &= SHA512_Update(&ctx, inner, out_len);
    ok &= sha384 ? SHA384_Final(out, &ctx) : SHA512_Final(out, &ctx);
    OPENSSL_cleanse(&ctx, sizeof ctx);
    OPENSSL_cleanse(block, sizeof block);
    OPENSSL_cleanse(inner, sizeof inner);
    if (ok != 1) {
        OPENSSL_cleanse(out, out_len);
        abort();
    }
}

void mesh_crypto_hmac_sha384(uint8_t *out, const uint8_t *key, uint32_t key_len,
                             const uint8_t *data, uint32_t len)
{
    hmac(out, SHA384_DIGEST_LENGTH, key, key_len, data, len);
}

/* The tag of RFC 8439, section 2.8. Block 0 of the key stream is the
   one-time Poly1305 key. */
static void aead_tag(uint8_t tag[16], const uint8_t *key, const uint8_t *nonce,
                     const uint8_t *aad, uint32_t aad_len, const uint8_t *ct,
                     uint32_t len)
{
    static const uint8_t zero[32] = {0};
    const uint64_t lengths[2] = {aad_len, len}; /* WebAssembly is little-endian. */
    uint8_t once[32];
    poly1305_state state;

    CRYPTO_chacha_20(once, zero, sizeof once, key, nonce, 0);
    CRYPTO_poly1305_init(&state, once);
    if (aad_len != 0) {
        CRYPTO_poly1305_update(&state, aad, aad_len);
        CRYPTO_poly1305_update(&state, zero, (16 - aad_len % 16) % 16);
    }
    if (len != 0) {
        CRYPTO_poly1305_update(&state, ct, len);
        CRYPTO_poly1305_update(&state, zero, (16 - len % 16) % 16);
    }
    CRYPTO_poly1305_update(&state, (const uint8_t *)lengths, sizeof lengths);
    CRYPTO_poly1305_finish(&state, tag);
    OPENSSL_cleanse(once, sizeof once);
    OPENSSL_cleanse(&state, sizeof state);
}

mesh_status mesh_crypto_aead_seal(uint8_t *out, const uint8_t *key,
                                  const uint8_t *nonce, const uint8_t *aad,
                                  uint32_t aad_len, const uint8_t *pt,
                                  uint32_t len)
{
    if (len != 0) {
        CRYPTO_chacha_20(out, pt, len, key, nonce, 1);
    }
    aead_tag(out + len, key, nonce, aad, aad_len, out, len);
    return MESH_OK;
}

mesh_status mesh_crypto_aead_open(uint8_t *out, const uint8_t *key,
                                  const uint8_t *nonce, const uint8_t *aad,
                                  uint32_t aad_len, const uint8_t *ct,
                                  uint32_t len)
{
    uint8_t tag[16];

    aead_tag(tag, key, nonce, aad, aad_len, ct, len);
    if (!mesh_crypto_equal(tag, ct + len, sizeof tag)) {
        OPENSSL_cleanse(tag, sizeof tag);
        OPENSSL_cleanse(out, len);
        return MESH_REJECT;
    }
    OPENSSL_cleanse(tag, sizeof tag);
    if (len != 0) {
        CRYPTO_chacha_20(out, ct, len, key, nonce, 1);
    }
    return MESH_OK;
}

void mesh_crypto_wipe(uint8_t *p, uint32_t n)
{
    OPENSSL_cleanse(p, n);
}

int mesh_crypto_equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    uint8_t diff = 0;
    for (uint32_t i = 0; i < n; i++) {
        diff |= a[i] ^ b[i];
        /* Keep the compiler from turning this into an early exit. */
        __asm__ __volatile__("" : "+r"(diff));
    }
    return diff == 0;
}

mesh_status mesh_crypto_random(uint8_t *out, uint32_t n)
{
    return RAND_bytes(out, n) == 1 ? MESH_OK : MESH_REJECT;
}

static mesh_status kem_load(uint8_t *ek, uint8_t *dk, const uint8_t *seed)
{
    size_t ek_len = MESH_KEM_PK_SIZE;
    size_t dk_len = MESH_KEM_SK_SIZE;
    if (ml_kem_768_keypair_deterministic(ek, &ek_len, dk, &dk_len, seed) != 0) {
        OPENSSL_cleanse(dk, MESH_KEM_SK_SIZE);
        return MESH_REJECT;
    }
    return MESH_OK;
}

mesh_status mesh_crypto_kem_keygen(uint8_t *ek, uint8_t *dk)
{
    uint8_t seed[MLKEM768_KEYGEN_SEED_LEN];
    mesh_status status = MESH_REJECT;
    if (RAND_bytes(seed, sizeof seed) == 1) {
        status = kem_load(ek, dk, seed);
    }
    OPENSSL_cleanse(seed, sizeof seed);
    return status;
}

mesh_status mesh_crypto_kem_identity(uint8_t *ek, uint8_t *dk, const uint8_t *root)
{
    static const uint8_t label[] = "mesh.encryption.mlkem768.v1";
    uint8_t seed[SHA512_DIGEST_LENGTH];
    mesh_status status;

    hmac(seed, sizeof seed, root, MESH_SEED_SIZE, label, sizeof(label) - 1);
    status = kem_load(ek, dk, seed);
    OPENSSL_cleanse(seed, sizeof seed);
    return status;
}

mesh_status mesh_crypto_kem_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *ek)
{
    uint8_t seed[MLKEM768_ENCAPS_SEED_LEN];
    size_t ct_len = MESH_KEM_CT_SIZE;
    size_t ss_len = MESH_KEM_SS_SIZE;
    mesh_status status = MESH_REJECT;

    if (RAND_bytes(seed, sizeof seed) == 1 &&
        ml_kem_768_encapsulate_deterministic(ct, &ct_len, ss, &ss_len, ek, seed) == 0) {
        status = MESH_OK;
    }
    OPENSSL_cleanse(seed, sizeof seed);
    if (status != MESH_OK) {
        OPENSSL_cleanse(ss, MESH_KEM_SS_SIZE);
    }
    return status;
}

mesh_status mesh_crypto_kem_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *dk)
{
    size_t ss_len = MESH_KEM_SS_SIZE;
    if (ml_kem_768_decapsulate(ss, &ss_len, ct, dk) != 0) {
        OPENSSL_cleanse(ss, MESH_KEM_SS_SIZE);
        return MESH_REJECT;
    }
    return MESH_OK;
}

/* The ML-DSA context string of every signature in this protocol. */
static const uint8_t mesh_sign_context[15] = {'m', 'e', 's', 'h', '-', 's', 'e', 's',
                                              's', 'i', 'o', 'n', '-', 'r', '1'};

mesh_status mesh_crypto_sign_public_key(uint8_t *pk, const uint8_t *seed)
{
    uint8_t sk[MLDSA65_PRIVATE_KEY_BYTES];
    int ok = ml_dsa_65_keypair_internal(pk, sk, seed);
    OPENSSL_cleanse(sk, sizeof sk);
    return ok == 1 ? MESH_OK : MESH_REJECT;
}

mesh_status mesh_crypto_sign(uint8_t *sig, const uint8_t *seed, const uint8_t *msg,
                             uint32_t len)
{
    uint8_t pk[MLDSA65_PUBLIC_KEY_BYTES];
    uint8_t sk[MLDSA65_PRIVATE_KEY_BYTES];
    /* FIPS 204 domain separation: 0, the context length, the context. */
    uint8_t pre[2 + sizeof mesh_sign_context];
    uint8_t rnd[MLDSA65_SIGNATURE_SEED_BYTES];
    size_t sig_len = 0;
    int ok;

    pre[0] = 0;
    pre[1] = (uint8_t)sizeof mesh_sign_context;
    memcpy(pre + 2, mesh_sign_context, sizeof mesh_sign_context);
    /* ml_dsa_65_sign draws this itself and aborts when the generator fails.
     * Draw it here, so that a failure is a rejection and not a trap. */
    ok = RAND_bytes(rnd, sizeof rnd) == 1 &&
         ml_dsa_65_keypair_internal(pk, sk, seed) == 1 &&
         ml_dsa_65_sign_internal(sk, sig, &sig_len, msg, len, pre, sizeof pre, rnd) == 1 &&
         sig_len == MESH_SIG_SIZE;
    OPENSSL_cleanse(sk, sizeof sk);
    OPENSSL_cleanse(rnd, sizeof rnd);
    if (!ok) {
        OPENSSL_cleanse(sig, MESH_SIG_SIZE);
    }
    return ok ? MESH_OK : MESH_REJECT;
}

mesh_status mesh_crypto_verify(const uint8_t *pk, const uint8_t *msg, uint32_t len,
                               const uint8_t *sig)
{
    return ml_dsa_65_verify(pk, sig, MESH_SIG_SIZE, msg, len, mesh_sign_context,
                            sizeof mesh_sign_context) == 1
               ? MESH_OK
               : MESH_REJECT;
}
