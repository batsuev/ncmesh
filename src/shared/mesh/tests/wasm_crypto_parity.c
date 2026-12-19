/* Thin WASM export shim over src/backend_wasm.c for differential parity and
   RNG fault-injection tests (driven by tests/wasm_crypto_parity.mjs and
   tests/crypto_parity.rs). */
#include <stdint.h>

#include "mesh/crypto.h"

/* Scratch memory owned by the WASM module so JS needs no allocator. */
static uint8_t scratch[131072];

uint8_t *p_buf(void) { return scratch; }
uint32_t p_buf_len(void) { return (uint32_t)(sizeof scratch); }

void p_sha384(uint32_t out_off, uint32_t data_off, uint32_t len)
{
    mesh_crypto_sha384(scratch + out_off, scratch + data_off, len);
}

void p_sha384_2(uint32_t out_off, uint32_t a_off, uint32_t a_len,
                uint32_t b_off, uint32_t b_len)
{
    mesh_crypto_sha384_2(scratch + out_off, scratch + a_off, a_len,
                         scratch + b_off, b_len);
}

void p_hmac_sha384(uint32_t out_off, uint32_t key_off, uint32_t key_len,
                   uint32_t data_off, uint32_t data_len)
{
    mesh_crypto_hmac_sha384(scratch + out_off, scratch + key_off, key_len,
                            scratch + data_off, data_len);
}

int p_aead_seal(uint32_t out_off, uint32_t key_off, uint32_t nonce_off,
                uint32_t aad_off, uint32_t aad_len, uint32_t pt_off,
                uint32_t pt_len)
{
    return (int)mesh_crypto_aead_seal(scratch + out_off, scratch + key_off,
                                      scratch + nonce_off, scratch + aad_off,
                                      aad_len, scratch + pt_off, pt_len);
}

int p_aead_open(uint32_t out_off, uint32_t key_off, uint32_t nonce_off,
                uint32_t aad_off, uint32_t aad_len, uint32_t ct_off,
                uint32_t pt_len)
{
    return (int)mesh_crypto_aead_open(scratch + out_off, scratch + key_off,
                                      scratch + nonce_off, scratch + aad_off,
                                      aad_len, scratch + ct_off, pt_len);
}

int p_equal(uint32_t a_off, uint32_t b_off, uint32_t n)
{
    return mesh_crypto_equal(scratch + a_off, scratch + b_off, n);
}

void p_wipe(uint32_t off, uint32_t n)
{
    mesh_crypto_wipe(scratch + off, n);
}

int p_random(uint32_t out_off, uint32_t n)
{
    return (int)mesh_crypto_random(scratch + out_off, n);
}

int p_kem_keygen(uint32_t ek_off, uint32_t dk_off)
{
    return (int)mesh_crypto_kem_keygen(scratch + ek_off, scratch + dk_off);
}

int p_kem_identity(uint32_t ek_off, uint32_t dk_off, uint32_t root_off)
{
    return (int)mesh_crypto_kem_identity(scratch + ek_off, scratch + dk_off,
                                         scratch + root_off);
}

int p_kem_encaps(uint32_t ct_off, uint32_t ss_off, uint32_t ek_off)
{
    return (int)mesh_crypto_kem_encaps(scratch + ct_off, scratch + ss_off,
                                       scratch + ek_off);
}

int p_kem_decaps(uint32_t ss_off, uint32_t ct_off, uint32_t dk_off)
{
    return (int)mesh_crypto_kem_decaps(scratch + ss_off, scratch + ct_off,
                                       scratch + dk_off);
}

int p_sign_public_key(uint32_t pk_off, uint32_t seed_off)
{
    return (int)mesh_crypto_sign_public_key(scratch + pk_off, scratch + seed_off);
}

int p_sign(uint32_t sig_off, uint32_t seed_off, uint32_t msg_off, uint32_t len)
{
    return (int)mesh_crypto_sign(scratch + sig_off, scratch + seed_off,
                                 scratch + msg_off, len);
}

int p_verify(uint32_t pk_off, uint32_t msg_off, uint32_t len, uint32_t sig_off)
{
    return (int)mesh_crypto_verify(scratch + pk_off, scratch + msg_off, len,
                                   scratch + sig_off);
}
