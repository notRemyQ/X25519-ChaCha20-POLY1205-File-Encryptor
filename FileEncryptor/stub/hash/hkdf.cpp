/*
 * HKDF implementation using SHA-512
 * Based on RFC 5869
 * Fixed version - eliminates signed/unsigned warnings
 */

#include "hkdf.h"
#include "sha512.h"
#include <string.h>

#define SHA512_DIGEST_SIZE 64
#define SHA512_BLOCK_SIZE 128

 /*
  * HMAC-SHA512 implementation
  * HMAC(K, m) = H((K' ⊕ opad) || H((K' ⊕ ipad) || m))
  */
void HMAC_SHA512(const uint8_t* key, size_t key_len,
    const uint8_t* data, size_t data_len,
    uint8_t* output) {
    SHA512_State ctx;
    uint8_t k_ipad[SHA512_BLOCK_SIZE];
    uint8_t k_opad[SHA512_BLOCK_SIZE];
    uint8_t key_buf[SHA512_BLOCK_SIZE];
    uint8_t inner_hash[SHA512_DIGEST_SIZE];

    // If key is longer than block size, hash it first
    if (key_len > SHA512_BLOCK_SIZE) {
        SHA512_Simple(key, (int)key_len, key_buf);
        key = key_buf;
        key_len = SHA512_DIGEST_SIZE;
    }

    // Prepare padded key
    memset(k_ipad, 0x36, SHA512_BLOCK_SIZE);
    memset(k_opad, 0x5c, SHA512_BLOCK_SIZE);

    for (size_t i = 0; i < key_len; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    // Inner hash: H((K' ⊕ ipad) || m)
    SHA512_Init(&ctx);
    SHA512_Bytes(&ctx, k_ipad, (int)SHA512_BLOCK_SIZE);
    SHA512_Bytes(&ctx, data, (int)data_len);
    SHA512_Final(&ctx, inner_hash);

    // Outer hash: H((K' ⊕ opad) || inner_hash)
    SHA512_Init(&ctx);
    SHA512_Bytes(&ctx, k_opad, (int)SHA512_BLOCK_SIZE);
    SHA512_Bytes(&ctx, inner_hash, (int)SHA512_DIGEST_SIZE);
    SHA512_Final(&ctx, output);

    // Clean up sensitive data
    memset(k_ipad, 0, SHA512_BLOCK_SIZE);
    memset(k_opad, 0, SHA512_BLOCK_SIZE);
    memset(key_buf, 0, SHA512_BLOCK_SIZE);
    memset(inner_hash, 0, SHA512_DIGEST_SIZE);
}

/*
 * HKDF-Extract
 * PRK = HMAC-Hash(salt, IKM)
 */
void HKDF_SHA512_Extract(const uint8_t* salt, size_t salt_len,
    const uint8_t* ikm, size_t ikm_len,
    uint8_t* prk) {
    // If salt is not provided, use a string of zeros
    uint8_t zero_salt[SHA512_DIGEST_SIZE];
    if (salt == NULL || salt_len == 0) {
        memset(zero_salt, 0, SHA512_DIGEST_SIZE);
        salt = zero_salt;
        salt_len = SHA512_DIGEST_SIZE;
    }

    HMAC_SHA512(salt, salt_len, ikm, ikm_len, prk);
}

/*
 * HKDF-Expand
 * OKM = T(1) || T(2) || T(3) || ... || T(N)
 * where:
 *   T(0) = empty string
 *   T(i) = HMAC-Hash(PRK, T(i-1) || info || 0x0i)
 */
void HKDF_SHA512_Expand(const uint8_t* prk, size_t prk_len,
    const uint8_t* info, size_t info_len,
    uint8_t* okm, size_t okm_len) {
    uint8_t t[SHA512_DIGEST_SIZE];
    uint8_t counter = 1;
    size_t offset = 0;
    size_t t_len = 0;

    // Calculate number of iterations needed
    size_t n = (okm_len + SHA512_DIGEST_SIZE - 1) / SHA512_DIGEST_SIZE;

    if (n > 255) {
        // Output too long for HKDF
        return;
    }

    SHA512_State hmac_ctx;
    uint8_t k_ipad[SHA512_BLOCK_SIZE];
    uint8_t k_opad[SHA512_BLOCK_SIZE];
    uint8_t inner_hash[SHA512_DIGEST_SIZE];

    // Prepare HMAC key padding
    memset(k_ipad, 0x36, SHA512_BLOCK_SIZE);
    memset(k_opad, 0x5c, SHA512_BLOCK_SIZE);

    for (size_t i = 0; i < prk_len && i < SHA512_BLOCK_SIZE; i++) {
        k_ipad[i] ^= prk[i];
        k_opad[i] ^= prk[i];
    }

    for (size_t i = 0; i < n; i++) {
        // Inner hash: H((K' ⊕ ipad) || T(i-1) || info || counter)
        SHA512_Init(&hmac_ctx);
        SHA512_Bytes(&hmac_ctx, k_ipad, (int)SHA512_BLOCK_SIZE);

        if (i > 0) {
            SHA512_Bytes(&hmac_ctx, t, (int)t_len);
        }

        if (info != NULL && info_len > 0) {
            SHA512_Bytes(&hmac_ctx, info, (int)info_len);
        }

        SHA512_Bytes(&hmac_ctx, &counter, 1);
        SHA512_Final(&hmac_ctx, inner_hash);

        // Outer hash: H((K' ⊕ opad) || inner_hash)
        SHA512_Init(&hmac_ctx);
        SHA512_Bytes(&hmac_ctx, k_opad, (int)SHA512_BLOCK_SIZE);
        SHA512_Bytes(&hmac_ctx, inner_hash, (int)SHA512_DIGEST_SIZE);
        SHA512_Final(&hmac_ctx, t);

        t_len = SHA512_DIGEST_SIZE;

        // Copy the needed bytes to output
        size_t to_copy = (okm_len - offset < SHA512_DIGEST_SIZE) ?
            (okm_len - offset) : SHA512_DIGEST_SIZE;
        memcpy(okm + offset, t, to_copy);
        offset += to_copy;

        counter++;
    }

    // Clean up sensitive data
    memset(t, 0, SHA512_DIGEST_SIZE);
    memset(k_ipad, 0, SHA512_BLOCK_SIZE);
    memset(k_opad, 0, SHA512_BLOCK_SIZE);
    memset(inner_hash, 0, SHA512_DIGEST_SIZE);
}

/*
 * HKDF: Full key derivation (Extract + Expand)
 */
void HKDF_SHA512(const uint8_t* salt, size_t salt_len,
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* info, size_t info_len,
    uint8_t* okm, size_t okm_len) {
    uint8_t prk[SHA512_DIGEST_SIZE];

    // Extract
    HKDF_SHA512_Extract(salt, salt_len, ikm, ikm_len, prk);

    // Expand
    HKDF_SHA512_Expand(prk, SHA512_DIGEST_SIZE, info, info_len, okm, okm_len);

    // Clean up
    memset(prk, 0, SHA512_DIGEST_SIZE);
}