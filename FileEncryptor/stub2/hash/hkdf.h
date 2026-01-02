#ifndef _HKDF_H
#define _HKDF_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

    /*
     * HKDF (HMAC-based Key Derivation Function) as defined in RFC 5869
     * Using SHA-512 as the hash function
     */

     // HMAC-SHA512 function
    void HMAC_SHA512(const uint8_t* key, size_t key_len,
        const uint8_t* data, size_t data_len,
        uint8_t* output);

    // HKDF-Extract: Extracts a pseudorandom key from input key material
    void HKDF_SHA512_Extract(const uint8_t* salt, size_t salt_len,
        const uint8_t* ikm, size_t ikm_len,
        uint8_t* prk);

    // HKDF-Expand: Expands the pseudorandom key to desired length
    void HKDF_SHA512_Expand(const uint8_t* prk, size_t prk_len,
        const uint8_t* info, size_t info_len,
        uint8_t* okm, size_t okm_len);

    // HKDF: Full key derivation (Extract + Expand)
    void HKDF_SHA512(const uint8_t* salt, size_t salt_len,
        const uint8_t* ikm, size_t ikm_len,
        const uint8_t* info, size_t info_len,
        uint8_t* okm, size_t okm_len);

#ifdef __cplusplus
}
#endif

#endif /* _HKDF_H */