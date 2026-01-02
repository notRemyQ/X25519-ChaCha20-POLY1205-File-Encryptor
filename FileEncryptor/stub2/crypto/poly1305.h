#ifndef _POLY1305_H
#define _POLY1305_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

    /*
     * Poly1305 one-time authentication
     * Based on the Poly1305-AES construction by D. J. Bernstein
     */

    typedef struct {
        uint32_t r[5];      // r value (clamped)
        uint32_t h[5];      // accumulator
        uint32_t pad[4];    // pad value (from key)
        uint8_t buffer[16]; // input buffer
        size_t leftover;    // bytes in buffer
    } poly1305_context;

    /*
     * Initialize Poly1305 context with a 32-byte key
     * Key format: [r (16 bytes) | pad (16 bytes)]
     */
    void poly1305_init(poly1305_context* ctx, const uint8_t key[32]);

    /*
     * Update Poly1305 with message data
     * Can be called multiple times
     */
    void poly1305_update(poly1305_context* ctx, const uint8_t* m, size_t bytes);

    /*
     * Finalize Poly1305 and output 16-byte tag
     */
    void poly1305_finish(poly1305_context* ctx, uint8_t mac[16]);

    /*
     * One-shot Poly1305 authentication
     */
    void poly1305_auth(uint8_t mac[16], const uint8_t* m, size_t bytes, const uint8_t key[32]);

    /*
     * Verify a Poly1305 tag (constant-time comparison)
     * Returns 1 if valid, 0 if invalid
     */
    int poly1305_verify(const uint8_t mac1[16], const uint8_t mac2[16]);

#ifdef __cplusplus
}
#endif

#endif /* _POLY1305_H */