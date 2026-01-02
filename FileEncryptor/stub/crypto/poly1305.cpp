/*
 * Poly1305 one-time authentication
 * Implementation based on the public domain code by Andrew Moon (floodyberry)
 * Adapted for Windows with proper constant-time operations
 */

#include "poly1305.h"
#include <string.h>

 // Load 32-bit little-endian value
static uint32_t U8TO32_LE(const uint8_t* p) {
    return (((uint32_t)(p[0])) |
        ((uint32_t)(p[1]) << 8) |
        ((uint32_t)(p[2]) << 16) |
        ((uint32_t)(p[3]) << 24));
}

// Store 32-bit value as little-endian
static void U32TO8_LE(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

// Multiply two 32-bit values and add to 64-bit accumulator
static uint64_t mul32x32_64(uint32_t a, uint32_t b) {
    return ((uint64_t)a) * b;
}

void poly1305_init(poly1305_context* ctx, const uint8_t key[32]) {
    // r &= 0xffffffc0ffffffc0ffffffc0fffffff (clamping)
    ctx->r[0] = (U8TO32_LE(&key[0])) & 0x3ffffff;
    ctx->r[1] = (U8TO32_LE(&key[3]) >> 2) & 0x3ffff03;
    ctx->r[2] = (U8TO32_LE(&key[6]) >> 4) & 0x3ffc0ff;
    ctx->r[3] = (U8TO32_LE(&key[9]) >> 6) & 0x3f03fff;
    ctx->r[4] = (U8TO32_LE(&key[12]) >> 8) & 0x00fffff;

    // pad
    ctx->pad[0] = U8TO32_LE(&key[16]);
    ctx->pad[1] = U8TO32_LE(&key[20]);
    ctx->pad[2] = U8TO32_LE(&key[24]);
    ctx->pad[3] = U8TO32_LE(&key[28]);

    // accumulator
    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->h[3] = 0;
    ctx->h[4] = 0;

    ctx->leftover = 0;
}

static void poly1305_blocks(poly1305_context* ctx, const uint8_t* m, size_t bytes) {
    const uint32_t hibit = (ctx->leftover == 0) ? (1 << 24) : 0;
    uint32_t r0, r1, r2, r3, r4;
    uint32_t s1, s2, s3, s4;
    uint32_t h0, h1, h2, h3, h4;
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    r0 = ctx->r[0];
    r1 = ctx->r[1];
    r2 = ctx->r[2];
    r3 = ctx->r[3];
    r4 = ctx->r[4];

    s1 = r1 * 5;
    s2 = r2 * 5;
    s3 = r3 * 5;
    s4 = r4 * 5;

    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    while (bytes >= 16) {
        // h += m[i]
        h0 += (U8TO32_LE(&m[0])) & 0x3ffffff;
        h1 += (U8TO32_LE(&m[3]) >> 2) & 0x3ffffff;
        h2 += (U8TO32_LE(&m[6]) >> 4) & 0x3ffffff;
        h3 += (U8TO32_LE(&m[9]) >> 6) & 0x3ffffff;
        h4 += (U8TO32_LE(&m[12]) >> 8) | hibit;

        // h *= r
        d0 = mul32x32_64(h0, r0) + mul32x32_64(h1, s4) + mul32x32_64(h2, s3) +
            mul32x32_64(h3, s2) + mul32x32_64(h4, s1);
        d1 = mul32x32_64(h0, r1) + mul32x32_64(h1, r0) + mul32x32_64(h2, s4) +
            mul32x32_64(h3, s3) + mul32x32_64(h4, s2);
        d2 = mul32x32_64(h0, r2) + mul32x32_64(h1, r1) + mul32x32_64(h2, r0) +
            mul32x32_64(h3, s4) + mul32x32_64(h4, s3);
        d3 = mul32x32_64(h0, r3) + mul32x32_64(h1, r2) + mul32x32_64(h2, r1) +
            mul32x32_64(h3, r0) + mul32x32_64(h4, s4);
        d4 = mul32x32_64(h0, r4) + mul32x32_64(h1, r3) + mul32x32_64(h2, r2) +
            mul32x32_64(h3, r1) + mul32x32_64(h4, r0);

        // (partial) h %= p
        c = (uint32_t)(d0 >> 26);
        h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c;
        c = (uint32_t)(d1 >> 26);
        h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c;
        c = (uint32_t)(d2 >> 26);
        h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c;
        c = (uint32_t)(d3 >> 26);
        h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c;
        c = (uint32_t)(d4 >> 26);
        h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5;
        c = (h0 >> 26);
        h0 = h0 & 0x3ffffff;
        h1 += c;

        m += 16;
        bytes -= 16;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

void poly1305_update(poly1305_context* ctx, const uint8_t* m, size_t bytes) {
    size_t i;

    // Handle leftover
    if (ctx->leftover) {
        size_t want = (16 - ctx->leftover);
        if (want > bytes)
            want = bytes;
        for (i = 0; i < want; i++)
            ctx->buffer[ctx->leftover + i] = m[i];
        bytes -= want;
        m += want;
        ctx->leftover += want;
        if (ctx->leftover < 16)
            return;
        poly1305_blocks(ctx, ctx->buffer, 16);
        ctx->leftover = 0;
    }

    // Process full blocks
    if (bytes >= 16) {
        size_t want = (bytes & ~(size_t)0xf);
        poly1305_blocks(ctx, m, want);
        m += want;
        bytes -= want;
    }

    // Store leftover
    if (bytes) {
        for (i = 0; i < bytes; i++)
            ctx->buffer[ctx->leftover + i] = m[i];
        ctx->leftover += bytes;
    }
}

void poly1305_finish(poly1305_context* ctx, uint8_t mac[16]) {
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4;
    uint64_t f;
    uint32_t mask;

    // Process the remaining block
    if (ctx->leftover) {
        size_t i = ctx->leftover;
        ctx->buffer[i++] = 1;
        for (; i < 16; i++)
            ctx->buffer[i] = 0;
        poly1305_blocks(ctx, ctx->buffer, 16);
    }

    // Fully carry h
    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    c = h1 >> 26;
    h1 = h1 & 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 = h2 & 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 = h3 & 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 = h4 & 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 = h0 & 0x3ffffff;
    h1 += c;

    // Compute h + -p
    g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    g4 = h4 + c - (1 << 26);

    // Select h if h < p, or h + -p if h >= p
    mask = (g4 >> ((sizeof(uint32_t) * 8) - 1)) - 1;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    // h = h % (2^128)
    h0 = ((h0) | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

    // mac = (h + pad) % (2^128)
    f = (uint64_t)h0 + ctx->pad[0];
    h0 = (uint32_t)f;
    f = (uint64_t)h1 + ctx->pad[1] + (f >> 32);
    h1 = (uint32_t)f;
    f = (uint64_t)h2 + ctx->pad[2] + (f >> 32);
    h2 = (uint32_t)f;
    f = (uint64_t)h3 + ctx->pad[3] + (f >> 32);
    h3 = (uint32_t)f;

    U32TO8_LE(&mac[0], h0);
    U32TO8_LE(&mac[4], h1);
    U32TO8_LE(&mac[8], h2);
    U32TO8_LE(&mac[12], h3);

    // Zero out the state
    memset(ctx, 0, sizeof(poly1305_context));
}

void poly1305_auth(uint8_t mac[16], const uint8_t* m, size_t bytes, const uint8_t key[32]) {
    poly1305_context ctx;
    poly1305_init(&ctx, key);
    poly1305_update(&ctx, m, bytes);
    poly1305_finish(&ctx, mac);
}

// Constant-time comparison
int poly1305_verify(const uint8_t mac1[16], const uint8_t mac2[16]) {
    uint32_t dif = 0;
    for (int i = 0; i < 16; i++) {
        dif |= (mac1[i] ^ mac2[i]);
    }
    dif = (dif - 1) >> 31;
    return (dif & 1);
}