#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bits;
    uint8_t  buf[64];
    size_t   len;
} jcl_sha256_ctx;

void jcl_sha256_init(jcl_sha256_ctx *c);
void jcl_sha256_update(jcl_sha256_ctx *c, const void *data, size_t n);
void jcl_sha256_final(jcl_sha256_ctx *c, uint8_t out[32]);

void jcl_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]);
