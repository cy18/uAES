/* MIT License. Copyright (c) 2026 Yu Chen. See ../LICENSE. */
#ifndef UAES_TEST_KEY_H_
#define UAES_TEST_KEY_H_

#include "uaes.h"
#include <string.h>

// Test vectors store keys as byte strings. The caller owns the prepared key.
static inline bool InitTestKey(UAES_AES_Ctx_t *ctx, const uint8_t *raw, size_t len)
{
#if UAES_ENABLE_128
    if (len == 16u) {
        UAES_Key128_t key;
        (void)memcpy(key.bytes, raw, sizeof(key.bytes));
        UAES_KeyInit128(ctx, &key);
        return true;
    }
#endif
#if UAES_ENABLE_192
    if (len == 24u) {
        UAES_Key192_t key;
        (void)memcpy(key.bytes, raw, sizeof(key.bytes));
        UAES_KeyInit192(ctx, &key);
        return true;
    }
#endif
#if UAES_ENABLE_256
    if (len == 32u) {
        UAES_Key256_t key;
        (void)memcpy(key.bytes, raw, sizeof(key.bytes));
        UAES_KeyInit256(ctx, &key);
        return true;
    }
#endif
    return false;
}

#endif
