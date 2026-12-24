/* MIT License. Copyright (c) 2026 Yu Chen. See ../LICENSE. */
#include "uaes.h"
#include "test_key.h"
#include <stdio.h>
#include <string.h>

static unsigned self_copies;
static unsigned failures;
static unsigned checks;

/* Only uaes.c is compiled with memcpy=UAES_TestMemcpy. This observes the
 * invalid request without actually executing an overlapping library copy. */
void *UAES_TestMemcpy(void *dest, const void *source, size_t len)
{
    if (len != 0u && dest == source) {
        ++self_copies;
        return dest;
    }
    return memcpy(dest, source, len);
}

static void Check(int condition)
{
    ++checks;
    if (!condition) {
        ++failures;
    }
}

int main(void)
{
    uint8_t key[32] = {0};
    uint8_t iv[16] = {0};
    uint8_t input[16] = {0};
    uint8_t output[16];
    uint8_t saved_output[16];
    UAES_CBC_Ctx_t ctx;
    unsigned char saved_ctx[sizeof(ctx)];
    const size_t key_lengths[] = {16u, 24u, 32u};

    for (size_t i = 0u; i < 3u; ++i) {
        UAES_AES_Ctx_t aes;
        Check(InitTestKey(&aes, key, key_lengths[i]));
        memset(output, 0xa5, sizeof(output));
        memcpy(saved_output, output, sizeof(output));
        /* Initialize padding too, so the complete-context no-op check is valid. */
        memset(&ctx, 0, sizeof(ctx));
        Check(UAES_CBC_Init(&ctx, &aes, iv));
        memcpy(saved_ctx, &ctx, sizeof(ctx));
        UAES_CBC_Encrypt(&ctx, input, output, 0u);
        Check(memcmp(saved_ctx, &ctx, sizeof(ctx)) == 0);
        Check(memcmp(saved_output, output, sizeof(output)) == 0);

        UAES_CBC_Encrypt(&ctx, input, output, sizeof(input));
        memcpy(saved_ctx, &ctx, sizeof(ctx));
        memcpy(saved_output, output, sizeof(output));
        UAES_CBC_Encrypt(&ctx, output, output, 0u);
        Check(memcmp(saved_ctx, &ctx, sizeof(ctx)) == 0);
        Check(memcmp(saved_output, output, sizeof(output)) == 0);
        UAES_CBC_Decrypt(&ctx, input, output, 0u);
        Check(memcmp(saved_ctx, &ctx, sizeof(ctx)) == 0);
        Check(memcmp(saved_output, output, sizeof(output)) == 0);

        Check(UAES_CBC_SimpleEncrypt(&aes, iv, input, output, 0u));
        Check(memcmp(saved_output, output, sizeof(output)) == 0);
        Check(UAES_CBC_SimpleDecrypt(&aes, iv, output, output, 0u));
        Check(memcmp(saved_output, output, sizeof(output)) == 0);

        Check(UAES_CBC_Init(&ctx, &aes, iv));
        UAES_CBC_Decrypt(&ctx, output, output, sizeof(output));
        Check(memcmp(input, output, sizeof(output)) == 0);
    }
    Check(self_copies == 0u);
    printf("CBC zero length: checks=%u failures=%u self_copies=%u\n",
           checks, failures, self_copies);
    return failures == 0u ? 0 : 1;
}
