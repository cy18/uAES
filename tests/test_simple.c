/*
 * MIT License
 *
 * Copyright (c) 2023 Yu Chen (thecy18@gmail.com)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * github.com/cy18/uAES
 *
 */

#include "uaes.h"
#include "test_key.h"

#include "test_port.h"

#include <stdbool.h>
#include <stdio.h> // cppcheck-suppress misra-c2012-21.6 ; supprssed for testing
#include <stdlib.h>
#include <string.h>

static size_t s_pass_num = 0u;
static size_t s_fail_num = 0u;

#define TEST_DATA_MAX_LEN 64u

#if UAES_ENABLE_ECB || UAES_ENABLE_CBC || UAES_ENABLE_CFB \
    || UAES_ENABLE_CTR || UAES_ENABLE_OFB || UAES_ENABLE_CCM || UAES_ENABLE_GCM
static bool CheckTestDataLength(size_t data_len)
{
    if (data_len > TEST_DATA_MAX_LEN) {
        UAES_TP_LogNumber("Test data is too long:", (int32_t)data_len);
        s_fail_num++;
        return false;
    }
    return true;
}
#endif

static void CheckData(const uint8_t *expected,
                      const uint8_t *actual,
                      size_t len,
                      const char *msg)
{
    if (memcmp(expected, actual, len) != 0) {
        UAES_TP_LogString("CheckData failed:", msg);
        UAES_TP_LogBytes("Expected data:", expected, len);
        UAES_TP_LogBytes("  Actual data:", actual, len);
        s_fail_num++;
    } else {
        s_pass_num++;
    }
}

static void CheckCondition(bool condition, const char *msg)
{
    if (condition) {
        s_pass_num++;
    } else {
        UAES_TP_LogString("CheckCondition failed:", msg);
        s_fail_num++;
    }
}

#if UAES_ENABLE_CCM || UAES_ENABLE_GCM
// Select a key size that is available in single-key CI configurations.
#if UAES_ENABLE_128
#define AUTH_TEST_KEY_LEN 16u
#elif UAES_ENABLE_192
#define AUTH_TEST_KEY_LEN 24u
#else
#define AUTH_TEST_KEY_LEN 32u
#endif
static const uint8_t AUTH_TEST_KEY[AUTH_TEST_KEY_LEN] = { 0u };

static void CheckDataAndTag(const uint8_t *expected,
                            const uint8_t *actual,
                            size_t len,
                            const uint8_t *expected_tag,
                            const uint8_t *actual_tag,
                            size_t tag_len,
                            const char *msg)
{
    (void)CheckData; // Workaround for unused function warning
    if (memcmp(expected, actual, len) != 0) {
        UAES_TP_LogString("CheckDataAndTag failed:", msg);
        UAES_TP_LogBytes("Expected data:", expected, len);
        UAES_TP_LogBytes("  Actual data:", actual, len);
        s_fail_num++;
    } else if (memcmp(expected_tag, actual_tag, tag_len) != 0) {
        UAES_TP_LogString("CheckDataAndTag failed:", msg);
        UAES_TP_LogBytes("Expected tag:", expected_tag, tag_len);
        UAES_TP_LogBytes("  Actual tag:", actual_tag, tag_len);
        s_fail_num++;
    } else {
        s_pass_num++;
    }
}
#endif

#if UAES_ENABLE_ECB

static void TestEcbCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *IN,
                        const uint8_t *OUT,
                        size_t data_len)
{
    uint8_t result[TEST_DATA_MAX_LEN];
    if (!CheckTestDataLength(data_len)) {
        return;
    }
    // Encrypt
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_ECB_Encrypt(&aes, IN, result, data_len),
                   "UAES_ECB_Encrypt");
    CheckData(OUT, result, data_len, "UAES_ECB_Encrypt");
    CheckCondition(UAES_ECB_Decrypt(&aes, OUT, result, data_len),
                   "UAES_ECB_Decrypt");
    CheckData(IN, result, data_len, "UAES_ECB_Decrypt");
}

static void TestECB(void)
{
#if UAES_ENABLE_256
    uint8_t const KEY256[] = { 0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
                               0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
                               0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
                               0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 };
    uint8_t const OUT256[] = { 0xf3, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c,
                               0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1, 0x81, 0xf8 };
#endif
#if UAES_ENABLE_192
    uint8_t const KEY192[] = { 0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
                               0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
                               0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b };
    uint8_t const OUT192[] = { 0xbd, 0x33, 0x4f, 0x1d, 0x6e, 0x45, 0xf2, 0x5f,
                               0xf7, 0x12, 0xa2, 0x14, 0x57, 0x1f, 0xa5, 0xcc };
#endif
#if UAES_ENABLE_128
    uint8_t const KEY128[] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                               0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    uint8_t const OUT128[] = { 0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
                               0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97 };
#endif
    uint8_t const IN[] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                           0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };
#if UAES_ENABLE_256
    TestEcbCase(KEY256, sizeof(KEY256), IN, OUT256, sizeof(IN));
#endif
#if UAES_ENABLE_192
    TestEcbCase(KEY192, sizeof(KEY192), IN, OUT192, sizeof(IN));
#endif
#if UAES_ENABLE_128
    TestEcbCase(KEY128, sizeof(KEY128), IN, OUT128, sizeof(IN));
#endif
}
#endif // UAES_ENABLE_ECB

#if UAES_ENABLE_CBC

static void TestCbcCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *IV,
                        size_t iv_len,
                        const uint8_t *IN,
                        const uint8_t *OUT,
                        size_t data_len)
{
    (void)iv_len;
    UAES_CBC_Ctx_t ctx;
    uint8_t result[TEST_DATA_MAX_LEN];
    if (!CheckTestDataLength(data_len)) {
        return;
    }
    // Encrypt
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CBC_Init(&ctx, &aes, IV), "UAES_CBC_Init");
    (void)memcpy(result, IN, data_len);
    UAES_CBC_Encrypt(&ctx, result, result, data_len);
    CheckData(OUT, result, data_len, "UAES_CBC_Encrypt");
    CheckCondition(UAES_CBC_SimpleEncrypt(&aes, IV, IN, result, data_len),
                   "UAES_CBC_SimpleEncrypt");
    CheckData(OUT, result, data_len, "UAES_CBC_SimpleEncrypt");
    // Decrypt
    CheckCondition(UAES_CBC_Init(&ctx, &aes, IV), "UAES_CBC_Init");
    (void)memcpy(result, OUT, data_len);
    UAES_CBC_Decrypt(&ctx, result, result, data_len);
    CheckData(IN, result, data_len, "UAES_CBC_Decrypt");
    CheckCondition(UAES_CBC_SimpleDecrypt(&aes, IV, OUT, result, data_len),
                   "UAES_CBC_SimpleDecrypt");
    CheckData(IN, result, data_len, "UAES_CBC_SimpleDecrypt");
}

static void TestCBC(void)
{
#if UAES_ENABLE_256
    const uint8_t KEY256[] = { 0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
                               0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
                               0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
                               0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 };
    const uint8_t OUT256[64u] = {
        0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab,
        0xfb, 0x5f, 0x7b, 0xfb, 0xd6, 0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb,
        0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70, 0x2c, 0x7d, 0x39,
        0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30, 0xe2, 0x63,
        0x04, 0x23, 0x14, 0x61, 0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9,
        0xfc, 0xda, 0x6c, 0x19, 0x07, 0x8c, 0x6a, 0x9d, 0x1b
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[] = { 0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
                               0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
                               0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b };
    const uint8_t OUT192[64u] = {
        0x4f, 0x02, 0x1d, 0xb2, 0x43, 0xbc, 0x63, 0x3d, 0x71, 0x78, 0x18,
        0x3a, 0x9f, 0xa0, 0x71, 0xe8, 0xb4, 0xd9, 0xad, 0xa9, 0xad, 0x7d,
        0xed, 0xf4, 0xe5, 0xe7, 0x38, 0x76, 0x3f, 0x69, 0x14, 0x5a, 0x57,
        0x1b, 0x24, 0x20, 0x12, 0xfb, 0x7a, 0xe0, 0x7f, 0xa9, 0xba, 0xac,
        0x3d, 0xf1, 0x02, 0xe0, 0x08, 0xb0, 0xe2, 0x79, 0x88, 0x59, 0x88,
        0x81, 0xd9, 0x20, 0xa9, 0xe6, 0x4f, 0x56, 0x15, 0xcd
    };
#endif
#if UAES_ENABLE_128
    const uint8_t KEY128[] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                               0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    const uint8_t OUT128[64u] = {
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e,
        0x9b, 0x12, 0xe9, 0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72,
        0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2, 0x73,
        0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16, 0xe6, 0x9e,
        0x22, 0x22, 0x95, 0x16, 0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac,
        0x09, 0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7
    };
#endif
    const uint8_t IV[16u] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                              0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    const uint8_t IN[64u] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                              0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
                              0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
                              0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
                              0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
                              0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
                              0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
                              0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10 };
#if UAES_ENABLE_256
    TestCbcCase(KEY256, sizeof(KEY256), IV, sizeof(IV), IN, OUT256, sizeof(IN));
#endif
#if UAES_ENABLE_192
    TestCbcCase(KEY192, sizeof(KEY192), IV, sizeof(IV), IN, OUT192, sizeof(IN));
#endif
#if UAES_ENABLE_128
    TestCbcCase(KEY128, sizeof(KEY128), IV, sizeof(IV), IN, OUT128, sizeof(IN));
#endif
}
#endif // UAES_ENABLE_CBC

#if UAES_ENABLE_CFB

static void TestCfbCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *IV,
                        const uint8_t *PT,
                        const uint8_t *CT,
                        size_t data_len,
                        uint8_t segment_size)
{
    uint8_t result[TEST_DATA_MAX_LEN];
    UAES_CFB_Ctx_t ctx;
    if (!CheckTestDataLength(data_len)) {
        return;
    }

    // Encrypt whole array at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CFB_Init(&ctx, &aes, segment_size, IV), "UAES_CFB_Init");
    UAES_CFB_Encrypt(&ctx, PT, result, data_len);
    CheckData(CT, result, data_len, "UAES_CFB_Encrypt");
    CheckCondition(UAES_CFB_SimpleEncrypt(&aes, segment_size, IV, PT, result,
                                          data_len),
                   "UAES_CFB_SimpleEncrypt");
    CheckData(CT, result, data_len, "UAES_CFB_SimpleEncrypt");
    // Encrypt the array by random chunks
    CheckCondition(UAES_CFB_Init(&ctx, &aes, segment_size, IV), "UAES_CFB_Init");
    size_t pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CFB_Encrypt(&ctx, &PT[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(CT, result, data_len, "UAES_CFB_Encrypt by chunk");
    // Decrypt whole array at once
    CheckCondition(UAES_CFB_Init(&ctx, &aes, segment_size, IV), "UAES_CFB_Init");
    UAES_CFB_Decrypt(&ctx, CT, result, data_len);
    CheckData(PT, result, data_len, "UAES_CFB_Decrypt");
    CheckCondition(UAES_CFB_SimpleDecrypt(&aes, segment_size, IV, CT, result,
                                          data_len),
                   "UAES_CFB_SimpleDecrypt");
    CheckData(PT, result, data_len, "UAES_CFB_SimpleDecrypt");
    // Decrypt the array by random chunks
    CheckCondition(UAES_CFB_Init(&ctx, &aes, segment_size, IV), "UAES_CFB_Init");
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CFB_Decrypt(&ctx, &CT[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(PT, result, data_len, "UAES_CFB_Decrypt");
}

static void TestCfb(void)
{
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0x63, 0x99, 0xc1, 0xdc, 0x06, 0x8b, 0xa3, 0x50,
        0x98, 0x45, 0x62, 0x8f, 0xa9, 0xed, 0x1a, 0x96,
    };
    const uint8_t CT_8_128[64] = {
        0x0d, 0x63, 0x1b, 0x7d, 0x24, 0x29, 0x81, 0x4e, 0x10, 0x75, 0x88,
        0xa5, 0x82, 0x6f, 0xb7, 0x50, 0x0b, 0x04, 0xf7, 0xed, 0x70, 0x3c,
        0x96, 0x9f, 0xd1, 0xab, 0x13, 0xb1, 0x42, 0xe6, 0x92, 0x25, 0x7d,
        0x0e, 0x61, 0x8b, 0x91, 0xe5, 0x7a, 0xd6, 0x1c, 0x7c, 0x3b, 0xa7,
        0x5a, 0xd9, 0xe5, 0x3c, 0xe0, 0x77, 0x7a, 0x8e, 0x4d, 0x66, 0xb7,
        0x23, 0xd8, 0x20, 0x63, 0x97, 0xae, 0x7d, 0x48, 0x6b,
    };
    const uint8_t CT_32_128[64] = {
        0x0d, 0x57, 0xef, 0x13, 0x23, 0xe9, 0x69, 0x02, 0xe2, 0x63, 0x5a,
        0x8b, 0x7b, 0x8c, 0xa7, 0xb5, 0x12, 0x9d, 0xe2, 0x0f, 0xba, 0xd4,
        0x39, 0x07, 0x42, 0xd4, 0xf7, 0x8f, 0xc8, 0x4d, 0xc2, 0xdd, 0x64,
        0xb0, 0x3c, 0x61, 0x2d, 0x05, 0x29, 0x68, 0xf5, 0xdd, 0x6a, 0xd1,
        0xca, 0x31, 0x75, 0xc8, 0x21, 0x12, 0x2a, 0xfb, 0xbb, 0x90, 0x63,
        0x4d, 0x93, 0x1b, 0x46, 0x8b, 0x98, 0x10, 0x76, 0x44,
    };
    const uint8_t CT_128_128[64] = {
        0x0d, 0x57, 0xef, 0x13, 0x36, 0x5a, 0x9a, 0x7f, 0x9a, 0xdc, 0x02,
        0x55, 0xb1, 0x9c, 0xdc, 0x89, 0x4c, 0xe0, 0xdc, 0x56, 0xb8, 0xc5,
        0x0d, 0x16, 0x37, 0xd4, 0x21, 0x0a, 0xce, 0x3c, 0x08, 0x3f, 0xd7,
        0xb7, 0xc5, 0x15, 0x8f, 0xf3, 0xb6, 0xa0, 0x98, 0x28, 0x55, 0x15,
        0x5e, 0xb1, 0xf6, 0x17, 0x7c, 0x16, 0x35, 0xd8, 0xd2, 0x8d, 0xc8,
        0xf3, 0x58, 0xcc, 0x53, 0x92, 0xcc, 0x15, 0xc0, 0x41,
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0x64, 0xb9, 0x56, 0x37, 0x53, 0x2f, 0x5c, 0x0e, 0x25, 0xb1, 0x9d, 0x36,
        0x4f, 0xb2, 0x27, 0x3e, 0xe1, 0x6a, 0x8c, 0x2f, 0x2c, 0x22, 0x51, 0x87,
    };
    const uint8_t CT_8_192[64] = {
        0x12, 0x59, 0x35, 0x8c, 0x71, 0x41, 0x72, 0x7e, 0x50, 0xf3, 0x6b,
        0x25, 0x48, 0x27, 0x91, 0x88, 0x5e, 0x53, 0xb6, 0x8f, 0x3c, 0x09,
        0xfc, 0xc0, 0x9e, 0x01, 0x76, 0x8b, 0x63, 0x04, 0x87, 0xee, 0xab,
        0xe7, 0xbb, 0x57, 0x78, 0x2b, 0xa9, 0x7d, 0x80, 0x11, 0x59, 0x4b,
        0x62, 0x43, 0x6c, 0xef, 0xbc, 0x7b, 0x56, 0x8b, 0x4e, 0x77, 0x80,
        0xdc, 0xbf, 0x88, 0x0c, 0xad, 0x27, 0x1c, 0xe6, 0x5a,
    };
    const uint8_t CT_32_192[64] = {
        0x12, 0x5b, 0x26, 0x48, 0x2a, 0x26, 0x3b, 0xce, 0x13, 0xc6, 0xbd,
        0x1e, 0xde, 0xa0, 0x8b, 0x1d, 0xba, 0xa0, 0xc6, 0xaa, 0x4d, 0x16,
        0x87, 0xef, 0x26, 0x14, 0x40, 0x1f, 0x2d, 0xbd, 0x10, 0xd3, 0xac,
        0x58, 0x48, 0xd6, 0x6c, 0x37, 0x3c, 0x8d, 0xb9, 0x7e, 0x0d, 0xee,
        0x0e, 0x13, 0x0f, 0x41, 0x44, 0x4e, 0xfa, 0xc7, 0xad, 0x56, 0xd0,
        0x38, 0x83, 0xbe, 0x37, 0xdb, 0x52, 0xed, 0xf4, 0xda,
    };
    const uint8_t CT_128_192[64] = {
        0x12, 0x5b, 0x26, 0x48, 0x2d, 0x63, 0x86, 0xc6, 0x54, 0xfe, 0x23,
        0x03, 0xaf, 0x0f, 0xf8, 0x3b, 0x5c, 0xc5, 0x05, 0x95, 0x17, 0x36,
        0x64, 0x26, 0x49, 0x75, 0x6a, 0x5e, 0xdc, 0x6b, 0x09, 0xf1, 0x7b,
        0x6f, 0x64, 0x54, 0xc8, 0xd1, 0xf1, 0x42, 0x69, 0xd1, 0x12, 0x20,
        0xbf, 0x19, 0x30, 0x48, 0x2d, 0x1a, 0xfc, 0x36, 0x48, 0x84, 0x09,
        0x30, 0xaf, 0x50, 0x51, 0xa3, 0x6d, 0x9e, 0xcb, 0x5e,
    };
#endif
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0x0b, 0xd1, 0x68, 0xa5, 0x28, 0xb9, 0xdc, 0xc0, 0x99, 0xfa, 0xea,
        0x3f, 0x12, 0xad, 0x0e, 0x7b, 0xa2, 0xf9, 0xd5, 0x2e, 0x04, 0xb9,
        0x27, 0x1b, 0x7d, 0x79, 0x10, 0x34, 0xd1, 0x24, 0x0e, 0xcc,
    };
    const uint8_t CT_8_256[64] = {
        0xc9, 0x25, 0x0e, 0x42, 0xa5, 0xf3, 0xcc, 0x7e, 0x9c, 0x45, 0xa4,
        0x15, 0x95, 0x56, 0xfc, 0x6d, 0x2d, 0x35, 0xa2, 0xaf, 0xf5, 0x93,
        0x83, 0x2b, 0x55, 0x38, 0xa1, 0xcc, 0xdb, 0x41, 0x04, 0xb2, 0xfa,
        0xc2, 0xb0, 0xa0, 0x4c, 0xec, 0x5d, 0x3f, 0x07, 0xda, 0xfd, 0x32,
        0x60, 0x29, 0x17, 0xc2, 0xc3, 0x07, 0xf9, 0x6b, 0x64, 0x86, 0x9e,
        0x93, 0xc6, 0x35, 0x63, 0xbd, 0xa8, 0xdf, 0xda, 0xb0,
    };
    const uint8_t CT_32_256[64] = {
        0xc9, 0x59, 0xfe, 0xd5, 0xb9, 0x99, 0xb4, 0x8d, 0xd4, 0x53, 0x61,
        0x26, 0xd2, 0x21, 0x1e, 0x7a, 0xb7, 0x8b, 0x48, 0xe4, 0x33, 0x7e,
        0x7b, 0x32, 0xb4, 0xaf, 0xeb, 0xa6, 0xe2, 0x47, 0x7c, 0xa0, 0xfd,
        0x01, 0x68, 0x21, 0x22, 0x9e, 0x2b, 0xdd, 0xa5, 0xa0, 0x87, 0x5c,
        0x83, 0x0d, 0xf1, 0xb3, 0x41, 0x1d, 0xcf, 0xb2, 0x57, 0x62, 0x57,
        0xb0, 0xf4, 0xfb, 0x56, 0xc4, 0x9b, 0x90, 0xd5, 0x53,
    };
    const uint8_t CT_128_256[64] = {
        0xc9, 0x59, 0xfe, 0xd5, 0x7e, 0xb4, 0x87, 0x5f, 0xba, 0x66, 0x88,
        0x40, 0x7a, 0x4b, 0xf5, 0x2c, 0x42, 0x88, 0x08, 0xd8, 0xd5, 0xf0,
        0xb5, 0xd5, 0xb1, 0x42, 0x42, 0xed, 0xc5, 0x05, 0xa2, 0xa6, 0xa2,
        0x8b, 0x4c, 0x40, 0x05, 0x6b, 0x7a, 0x42, 0x93, 0x00, 0x09, 0x44,
        0xa2, 0x74, 0x80, 0x39, 0xcf, 0x4a, 0x47, 0xf9, 0x85, 0xd9, 0x35,
        0xa7, 0x9f, 0x2a, 0x7d, 0xd1, 0x49, 0xd4, 0x66, 0x61,
    };
#endif
    const uint8_t PT[64] = {
        0x3a, 0x92, 0x09, 0xb4, 0xf8, 0xa6, 0xdd, 0x15, 0x3a, 0xe7, 0x8a,
        0xd2, 0x65, 0xf9, 0x73, 0x86, 0xf7, 0xe5, 0x51, 0x8b, 0x13, 0xc9,
        0x58, 0x52, 0xe1, 0x46, 0xe4, 0xfd, 0xb7, 0x85, 0x1b, 0xc5, 0xd9,
        0xdd, 0x7f, 0x79, 0x37, 0x2a, 0xc7, 0x86, 0x88, 0x3a, 0x5b, 0xa0,
        0x21, 0xe8, 0x91, 0xb0, 0xa3, 0x44, 0x5d, 0x1b, 0x13, 0x66, 0x58,
        0x9e, 0xa1, 0x97, 0x58, 0xb0, 0xa9, 0x90, 0x8b, 0xdc,
    };
    const uint8_t IV[16] = {
        0x11, 0x57, 0xc2, 0x76, 0x6c, 0x86, 0xb7, 0x54,
        0xdf, 0x48, 0x5b, 0xe9, 0xdd, 0x58, 0x51, 0xdf,
    };
#if UAES_ENABLE_256
    TestCfbCase(KEY256, sizeof(KEY256), IV, PT, CT_8_256, sizeof(PT), 8u);
    TestCfbCase(KEY256, sizeof(KEY256), IV, PT, CT_32_256, sizeof(PT), 32u);
    TestCfbCase(KEY256, sizeof(KEY256), IV, PT, CT_128_256, sizeof(PT), 128u);
#endif
#if UAES_ENABLE_192
    TestCfbCase(KEY192, sizeof(KEY192), IV, PT, CT_8_192, sizeof(PT), 8u);
    TestCfbCase(KEY192, sizeof(KEY192), IV, PT, CT_32_192, sizeof(PT), 32u);
    TestCfbCase(KEY192, sizeof(KEY192), IV, PT, CT_128_192, sizeof(PT), 128u);
#endif
#if UAES_ENABLE_128
    TestCfbCase(KEY128, sizeof(KEY128), IV, PT, CT_8_128, sizeof(PT), 8u);
    TestCfbCase(KEY128, sizeof(KEY128), IV, PT, CT_32_128, sizeof(PT), 32u);
    TestCfbCase(KEY128, sizeof(KEY128), IV, PT, CT_128_128, sizeof(PT), 128u);
#endif
}

#endif // UAES_ENABLE_CFB

#if UAES_ENABLE_CFB1

static void TestCfb1Case(const uint8_t *KEY,
                         size_t key_len,
                         const uint8_t *IV,
                         const char *PT,
                         const char *CT)
{
    uint8_t bit_len = strlen(PT);
    uint8_t pt[8u] = { 0u };
    uint8_t ct[8u] = { 0u };
    for (size_t i = 0u; i < bit_len; ++i) {
        if (PT[i] == '1') {
            pt[i / 8u] |= (1u << (7u - (i % 8u)));
        }
        if (CT[i] == '1') {
            ct[i / 8u] |= (1u << (7u - (i % 8u)));
        }
    }
    uint8_t result[8u];
    UAES_CFB1_Ctx_t ctx;
    // Test encrypt
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CFB1_Init(&ctx, &aes, IV), "UAES_CFB1_Init");
    memset(result, 0u, sizeof(result));
    UAES_CFB1_Encrypt(&ctx, pt, result, bit_len);
    CheckData(ct, result, (bit_len + 7u) / 8u, "UAES_CFB1_Encrypt");
    memset(result, 0u, sizeof(result));
    CheckCondition(UAES_CFB1_SimpleEncrypt(&aes, IV, pt, result, bit_len),
                   "UAES_CFB1_SimpleEncrypt");
    CheckData(ct, result, (bit_len + 7u) / 8u, "UAES_CFB1_SimpleEncrypt");
    // Test decrypt
    CheckCondition(UAES_CFB1_Init(&ctx, &aes, IV), "UAES_CFB1_Init");
    memset(result, 0u, sizeof(result));
    UAES_CFB1_Decrypt(&ctx, ct, result, bit_len);
    CheckData(pt, result, (bit_len + 7u) / 8u, "UAES_CFB1_Decrypt");
    memset(result, 0u, sizeof(result));
    CheckCondition(UAES_CFB1_SimpleDecrypt(&aes, IV, ct, result, bit_len),
                   "UAES_CFB1_SimpleDecrypt");
    CheckData(pt, result, (bit_len + 7u) / 8u, "UAES_CFB1_SimpleDecrypt");
}

static void TestCfb1Long(size_t key_len, uint8_t last_plain)
{
    // OpenSSL AES-CFB1 decryption of 256 zero bytes followed by 0xA5,
    // with a zero IV and key 00,01,..., yields 256 FF bytes and last_plain.
    uint8_t key[32u];
    const uint8_t iv[16u] = { 0u };
    uint8_t plain[257u];
    uint8_t cipher[257u] = { 0u };
    uint8_t result[257u];
    UAES_CFB1_Ctx_t ctx;
    for (size_t i = 0u; i < key_len; ++i) {
        key[i] = (uint8_t)i;
    }
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, key, key_len), "CFB1 long key");
    memset(plain, 0xFF, sizeof(plain));
    plain[256u] = last_plain;

    // Only the MSB of byte 256 should change between 2048 and 2049 bits.
    memset(result, 0x35, sizeof(result));
    CheckCondition(UAES_CFB1_Init(&ctx, &aes, iv), "UAES_CFB1_Init");
    UAES_CFB1_Encrypt(&ctx, plain, result, 2048u);
    cipher[256u] = 0x35u;
    CheckData(cipher, result, sizeof(result), "CFB1 encrypt 2048 bits");

    memset(result, 0x35, sizeof(result));
    CheckCondition(UAES_CFB1_SimpleEncrypt(&aes, iv, plain, result, 2049u),
                   "UAES_CFB1_SimpleEncrypt");
    cipher[256u] = 0xB5u;
    CheckData(cipher, result, sizeof(result), "CFB1 encrypt 2049 bits");

    cipher[256u] = 0xA5u;
    memcpy(result, cipher, sizeof(result));
    CheckCondition(UAES_CFB1_Init(&ctx, &aes, iv), "UAES_CFB1_Init");
    UAES_CFB1_Decrypt(&ctx, result, result, 2056u);
    CheckData(plain, result, sizeof(result), "CFB1 decrypt 2056 bits in place");

    memcpy(result, plain, sizeof(result));
    CheckCondition(UAES_CFB1_Init(&ctx, &aes, iv), "UAES_CFB1_Init");
    UAES_CFB1_Encrypt(&ctx, result, result, 2056u);
    CheckData(cipher, result, sizeof(result), "CFB1 encrypt 2056 bits in place");

    memset(result, 0xDA, sizeof(result));
    CheckCondition(UAES_CFB1_SimpleDecrypt(&aes, iv, cipher, result, 2049u),
                   "UAES_CFB1_SimpleDecrypt");
    plain[256u] = 0x5Au;
    CheckData(plain, result, sizeof(result), "CFB1 decrypt 2049 bits");
}

static void TestCfb1(void)
{
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0x68, 0xde, 0xdc, 0x2e, 0x02, 0x19, 0x4f, 0xb0,
        0x34, 0x9d, 0xb1, 0xfa, 0x43, 0xec, 0x92, 0x32,
    };
    const uint8_t IV128[16] = {
        0x56, 0x39, 0x91, 0x32, 0x41, 0x6f, 0x42, 0x65,
        0x16, 0xe8, 0x33, 0xbf, 0xc7, 0xd7, 0x9b, 0x25,
    };
    const char PT128[] = "1100000011";
    const char CT128[] = "0101110111";
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0x7c, 0xb6, 0x26, 0xaa, 0x15, 0x9f, 0x92, 0x32, 0x5a, 0x77, 0x52, 0x5a,
        0xea, 0xf4, 0x94, 0xaa, 0xfa, 0x07, 0xd6, 0xb7, 0x9a, 0x0e, 0x4b, 0xf7,
    };
    const uint8_t IV192[16] = {
        0x06, 0x14, 0x37, 0x9d, 0xeb, 0xaa, 0xe2, 0x8e,
        0x84, 0xe4, 0x6f, 0x7e, 0x2f, 0xb0, 0xda, 0x0a,
    };
    const char PT192[] = "1011110011";
    const char CT192[] = "1000101011";
#endif
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0x7d, 0xdb, 0xb0, 0xd8, 0x1a, 0x14, 0x15, 0xb7, 0x92, 0xae, 0x85,
        0xee, 0x97, 0xe0, 0x67, 0x17, 0xea, 0xba, 0xa3, 0x4c, 0xce, 0xc0,
        0xb5, 0xea, 0xbe, 0xd8, 0x00, 0x95, 0x5b, 0x66, 0x64, 0x7d,
    };
    const uint8_t IV256[16] = {
        0x51, 0x69, 0x6c, 0xf4, 0x55, 0x31, 0xd0, 0xcc,
        0x02, 0xd1, 0x3d, 0xe2, 0xe8, 0xe7, 0xe4, 0x74,
    };
    const char PT256[] = "1000000010";
    const char CT256[] = "0100110111";
#endif
#if UAES_ENABLE_256
    TestCfb1Case(KEY256, sizeof(KEY256), IV256, PT256, CT256);
    TestCfb1Long(sizeof(KEY256), 0x70u);
#endif
#if UAES_ENABLE_192
    TestCfb1Case(KEY192, sizeof(KEY192), IV192, PT192, CT192);
    TestCfb1Long(sizeof(KEY192), 0x01u);
#endif
#if UAES_ENABLE_128
    TestCfb1Case(KEY128, sizeof(KEY128), IV128, PT128, CT128);
    TestCfb1Long(sizeof(KEY128), 0x31u);
#endif
}

#endif // UAES_ENABLE_CFB1

#if UAES_ENABLE_OFB

static void TestOfbCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *IV,
                        const uint8_t *PT,
                        const uint8_t *CT,
                        size_t data_len)
{
    uint8_t result[TEST_DATA_MAX_LEN];
    UAES_OFB_Ctx_t ctx;
    if (!CheckTestDataLength(data_len)) {
        return;
    }

    // Encrypt whole array at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_OFB_Init(&ctx, &aes, IV), "UAES_OFB_Init");
    UAES_OFB_Encrypt(&ctx, PT, result, data_len);
    CheckData(CT, result, data_len, "UAES_OFB_Encrypt");
    CheckCondition(UAES_OFB_SimpleEncrypt(&aes, IV, PT, result, data_len),
                   "UAES_OFB_SimpleEncrypt");
    CheckData(CT, result, data_len, "UAES_OFB_SimpleEncrypt");
    // Encrypt the array by random chunks
    CheckCondition(UAES_OFB_Init(&ctx, &aes, IV), "UAES_OFB_Init");
    size_t pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_OFB_Encrypt(&ctx, &PT[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(CT, result, data_len, "UAES_OFB_Encrypt by chunk");
    // Decrypt whole array at once
    CheckCondition(UAES_OFB_Init(&ctx, &aes, IV), "UAES_OFB_Init");
    UAES_OFB_Decrypt(&ctx, CT, result, data_len);
    CheckData(PT, result, data_len, "UAES_OFB_Decrypt");
    CheckCondition(UAES_OFB_SimpleDecrypt(&aes, IV, CT, result, data_len),
                   "UAES_OFB_SimpleDecrypt");
    CheckData(PT, result, data_len, "UAES_OFB_SimpleDecrypt");
    // Decrypt the array by random chunks
    CheckCondition(UAES_OFB_Init(&ctx, &aes, IV), "UAES_OFB_Init");
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_OFB_Decrypt(&ctx, &CT[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(PT, result, data_len, "UAES_OFB_Decrypt");
}

static void TestOfb(void)
{
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0x3f, 0xa7, 0x2d, 0xe7, 0x33, 0xc9, 0xb8, 0x52,
        0x5c, 0xf0, 0x3f, 0xca, 0x31, 0xdf, 0xcf, 0xcb,
    };
    const uint8_t CT_128[64] = {
        0x0b, 0x1a, 0x02, 0xea, 0x4f, 0x07, 0x0a, 0x38, 0x6a, 0xb5, 0xb0,
        0x99, 0x6b, 0x97, 0xb7, 0x95, 0x6b, 0xf7, 0xb9, 0x54, 0xc9, 0xf6,
        0x68, 0x11, 0x8d, 0xd7, 0x59, 0x08, 0x9a, 0x44, 0xdb, 0x30, 0x5d,
        0x63, 0xeb, 0xbd, 0x31, 0x71, 0x13, 0xf5, 0x4e, 0x4a, 0x9f, 0x74,
        0xf6, 0x7a, 0xa0, 0xf9, 0x79, 0xe3, 0x28, 0x8f, 0x65, 0x05, 0xc7,
        0x28, 0xbc, 0x28, 0x08, 0x78, 0xc4, 0x92, 0x89, 0xc7,
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0x96, 0x5b, 0x33, 0x2e, 0xec, 0x29, 0x46, 0xab, 0xa1, 0x47, 0x58, 0xe1,
        0x7e, 0x5b, 0xbb, 0x6f, 0x6b, 0x77, 0xa1, 0x0b, 0x50, 0x23, 0x75, 0x76,
    };
    const uint8_t CT_192[64] = {
        0x81, 0x02, 0xc3, 0x93, 0x30, 0xfb, 0x7a, 0xc2, 0x2d, 0x66, 0x7f,
        0x80, 0x04, 0x2c, 0x2e, 0xec, 0x60, 0x92, 0x20, 0x1a, 0x46, 0xef,
        0x19, 0x93, 0x79, 0xce, 0x56, 0xa8, 0x91, 0x9d, 0xbe, 0xa9, 0x57,
        0x9c, 0x3e, 0x82, 0xd6, 0x54, 0xf7, 0x59, 0x0a, 0x51, 0x38, 0x27,
        0xb0, 0x8e, 0x23, 0x2a, 0x90, 0x50, 0xe0, 0x9d, 0xc0, 0xc0, 0xb2,
        0x56, 0xf0, 0xbb, 0xb2, 0xb3, 0x31, 0x84, 0x4d, 0x88,
    };
#endif
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0x6c, 0x81, 0x33, 0x1f, 0x3e, 0x8f, 0xe3, 0xa9, 0xe7, 0x13, 0x99,
        0xe8, 0x83, 0x7a, 0x69, 0x68, 0x1c, 0x25, 0x4e, 0x15, 0x7d, 0x22,
        0xff, 0xe8, 0x77, 0x74, 0x80, 0x72, 0xd3, 0xa3, 0xa9, 0xb9,
    };
    const uint8_t CT_256[64] = {
        0xf4, 0xbc, 0x33, 0x73, 0xe5, 0x1c, 0xe3, 0xb0, 0xe1, 0x6b, 0x0e,
        0x53, 0x42, 0x4d, 0x56, 0xa8, 0xd8, 0x42, 0xae, 0xbd, 0x1e, 0x6f,
        0x08, 0x4b, 0xfe, 0xe7, 0x98, 0x52, 0x40, 0x11, 0x75, 0x57, 0xd0,
        0xf9, 0x78, 0xf9, 0x54, 0x7b, 0x1f, 0xd3, 0xa2, 0x66, 0xea, 0x6e,
        0xdc, 0xbb, 0x81, 0xf8, 0xc9, 0xe8, 0xa4, 0x4d, 0x5c, 0x8d, 0x0c,
        0xe0, 0xa3, 0xce, 0x03, 0x54, 0xc2, 0x71, 0x7e, 0x47,
    };
#endif
    const uint8_t PT[64] = {
        0xc0, 0x98, 0xff, 0x53, 0xaa, 0x8a, 0x3a, 0xe7, 0x1f, 0xa6, 0x28,
        0xdd, 0xca, 0x31, 0xcf, 0x2f, 0x70, 0x28, 0x96, 0xaf, 0x10, 0x53,
        0x33, 0x0b, 0xab, 0x30, 0xdb, 0xe2, 0x46, 0x66, 0x87, 0xd2, 0x90,
        0x6d, 0x90, 0xc3, 0xac, 0x55, 0xa5, 0xde, 0x91, 0x26, 0xe2, 0xec,
        0x9f, 0x81, 0xd9, 0x5d, 0xea, 0x0b, 0xe2, 0x67, 0x15, 0x0a, 0x07,
        0xef, 0x4d, 0xe5, 0xcd, 0xa9, 0x59, 0x38, 0x07, 0x77,
    };
    const uint8_t IV[16] = {
        0xee, 0x38, 0xdf, 0x9b, 0xf4, 0xda, 0x5c, 0xe5,
        0xd2, 0xcf, 0x82, 0xad, 0x82, 0xc9, 0x42, 0x63,
    };
#if UAES_ENABLE_256
    TestOfbCase(KEY256, sizeof(KEY256), IV, PT, CT_256, sizeof(PT));
#endif
#if UAES_ENABLE_192
    TestOfbCase(KEY192, sizeof(KEY192), IV, PT, CT_192, sizeof(PT));
#endif
#if UAES_ENABLE_128
    TestOfbCase(KEY128, sizeof(KEY128), IV, PT, CT_128, sizeof(PT));
#endif
}

#endif // UAES_ENABLE_OFB

#if UAES_ENABLE_CTR

static void TestCtrCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *NONCE,
                        size_t nonce_len,
                        const uint8_t *IN,
                        const uint8_t *OUT,
                        size_t data_len)
{
    uint8_t result[TEST_DATA_MAX_LEN];
    UAES_CTR_Ctx_t ctx;
    if (!CheckTestDataLength(data_len)) {
        return;
    }

    // Encrypt whole array at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CTR_Init(&ctx, &aes, NONCE, nonce_len), "UAES_CTR_Init");
    UAES_CTR_Encrypt(&ctx, IN, result, data_len);
    CheckData(OUT, result, data_len, "UAES_CTR_Encrypt");
    CheckCondition(UAES_CTR_SimpleEncrypt(&aes, NONCE, nonce_len, IN, result,
                                          data_len),
                   "UAES_CTR_SimpleEncrypt");
    CheckData(OUT, result, data_len, "UAES_CTR_SimpleEncrypt");
    // Encrypt the array by random chunks
    CheckCondition(UAES_CTR_Init(&ctx, &aes, NONCE, nonce_len), "UAES_CTR_Init");
    size_t pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CTR_Encrypt(&ctx, &IN[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(OUT, result, data_len, "UAES_CTR_Encrypt");
    // Decrypt whole array at once
    CheckCondition(UAES_CTR_Init(&ctx, &aes, NONCE, nonce_len), "UAES_CTR_Init");
    UAES_CTR_Decrypt(&ctx, OUT, result, data_len);
    CheckData(IN, result, data_len, "UAES_CTR_Decrypt");
    CheckCondition(UAES_CTR_SimpleDecrypt(&aes, NONCE, nonce_len, OUT, result,
                                          data_len),
                   "UAES_CTR_SimpleDecrypt");
    CheckData(IN, result, data_len, "UAES_CTR_SimpleDecrypt");
    // Decrypt the array by random chunks
    CheckCondition(UAES_CTR_Init(&ctx, &aes, NONCE, nonce_len), "UAES_CTR_Init");
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CTR_Decrypt(&ctx, &OUT[pos], &result[pos], chunk);
        pos += chunk;
    }
    CheckData(IN, result, data_len, "UAES_CTR_Decrypt");
}

static void TestCtr(void)
{
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
        0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
        0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
    };
    const uint8_t OUT256[64] = {
        0xdf, 0x71, 0x89, 0xad, 0x91, 0x76, 0xb,  0x5e, 0x98, 0xdc, 0xac,
        0x81, 0xb6, 0x29, 0x4,  0x8d, 0xbc, 0x72, 0xa2, 0xeb, 0x73, 0x27,
        0xb8, 0x41, 0x79, 0x2e, 0xcd, 0x5e, 0x53, 0x60, 0xd1, 0xd3, 0x4a,
        0x27, 0xc6, 0x9b, 0xa7, 0x92, 0x62, 0xb,  0x7b, 0xc,  0xd9, 0xa,
        0x97, 0x7d, 0xa1, 0xb1, 0xfd, 0x6f, 0x32, 0xea, 0x95, 0x68, 0x1a,
        0x79, 0xbe, 0xd6, 0x2d, 0x96, 0xfb, 0x65, 0x3d, 0x14
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b,
        0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b
    };
    const uint8_t OUT192[64] = {
        0x2a, 0xb8, 0xbe, 0xe6, 0xa2, 0xb1, 0x44, 0x26, 0xc9, 0xcd, 0xea,
        0xb4, 0x32, 0x20, 0xaa, 0x29, 0x53, 0x46, 0x97, 0x8,  0xf3, 0x44,
        0x36, 0x4f, 0x33, 0x9a, 0xf8, 0xf7, 0x25, 0xe3, 0xa2, 0x41, 0x72,
        0x76, 0x43, 0x7d, 0xf1, 0x40, 0xd2, 0x5c, 0x4b, 0x1e, 0xa1, 0x5a,
        0x3b, 0x9d, 0xe2, 0x9f, 0xf3, 0x17, 0x1,  0x5d, 0x86, 0xce, 0x91,
        0x2e, 0x22, 0xd2, 0xe4, 0xdb, 0xa6, 0xf3, 0xf1, 0xa7
    };
#endif
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const uint8_t OUT128[64] = {
        0x67, 0xee, 0x5,  0x54, 0x74, 0x99, 0xf8, 0xbc, 0xf0, 0xc3, 0x83,
        0x24, 0xe8, 0x60, 0x5c, 0x28, 0x1,  0x82, 0x16, 0xa5, 0xf4, 0xda,
        0xc1, 0xaf, 0x7e, 0x12, 0xae, 0x7a, 0xc,  0x2e, 0x3e, 0x9f, 0x13,
        0xe8, 0xbc, 0x4a, 0x37, 0x57, 0xa5, 0x48, 0x13, 0x98, 0x5,  0xcf,
        0x95, 0x63, 0x14, 0xd,  0x2f, 0x88, 0x8d, 0x31, 0x4b, 0x55, 0x2b,
        0x83, 0x96, 0x78, 0xe5, 0xf1, 0x2d, 0x56, 0xa9, 0x48
    };
#endif
    const uint8_t NONCE[8u] = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    const uint8_t IN[64] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                             0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
                             0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
                             0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
                             0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
                             0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
                             0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
                             0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10 };
#if UAES_ENABLE_256
    TestCtrCase(KEY256,
                sizeof(KEY256),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT256,
                sizeof(IN));
#endif
#if UAES_ENABLE_192
    TestCtrCase(KEY192,
                sizeof(KEY192),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT192,
                sizeof(IN));
#endif
#if UAES_ENABLE_128
    TestCtrCase(KEY128,
                sizeof(KEY128),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT128,
                sizeof(IN));
#endif
}

#endif // UAES_ENABLE_CTR

#if UAES_ENABLE_CCM

static void TestCcmCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *NONCE,
                        size_t nonce_len,
                        const uint8_t *IN,
                        const uint8_t *OUT,
                        size_t data_len,
                        const uint8_t *TAG,
                        size_t tag_len)
{
    uint8_t tag_out[16];
    uint8_t result[TEST_DATA_MAX_LEN];
    UAES_CCM_Ctx_t ctx;
    if (!CheckTestDataLength(data_len)) {
        return;
    }
    // Test encryption at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, 0u, data_len,
                                 tag_len),
                   "CCM Init");
    UAES_CCM_Encrypt(&ctx, IN, result, data_len);
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Encrypt");
    CheckCondition(UAES_CCM_SimpleEncrypt(&aes, NONCE, nonce_len, NULL, 0u, IN,
                                          result, data_len, tag_out, tag_len),
                   "UAES_CCM_SimpleEncrypt");
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_SimpleEncrypt");
    // Test encryption by random chunks
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, 0u, data_len,
                                 tag_len),
                   "CCM Init");
    size_t pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_Encrypt(&ctx, &IN[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Encrypt");
    // Test decryption at once
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, 0u, data_len,
                                 tag_len),
                   "UAES_CCM_Init");
    // This is an intended call to make sure calling UAES_CCM_VerifyTag
    // after UAES_CCM_GenerateTag works correctly.
    (void)memcpy(result, OUT, data_len);
    UAES_CCM_Decrypt(&ctx, result, result, data_len);
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(IN,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Decrypt");
    if (!UAES_CCM_SimpleDecrypt(&aes,
                                NONCE,
                                nonce_len,
                                NULL,
                                0u,
                                OUT,
                                result,
                                data_len,
                                TAG,
                                tag_len)) {
        UAES_TP_LogString("", "UAES_CCM_SimpleDecrypt failed at verifying");
        s_fail_num++;
    } else {
        CheckData(IN, result, data_len, "UAES_CCM_SimpleDecrypt");
    }
    // Test decryption by random chunks
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, 0u, data_len,
                                 tag_len),
                   "UAES_CCM_Init");
    // This is an intended call to make sure calling UAES_CCM_VerifyTag
    // after UAES_CCM_GenerateTag works correctly.
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    (void)memcpy(result, OUT, data_len);
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_Decrypt(&ctx, &OUT[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
}

static void TestCcm(void)
{
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0xfa, 0x0f, 0xf0, 0x16, 0x9d, 0xc9, 0x57, 0x56, 0x74, 0x06, 0x66,
        0x76, 0xcf, 0xb0, 0xb4, 0xeb, 0x89, 0x02, 0xc4, 0x42, 0x69, 0xda,
        0x1c, 0xf6, 0xba, 0x66, 0xd3, 0xf8, 0xb6, 0xd4, 0xb1, 0x00
    };
    const uint8_t OUT256[64] = {
        0xc6, 0xbf, 0x09, 0xfb, 0x30, 0x1c, 0xcc, 0xec, 0xba, 0x48, 0x5a,
        0x47, 0x43, 0x63, 0xc1, 0x80, 0xf5, 0x3c, 0x00, 0x55, 0x86, 0xb0,
        0xcd, 0xd9, 0x2d, 0x1b, 0xda, 0xee, 0x7a, 0x7a, 0xc1, 0x2f, 0xf9,
        0x83, 0xf2, 0x1d, 0x37, 0xf0, 0x67, 0x98, 0x8f, 0x2c, 0xdf, 0xbb,
        0xea, 0x7b, 0x63, 0xf7, 0x4e, 0xdb, 0x87, 0x08, 0x90, 0xd6, 0x3b,
        0xde, 0x61, 0x37, 0xad, 0x66, 0x21, 0x9c, 0xd1, 0x17
    };
    const uint8_t TAG256[16] = {
        0xe1, 0x01, 0x06, 0xae, 0xbe, 0x26, 0x0c, 0xc5,
        0xb9, 0x51, 0x45, 0x39, 0x2a, 0xce, 0x02, 0x37
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0xa9, 0xea, 0x0e, 0x75, 0x5a, 0x5c, 0x2e, 0x82, 0x10, 0x24, 0x2a, 0x08,
        0xe7, 0x07, 0x8f, 0x7f, 0x89, 0x38, 0x5e, 0xb0, 0x94, 0x23, 0x55, 0x51
    };
    const uint8_t OUT192[64] = {
        0xf6, 0x5e, 0xe8, 0xe4, 0x45, 0xfe, 0x27, 0x84, 0x0d, 0x66, 0xff,
        0x45, 0x30, 0x2f, 0x27, 0xf0, 0xb5, 0xfb, 0xf6, 0xd0, 0xb0, 0x57,
        0xb7, 0xea, 0xd3, 0xbb, 0x09, 0x62, 0x0b, 0x35, 0xf6, 0x51, 0xae,
        0x86, 0x49, 0xb3, 0x51, 0x31, 0x77, 0xe4, 0xff, 0x07, 0x3f, 0x1d,
        0x35, 0xb0, 0x14, 0x5c, 0x50, 0x74, 0x84, 0x30, 0xbe, 0x67, 0x4b,
        0x64, 0x94, 0x0d, 0xa5, 0xda, 0x07, 0x14, 0x96, 0xcc
    };
    const uint8_t TAG192[16] = {
        0x3a, 0xf9, 0xa6, 0x56, 0x7c, 0x17, 0x32, 0x1d,
        0x7e, 0x91, 0xb2, 0xc7, 0xde, 0xcc, 0x15, 0x5f
    };
#endif
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0x82, 0x56, 0x8b, 0x96, 0xe8, 0xa4, 0xfe, 0xf2,
        0x3a, 0x0c, 0x9f, 0xc5, 0xaf, 0xd7, 0x60, 0x84
    };
    const uint8_t OUT128[64] = {
        0xab, 0x77, 0x29, 0x3a, 0xf7, 0x8a, 0x1f, 0x03, 0x6d, 0x19, 0xc2,
        0x76, 0x76, 0xb1, 0xb7, 0xa3, 0x7c, 0xa5, 0xe9, 0x90, 0x75, 0x47,
        0xcd, 0x6a, 0x5a, 0x51, 0xf5, 0x7a, 0xb9, 0xa2, 0x2a, 0x23, 0x39,
        0x90, 0x9b, 0x7f, 0xe0, 0xa4, 0xd5, 0x7c, 0x65, 0x23, 0xf1, 0x03,
        0x12, 0xbc, 0x90, 0x10, 0xab, 0xc5, 0x2d, 0x7b, 0xf2, 0xa7, 0x4b,
        0x66, 0x9c, 0x80, 0x36, 0x8a, 0x40, 0xf9, 0xcb, 0x51
    };
    const uint8_t TAG128[16] = {
        0x25, 0x95, 0x7a, 0x23, 0xff, 0xf0, 0x34, 0x1a,
        0x78, 0xa5, 0xec, 0xf4, 0x65, 0x08, 0x8f, 0xbc
    };
#endif
    const uint8_t IN[64] = { 0x44, 0x20, 0x82, 0x3c, 0xfd, 0xe6, 0xf1, 0xc2,
                             0x6b, 0x30, 0xf9, 0x0e, 0xc7, 0xdd, 0x01, 0xe4,
                             0x88, 0x75, 0x34, 0xa2, 0x0f, 0x0b, 0x0d, 0x04,
                             0xc3, 0x6e, 0xd8, 0x0e, 0x71, 0xe0, 0xfd, 0x77,
                             0xb0, 0x76, 0x70, 0xeb, 0x94, 0x0b, 0xd5, 0x33,
                             0x5f, 0x97, 0x3d, 0xaa, 0xd8, 0x61, 0x9b, 0x91,
                             0xff, 0xc9, 0x11, 0xf5, 0x7c, 0xce, 0xd4, 0x58,
                             0xbb, 0xbf, 0x2c, 0xe0, 0x37, 0x53, 0xc9, 0xbd };
    const uint8_t NONCE[11] = { 0x37, 0x81, 0x6b, 0xdd, 0x0a, 0x73,
                                0x09, 0xcb, 0x4a, 0x12, 0x52 };
#if UAES_ENABLE_256
    TestCcmCase(KEY256,
                sizeof(KEY256),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT256,
                sizeof(IN),
                TAG256,
                sizeof(TAG256));
#endif
#if UAES_ENABLE_192
    TestCcmCase(KEY192,
                sizeof(KEY192),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT192,
                sizeof(IN),
                TAG192,
                sizeof(TAG192));
#endif
#if UAES_ENABLE_128
    TestCcmCase(KEY128,
                sizeof(KEY128),
                NONCE,
                sizeof(NONCE),
                IN,
                OUT128,
                sizeof(IN),
                TAG128,
                sizeof(TAG128));
#endif
}

static void TestCcmWithAadCase(const uint8_t *KEY,
                               size_t key_len,
                               const uint8_t *NONCE,
                               size_t nonce_len,
                               const uint8_t *AAD,
                               size_t aad_len,
                               const uint8_t *IN,
                               const uint8_t *OUT,
                               size_t data_len,
                               const uint8_t *TAG,
                               size_t tag_len)
{
    uint8_t tag_out[16];
    uint8_t result[TEST_DATA_MAX_LEN];
    UAES_CCM_Ctx_t ctx;
    if (!CheckTestDataLength(data_len)) {
        return;
    }
    // Test encryption at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, aad_len, data_len,
                                 tag_len),
                   "CCM Init");
    UAES_CCM_AddAad(&ctx, AAD, aad_len);
    UAES_CCM_Encrypt(&ctx, IN, result, data_len);
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Encrypt");
    CheckCondition(UAES_CCM_SimpleEncrypt(&aes, NONCE, nonce_len, AAD, aad_len, IN,
                                          result, data_len, tag_out, tag_len),
                   "UAES_CCM_SimpleEncrypt");
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_SimpleEncrypt");
    // Test encryption by random chunks
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, aad_len, data_len,
                                 tag_len),
                   "CCM Init");
    size_t pos = 0u;
    while (pos < aad_len) {
        size_t chunk = (size_t)rand() % (aad_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_AddAad(&ctx, &AAD[pos], chunk);
        pos += chunk;
    }
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_Encrypt(&ctx, &IN[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(OUT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Encrypt");
    // Test decryption at once
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, aad_len, data_len,
                                 tag_len),
                   "UAES_CCM_Init");
    UAES_CCM_AddAad(&ctx, AAD, aad_len);
    (void)memcpy(result, OUT, data_len);
    UAES_CCM_Decrypt(&ctx, result, result, data_len);
    // This is an intended call to make sure calling UAES_CCM_VerifyTag
    // after UAES_CCM_GenerateTag works correctly.
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
    CheckDataAndTag(IN,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_CCM_Decrypt");
    if (!UAES_CCM_SimpleDecrypt(&aes,
                                NONCE,
                                nonce_len,
                                AAD,
                                aad_len,
                                OUT,
                                result,
                                data_len,
                                TAG,
                                tag_len)) {
        UAES_TP_LogString("", "UAES_CCM_SimpleDecrypt failed at verifying");
        s_fail_num++;
    } else {
        CheckData(IN, result, data_len, "UAES_CCM_SimpleDecrypt");
    }
    // Test decryption by random chunks
    CheckCondition(UAES_CCM_Init(&ctx, &aes, NONCE, nonce_len, aad_len, data_len,
                                 tag_len),
                   "UAES_CCM_Init");
    pos = 0u;
    while (pos < aad_len) {
        size_t chunk = (size_t)rand() % (aad_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_AddAad(&ctx, &AAD[pos], chunk);
        pos += chunk;
    }
    (void)memcpy(result, OUT, data_len);
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_CCM_Decrypt(&ctx, &OUT[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_CCM_GenerateTag(&ctx, tag_out, tag_len);
}

static void TestCcmWithAad(void)
{
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0xeb, 0xba, 0x24, 0x46, 0x3f, 0xce, 0xef, 0xf8,
        0x5d, 0xdd, 0xb3, 0xb7, 0x3f, 0xb5, 0x2c, 0x77,
    };
    const uint8_t OUT128[64] = {
        0xb0, 0xf4, 0x38, 0x71, 0xa0, 0x9f, 0x40, 0x5b, 0x3a, 0x10, 0x4e,
        0xb4, 0x6e, 0x3a, 0x10, 0x4a, 0xe5, 0x7b, 0x03, 0x09, 0xfe, 0x5d,
        0x51, 0x2d, 0x87, 0xce, 0xf6, 0x93, 0x0c, 0x3a, 0xe6, 0x35, 0x02,
        0x28, 0x2c, 0x94, 0xda, 0x30, 0x40, 0xf0, 0x26, 0xdc, 0xdf, 0x7c,
        0x46, 0x5f, 0xa9, 0x3b, 0x90, 0xce, 0x95, 0xf8, 0x34, 0x76, 0x03,
        0x33, 0xd6, 0xca, 0xa8, 0x88, 0x2c, 0xa0, 0x0b, 0x09,
    };
    const uint8_t TAG128[16] = {
        0x05, 0x68, 0xbc, 0x82, 0x6c, 0x5d, 0x66, 0xaa,
        0x38, 0xa7, 0x0c, 0xd9, 0xd8, 0xd5, 0x64, 0x58,
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0xde, 0xc3, 0xca, 0xf5, 0x38, 0xc1, 0xfe, 0x10, 0x81, 0xba, 0x60, 0x5a,
        0x45, 0x13, 0x73, 0x36, 0xa2, 0x36, 0x53, 0xa1, 0x3e, 0xd4, 0x19, 0xb4,
    };
    const uint8_t OUT192[64] = {
        0x66, 0xa5, 0x85, 0x70, 0x76, 0xf1, 0xa4, 0x31, 0x5d, 0xb5, 0x18,
        0x11, 0xa9, 0xca, 0x1b, 0xc8, 0x47, 0x99, 0x83, 0x34, 0x04, 0x46,
        0x23, 0xbf, 0x1f, 0xf5, 0xbf, 0x55, 0x52, 0x66, 0xdb, 0x29, 0xa4,
        0xea, 0xe5, 0x0e, 0xf3, 0xab, 0xa6, 0xf9, 0xc1, 0x34, 0xe5, 0x1c,
        0x87, 0xaa, 0xb4, 0x70, 0x3a, 0x25, 0x54, 0x0d, 0xcb, 0xa6, 0x46,
        0x68, 0xe6, 0xb2, 0x86, 0x3e, 0xd5, 0x76, 0x90, 0x3a,
    };
    const uint8_t TAG192[16] = {
        0x9a, 0x91, 0xb2, 0xd1, 0xdf, 0xfc, 0xe6, 0x5f,
        0x96, 0x07, 0xc3, 0xa5, 0x4f, 0x54, 0x5c, 0xab,
    };
#endif
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0xb2, 0xdb, 0x74, 0xb1, 0x92, 0x0a, 0xdc, 0x00, 0x5e, 0x74, 0x23,
        0x29, 0x19, 0xcc, 0x8b, 0x3c, 0x82, 0x95, 0x17, 0x9b, 0x98, 0xe1,
        0xfe, 0x05, 0xd9, 0xca, 0xbd, 0xf0, 0x91, 0xd5, 0x07, 0xc4,
    };
    const uint8_t OUT256[64] = {
        0xbb, 0xf6, 0x7a, 0xa6, 0x22, 0xed, 0xe6, 0x99, 0x12, 0x28, 0x54,
        0x81, 0xeb, 0x6e, 0xff, 0x6c, 0x06, 0x06, 0x65, 0x54, 0xf2, 0xa8,
        0x08, 0x7a, 0x00, 0x3d, 0x57, 0x99, 0x77, 0xa5, 0x42, 0x7e, 0x76,
        0xd3, 0xfc, 0x0e, 0x11, 0xa5, 0x8c, 0x05, 0xe0, 0x8e, 0xb7, 0x47,
        0x83, 0x37, 0x9e, 0x49, 0x0a, 0x36, 0xca, 0xcd, 0x07, 0x39, 0x1e,
        0x9e, 0x3f, 0x4a, 0x5c, 0xd5, 0xf7, 0x7d, 0xf6, 0x14,
    };
    const uint8_t TAG256[16] = {
        0x6e, 0xd6, 0xff, 0xe1, 0x5f, 0x5c, 0x18, 0x98,
        0x8e, 0x56, 0xcf, 0xb9, 0x69, 0x9d, 0xaf, 0x98,
    };
#endif
    const uint8_t AAD[64] = {
        0x05, 0xa4, 0xe3, 0xda, 0x8e, 0xc7, 0x1e, 0x3f, 0x0f, 0x0e, 0x9a,
        0x66, 0xae, 0x9a, 0x62, 0xc7, 0x36, 0x16, 0x36, 0x44, 0x48, 0xb2,
        0x29, 0xca, 0xa0, 0xe8, 0xb1, 0x5d, 0x95, 0xec, 0x7c, 0x5c, 0x12,
        0x22, 0xc4, 0x3f, 0xad, 0x66, 0xd3, 0x19, 0x9e, 0x81, 0x4a, 0x7f,
        0x17, 0x02, 0xb6, 0xfc, 0x6f, 0x4f, 0x26, 0x50, 0xa8, 0x3a, 0xb3,
        0x9e, 0x80, 0x5b, 0x4c, 0x8b, 0x1d, 0x06, 0x24, 0xa7,
    };
    const uint8_t IN[64] = {
        0x2d, 0x12, 0xbb, 0x15, 0x7d, 0xf9, 0x2c, 0x7b, 0xb0, 0x5e, 0x3e,
        0x72, 0x40, 0xde, 0xff, 0x33, 0x7b, 0x40, 0x64, 0x76, 0x16, 0x87,
        0x8f, 0x35, 0x23, 0x6b, 0xf2, 0x87, 0xbc, 0xd3, 0xa1, 0xa3, 0x7a,
        0x67, 0xe1, 0x45, 0xe1, 0x65, 0x49, 0xb5, 0x60, 0x26, 0x3a, 0x08,
        0x8c, 0x16, 0xe2, 0xb4, 0x60, 0xb2, 0x95, 0xe9, 0x74, 0x15, 0x76,
        0x68, 0xe1, 0x2d, 0x42, 0x9a, 0xe1, 0xca, 0x50, 0x41,
    };
    const uint8_t NONCE[11] = {
        0xa1, 0xbb, 0x1b, 0x5c, 0x3f, 0x51, 0xc6, 0x20, 0x8a, 0x68, 0x4c,
    };
#if UAES_ENABLE_128
    TestCcmWithAadCase(KEY128,
                       sizeof(KEY128),
                       NONCE,
                       sizeof(NONCE),
                       AAD,
                       sizeof(AAD),
                       IN,
                       OUT128,
                       sizeof(IN),
                       TAG128,
                       sizeof(TAG128));
#endif
#if UAES_ENABLE_192
    TestCcmWithAadCase(KEY192,
                       sizeof(KEY192),
                       NONCE,
                       sizeof(NONCE),
                       AAD,
                       sizeof(AAD),
                       IN,
                       OUT192,
                       sizeof(IN),
                       TAG192,
                       sizeof(TAG192));
#endif
#if UAES_ENABLE_256
    TestCcmWithAadCase(KEY256,
                       sizeof(KEY256),
                       NONCE,
                       sizeof(NONCE),
                       AAD,
                       sizeof(AAD),
                       IN,
                       OUT256,
                       sizeof(IN),
                       TAG256,
                       sizeof(TAG256));
#endif
}

#endif // UAES_ENABLE_CCM

#if UAES_ENABLE_GCM

static void TestGcmCase(const uint8_t *KEY,
                        size_t key_len,
                        const uint8_t *IV,
                        size_t iv_len,
                        const uint8_t *AAD,
                        size_t aad_len,
                        const uint8_t *PT,
                        const uint8_t *CT,
                        size_t data_len,
                        const uint8_t *TAG,
                        size_t tag_len)
{
    UAES_GCM_Ctx_t ctx;
    uint8_t result[TEST_DATA_MAX_LEN];
    uint8_t tag_out[16];
    if (!CheckTestDataLength(data_len)) {
        return;
    }
    // Test encryption at once
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, KEY, key_len), "vector key");
    CheckCondition(UAES_GCM_Init(&ctx, &aes, IV, iv_len),
                   "GCM Init");
    UAES_GCM_AddAad(&ctx, AAD, aad_len);
    UAES_GCM_Encrypt(&ctx, PT, result, data_len);
    UAES_GCM_GenerateTag(&ctx, tag_out, sizeof(tag_out));
    CheckDataAndTag(CT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_GCM_Encrypt");
    CheckCondition(UAES_GCM_SimpleEncrypt(&aes, IV, iv_len, AAD, aad_len, PT,
                                          result, data_len, tag_out,
                                          sizeof(tag_out)),
                   "UAES_GCM_SimpleEncrypt");
    CheckDataAndTag(CT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_GCM_SimpleEncrypt");
    // Test encryption by random chunks
    CheckCondition(UAES_GCM_Init(&ctx, &aes, IV, iv_len),
                   "GCM Init");
    UAES_GCM_AddAad(&ctx, AAD, aad_len);
    size_t pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_GCM_Encrypt(&ctx, &PT[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_GCM_GenerateTag(&ctx, tag_out, sizeof(tag_out));
    CheckDataAndTag(CT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_GCM_Encrypt");
    // Test decryption at once
    CheckCondition(UAES_GCM_Init(&ctx, &aes, IV, iv_len), "UAES_GCM_Init");
    UAES_GCM_AddAad(&ctx, AAD, aad_len);
    (void)memcpy(result, CT, data_len);
    UAES_GCM_Decrypt(&ctx, result, result, data_len);
    // This is an intended call to make sure multiple calls to
    // UAES_GCM_VerifyTag works correctly.
    UAES_GCM_GenerateTag(&ctx, tag_out, sizeof(tag_out));
    CheckDataAndTag(PT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_GCM_Decrypt");
    if (!UAES_GCM_SimpleDecrypt(&aes,
                                IV,
                                iv_len,
                                AAD,
                                aad_len,
                                CT,
                                result,
                                data_len,
                                TAG,
                                tag_len)) {
        UAES_TP_LogString("", "UAES_GCM_SimpleDecrypt failed at verifying\n");
        s_fail_num++;
    } else {
        CheckData(PT, result, data_len, "UAES_GCM_SimpleDecrypt");
    }
    // Test decryption by random chunks
    CheckCondition(UAES_GCM_Init(&ctx, &aes, IV, iv_len), "UAES_GCM_Init");
    UAES_GCM_AddAad(&ctx, AAD, aad_len);
    (void)memcpy(result, CT, data_len);
    pos = 0u;
    while (pos < data_len) {
        size_t chunk = (size_t)rand() % (data_len - pos);
        if (chunk > 24u) {
            chunk = 24u;
        }
        if (chunk == 0u) {
            chunk = 1u;
        }
        UAES_GCM_Decrypt(&ctx, &CT[pos], &result[pos], chunk);
        pos += chunk;
    }
    UAES_GCM_GenerateTag(&ctx, tag_out, sizeof(tag_out));
    CheckDataAndTag(PT,
                    result,
                    data_len,
                    TAG,
                    tag_out,
                    tag_len,
                    "UAES_GCM_Decrypt");
}

static void TestGcm(void)
{
#if UAES_ENABLE_128
    const uint8_t KEY128[16] = {
        0xfb, 0x72, 0xa0, 0x0d, 0x02, 0x60, 0xd6, 0x7c,
        0x28, 0x8a, 0x92, 0xd1, 0xba, 0x74, 0x6c, 0x93,
    };

    const uint8_t CT128[16] = {
        0x1a, 0x9b, 0x61, 0xd4, 0x45, 0x32, 0xf7, 0x06,
        0x77, 0x0b, 0xed, 0x79, 0x6a, 0x70, 0x61, 0x20,
    };

    const uint8_t TAG128[16] = {
        0xcc, 0x0a, 0x19, 0xc5, 0x20, 0x03, 0x68, 0xeb,
        0x5e, 0xcd, 0x25, 0x25, 0xfe, 0x33, 0x5d, 0xb4,
    };

    const uint8_t CT2_128[16] = {
        0x80, 0x22, 0xf0, 0x62, 0x88, 0x95, 0xc4, 0xab,
        0x41, 0x2e, 0x47, 0x96, 0xe9, 0x7e, 0x56, 0x61,
    };

    const uint8_t TAG2_128[16] = {
        0xe6, 0x40, 0x23, 0x79, 0x5e, 0x9d, 0x3f, 0x00,
        0x2d, 0x0d, 0x55, 0x83, 0x6d, 0x4d, 0x68, 0xfb,
    };
#endif
#if UAES_ENABLE_192
    const uint8_t KEY192[24] = {
        0xfc, 0xbb, 0xe8, 0x53, 0xee, 0x19, 0x6f, 0xf9, 0x36, 0x3c, 0xb9, 0xfd,
        0x57, 0x79, 0x21, 0x25, 0x52, 0xb9, 0x24, 0xef, 0x2f, 0x03, 0x4a, 0x6f,
    };

    const uint8_t CT192[16] = {
        0x0f, 0xf7, 0xc5, 0x5d, 0x37, 0xb6, 0xce, 0x83,
        0x98, 0x79, 0xb6, 0x69, 0xa8, 0x48, 0xd4, 0x7e,
    };

    const uint8_t TAG192[16] = {
        0x05, 0xd1, 0xda, 0x84, 0xec, 0x70, 0x3e, 0xe6,
        0x48, 0x2e, 0xce, 0x80, 0xd2, 0xb1, 0x63, 0xbe,
    };

    const uint8_t CT2_192[16] = {
        0xb7, 0x76, 0x3b, 0x1f, 0xbf, 0xd3, 0x0c, 0xf0,
        0xd0, 0x58, 0xf8, 0xdd, 0xe6, 0x03, 0x78, 0x08,
    };

    const uint8_t TAG2_192[16] = {
        0x1c, 0x80, 0xf8, 0x0b, 0x0c, 0xc4, 0xa5, 0x33,
        0xd0, 0xeb, 0xf7, 0xc5, 0xf3, 0xa8, 0x92, 0x81,
    };
#endif
#if UAES_ENABLE_256
    const uint8_t KEY256[32] = {
        0x47, 0x04, 0x80, 0x96, 0x9e, 0x68, 0x4a, 0xb7, 0x9d, 0x0d, 0x81,
        0xe8, 0x7f, 0xc8, 0xd1, 0x9c, 0xca, 0xf6, 0x22, 0x1e, 0xe3, 0x1e,
        0xf8, 0x63, 0x54, 0xab, 0xa1, 0xec, 0x11, 0x35, 0xc7, 0x43,
    };

    const uint8_t CT256[16] = {
        0xce, 0x8b, 0x56, 0xb0, 0x1a, 0x8d, 0x56, 0xaf,
        0x62, 0xab, 0x21, 0xca, 0xd7, 0xa7, 0x38, 0xcf,
    };

    const uint8_t TAG256[16] = {
        0xad, 0x9d, 0x54, 0x50, 0x84, 0x91, 0x0e, 0xd2,
        0x75, 0xa8, 0xc0, 0x49, 0xd6, 0x49, 0x69, 0xed,
    };

    const uint8_t CT2_256[16] = {
        0xac, 0x47, 0xc8, 0x7a, 0x75, 0xe2, 0xff, 0x03,
        0xfc, 0xe5, 0x4d, 0x5c, 0x98, 0x13, 0x1b, 0xc4,
    };

    const uint8_t TAG2_256[16] = {
        0x8a, 0xf5, 0xb3, 0xfd, 0xe2, 0x05, 0xbc, 0x3c,
        0xa6, 0x76, 0xb8, 0xbe, 0x8e, 0x87, 0x64, 0xb7,
    };
#endif
    const uint8_t AAD[16] = {
        0x8a, 0xc2, 0x83, 0x7f, 0xe6, 0x44, 0xa0, 0xc6,
        0x47, 0x29, 0x1a, 0xb2, 0xc5, 0x6c, 0xb0, 0x10,
    };

    const uint8_t PT[16] = {
        0xec, 0xd0, 0xa6, 0x3c, 0xf6, 0x26, 0xd6, 0x41,
        0x9a, 0x0a, 0xaa, 0xe7, 0xa4, 0x16, 0xfe, 0x49,
    };

    const uint8_t IV[12] = {
        0x68, 0xc6, 0xe7, 0xc1, 0xb6, 0xdd, 0x68, 0xdb, 0x63, 0x08, 0xee, 0x55,
    };

    const uint8_t IV2[30] = {
        0x3f, 0xb3, 0xaf, 0x1e, 0x15, 0xd6, 0xf1, 0xc1, 0x54, 0x85,
        0xf8, 0xcb, 0xa6, 0x77, 0xae, 0x29, 0x5f, 0x8e, 0x61, 0x1e,
        0x37, 0x7c, 0xba, 0x0b, 0x97, 0xcd, 0x72, 0xb9, 0x32, 0x5b,
    };
#if UAES_ENABLE_256
    TestGcmCase(KEY256,
                sizeof(KEY256),
                IV,
                sizeof(IV),
                AAD,
                sizeof(AAD),
                PT,
                CT256,
                sizeof(PT),
                TAG256,
                sizeof(TAG256));
    TestGcmCase(KEY256,
                sizeof(KEY256),
                IV2,
                sizeof(IV2),
                AAD,
                sizeof(AAD),
                PT,
                CT2_256,
                sizeof(PT),
                TAG2_256,
                sizeof(TAG2_256));
#endif
#if UAES_ENABLE_192
    TestGcmCase(KEY192,
                sizeof(KEY192),
                IV,
                sizeof(IV),
                AAD,
                sizeof(AAD),
                PT,
                CT192,
                sizeof(PT),
                TAG192,
                sizeof(TAG192));
    TestGcmCase(KEY192,
                sizeof(KEY192),
                IV2,
                sizeof(IV2),
                AAD,
                sizeof(AAD),
                PT,
                CT2_192,
                sizeof(PT),
                TAG2_192,
                sizeof(TAG2_192));
#endif
#if UAES_ENABLE_128
    TestGcmCase(KEY128,
                sizeof(KEY128),
                IV,
                sizeof(IV),
                AAD,
                sizeof(AAD),
                PT,
                CT128,
                sizeof(PT),
                TAG128,
                sizeof(TAG128));
    TestGcmCase(KEY128,
                sizeof(KEY128),
                IV2,
                sizeof(IV2),
                AAD,
                sizeof(AAD),
                PT,
                CT2_128,
                sizeof(PT),
                TAG2_128,
                sizeof(TAG2_128));
#endif
}

#endif // UAES_ENABLE_GCM

#if UAES_ENABLE_CCM
static void TestCcmDataLengths(void)
{
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, AUTH_TEST_KEY, AUTH_TEST_KEY_LEN), "AEAD key");
    const uint8_t nonce[13u] = { 0u };
    UAES_CCM_Ctx_t ctx;
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, 1u, 1u, 8u),
                   "CCM first message");
    uint8_t byte = 0u;
    UAES_CCM_AddAad(&ctx, &byte, 1u);
    UAES_CCM_Encrypt(&ctx, &byte, &byte, 1u);
    uint8_t expected[16u];
    CheckCondition(UAES_CCM_SimpleEncrypt(&aes, nonce, 12u, NULL, 0u, NULL, NULL,
                                          0u, expected, sizeof(expected)),
                   "UAES_CCM_SimpleEncrypt");
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 12u, 0u, 0u, 16u),
                   "CCM restart with different lengths");
    CheckCondition(UAES_CCM_VerifyTag(&ctx, expected, sizeof(expected)),
                   "CCM restart resets message state");
    for (uint8_t n = 7u; n <= 13u; ++n) {
        // Only Init needs the declared message length. No large buffers.
        size_t max_len = 0u;
        for (size_t i = 0u; (i < 15u - n) && (i < sizeof(size_t)); ++i) {
            max_len = (max_len << 8u) | 0xFFu;
        }
        CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, n, 0u, max_len, 16u),
                       "UAES_CCM_Init");
        CheckCondition(ctx.nonce_len != 0u, "CCM largest representable message");
        size_t remaining = max_len;
        for (uint8_t i = 15u; i > n; --i) {
            CheckCondition(ctx.cbc_buf[i] == (uint8_t)remaining, "CCM B0 length");
            remaining >>= 8u;
        }
        if (max_len == SIZE_MAX) {
            continue;
        }

        size_t too_long = max_len + 1u;
        uint8_t out = 0xA5u;
        uint8_t tag[16u];
        (void)memset(tag, 0xA5, sizeof(tag));
        CheckCondition(!UAES_CCM_Init(&ctx, &aes, NULL, n, 0u, too_long, 16u),
                       "CCM Init rejects oversized message");
        CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, n, 0u, 0u, 16u),
                       "CCM failed Init preserves shared key");
        CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, n, 0u, max_len, 16u),
                       "UAES_CCM_Init");
        CheckCondition(!UAES_CCM_Init(&ctx, &aes, nonce, n, 0u, too_long, 16u),
                       "UAES_CCM_Init rejection");
        UAES_CCM_AddAad(&ctx, NULL, 1u);
        UAES_CCM_Encrypt(&ctx, NULL, &out, 1u);
        UAES_CCM_Decrypt(&ctx, NULL, &out, 1u);
        UAES_CCM_GenerateTag(&ctx, tag, sizeof(tag));
        CheckCondition(!UAES_CCM_VerifyTag(&ctx, NULL, sizeof(tag)),
                       "CCM oversized message invalidates previous state");
        CheckCondition(!UAES_CCM_SimpleEncrypt(&aes, NULL, n, NULL, 0u, NULL, &out,
                                               too_long, tag, sizeof(tag)),
                       "UAES_CCM_SimpleEncrypt rejection");
        CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, NULL, n, NULL, 0u, NULL, &out,
                                               SIZE_MAX, NULL, sizeof(tag)),
                       "CCM oversized message rejected");
        CheckCondition(out == 0xA5u, "CCM oversized message preserves output");
        for (size_t i = 0u; i < sizeof(tag); ++i) {
            CheckCondition(tag[i] == 0xA5u, "CCM oversized message preserves tag");
        }
    }
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, 0u, 0u, 16u),
                   "UAES_CCM_Init");
    uint8_t tag[16u];
    UAES_CCM_GenerateTag(&ctx, tag, sizeof(tag));
    CheckCondition(UAES_CCM_VerifyTag(&ctx, tag, sizeof(tag)),
                   "CCM data length recovery");
}

static void TestCcmTagBoundaries(void)
{
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, AUTH_TEST_KEY, AUTH_TEST_KEY_LEN), "AEAD key");
    const uint8_t nonce[13u] = { 0u };
    const uint8_t aad[3u] = { 1u, 2u, 3u };
    const uint8_t plain[33u] = { 4u, 5u, 6u };
    const uint8_t zeros[33u] = { 0u };
    uint8_t cipher[33u];
    uint8_t output[35u];
    uint8_t tag[18u];
    UAES_CCM_Ctx_t ctx;

    for (size_t len = 0u; len <= UINT8_MAX; ++len) {
        uint8_t t = (uint8_t)len;
        bool legal = (len >= 4u) && (len <= 16u) && ((len % 2u) == 0u);
        if (!legal) {
            uint8_t untouched = 0xA5u;
            // NULL buffers and nonzero lengths prove rejection before access.
            CheckCondition(!UAES_CCM_Init(&ctx, &aes, NULL, 13u, 3u, 33u, t),
                           "UAES_CCM_Init rejection");
            UAES_CCM_AddAad(&ctx, NULL, 3u);
            UAES_CCM_Encrypt(&ctx, NULL, &untouched, 33u);
            UAES_CCM_Decrypt(&ctx, NULL, &untouched, 33u);
            UAES_CCM_GenerateTag(&ctx, &untouched, 16u);
            CheckCondition(!UAES_CCM_VerifyTag(&ctx, NULL, 16u),
                           "CCM rejected Init cannot authenticate");
            CheckCondition(!UAES_CCM_SimpleEncrypt(&aes, NULL, 13u, NULL, 3u, NULL,
                                                   &untouched, 33u, &untouched, t),
                           "UAES_CCM_SimpleEncrypt rejection");
            CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, NULL, 13u, NULL, 3u, NULL,
                                                   &untouched, 33u, NULL, t),
                           "CCM invalid one-shot length");
            CheckCondition(untouched == 0xA5u, "CCM invalid length no writes");
            continue;
        }
        (void)memset(tag, 0xA5, sizeof(tag));
        CheckCondition(UAES_CCM_SimpleEncrypt(&aes, nonce, 13u, aad, sizeof(aad),
                                              plain, cipher, sizeof(plain),
                                              &tag[1u], t),
                       "UAES_CCM_SimpleEncrypt");
        CheckCondition((tag[0u] == 0xA5u) && (tag[len + 1u] == 0xA5u),
                       "CCM tag output bounds");
        CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, sizeof(aad),
                                     sizeof(plain), t),
                       "UAES_CCM_Init");
        UAES_CCM_AddAad(&ctx, aad, sizeof(aad));
        UAES_CCM_Encrypt(&ctx, plain, &output[1u], sizeof(plain));
        CheckData(cipher, &output[1u], sizeof(cipher), "CCM streaming ciphertext");
        UAES_CCM_Ctx_t saved;
        (void)memcpy(&saved, &ctx, sizeof(ctx));
        CheckCondition(UAES_CCM_VerifyTag(&ctx, &tag[1u], t), "CCM legal tag");
        CheckCondition(UAES_CCM_VerifyTag(&ctx, &tag[1u], t),
                       "CCM repeated verify");
        for (size_t pos = 1u; pos <= len; ++pos) {
            tag[pos] ^= 1u;
            CheckCondition(!UAES_CCM_VerifyTag(&ctx, &tag[1u], t),
                           "CCM every tag byte authenticated");
            (void)memset(output, 0xA5, sizeof(output));
            CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, aad,
                                                   sizeof(aad), cipher,
                                                   &output[1u], sizeof(cipher),
                                                   &tag[1u], t),
                           "CCM tampered one-shot tag");
            CheckData(zeros, &output[1u], sizeof(zeros), "CCM failure clears output");
            CheckCondition((output[0u] == 0xA5u) && (output[34u] == 0xA5u),
                           "CCM clearing bounds");
            tag[pos] ^= 1u;
        }
        CheckData((const uint8_t *)&saved, (const uint8_t *)&ctx, sizeof(ctx),
                  "CCM verification preserves context");
        CheckCondition(UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, aad, sizeof(aad),
                                              cipher, output, sizeof(cipher),
                                              &tag[1u], t),
                       "CCM correct one-shot tag");
        CheckData(plain, output, sizeof(plain), "CCM correct plaintext");
        cipher[0u] ^= 1u;
        CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, aad, sizeof(aad),
                                               cipher, output, sizeof(cipher),
                                               &tag[1u], t),
                       "CCM tampered ciphertext");
        CheckData(zeros, output, sizeof(zeros), "CCM bad ciphertext clears");
        cipher[0u] ^= 1u;
        uint8_t bad_aad[3u] = { 0u, 2u, 3u };
        CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, bad_aad,
                                               sizeof(bad_aad), cipher, output,
                                               sizeof(cipher), &tag[1u], t),
                       "CCM tampered AAD");
        CheckData(zeros, output, sizeof(zeros), "CCM bad AAD clears");
        (void)memcpy(output, cipher, sizeof(cipher));
        tag[len] ^= 1u;
        CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, aad, sizeof(aad),
                                               output, output, sizeof(cipher),
                                               &tag[1u], t),
                       "CCM in-place failure");
        CheckData(zeros, output, sizeof(zeros), "CCM in-place failure clears");
        CheckCondition(UAES_CCM_SimpleEncrypt(&aes, nonce, 13u, NULL, 0u, NULL,
                                              NULL, 0u, &tag[1u], t),
                       "UAES_CCM_SimpleEncrypt");
        CheckCondition(UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, NULL, 0u, NULL,
                                              NULL, 0u, &tag[1u], t),
                       "CCM empty message valid tag");
        tag[1u] ^= 1u;
        CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, nonce, 13u, NULL, 0u, NULL,
                                               NULL, 0u, &tag[1u], t),
                       "CCM empty message tampered tag");
    }
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, 0u, 0u, 16u),
                   "UAES_CCM_Init");
    for (size_t len = 0u; len <= UINT8_MAX; ++len) {
        if (len != 16u) {
            uint8_t untouched = 0xA5u;
            UAES_CCM_GenerateTag(&ctx, &untouched, (uint8_t)len);
            CheckCondition(untouched == 0xA5u, "CCM length mismatch no writes");
            CheckCondition(!UAES_CCM_VerifyTag(&ctx, NULL, (uint8_t)len),
                           "CCM length mismatch no reads");
        }
    }
    // Rejected nonce lengths must not poison subsequent calls or reuse.
    for (size_t len = 0u; len <= UINT8_MAX; ++len) {
        if ((len < 7u) || (len > 13u)) {
            uint8_t untouched = 0xA5u;
            CheckCondition(!UAES_CCM_Init(&ctx, &aes, NULL, (uint8_t)len, 3u, 33u,
                                          16u),
                           "UAES_CCM_Init rejection");
            UAES_CCM_AddAad(&ctx, NULL, 3u);
            UAES_CCM_Encrypt(&ctx, NULL, &untouched, 33u);
            UAES_CCM_Decrypt(&ctx, NULL, &untouched, 33u);
            UAES_CCM_GenerateTag(&ctx, &untouched, 16u);
            CheckCondition(!UAES_CCM_VerifyTag(&ctx, NULL, 16u),
                           "CCM rejected nonce cannot authenticate");
            CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, NULL, (uint8_t)len, NULL,
                                                   3u, NULL, &untouched, 33u, NULL,
                                                   16u),
                           "CCM invalid one-shot nonce");
            CheckCondition(!UAES_CCM_SimpleEncrypt(&aes, NULL, (uint8_t)len, NULL,
                                                   3u, NULL, &untouched, 33u,
                                                   &untouched, 16u),
                           "UAES_CCM_SimpleEncrypt rejection");
            CheckCondition(untouched == 0xA5u, "CCM invalid nonce no writes");
        }
    }
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, 0u, 0u, 16u),
                   "UAES_CCM_Init");
    UAES_CCM_GenerateTag(&ctx, tag, 16u);
    CheckCondition(UAES_CCM_VerifyTag(&ctx, tag, 16u), "CCM context recovery");
    // RFC 3610 section 2.2. Init encodes the AAD length without reading the AAD.
    static const struct {
        size_t len;
        uint8_t prefix_len;
        uint8_t prefix[10u];
    } cases[] = {
        { 0xFEFFu, 2u, { 0xFEu, 0xFFu } },
        { 0xFF00u, 6u, { 0xFFu, 0xFEu, 0u, 0u, 0xFFu, 0u } },
        { 0xFFFFu, 6u, { 0xFFu, 0xFEu, 0u, 0u, 0xFFu, 0xFFu } },
#if SIZE_MAX >= UINT32_MAX
        { UINT32_MAX, 6u, { 0xFFu, 0xFEu, 0xFFu, 0xFFu, 0xFFu, 0xFFu } },
#endif
#if SIZE_MAX > UINT32_MAX
        { (size_t)UINT32_MAX + 1u, 10u,
          { 0xFFu, 0xFFu, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u } },
#endif
    };
    CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, 1u, 0u, 16u),
                   "UAES_CCM_Init");
    uint8_t base[16u];
    (void)memcpy(base, ctx.cbc_buf, sizeof(base));
    base[1u] ^= 1u; // Undo the two-byte encoding of aad_len == 1.
    for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t expected[16u];
        (void)memcpy(expected, base, sizeof(expected));
        for (size_t j = 0u; j < cases[i].prefix_len; ++j) {
            expected[j] ^= cases[i].prefix[j];
        }
        CheckCondition(UAES_CCM_Init(&ctx, &aes, nonce, 13u, cases[i].len, 0u, 16u),
                       "UAES_CCM_Init");
        CheckData(expected, ctx.cbc_buf, sizeof(expected), "CCM AAD length prefix");
        CheckCondition(ctx.aad_byte_pos == cases[i].prefix_len, "CCM AAD prefix position");
    }
}
#endif

#if UAES_ENABLE_GCM
static void TestGcmEmptyIv(void)
{
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, AUTH_TEST_KEY, AUTH_TEST_KEY_LEN), "AEAD key");
    const uint8_t iv[12u] = { 0u };
    uint8_t original[16u];
    uint8_t tag[16u];
    uint8_t output = 0xA5u;
    UAES_GCM_Ctx_t ctx;
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)), "UAES_GCM_Init");
    UAES_GCM_GenerateTag(&ctx, original, sizeof(original));
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, 8u), "GCM restart with hashed IV");
    UAES_GCM_AddAad(&ctx, iv, sizeof(iv));
    UAES_GCM_Encrypt(&ctx, iv, tag, sizeof(iv));
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)),
                   "GCM restart with 96-bit IV");
    CheckCondition(UAES_GCM_VerifyTag(&ctx, original, sizeof(original)),
                   "GCM restart resets message state");
    CheckCondition(!UAES_GCM_Init(&ctx, &aes, NULL, 0u),
                   "GCM Init rejects empty IV");
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)),
                   "GCM failed Init preserves shared key");
    CheckCondition(!UAES_GCM_Init(&ctx, &aes, NULL, 0u), "UAES_GCM_Init rejection");
    CheckCondition(!UAES_GCM_VerifyTag(&ctx, original, sizeof(original)),
                   "GCM empty IV invalidates previous state");
    (void)memset(tag, 0xA5, sizeof(tag));
    UAES_GCM_AddAad(&ctx, NULL, 1u);
    UAES_GCM_Encrypt(&ctx, NULL, &output, 1u);
    UAES_GCM_Decrypt(&ctx, NULL, &output, 1u);
    UAES_GCM_GenerateTag(&ctx, tag, sizeof(tag));
    CheckCondition(!UAES_GCM_SimpleEncrypt(&aes, NULL, 0u, NULL, 1u, NULL, &output,
                                           1u, tag, sizeof(tag)),
                   "UAES_GCM_SimpleEncrypt rejection");
    CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, NULL, 0u, NULL, 1u, NULL, &output,
                                           1u, NULL, sizeof(tag)),
                   "GCM empty IV rejects decryption");
    CheckCondition(output == 0xA5u, "GCM empty IV leaves output unchanged");
    for (size_t i = 0u; i < sizeof(tag); ++i) {
        CheckCondition(tag[i] == 0xA5u, "GCM empty IV leaves tag unchanged");
    }
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)), "UAES_GCM_Init");
    CheckCondition(UAES_GCM_VerifyTag(&ctx, original, sizeof(original)),
                   "GCM valid Init restores context");
}

static void TestGcmTagBoundaries(void)
{
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, AUTH_TEST_KEY, AUTH_TEST_KEY_LEN), "AEAD key");
    const uint8_t iv[12u] = { 0u };
    const uint8_t aad[3u] = { 1u, 2u, 3u };
    const uint8_t plain[33u] = { 4u, 5u, 6u };
    const uint8_t zeros[33u] = { 0u };
    uint8_t cipher[33u];
    uint8_t output[35u];
    uint8_t tag[18u];
    UAES_GCM_Ctx_t ctx;
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)), "UAES_GCM_Init");
    UAES_GCM_AddAad(&ctx, aad, sizeof(aad));
    UAES_GCM_Encrypt(&ctx, plain, cipher, sizeof(plain));
    UAES_GCM_Ctx_t saved;
    (void)memcpy(&saved, &ctx, sizeof(ctx));
    // Include SIZE_MAX to catch truncation/overflow in length validation.
    for (size_t test = 0u; test <= 256u; ++test) {
        size_t len = (test == 256u) ? SIZE_MAX : test;
        bool legal = (len == 4u) || (len == 8u) || ((len >= 12u) && (len <= 16u));
        if (!legal) {
            uint8_t untouched = 0xA5u;
            UAES_GCM_GenerateTag(&ctx, &untouched, len);
            CheckCondition(!UAES_GCM_VerifyTag(&ctx, NULL, len),
                           "GCM invalid length no reads");
            CheckCondition(!UAES_GCM_SimpleEncrypt(&aes, NULL, 12u, NULL, 3u, NULL,
                                                   &untouched, 33u, &untouched,
                                                   len),
                           "UAES_GCM_SimpleEncrypt rejection");
            CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, NULL, 12u, NULL, 3u, NULL,
                                                   &untouched, 33u, NULL, len),
                           "GCM invalid one-shot length");
            CheckCondition(untouched == 0xA5u, "GCM invalid length no writes");
            continue;
        }
        (void)memset(tag, 0xA5, sizeof(tag));
        UAES_GCM_GenerateTag(&ctx, &tag[1u], len);
        CheckCondition((tag[0u] == 0xA5u) && (tag[len + 1u] == 0xA5u),
                       "GCM tag output bounds");
        CheckCondition(UAES_GCM_VerifyTag(&ctx, &tag[1u], len), "GCM legal tag");
        CheckCondition(UAES_GCM_VerifyTag(&ctx, &tag[1u], len),
                       "GCM repeated verify");
        for (size_t pos = 1u; pos <= len; ++pos) {
            tag[pos] ^= 1u;
            CheckCondition(!UAES_GCM_VerifyTag(&ctx, &tag[1u], len),
                           "GCM every tag byte authenticated");
            (void)memset(output, 0xA5, sizeof(output));
            CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), aad,
                                                   sizeof(aad), cipher,
                                                   &output[1u], sizeof(cipher),
                                                   &tag[1u], len),
                           "GCM tampered one-shot tag");
            CheckData(zeros, &output[1u], sizeof(zeros), "GCM failure clears output");
            CheckCondition((output[0u] == 0xA5u) && (output[34u] == 0xA5u),
                           "GCM clearing bounds");
            tag[pos] ^= 1u;
        }
        CheckCondition(UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), aad,
                                              sizeof(aad), cipher, output,
                                              sizeof(cipher), &tag[1u], len),
                       "GCM correct one-shot tag");
        CheckData(plain, output, sizeof(plain), "GCM correct plaintext");
        cipher[0u] ^= 1u;
        CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), aad,
                                               sizeof(aad), cipher, output,
                                               sizeof(cipher), &tag[1u], len),
                       "GCM tampered ciphertext");
        CheckData(zeros, output, sizeof(zeros), "GCM bad ciphertext clears");
        cipher[0u] ^= 1u;
        uint8_t bad_aad[3u] = { 0u, 2u, 3u };
        CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), bad_aad,
                                               sizeof(bad_aad), cipher, output,
                                               sizeof(cipher), &tag[1u], len),
                       "GCM tampered AAD");
        CheckData(zeros, output, sizeof(zeros), "GCM bad AAD clears");
        (void)memcpy(output, cipher, sizeof(cipher));
        tag[len] ^= 1u;
        CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), aad,
                                               sizeof(aad), output, output,
                                               sizeof(cipher), &tag[1u], len),
                       "GCM in-place failure");
        CheckData(zeros, output, sizeof(zeros), "GCM in-place failure clears");
        CheckCondition(UAES_GCM_SimpleEncrypt(&aes, iv, sizeof(iv), NULL, 0u, NULL,
                                              NULL, 0u, &tag[1u], len),
                       "UAES_GCM_SimpleEncrypt");
        CheckCondition(UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), NULL, 0u, NULL,
                                              NULL, 0u, &tag[1u], len),
                       "GCM empty message valid tag");
        tag[1u] ^= 1u;
        CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), NULL, 0u,
                                               NULL, NULL, 0u, &tag[1u], len),
                       "GCM empty message tampered tag");
    }
    CheckData((const uint8_t *)&saved, (const uint8_t *)&ctx, sizeof(ctx),
              "GCM tag operations preserve context");
#if UAES_ENABLE_128 && (SIZE_MAX >= UINT32_MAX)
    // White-box check of length encoding, not a claim of processing 4 GiB.
    // With zero hash state, GHASH only authenticates the synthetic length
    // block. Expected = AES_K(J0) XOR GHASH_H(0x00000007fffffff8 || 0^64).
    const uint8_t expected_tag[16u] = {
        0x4Cu, 0x40u, 0x42u, 0x22u, 0x3Eu, 0xDEu, 0xE5u, 0x62u,
        0x04u, 0x6Du, 0x37u, 0x05u, 0x8Fu, 0x3Cu, 0x67u, 0x46u
    };
    CheckCondition(UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv)), "UAES_GCM_Init");
    ctx.aad_len = (size_t)UINT32_MAX;
    UAES_GCM_GenerateTag(&ctx, tag, 16u);
    CheckData(expected_tag, tag, sizeof(expected_tag), "GCM wide AAD bit length");
#endif
}
#endif

static void TestKeyLifetime(void)
{
    static const uint8_t raw[UAES_MAX_KEY_SIZE / 8u] = { 0xA5u };
    static const uint8_t zero[sizeof(UAES_AES_Ctx_t)] = { 0u };
    UAES_AES_Ctx_t aes;
    CheckCondition(InitTestKey(&aes, raw, sizeof(raw)), "load key");
    UAES_KeyClear(&aes);
    CheckData(zero, (const uint8_t *)&aes, sizeof(aes), "clear prepared key");

    uint8_t out[16u];
    (void)memcpy(out, raw, sizeof(out));
#if UAES_ENABLE_ECB
    CheckCondition(!UAES_ECB_Encrypt(&aes, NULL, out, 16u), "ECB cleared key");
    CheckCondition(!UAES_ECB_Decrypt(NULL, NULL, out, 16u), "ECB missing key");
#endif
#if UAES_ENABLE_CBC
    UAES_CBC_Ctx_t cbc;
    CheckCondition(!UAES_CBC_Init(&cbc, &aes, NULL), "CBC cleared key");
    UAES_CBC_Encrypt(&cbc, NULL, out, 16u);
    UAES_CBC_Decrypt(&cbc, NULL, out, 16u);
    CheckCondition(!UAES_CBC_SimpleEncrypt(NULL, NULL, NULL, out, 16u),
                   "CBC missing key");
#endif
#if UAES_ENABLE_CFB
    UAES_CFB_Ctx_t cfb;
    CheckCondition(!UAES_CFB_Init(&cfb, &aes, 128u, NULL), "CFB cleared key");
    UAES_CFB_Encrypt(&cfb, NULL, out, 16u);
    UAES_CFB_Decrypt(&cfb, NULL, out, 16u);
    CheckCondition(!UAES_CFB_SimpleEncrypt(NULL, 128u, NULL, NULL, out, 16u),
                   "CFB missing key");
#endif
#if UAES_ENABLE_CFB1
    UAES_CFB1_Ctx_t cfb1;
    CheckCondition(!UAES_CFB1_Init(&cfb1, &aes, NULL), "CFB1 cleared key");
    UAES_CFB1_Encrypt(&cfb1, NULL, out, 128u);
    UAES_CFB1_Decrypt(&cfb1, NULL, out, 128u);
    CheckCondition(!UAES_CFB1_SimpleEncrypt(NULL, NULL, NULL, out, 128u),
                   "CFB1 missing key");
#endif
#if UAES_ENABLE_OFB
    UAES_OFB_Ctx_t ofb;
    CheckCondition(!UAES_OFB_Init(&ofb, &aes, NULL), "OFB cleared key");
    UAES_OFB_Encrypt(&ofb, NULL, out, 16u);
    UAES_OFB_Decrypt(&ofb, NULL, out, 16u);
    CheckCondition(!UAES_OFB_SimpleEncrypt(NULL, NULL, NULL, out, 16u),
                   "OFB missing key");
#endif
#if UAES_ENABLE_CTR
    UAES_CTR_Ctx_t ctr;
    CheckCondition(!UAES_CTR_Init(&ctr, &aes, NULL, 12u), "CTR cleared key");
    UAES_CTR_Encrypt(&ctr, NULL, out, 16u);
    UAES_CTR_Decrypt(&ctr, NULL, out, 16u);
    CheckCondition(!UAES_CTR_SimpleEncrypt(NULL, NULL, 12u, NULL, out, 16u),
                   "CTR missing key");
#endif
#if UAES_ENABLE_CCM
    UAES_CCM_Ctx_t ccm;
    CheckCondition(!UAES_CCM_Init(&ccm, &aes, NULL, 12u, 0u, 16u, 16u),
                   "CCM cleared key");
    UAES_CCM_Encrypt(&ccm, NULL, out, 16u);
    UAES_CCM_Decrypt(&ccm, NULL, out, 16u);
    UAES_CCM_AddAad(&ccm, NULL, 1u);
    UAES_CCM_GenerateTag(&ccm, out, 16u);
    CheckCondition(!UAES_CCM_VerifyTag(&ccm, NULL, 16u), "CCM rejected key");
    CheckCondition(!UAES_CCM_SimpleDecrypt(&aes, NULL, 12u, NULL, 0u, NULL, out,
                                           16u, NULL, 16u),
                   "CCM one-shot rejected key");
#endif
#if UAES_ENABLE_GCM
    UAES_GCM_Ctx_t gcm;
    CheckCondition(!UAES_GCM_Init(&gcm, &aes, NULL, 12u), "GCM cleared key");
    UAES_GCM_Encrypt(&gcm, NULL, out, 16u);
    UAES_GCM_Decrypt(&gcm, NULL, out, 16u);
    UAES_GCM_AddAad(&gcm, NULL, 1u);
    UAES_GCM_GenerateTag(&gcm, out, 16u);
    CheckCondition(!UAES_GCM_VerifyTag(&gcm, NULL, 16u), "GCM rejected key");
    CheckCondition(!UAES_GCM_SimpleDecrypt(&aes, NULL, 12u, NULL, 0u, NULL, out,
                                           16u, NULL, 16u),
                   "GCM one-shot rejected key");
#endif
    CheckData(raw, out, sizeof(out), "rejected key preserves output");
    CheckCondition(InitTestKey(&aes, raw, sizeof(raw)), "reload key");
#if UAES_ENABLE_ECB
    CheckCondition(UAES_ECB_Encrypt(&aes, raw, out, 16u), "ECB reloaded key");
#endif
#if UAES_ENABLE_CFB
    CheckCondition(!UAES_CFB_Init(&cfb, &aes, 0u, NULL), "CFB zero segment");
    CheckCondition(!UAES_CFB_Init(&cfb, &aes, 7u, NULL), "CFB invalid segment");
    CheckCondition(!UAES_CFB_Init(&cfb, &aes, 136u, NULL), "CFB oversized segment");
#endif
#if UAES_ENABLE_CTR
    CheckCondition(UAES_CTR_Init(&ctr, &aes, raw, 15u), "CTR longest nonce");
    CheckCondition(!UAES_CTR_Init(&ctr, &aes, NULL, 16u), "CTR oversized nonce");
#endif
#if UAES_ENABLE_GCM
    // A failed sibling must neither clear the key nor disturb a live message.
    UAES_GCM_Ctx_t other;
    uint8_t tag[16u];
    CheckCondition(UAES_GCM_Init(&gcm, &aes, raw, 12u), "GCM shared key");
    CheckCondition(UAES_GCM_Init(&other, &aes, raw, 8u), "GCM second IV");
    UAES_GCM_GenerateTag(&gcm, tag, sizeof(tag));
    CheckCondition(!UAES_GCM_Init(&other, NULL, raw, 12u), "GCM detach");
    CheckCondition(!UAES_GCM_VerifyTag(&other, NULL, 16u), "GCM stale state");
    CheckCondition(UAES_GCM_VerifyTag(&gcm, tag, sizeof(tag)), "GCM sibling");
#endif
    UAES_KeyClear(&aes);
}

void UAES_TestSimple(size_t *p_pass_num, size_t *p_fail_num)
{
    s_fail_num = 0u;
    s_pass_num = 0u;
    UAES_TP_Init();
    TestKeyLifetime();
#if UAES_ENABLE_ECB
    TestECB();
#endif
#if UAES_ENABLE_CBC
    TestCBC();
#endif
#if UAES_ENABLE_CFB
    TestCfb();
#endif
#if UAES_ENABLE_CFB1
    TestCfb1();
#endif
#if UAES_ENABLE_OFB
    TestOfb();
#endif
#if UAES_ENABLE_CTR
    TestCtr();
#endif
#if UAES_ENABLE_CCM
    TestCcm();
    TestCcmWithAad();
    TestCcmDataLengths();
    TestCcmTagBoundaries();
#endif
#if UAES_ENABLE_GCM
    TestGcm();
    TestGcmEmptyIv();
    TestGcmTagBoundaries();
#endif
    *p_pass_num = s_pass_num;
    *p_fail_num = s_fail_num;
}
