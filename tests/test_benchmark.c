/* MIT License. Copyright (c) 2026 Yu Chen. See ../LICENSE. */
#include "test_port.h"
#include "uaes.h"

static uint32_t polls;
static uint32_t elapsed_ms;

uint32_t UAES_TP_GetTimeMs(void)
{
    // Cross the millisecond counter wrap after the requested number of blocks.
    const uint32_t start = UINT32_MAX - 999u;
    if (polls != 0u) {
        --polls;
        return start;
    }
    return start + elapsed_ms;
}

size_t UAES_TP_GetStackWaterMark(void) { return 0u; }
void UAES_TP_LogBenchmarkTitle(void) {}
void UAES_TP_LogBenchmarkInfo(const UAES_BM_Info_t *info) { (void)info; }
void UAES_TP_RunBenchmark(void (*run)(UAES_BM_Info_t *), UAES_BM_Info_t *info)
{
    run(info);
}

#if UAES_ENABLE_CTR && UAES_ENABLE_CFB1
static int Check(UAES_BM_Mode_t mode, uint32_t blocks, uint32_t ms, uint64_t expected)
{
    UAES_BM_Info_t info = {0};
    info.mode = mode;
    info.key_len = UAES_MAX_KEY_SIZE / 8u;
    polls = blocks + 1u; // Start time plus one poll per block.
    elapsed_ms = ms;
    UAES_Benchmark(&info);
    return info.speed != expected;
}
#endif

int main(void)
{
#if UAES_ENABLE_CTR && UAES_ENABLE_CFB1
    // CTR processes 1024 bytes per call. CFB1 processes 1024 bits.
    return Check(UAES_BM_MODE_CTR, 3, 3000, 1024)
           || Check(UAES_BM_MODE_CTR, 531, 8297, 65535)
           || Check(UAES_BM_MODE_CTR, 192, 3000, 65536)
           || Check(UAES_BM_MODE_CTR, 269, 4203, 65537)
           || Check(UAES_BM_MODE_CFB1, 195, 3047, 8191)
           || Check(UAES_BM_MODE_CFB1, 192, 3000, 8192);
#else
    return 77;
#endif
}
