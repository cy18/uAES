# uAES (Micro AES)

uAES (Micro AES) is a compact yet fully-featured AES library. It is primarily designed for Micro Controllers (MCUs), but can also be used on other platforms.

The accepted design direction prioritizes small and predictable Flash and RAM usage on resource-constrained MCUs. Performance and additional runtime diagnostics are compile-time trade-offs, while cryptographic correctness, memory safety, and authentication integrity are requirements rather than optional trade-offs. See [DESIGN.md](DESIGN.md) for the design goals and principles that guide ongoing maintenance.

## Table of Contents
- [uAES (Micro AES)](#uaes-micro-aes)
  - [Table of Contents](#table-of-contents)
  - [Highlights](#highlights)
  - [Usage](#usage)
  - [Mode Selection](#mode-selection)
  - [Configuration](#configuration)
  - [Tests](#tests)
    - [Test sets](#test-sets)
    - [How to run the tests on PC](#how-to-run-the-tests-on-pc)
    - [How to run the tests on MCU](#how-to-run-the-tests-on-mcu)
  - [Benchmark](#benchmark)
    - [Benchmark of code size](#benchmark-of-code-size)
    - [Benchmark of speed and RAM usage](#benchmark-of-speed-and-ram-usage)


## Highlights

1. Distributed under the MIT license.
2. ANSI C99 compatible.
3. MISRA-C:2012 compliant (validated with Cppcheck).
4. Consists of just one header file and one source file.
5. Supports most AES modes: ECB, CBC, CFB, CFB1, OFB, CTR, CCM, GCM, with all three key sizes (128, 192, and 256).
6. Consistent API across all modes.
7. Offers one-shot and streaming operations with a reusable AES key.
8. Independent message contexts can share one prepared key while it stays unchanged.
9. All modes and key sizes can be turned on/off individually.
10. Offers 8-bit mode and 32-bit mode:
   - 8-bit mode suits 8-bit CPUs.
   - 32-bit mode is optimized for 32-bit CPUs. Depending on the compiler and other options, it can be 30%~220% faster. Refer to tests/benchmark_result.md for details.
   - Using 8-bit mode on 32-bit CPUs can reduce code size.
11. Offers options to trade between CPU time, RAM usage, and code size. See [Configuration](#configuration) and [Benchmark](#benchmark).
12. Thoroughly tested with test vectors from [NIST](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) using GitHub Actions.

## Usage

1. For CMake projects, include this repository as a submodule and add the following lines to your CMakeLists.txt:
```cmake
add_subdirectory(uAES)
target_link_libraries(your_target uaes)
```
2. For other build systems, add `uaes.h` and `uaes.c` to your build system.
3. Mode functions use one of these prefixes after `UAES_`:
   - ECB: Electronic Codebook Mode
   - CBC: Cipher Block Chaining Mode
   - CFB: Cipher Feedback Mode (segment size must be a multiple of 8)
   - CFB1: Cipher Feedback Mode with 1-bit segment size
   - OFB: Output Feedback Mode
   - CTR: Counter Mode
   - CCM: Counter with CBC-MAC Mode
   - GCM: Galois/Counter Mode
### Preparing and sharing a key

Build uAES and all callers with the same configuration. The API and context
layouts have changed. Recompile all callers. Replace each raw key and length
pair with a pointer to a prepared `UAES_AES_Ctx_t`.

1. Fill the `bytes` field of a `UAES_Key128_t`, `UAES_Key192_t` or
   `UAES_Key256_t`. Call the matching `UAES_KeyInit128`, `UAES_KeyInit192`
   or `UAES_KeyInit256` once. Only enabled sizes are declared. For external
   data, validate the exact byte count before copying. Avoid pointer casts
   and treat incompatible pointer diagnostics as errors.
2. For one message, call `UAES_XXX_SimpleEncrypt` or `UAES_XXX_SimpleDecrypt`.
   For streaming, call `UAES_XXX_Init` on a separate message context for
   each message, then process chunks with `Encrypt` or `Decrypt`. For CFB
   pass the key before the segment size. ECB uses `UAES_ECB_Encrypt` and
   `UAES_ECB_Decrypt` directly on the prepared key.
3. Check the return value of Init, Simple and ECB calls. A failed Init
   invalidates that message context. Other users of the same key can continue.
   For streaming CCM and GCM, add AAD before data and finish with
   `GenerateTag` or `VerifyTag`. Use decrypted bytes only after verification.
4. Message contexts hold a pointer to the key. Keep the key alive at the
   same address and unchanged until all messages finish. Never return a
   message context that refers to a local key. Call `UAES_KeyClear` after
   the last use. Erase the original key bytes separately when appropriate.

Never repeat a GCM IV or CCM nonce for encryption under the same key.
This example uses fixed inputs only for a round-trip test.

```c
#include "uaes.h"
#include <string.h>

int main(void)
{
    const UAES_Key128_t key = {{0}};
    const uint8_t iv[12] = {0};
    const uint8_t plain[] = "One message";
    uint8_t data[sizeof(plain) - 1u];
    uint8_t tag[16];
    UAES_AES_Ctx_t aes;

    UAES_KeyInit128(&aes, &key);
    bool ok = UAES_GCM_SimpleEncrypt(&aes, iv, sizeof(iv), NULL, 0u,
                                     plain, data, sizeof(data), tag, sizeof(tag));
    if (ok) {
        ok = UAES_GCM_SimpleDecrypt(&aes, iv, sizeof(iv), NULL, 0u,
                                    data, data, sizeof(data), tag, sizeof(tag));
    }
    UAES_KeyClear(&aes);
    return !ok || memcmp(data, plain, sizeof(data)) != 0;
}
```

### CTR messages and chunks

Use a different counter block for every block encrypted under the same key,
including across messages ([NIST SP 800-38A, Appendix B](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38a.pdf#page=25)).
uAES zero-pads the nonce on the right to 16 bytes and increments the full
counter in big-endian order. Different nonce lengths can produce the same
initial counter.

One allocation scheme is to fix the nonce length per key, assign a unique
nonce to each message and stop before a carry reaches the nonce. For example,
a 15-byte nonce leaves room for 256 blocks (4096 bytes) **per message**,
including all chunks. The application must enforce this limit. See
[`UAES_CTR_Init`](uaes.h) for other lengths.

Use a single context for all chunks in one direction. Each `Simple` call
restarts the counter. This example encrypts once and decrypts the resulting
ciphertext in place, splitting the first block after five bytes.

```c
#include "uaes.h"
#include <string.h>

int main(void)
{
    // Fixed test inputs only. Applications must provision a key and unique nonces.
    const UAES_Key128_t key = {{0}};
    const uint8_t nonce[11] = { 0 };
    const uint8_t plain[] = "One message in two chunks";
    uint8_t data[sizeof(plain) - 1u];
    UAES_AES_Ctx_t aes;
    UAES_CTR_Ctx_t ctx;

    UAES_KeyInit128(&aes, &key);
    bool ok = UAES_CTR_SimpleEncrypt(&aes, nonce, sizeof(nonce),
                                     plain, data, sizeof(data))
              && UAES_CTR_Init(&ctx, &aes, nonce, sizeof(nonce));
    if (ok) {
        UAES_CTR_Decrypt(&ctx, data, data, 5u);
        UAES_CTR_Decrypt(&ctx, data + 5u, data + 5u, sizeof(data) - 5u);
    }
    UAES_KeyClear(&aes);
    return !ok || memcmp(data, plain, sizeof(data)) != 0;
}
```

### Input and output buffers

Prefer disjoint data ranges or exact in-place use (`input == output`).
These rules apply to encryption and decryption, including the `Simple` APIs.

| Modes | Partial overlap within one buffer |
| --- | --- |
| ECB, CBC | Avoid both directions. Block copies can overlap even if output starts earlier. |
| CFB, CFB1, OFB, CTR, CCM | Output must start before input. Writing ahead can destroy unread input. |
| GCM | Use separate ranges or exact in-place operation. |

Keep context storage separate from data. For CCM and GCM, keep the tag
separate from the data and wait for successful verification before using
any decrypted bytes.

## Mode Selection

Here are some recommendations if you are not sure which mode to use:

- If you need to communicate with other devices, use the mode that the other device supports.
- CTR and OFB provide confidentiality only. If the protocol requires authentication, use an authenticated mode or a separate authentication mechanism.
  - CTR mode is more popular than OFB mode.
  - CTR mode supports random access, which means you can decrypt any part of the data without decrypting the previous parts. It also supports parallel encryption/decryption (not implemented in this library).
  - The OFB mode is simpler. In this library, the OFB mode cost slightly less RAM, Flash, and CPU time. If you just hit the RAM or Flash limit, you can consider using the OFB mode.
- If you need an AEAD algorithm (Authenticated Encryption with Associated Data), use CCM mode or GCM mode.
  - GCM mode seems more popular than CCM.
  - CCM mode uses AES for both encryption and authentication, which means the code size is smaller.
  - GCM mode employs another hash algorithm for authentication. This hash algorithm is faster and supports parallel processing (not implemented in this library). However, it costs more Flash.

## Configuration

- Try to use the default configuration first. It usually works for most cases.
- The options can be configured by passing the corresponding macros to the compiler. They can also be configured by adding corresponding definitions at the beginning of `uaes.h`.
- Most compilers are able to remove unused functions automatically, so it is usually unnecessary to turn unused modes off. Just leave them on and let the compiler do the dirty work.
- The default configuration is already optimized for RAM usage. However, the RAM usage can be further reduced by disabling AES-192 and AES-256, i.e., setting UAES_ENABLE_192=0 and UAES_ENABLE_256=0.
- Setting UAES_32BIT_CONFIG=1 will improve the performance on 32-bit CPUs. The code size and RAM may increase slightly, depending on the compiler.
- Setting `UAES_KEY_CONFIG=1` stores expanded round keys once per prepared key. Budget an extra 160, 184 or 208 bytes according to the largest enabled key size (128, 192 or 256 bits). Check stack space if you allocate the key locally. Simple calls allocate their message context internally.
- If the speed is still not fast enough, you can try using different compiler optimization levels. With arm-none-eabi-gcc, the -O3 is almost 2 times faster than -Os.
- Setting UAES_SBOX_CONFIG=1 will store the 256-byte S-Box in RAM. It saves about 160 bytes of Flash but costs 256 bytes of RAM. Use this option if you have enough RAM but very limited Flash. One such situation is a bootloader.
- Setting UAES_SBOX_CONFIG=2 will compute the S-Box on the fly. It saves about 100 bytes of Flash without additional RAM usage. However, it costs a lot of CPU time, making it 30~50 times slower than the default configuration. Use this option if both the Flash and RAM are very limited, while you don't care about the performance.
- Refer to benchmarks in the [Benchmark](#benchmark) section for details.

## Tests

### Test sets
- Run `python3 tests/check_key_api.py` with GCC to check key types and rejected calls across all seven key-size configurations. Pass `clang` as an argument to use Clang.
- The runtime tests include the following suites:
  - test_aead checks CCM and GCM streaming and authentication behavior.
  - test_simple is a set of simple tests that can be run on any platform. All APIs are tested with test_simple. However, most of the tests only include one test vector. In most cases, it is enough to verify the correctness of the library.
  - test_nist is a set of tests that use test vectors from NIST. It is more comprehensive, but it needs the capability to do file I/O and costs much more time to run. It is worth noting that though the CTR mode is mentioned on the webpage https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/block-ciphers, there is no test data for CTR mode.
- GitHub Actions runs the tests automatically.
  - The GCC matrix runs `test_simple` in 288 single-mode configurations covering 2 key schedules, 3 S-box implementations, 2 word layouts, 3 key sizes and 8 modes.
  - The matrix runs `test_nist` in 12 configurations covering the same schedules, S-box implementations and layouts with all modes and key sizes enabled.
  - The separate Cppcheck job analyzes the default build configuration.
  - Refer to tests/CMakeLists.txt for details.

### How to run the tests on PC

Since the tests are already run automatically with GitHub Actions, it is usually unnecessary to run the tests on PC. However, if you want to run the tests on PC, you can follow the steps below:

  1. Install CMake, GCC, and Cppcheck.
  2. Configure the project: cmake -B build -DTEST_ALL_OPTIONS=1 -S tests
  3. Build the project: cmake --build build
  4. Run the tests: ctest --test-dir build --output-on-failure

Note that it takes 36 minutes on the GitHub Action server to run all the test cases. If you just made some modifications and want to check the correctness, removing -DTEST_ALL_OPTIONS=1 in step 2 will run test_simple and test_nist with just default options, which is much faster.

### How to run the tests on MCU

To run test_simple on an MCU, you can follow the steps below:

  1. Add uaes.h, uaes.c, tests/test_simple.c, tests/test_simple.h, tests/test_key.h, tests/test_port.h and tests/benchmark.h to your project.
  2. Implement the functions in tests/test_port.h. tests/test_port_mcu_example.c would be a good start for porting. It is worth noting that if there is no failure in the tests, most UAES_TP_LogXxx functions will not be called. So you can just leave them empty.
  3. Declare two `size_t` counters and call `UAES_TestSimple(&passed, &failed)`.

## Benchmark

The linked result tables predate the shared key API. Rebuild for current
figures. The benchmark reports the combined size of one prepared key and
one message context. Throughput excludes key preparation and clearing.
CCM throughput counts 1024 payload bytes per message, including time for
advancing the nonce, initializing the message and generating a 16-byte tag
with no AAD. Other modes time data processing after initialization.

On a port with a task stack watermark, `Stack1` and `Stack2` report the
additional peak stack use since the baseline sampled before key preparation.
`Stack1` covers key preparation through the context-based operations.
`Stack2` extends the same measurement through the Simple operations.
These are cumulative peaks. The PC port reports zero for stack measurements.

### Benchmark of code size

There is a script tests/test_size.sh available to measure the code size of all modes. This script compiles uaes.c with the following options:

```
arm-none-eabi-gcc -mcpu=cortex-m0 -Os -c -DUAES_ENABLE_ALL=0 -DUAES_ENABLE_XXX -DUAES_ENABLE_YYY
```
then measures the text section size with arm-none-eabi-size. All AES modes are measured individually with different combinations of options. The key size is tested with two situations: 1. Enable only AES-128; 2. Enable all key sizes.

The command to run the script is:
```
bash tests/test_size.sh
```

The result varies with different compilers, different versions of uAES, and the MCUs. Refer to [tests/test_size_result.md](tests/test_size_result.md) for a reference result.

### Benchmark of speed and RAM usage

The source file tests/benchmark.c tests the speed and RAM usage of all modes. The steps to run the benchmark on PC are simple:

  1. Configure the project: cmake -B build -DENABLE_BENCHMARK=1 -S tests
  2. Build the project: cmake --build build
  3. Run the benchmark: build/benchmark

To run the benchmark on MCUs, there are some extra steps:
  1. Add uaes.h, uaes.c, tests/benchmark.c, tests/benchmark.h, tests/test_key.h, tests/test_port.h to your project.
  2. Implement the functions in tests/test_port.h. You can take test_port_mcu_example.c as an example. Among the port functions, UAES_TP_RunBenchmark, UAES_TP_GetTimeMs, and UAES_TP_LogBenchmarkInfo are necessary. To measure the stack usage, UAES_TP_RunBenchmark must clean up the stack before each test, and UAES_TP_GetStackWaterMark should be able to return the stack watermark during tests. The implementation in test_port_mcu_example.c is based on FreeRTOS. It creates a new task for each test and gets the stack usage by calling uxTaskGetStackHighWaterMark.
  3. Call UAES_BenchmarkAll() to run the benchmark for all modes.

The result depends on a lot of factors, such as the versions of compilers, the versions of uAES, the MCUs, the compiler options, etc. Refer to [tests/benchmark_result.md](tests/benchmark_result.md) for a reference result.
