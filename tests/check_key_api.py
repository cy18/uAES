"""Check the C99 key API with GCC or Clang, including invalid calls."""

import itertools
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SIZES = (128, 192, 256)


def check(compiler, enabled, body, expect_success):
    flags = [f"-DUAES_ENABLE_{size}={int(size in enabled)}" for size in SIZES]
    source = '#include "uaes.h"\nvoid test(void) { UAES_AES_Ctx_t aes; ' + body + ' }\n'
    result = subprocess.run(
        [compiler, "-std=c99", "-Werror", "-pedantic-errors", *flags,
         "-I", str(ROOT), "-x", "c", "-fsyntax-only", "-"],
        input=source, capture_output=True, text=True, check=False,
    )
    if (result.returncode == 0) != expect_success or result.returncode < 0:
        sys.exit(f"Unexpected compiler result for {enabled}\n{source}{result.stderr}")


def main(compiler):
    for count in range(1, len(SIZES) + 1):
        for enabled in itertools.combinations(SIZES, count):
            # Check each declaration independently. A missing function can
            # otherwise hide an accidentally exposed key type and vice versa.
            for size in SIZES:
                check(compiler, enabled, f"(void)sizeof(UAES_Key{size}_t);",
                      size in enabled)
                check(compiler, enabled, f"(void)&UAES_KeyInit{size};",
                      size in enabled)
            for size, init in itertools.product(SIZES, repeat=2):
                body = (f"UAES_Key{size}_t key = {{{{0}}}}; "
                        f"UAES_KeyInit{init}(&aes, &key);")
                check(compiler, enabled, body, size == init and size in enabled)
            check(compiler, enabled,
                  f"uint8_t raw[32]; UAES_KeyInit{enabled[0]}(&aes, raw);", False)
            check(compiler, enabled,
                  "UAES_GCM_Ctx_t ctx; uint8_t iv[12]; "
                  "UAES_GCM_Init(&ctx, &aes, iv, sizeof(iv));", True)
            check(compiler, enabled,
                  "UAES_GCM_Ctx_t ctx; uint8_t iv[12], key[16]; "
                  "UAES_GCM_Init(&ctx, key, sizeof(key), iv, sizeof(iv));", False)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "gcc")
