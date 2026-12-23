# Wycheproof regression tests

Run `python3 tests/check_wycheproof.py` with GCC and Clang on PATH.
On Windows, also put the Clang ASan runtime directory on PATH. Python uses
only its standard library. The script creates temporary fixtures and host
executables for GCC (both AES layouts) and Clang (ASan and UBSan).

The original JSON files and LICENSE come from [C2SP/Wycheproof at
cb2308fa39a7451e03405ef4796d62dc9924d82d](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d).
The vectors are under `testvectors_v1/` upstream. Keep their bytes intact.
To update, select one upstream commit, copy the same files and LICENSE,
review schema and result changes, then update this link, the counts and
SHA-256 digests in `tests/check_wycheproof.py`. Review any new exclusions
individually and run the script before committing.

| File | Executed | Outside API |
| --- | ---: | ---: |
| aes_gcm_test.json | 316 | 0 |
| aes_ccm_test.json | 549 | 3 |
| aes_gmac_test.json | 414 | 0 |

Valid vectors require exact encryption results and independent decryption
of the supplied ciphertext. Invalid vectors require rejection. GMAC uses
GCM with the message as AAD and empty plaintext. CCM cases 499, 512 and
525 have 268-byte nonces. The public nonce length is uint8_t, so these
cases are reported separately before any narrowing. GCM uses size_t and
includes the 257-byte IV cases.

Failures identify the suite and upstream tcId. Missing, extra or truncated
records fail the run. Keep the native tests for API behavior, streaming,
configuration coverage and tag lengths absent from these vectors.
