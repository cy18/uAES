"""Run pinned Wycheproof vectors against the public uAES API, offline."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
VECTORS = TESTS / "wycheproof"
# Counts include cases outside the public API's representable range.
SUITES = {
    "aes_gcm": (316, "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7"),
    "aes_ccm": (552, "e713a981df1f261098245f4a1031a34a611df93e0d83f4a6a2c1a13e9ba62d7b"),
    "aes_gmac": (414, "e2f98488d4d3a38ec5f72b5cf75b85ed393d6763a4c1828c090c81a79534aab6"),
}


def record(suite, case):
    result = case["result"]
    if result not in ("valid", "invalid"):
        raise ValueError(f"Unexpected result {result}")
    key = bytes.fromhex(case["key"])
    msg = bytes.fromhex(case["msg"])
    iv = bytes.fromhex(case["iv"])
    tag = bytes.fromhex(case["tag"])
    if suite == "aes_gmac":
        aad, msg, ct = msg, b"", b""
    else:
        aad, ct = bytes.fromhex(case["aad"]), bytes.fromhex(case["ct"])
    if suite == "aes_ccm" and len(iv) > 255:
        if result != "invalid":
            raise ValueError("Unrepresentable valid CCM nonce")
        return None
    # The C reader consumes big-endian uint16 lengths, including empty fields.
    fields = (key, iv, aad, msg, ct, tag)
    return (struct.pack(">HB", case["tcId"], result == "valid")
            + b"".join(struct.pack(">H", len(x)) + x for x in fields))


def prepare(work, suite):
    count, digest = SUITES[suite]
    raw = (VECTORS / f"{suite}_test.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{suite}: SHA-256 mismatch")
    data = json.loads(raw)
    cases = [t for group in data["testGroups"] for t in group["tests"]]
    if (data["numberOfTests"] != count
            or sorted(t["tcId"] for t in cases) != list(range(1, count + 1))):
        raise ValueError(f"{suite}: missing or duplicate test IDs")
    path = work / f"{suite}.bin"
    skipped = []
    with path.open("wb") as stream:
        for case in cases:
            item = record(suite, case)
            if item is None:
                skipped.append(case["tcId"])
            else:
                stream.write(item)
    if sorted(skipped) != ([499, 512, 525] if suite == "aes_ccm" else []):
        raise ValueError(f"{suite}: unexpected exclusions {skipped}")
    if skipped:
        print(f"{suite}: N/A tcId={skipped}, nonce length exceeds uint8_t")
    return path, count - len(skipped)


def main():
    builds = [
        ("gcc", ["-O2", "-DUAES_32BIT_CONFIG=0"]),
        ("gcc", ["-O2", "-DUAES_32BIT_CONFIG=1"]),
        ("clang", ["-O1", "-g", "-fsanitize=address,undefined",
                   "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]),
    ]
    with tempfile.TemporaryDirectory(prefix="uaes-wycheproof-") as tmp:
        work = Path(tmp)
        fixtures = {name: prepare(work, name) for name in SUITES}
        failed = False
        for index, (cc, flags) in enumerate(builds):
            print(cc, *flags, flush=True)
            exe = work / f"vectors{index}.exe"
            subprocess.run([cc, "-std=c99", "-Wall", "-Wextra", "-Werror",
                            "-D_CRT_SECURE_NO_WARNINGS", *flags, "-I", ROOT,
                            ROOT / "uaes.c", TESTS / "test_wycheproof.c", "-o", exe],
                           cwd=work, check=True)
            for suite, (path, count) in fixtures.items():
                test = subprocess.run([exe, suite, path, str(count)])
                if test.returncode:
                    failed = True
        if failed:
            raise SystemExit("Wycheproof failed")


if __name__ == "__main__":
    main()
