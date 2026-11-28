"""Regression for the RE challenge binaries: string recovery, ntdll fidelity, buffer capture.

    tests\\challenges\\build.bat
    .venv\\Scripts\\python tests\\test_challenges.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from idalab.bridge import Bridge  # noqa: E402
from idalab.emu.session import Session  # noqa: E402

BIN = os.path.join(ROOT, "tests", "challenges", "bin")
PAYLOAD = ("2d763674ec79cfea768e1503fd9e1fffe3754f196def1adeb1e4133f2d7d37f5"
           "9ceced52f609b32080c2b9acbbd20d75a7ec5fd9261210269b79afc6e3c81745")
XOR_STRINGS = ["licensed-build-2026", "api.example.internal", "FLAG{emulate_the_xor}", "config.dat"]
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond)))
    print("%s %-50s %s" % ("PASS" if cond else "FAIL", name, "" if cond else info))


def run(db, fn, args=None, mem=None, opts=None):
    s = Session(db, opts=opts or {"timeout_ms": 30000})
    s.prepare(fn, args, mem)
    s.run()
    return s, s.result()


def test_xorstr(db):
    got = []
    for idx in range(4):
        s, r = run(db, "decrypt_str", [idx, {"alloc": 64, "label": "out"}])
        out = next((o.get("as_str") for o in (r.get("outputs") or []) if o["label"] == "out"), None)
        got.append(out)
    check("xorstr: all 4 strings recovered via decrypt_str", got == XOR_STRINGS, got)


def test_ntcalls(db):
    s, r = run(db, "test_crc32", [{"bytes": "00 01 02 03 10 20 30 40 55 AA FF 7E 81 42 24 18"}, 16])
    check("ntcalls: RtlComputeCrc32 == 0xAD45AE2A", (r["ret"]["value"] & 0xFFFFFFFF) == 0xAD45AE2A, r["ret"])
    s, r = run(db, "test_unicode_string", [{"alloc": 16, "label": "us"}, {"wstr": "ReverseMe"}])
    check("ntcalls: RtlInitUnicodeString length == 18", r["ret"]["value"] == 18, r["ret"])
    s, r = run(db, "test_query_basic", [{"alloc": 64, "label": "buf"}, 64, {"alloc": 8}])
    page = int.from_bytes(s.m.read(s.builder.refs["$buf"] + 8, 4), "little")
    apis = [e["api"] for e in r["api"]]
    check("ntcalls: NtQuerySystemInformation via GetProcAddress->syscall", "NtQuerySystemInformation" in apis, apis)
    check("ntcalls: SystemBasicInformation PageSize == 4096", page == 0x1000, hex(page))


def test_memwrite(db):
    s, r = run(db, "gen_payload", [{"alloc": 64, "label": "out"}, 64])
    got = s.m.read(s.builder.refs["$out"], 64).hex()
    check("memwrite: gen_payload matches native payload (xorshift+sin)", got == PAYLOAD, got)
    s, r = run(db, "write_wpm", [{"alloc": 128, "label": "d"}, {"bytes": PAYLOAD, "label": "s"}, 64])
    cw = r.get("captured_writes") or []
    check("memwrite: WriteProcessMemory buffer captured", cw and cw[0]["hex"] == PAYLOAD, cw[:1])
    s, r = run(db, "write_ntapi", [{"alloc": 128, "label": "d"}, {"bytes": PAYLOAD, "label": "s"}, 64])
    cw = r.get("captured_writes") or []
    apis = [e["api"] for e in r["api"]]
    check("memwrite: NtWriteVirtualMemory routed via syscall", "NtWriteVirtualMemory" in apis, apis)
    check("memwrite: NtWriteVirtualMemory buffer captured", cw and cw[0]["hex"] == PAYLOAD, cw[:1])
    # whole program: all three writes captured identically
    s, r = run(db, "main", opts={"timeout_ms": 90000, "max_insns": 8_000_000})
    caps = r.get("captured_writes") or []
    ok = len(caps) >= 3 and all(w["hex"] == PAYLOAD for w in caps[:3])
    check("memwrite: main() captures all 3 writes (incl. direct syscall thunk)", ok,
          [(w["api"], w["hex"][:16]) for w in caps])


def main():
    b = Bridge()
    started = []
    for exe, suite in (("xorstr.exe", test_xorstr), ("ntcalls.exe", test_ntcalls), ("memwrite.exe", test_memwrite)):
        path = os.path.join(BIN, exe)
        if not os.path.exists(path):
            print("SKIP %s (run tests\\challenges\\build.bat)" % exe)
            continue
        inst, new = b.open_headless(path)
        if new:
            started.append(inst)
        print("-- %s (%s)" % (exe, "started" if new else "reused"))
        suite(b.db())
    if "--keep" not in sys.argv:
        for inst in started:
            try:
                inst.call("shutdown", {"save": True})
            except Exception:  # noqa: BLE001
                pass
    failed = [n for n, ok in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
