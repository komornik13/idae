"""End-to-end regression test: headless IDA + bridge + emulator on the bundled test binaries.

    tests\\testbin\\build.bat          (once, needs MSVC)
    .venv\\Scripts\\python -m tests.test_e2e [--keep]

Starts headless idat64 instances (IDBs cached under %LOCALAPPDATA%/idalab/idbs),
runs the checks and closes the instances again unless --keep is given.
"""

import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from idalab.bridge import Bridge  # noqa: E402
from idalab.emu.session import Session, callsites, probe  # noqa: E402

BIN = os.path.join(ROOT, "tests", "testbin")
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond), info))
    print("%s %-55s %s" % ("PASS" if cond else "FAIL", name, info if not cond else ""))


def run(db, func, args=None, memory=None, hooks=None, opts=None):
    s = Session(db, hooks, opts)
    s.prepare(func, args, memory)
    s.run()
    return s, s.result()


def ret(res):
    r = res.get("ret") or {}
    return r.get("as_int32", r.get("value"))


def suite_x64(db):
    s, r = run(db, "add_mul", [2, 5])
    check("x64 add_mul(2,5) == 21", ret(r) == 21, ret(r))
    for x, want in ((-5, -1), (0, 0), (50, 1), (101, 2)):
        s, r = run(db, "classify", [x])
        check("x64 classify(%d) == %d" % (x, want), ret(r) == want, ret(r))
    s, r = run(db, "check_key", [{"str": "secret"}])
    check("x64 check_key('secret') == 1", ret(r) == 1, ret(r))
    s, r = run(db, "check_key", [{"str": "secreX"}])
    check("x64 check_key('secreX') == 0", ret(r) == 0, ret(r))
    br = [b for b in r["branches"] if "byte ptr" in (b["cond"] or "")]
    check("x64 branch operand capture on compare loop", br and br[0]["samples"] and br[0]["samples"][0][1], br)
    s, r = run(db, "fnv1a", [{"str": "abc"}, 3])
    check("x64 fnv1a('abc') == 0x1a47e90b", ret(r) == 0x1A47E90B, ret(r))
    s, r = run(db, "dupstr", [{"str": "hello"}])
    check("x64 dupstr -> heap 'HELLO'", (r["ret"].get("points_to") or {}).get("str") == "HELLO", r["ret"])
    check("x64 dupstr used HeapAlloc model", any(e["api"].endswith("HeapAlloc") for e in r["api"]))
    s, r = run(db, "scale", [2.0, 1.5])
    check("x64 scale(2.0,1.5) xmm0 == 3.5", r["ret"].get("value") == 3.5, r["ret"])
    s, r = run(db, "timed_work", hooks={"GetTickCount": {"rets": [100, 5100]}})
    check("x64 hook rets sequence", ret(r) == 5001, ret(r))
    g = db.resolve1("feature_gate")
    gm = None
    for e in run(db, "feature_gate", [7])[1]["globals"]:
        if e["r"] and e["first"] == 1:
            gm = e["addr"]
    check("x64 feature_gate reads g_mode global", gm is not None)
    if gm:
        s, r = run(db, "feature_gate", [7], memory=[{"at": hex(gm), "u32": 3}])
        check("x64 global override -> x*2", ret(r) == 14, ret(r))
        s, r = run(db, "feature_gate", [7], memory=[{"at": hex(gm), "u32": 3}], hooks={"IsDebuggerPresent": 1})
        check("x64 IsDebuggerPresent hook -> -1", ret(r) == -1, ret(r))
    s, r = run(db, "read_file_magic", [{"wstr": "C:/x/elf.bin"}],
               hooks={"CreateFileW": {"ret": "0x44"},
                      "ReadFile": {"ret": 1, "writes": [{"arg": 1, "bytes": "7f454c46"}, {"arg": 3, "u32": 4}]}})
    check("x64 ReadFile hook writes out-params", ret(r) == 1, ret(r))
    s, r = run(db, "dyn_resolve")
    check("x64 GetProcAddress dynamic stub", any(e["api"] == "user32!MessageBoxA" for e in r["api"]), [e["api"] for e in r["api"]])
    s, r = run(db, "use_struct", [{"alloc": 32}], memory=[{"at": "$arg0", "u32": [6, 7]}, {"at": "$arg0+8", "ptr": {"str": "Xy"}}])
    check("x64 use_struct field accesses + result", ret(r) == 1042 and r["field_access"], ret(r))
    s, r = run(db, "use_struct", [{"object": {"size": 32, "vtable": 0, "fields": {"0x0": {"u32": [3, 4]}, "0x10": {"stub": {"ret": 42}}}}}])
    check("x64 callback stub return", ret(r) == 42, ret(r))
    pr = probe(db, "classify", vary={"0": [-1, 0, 7]})
    check("x64 probe distinct paths", len(pr["paths"]) == 3, pr["paths"])
    cs = callsites(db, "read_file_magic")
    check("x64 callsites recovers wide string arg", cs["rows"] and 'L"x"' in cs["rows"][0].get("args", [""])[0], cs["rows"])
    sig = db.call("signature", target="dyn_resolve")
    hits = db.call("find", kind="bytes", pattern=sig["ida"], limit=3)
    check("x64 signature unique", sig["unique"] and len(hits) == 1, sig)
    prof = db.call("profile", targets=["fnv1a"])[0]
    check("x64 profile spots FNV constants", any("FNV" in v["meaning"] for v in prof["constants"].values()), prof["constants"])


def suite_x86(db):
    for f, a, want in (("add_mul", [2, 5], 21), ("classify", [101], 2), ("check_key", [{"str": "secret"}], 1),
                       ("fnv1a", [{"str": "abc"}, 3], 0x1A47E90B), ("timed_work", [], 17)):
        s, r = run(db, f, a)
        check("x86 %s == %s" % (f, want), ret(r) == want and r["stop"]["reason"] == "returned", (ret(r), r["stop"]))
    s, r = run(db, "dyn_resolve")
    check("x86 stdcall APIs + dynamic stub", ret(r) == 1 and len(r["api"]) == 3, [e["api"] for e in r["api"]])


def suite_avx(db):
    s, r = run(db, "avx_sum", [{"i32": list(range(1, 33))}])
    check("avx2 avx_sum == 528", ret(r) == 528, (ret(r), dict(s.m.avx.handled)))
    s, r = run(db, "avx_memeq32", [{"bytes": "41" * 32}, {"bytes": "41" * 32}])
    check("avx2 memeq equal", ret(r) == 1, ret(r))
    s, r = run(db, "avx_memeq32", [{"bytes": "41" * 32}, {"bytes": "41" * 31 + "42"}])
    check("avx2 memeq differ", ret(r) == 0, ret(r))


def main():
    keep = "--keep" in sys.argv
    b = Bridge()
    started = []
    for exe, suite in (("target64.exe", suite_x64), ("target32.exe", suite_x86), ("avx64.exe", suite_avx)):
        path = os.path.join(BIN, exe)
        if not os.path.exists(path):
            print("SKIP %s (run tests\\testbin\\build.bat)" % exe)
            continue
        t0 = time.time()
        inst, new = b.open_headless(path)
        if new:
            started.append(inst)
        print("-- %s (%s, %.1fs)" % (exe, "started" if new else "reused", time.time() - t0))
        try:
            suite(b.db())
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            check("%s suite crashed" % exe, False)
    if not keep:
        for inst in started:
            try:
                inst.call("shutdown", {"save": True})
            except Exception:  # noqa: BLE001
                pass
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
