"""End-to-end emulation of C++ (libstdc++ DLL) programs: static init, stdin feed, iostream I/O.

    tests\\challenges\\build.bat        (builds cpp_login.exe with g++ if available)
    .venv\\Scripts\\python tests\\test_cpp.py

cpp_login.exe is built here; the id_password / B64crk checks only run if those crackmes are
present under tests\\crackmes (they are not committed). Each check is skipped if its binary is
missing, so a clean checkout with just cpp_login still exercises the core C++ path.
"""

import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from idalab.bridge import Bridge  # noqa: E402
from idalab.emu.session import Session  # noqa: E402

RESULTS = []


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond)))
    print("%s %-55s %s" % ("PASS" if cond else "FAIL", name, "" if cond else info))


def emulate(db, func, stdin, opts=None):
    o = {"timeout_ms": 120000, "auto_map": True, "stdin": stdin}
    o.update(opts or {})
    s = Session(db, opts=o)
    s.prepare(func)
    s.run()
    return s.result()


def find_bin(*names):
    for n in names:
        hits = glob.glob(os.path.join(ROOT, "tests", "**", n), recursive=True)
        if hits:
            return hits[0]
    return None


def main():
    b = Bridge()
    started = []

    cpp = os.path.join(ROOT, "tests", "challenges", "bin", "cpp_login.exe")
    if os.path.exists(cpp):
        inst, new = b.open_headless(cpp)
        if new:
            started.append(inst)
        d = b.db()
        r_ok = emulate(d, "main", "reverse-engineer\n")
        check("cpp_login: correct password -> ACCESS GRANTED", "ACCESS GRANTED" in r_ok.get("output", ""),
              repr(r_ok.get("output", ""))[:80])
        r_no = emulate(d, "main", "nope\n")
        check("cpp_login: wrong password -> ACCESS DENIED", "ACCESS DENIED" in r_no.get("output", ""),
              repr(r_no.get("output", ""))[:80])
    else:
        print("SKIP cpp_login.exe (run tests\\challenges\\build.bat with g++ on PATH)")

    # Optional: the downloaded crackmes (not committed). Verify the recovered solutions dynamically.
    idp = find_bin("id_password.exe")
    if idp:
        inst, new = b.open_headless(idp)
        if new:
            started.append(inst)
        d = b.db()
        r = emulate(d, "sub_140003410", "1337BEEF 3B36BBDA\n", {"stdin_int_base": 16})
        check("id_password: ID+password -> Congratulations", "Congratulations" in r.get("output", ""),
              repr(r.get("output", ""))[:80])

    b64 = find_bin("B64crk.exe")
    if b64:
        inst, new = b.open_headless(b64)
        if new:
            started.append(inst)
        d = b.db()
        r = emulate(d, "sub_140019620", "CMO{AAy_1ir5t_@1g0rithm}\n")
        check("B64crk: correct flag -> Good job", "Good job" in r.get("output", ""),
              repr(r.get("output", ""))[:80])

    if "--keep" not in sys.argv:
        for inst in started:
            try:
                inst.call("shutdown", {"save": True})
            except Exception:  # noqa: BLE001
                pass

    if not RESULTS:
        print("no C++ binaries found; nothing to check")
        return
    failed = [n for n, ok in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
