"""Map ntdll Nt*/Zw* names to their syscall numbers (SSNs), read from the real ntdll.dll.

A program that builds a direct `syscall` (reading the SSN out of an ntdll stub, the
common "indirect syscall" pattern) must find a plausible number in the stub we hand it,
and our syscall handler must map the executed `eax` back to a function name. Both sides
use this table, parsed once from disk and cached.

Parsing: walk the PE export directory, and for each Zw* stub read the classic
``4C 8B D1 B8 <ssn:dword> ...`` (mov r10,rcx; mov eax,imm32). Zw and Nt aliases share a
stub, so a name missing a direct number inherits its Zw twin's. SSNs are build-specific,
which is exactly why they are read rather than hard-coded.
"""

import json
import os
import struct
import sys

_CACHE = None


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def ntdll_path():
    for p in (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ntdll.dll"),
              r"C:\Windows\System32\ntdll.dll"):
        if os.path.exists(p):
            return p
    return None


def _parse(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        raise ValueError("not a PE")
    pe = _u32(data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE header")
    opt = pe + 24
    magic = _u16(data, opt)
    is64 = magic == 0x20B
    nsec = _u16(data, pe + 6)
    # export dir RVA from the data directories
    dd = opt + (112 if is64 else 96)
    exp_rva = _u32(data, dd)
    sec = pe + 24 + _u16(data, pe + 20)
    sects = []
    for i in range(nsec):
        s = sec + i * 40
        sects.append((_u32(data, s + 12), _u32(data, s + 8), _u32(data, s + 20), _u32(data, s + 16)))

    def off(rva):
        for va, vsz, praw, rawsz in sects:
            if va <= rva < va + max(vsz, rawsz):
                return praw + (rva - va)
        return None

    eo = off(exp_rva)
    nfuncs = _u32(data, eo + 20)
    nnames = _u32(data, eo + 24)
    funcs = off(_u32(data, eo + 28))
    names = off(_u32(data, eo + 32))
    ords = off(_u32(data, eo + 36))
    table = {}
    for i in range(nnames):
        name_rva = _u32(data, names + i * 4)
        no = off(name_rva)
        end = data.index(b"\0", no)
        name = data[no:end].decode("latin-1")
        if not (name.startswith("Zw") or name.startswith("Nt")):
            continue
        ordinal = _u16(data, ords + i * 2)
        func_rva = _u32(data, funcs + ordinal * 4)
        fo = off(func_rva)
        if fo is None:
            continue
        stub = data[fo:fo + 24]
        ssn = _ssn_from_stub(stub)
        if ssn is not None:
            table[name] = ssn
    # Nt* inherits from its Zw* twin and vice-versa
    for name, ssn in list(table.items()):
        twin = ("Nt" + name[2:]) if name.startswith("Zw") else ("Zw" + name[2:])
        table.setdefault(twin, ssn)
    return table


def _ssn_from_stub(stub):
    # modern: 4C 8B D1 B8 <ssn>    (mov r10,rcx; mov eax,imm32)
    if stub[:4] == b"\x4c\x8b\xd1\xb8":
        return _u32(stub, 4)
    # some stubs: B8 <ssn> ... (mov eax first)
    if stub[:1] == b"\xb8":
        return _u32(stub, 1)
    # hot-patched / jmp thunks: give up (caller falls back)
    return None


def table():
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    cache_dir = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.cache")
    cache = os.path.join(cache_dir, "idalab", "ntdll_ssn.json")
    path = ntdll_path()
    try:
        if path and os.path.exists(cache) and os.path.getmtime(cache) >= os.path.getmtime(path):
            with open(cache, encoding="utf-8") as f:
                _CACHE = json.load(f)
                return _CACHE
    except OSError:
        pass
    try:
        _CACHE = _parse(path) if path else {}
    except Exception:  # noqa: BLE001
        _CACHE = {}
    if _CACHE:
        try:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            with open(cache, "w", encoding="utf-8") as f:
                json.dump(_CACHE, f)
        except OSError:
            pass
    return _CACHE


def ssn_for(name):
    return table().get(name)


def name_for(ssn):
    for n, s in table().items():
        if s == ssn and n.startswith("Nt"):
            return n
    for n, s in table().items():
        if s == ssn:
            return n
    return None


if __name__ == "__main__":
    t = table()
    print("ntdll:", ntdll_path(), "->", len(t), "Nt/Zw syscalls")
    for n in sys.argv[1:]:
        print(n, "=", t.get(n))
