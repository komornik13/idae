"""Built-in models of common Windows / CRT APIs used by the hypervisor.

A model is ``fn(c) -> return value`` where ``c`` is a :class:`hv.CallCtx`.
Models are deterministic: clocks advance by a fixed step per call, handles are
fake, files don't exist unless a hook says otherwise. Anything not modelled
returns 0 and is reported as "unmodeled" so the analyst can add a hook.
"""

import struct

MODELS = {}  # lower name -> (fn, argc)

INVALID_HANDLE = -1
STATUS_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_ENVVAR_NOT_FOUND = 203


def api(*names, argc=None):
    def deco(fn):
        for n in names:
            MODELS[n.lower()] = (fn, argc)
        return fn

    return deco


def lookup(name):
    if not name:
        return None, None
    return MODELS.get(str(name).lower(), (None, None))


def _handle(c, kind, info=None):
    st = c.state.setdefault("handles", {})
    h = 0x1000 + 4 * len(st) + 4
    st[h] = (kind, info)
    return h


# --------------------------------------------------------------------------- #
# heap / memory
# --------------------------------------------------------------------------- #

@api("GetProcessHeap", argc=0)
def _gph(c):
    return c.m.process_heap


@api("HeapCreate", argc=3)
def _hc(c):
    return _handle(c, "heap")


@api("HeapDestroy", "HeapValidate", "HeapSetInformation", "HeapCompact", argc=1)
def _hd(c):
    return 1


@api("HeapAlloc", "RtlAllocateHeap", argc=3)
def _halloc(c):
    return c.alloc(c.arg(2), tag="HeapAlloc")


@api("HeapFree", "RtlFreeHeap", argc=3)
def _hfree(c):
    c.free(c.arg(2))
    return 1


@api("HeapReAlloc", "RtlReAllocateHeap", argc=4)
def _hrealloc(c):
    return _realloc(c, c.arg(2), c.arg(3))


@api("HeapSize", "RtlSizeHeap", argc=3)
def _hsize(c):
    s = c.m.heap.size_of(c.arg(2))
    return s if s is not None else c.m.arch.mask


def _realloc(c, p, n):
    newp = c.alloc(n, tag="realloc")
    if p:
        old = c.m.heap.size_of(p) or 0
        if old:
            c.write(newp, c.read(p, min(old, n)))
        c.free(p)
    return newp


@api("LocalAlloc", "GlobalAlloc", argc=2)
def _lalloc(c):
    return c.alloc(c.arg(1), tag="LocalAlloc")


@api("LocalFree", "GlobalFree", argc=1)
def _lfree(c):
    c.free(c.arg(0))
    return 0


@api("LocalReAlloc", "GlobalReAlloc", argc=3)
def _lrealloc(c):
    return _realloc(c, c.arg(0), c.arg(1))


@api("VirtualAlloc", argc=4)
def _valloc(c):
    return c.alloc(max(c.arg(1), 1), tag="VirtualAlloc", align=0x1000)


@api("VirtualAllocEx", argc=5)
def _vallocex(c):
    return c.alloc(max(c.arg(2), 1), tag="VirtualAllocEx", align=0x1000)


@api("VirtualFree", argc=3)
def _vfree(c):
    c.free(c.arg(0))
    return 1


@api("VirtualProtect", argc=4)
def _vprot(c):
    if c.arg(3):
        c.wr(c.arg(3), 4, 0x04)
    c.note("VirtualProtect(0x%x, 0x%x, prot=0x%x)" % (c.arg(0), c.arg(1), c.u32(2)))
    return 1


@api("VirtualProtectEx", argc=5)
def _vprotex(c):
    if c.arg(4):
        c.wr(c.arg(4), 4, 0x04)
    return 1


@api("VirtualQuery", argc=3)
def _vquery(c):
    addr, buf = c.arg(0), c.arg(1)
    p = c.ptrsize
    base = addr & ~0xFFF
    if c.is64:
        mbi = struct.pack("<QQIIQIII", base, base, 0x04, 0, 0x1000, 0x1000, 0x04, 0x20000) + bytes(4)
    else:
        mbi = struct.pack("<IIIIIII", base, base, 0x04, 0x1000, 0x1000, 0x04, 0x20000)
    c.write(buf, mbi[: min(len(mbi), c.arg(2) or len(mbi))])
    return len(mbi) if p == 8 else 28


@api("NtAllocateVirtualMemory", "ZwAllocateVirtualMemory", argc=6)
def _ntalloc(c):
    pbase, psize = c.arg(1), c.arg(3)
    size = c.ptr(psize) if psize else 0x1000
    p = c.alloc(max(size, 1), tag="NtAllocateVirtualMemory", align=0x1000)
    c.wptr(pbase, p)
    return STATUS_SUCCESS


@api("NtFreeVirtualMemory", "ZwFreeVirtualMemory", argc=4)
def _ntfree(c):
    return STATUS_SUCCESS


@api("NtProtectVirtualMemory", "ZwProtectVirtualMemory", argc=5)
def _ntprot(c):
    if c.arg(4):
        c.wr(c.arg(4), 4, 0x04)
    return STATUS_SUCCESS


# CRT allocation -------------------------------------------------------------

@api("malloc", "_malloc_base", "??2@YAPEAX_K@Z", "??_U@YAPEAX_K@Z", "??2@YAPAXI@Z", "??_U@YAPAXI@Z",
     "_Znwm", "_Znam", "_Znwj", "_Znaj", "_Znwy", "_Znay",  # size_t mangles as m/j/y across ABIs
     "_ZnwmSt11align_val_t", "_ZnwySt11align_val_t", argc=1)
def _malloc(c):
    return c.alloc(c.arg(0), tag="malloc")


@api("calloc", "_calloc_base", argc=2)
def _calloc(c):
    return c.alloc(c.arg(0) * c.arg(1), tag="calloc")


@api("realloc", "_realloc_base", argc=2)
def _crealloc(c):
    return _realloc(c, c.arg(0), c.arg(1))


@api("free", "_free_base", "??3@YAXPEAX@Z", "??_V@YAXPEAX@Z", "??3@YAXPEAX_K@Z", "??_V@YAXPEAX_K@Z",
     "??3@YAXPAX@Z", "??_V@YAXPAX@Z", "??3@YAXPAXI@Z", "_ZdlPv", "_ZdaPv",
     "_ZdlPvm", "_ZdaPvm", "_ZdlPvj", "_ZdaPvj", "_ZdlPvy", "_ZdaPvy", argc=1)
def _free(c):
    c.free(c.arg(0))
    return 0


@api("_aligned_malloc", argc=2)
def _amalloc(c):
    return c.alloc(c.arg(0), tag="_aligned_malloc", align=max(16, c.arg(1)))


@api("_aligned_free", argc=1)
def _afree(c):
    c.free(c.arg(0))
    return 0


@api("_msize", argc=1)
def _msize(c):
    return c.m.heap.size_of(c.arg(0)) or 0


# --------------------------------------------------------------------------- #
# memory / string functions
# --------------------------------------------------------------------------- #

@api("memcpy", "memmove", "RtlCopyMemory", "RtlMoveMemory", "memcpy_s", argc=3)
def _memcpy(c):
    d, s, n = c.arg(0), c.arg(1), c.arg(2)
    if c.stub.name.lower() == "memcpy_s":
        s, n = c.arg(2), min(c.arg(1), c.arg(3))
    if n:
        c.write(d, c.read(s, n))
    return d if c.stub.name.lower() != "memcpy_s" else 0


@api("memset", argc=3)
def _memset(c):
    d, v, n = c.arg(0), c.arg(1) & 0xFF, c.arg(2)
    if n:
        c.write(d, bytes([v]) * n)
    return d


@api("RtlZeroMemory", argc=2)
def _rzero(c):
    if c.arg(1):
        c.write(c.arg(0), bytes(c.arg(1)))
    return 0


@api("RtlFillMemory", argc=3)
def _rfill(c):
    if c.arg(1):
        c.write(c.arg(0), bytes([c.arg(2) & 0xFF]) * c.arg(1))
    return 0


@api("memcmp", "RtlCompareMemory", argc=3)
def _memcmp(c):
    a, b, n = c.read(c.arg(0), c.arg(2)), c.read(c.arg(1), c.arg(2)), c.arg(2)
    if c.stub.name.lower() == "rtlcomparememory":
        i = 0
        while i < n and a[i] == b[i]:
            i += 1
        return i
    return 0 if a == b else (-1 if a < b else 1)


@api("memchr", argc=3)
def _memchr(c):
    d = c.read(c.arg(0), c.arg(2))
    i = d.find(bytes([c.arg(1) & 0xFF]))
    return 0 if i < 0 else c.arg(0) + i


def _s(c, i, wide):
    return (c.wstr(i) if wide else c.str(i)) or ""


def _cmp(a, b):
    return 0 if a == b else (-1 if a < b else 1)


@api("strlen", "lstrlenA", argc=1)
def _strlen(c):
    return len(c.str(0) or "")


@api("wcslen", "lstrlenW", argc=1)
def _wcslen(c):
    return len(c.wstr(0) or "")


@api("strnlen", argc=2)
def _strnlen(c):
    return min(len(c.str(0, c.arg(1) + 1) or ""), c.arg(1))


@api("wcsnlen", argc=2)
def _wcsnlen(c):
    return min(len(c.wstr(0, c.arg(1) + 1) or ""), c.arg(1))


@api("strcmp", "lstrcmpA", argc=2)
def _strcmp(c):
    return _cmp(_s(c, 0, False), _s(c, 1, False))


@api("wcscmp", "lstrcmpW", argc=2)
def _wcscmp(c):
    return _cmp(_s(c, 0, True), _s(c, 1, True))


@api("_stricmp", "lstrcmpiA", "_strcmpi", "stricmp", "strcasecmp", argc=2)
def _stricmp(c):
    return _cmp(_s(c, 0, False).lower(), _s(c, 1, False).lower())


@api("_wcsicmp", "lstrcmpiW", "wcsicmp", argc=2)
def _wcsicmp(c):
    return _cmp(_s(c, 0, True).lower(), _s(c, 1, True).lower())


@api("strncmp", argc=3)
def _strncmp(c):
    n = c.arg(2)
    return _cmp(_s(c, 0, False)[:n], _s(c, 1, False)[:n])


@api("wcsncmp", argc=3)
def _wcsncmp(c):
    n = c.arg(2)
    return _cmp(_s(c, 0, True)[:n], _s(c, 1, True)[:n])


@api("_strnicmp", "strncasecmp", argc=3)
def _strnicmp(c):
    n = c.arg(2)
    return _cmp(_s(c, 0, False)[:n].lower(), _s(c, 1, False)[:n].lower())


@api("_wcsnicmp", argc=3)
def _wcsnicmp(c):
    n = c.arg(2)
    return _cmp(_s(c, 0, True)[:n].lower(), _s(c, 1, True)[:n].lower())


def _put(c, addr, s, wide):
    c.write(addr, s.encode("utf-16-le") + b"\0\0" if wide else s.encode("latin-1", "replace") + b"\0")


@api("strcpy", "lstrcpyA", argc=2)
def _strcpy(c):
    _put(c, c.arg(0), _s(c, 1, False), False)
    return c.arg(0)


@api("wcscpy", "lstrcpyW", argc=2)
def _wcscpy(c):
    _put(c, c.arg(0), _s(c, 1, True), True)
    return c.arg(0)


@api("strncpy", argc=3)
def _strncpy(c):
    s = _s(c, 1, False).encode("latin-1", "replace")[: c.arg(2)]
    c.write(c.arg(0), s.ljust(c.arg(2), b"\0"))
    return c.arg(0)


@api("wcsncpy", argc=3)
def _wcsncpy(c):
    s = _s(c, 1, True)[: c.arg(2)].encode("utf-16-le")
    c.write(c.arg(0), s.ljust(c.arg(2) * 2, b"\0"))
    return c.arg(0)


@api("strcpy_s", argc=3)
def _strcpy_s(c):
    _put(c, c.arg(0), _s(c, 2, False)[: max(c.arg(1) - 1, 0)], False)
    return 0


@api("wcscpy_s", argc=3)
def _wcscpy_s(c):
    _put(c, c.arg(0), _s(c, 2, True)[: max(c.arg(1) - 1, 0)], True)
    return 0


@api("strcat", "lstrcatA", argc=2)
def _strcat(c):
    _put(c, c.arg(0), _s(c, 0, False) + _s(c, 1, False), False)
    return c.arg(0)


@api("wcscat", "lstrcatW", argc=2)
def _wcscat(c):
    _put(c, c.arg(0), _s(c, 0, True) + _s(c, 1, True), True)
    return c.arg(0)


def _find(c, wide, needle_is_char, rev=False):
    s = _s(c, 0, wide)
    if needle_is_char:
        ch = chr(c.arg(1) & (0xFFFF if wide else 0xFF))
        if ch == "\0":
            return c.arg(0) + len(s) * (2 if wide else 1)
        i = s.rfind(ch) if rev else s.find(ch)
    else:
        i = s.find(_s(c, 1, wide))
    return 0 if i < 0 else c.arg(0) + i * (2 if wide else 1)


@api("strchr", argc=2)
def _strchr(c):
    return _find(c, False, True)


@api("strrchr", argc=2)
def _strrchr(c):
    return _find(c, False, True, rev=True)


@api("wcschr", argc=2)
def _wcschr(c):
    return _find(c, True, True)


@api("wcsrchr", argc=2)
def _wcsrchr(c):
    return _find(c, True, True, rev=True)


@api("strstr", argc=2)
def _strstr(c):
    return _find(c, False, False)


@api("wcsstr", argc=2)
def _wcsstr(c):
    return _find(c, True, False)


@api("tolower", "towlower", argc=1)
def _tolower(c):
    v = c.arg(0) & 0xFFFF
    return v + 32 if 65 <= v <= 90 else v


@api("toupper", "towupper", argc=1)
def _toupper(c):
    v = c.arg(0) & 0xFFFF
    return v - 32 if 97 <= v <= 122 else v


@api("isdigit", "iswdigit", argc=1)
def _isdigit(c):
    return 4 if 48 <= (c.arg(0) & 0xFFFF) <= 57 else 0


@api("isalpha", "iswalpha", argc=1)
def _isalpha(c):
    v = c.arg(0) & 0xFFFF
    return 0x103 if (65 <= v <= 90 or 97 <= v <= 122) else 0


@api("isspace", "iswspace", argc=1)
def _isspace(c):
    return 8 if (c.arg(0) & 0xFFFF) in (9, 10, 11, 12, 13, 32) else 0


def _parse_int(s, base):
    s = (s or "").strip()
    try:
        num = ""
        for ch in s:
            if ch in "+-0123456789abcdefABCDEFxX" and not (ch in "xX" and base not in (0, 16)):
                num += ch
            else:
                break
        return int(num, base) if num else 0
    except ValueError:
        try:
            return int(num.rstrip("xX"), base or 10)
        except ValueError:
            return 0


@api("atoi", "atol", "_atoi64", "atoll", argc=1)
def _atoi(c):
    return _parse_int(c.str(0), 10)


@api("_wtoi", "_wtol", "_wtoi64", argc=1)
def _wtoi(c):
    return _parse_int(c.wstr(0), 10)


@api("strtol", "strtoul", "strtoll", "strtoull", "_strtoi64", "_strtoui64", argc=3)
def _strtol(c):
    s = c.str(0) or ""
    v = _parse_int(s, c.u32(2))
    if c.arg(1):
        c.wptr(c.arg(1), c.arg(0) + len(s))
    return v


@api("RtlInitUnicodeString", argc=2)
def _rius(c):
    dst, src = c.arg(0), c.arg(1)
    n = len(c.cstr(src, wide=True) or "") * 2 if src else 0
    p = c.ptrsize
    c.write(dst, struct.pack("<HH", n, n + 2 if src else 0) + bytes(p - 4) + (src).to_bytes(p, "little"))
    return 0


@api("RtlInitAnsiString", "RtlInitString", argc=2)
def _rias(c):
    dst, src = c.arg(0), c.arg(1)
    n = len(c.cstr(src) or "") if src else 0
    p = c.ptrsize
    c.write(dst, struct.pack("<HH", n, n + 1 if src else 0) + bytes(p - 4) + (src).to_bytes(p, "little"))
    return 0


@api("MultiByteToWideChar", argc=6)
def _mb2wc(c):
    src, n = c.arg(2), c.i32(3)
    s = c.cstr(src) if n == -1 else c.read(src, n).decode("latin-1")
    out = s + ("\0" if n == -1 else "")
    if c.arg(5) and c.arg(4):
        c.write(c.arg(4), out[: c.i32(5)].encode("utf-16-le"))
    return len(out)


@api("WideCharToMultiByte", argc=8)
def _wc2mb(c):
    src, n = c.arg(2), c.i32(3)
    s = c.cstr(src, wide=True) if n == -1 else c.read(src, n * 2).decode("utf-16-le", "replace")
    out = s + ("\0" if n == -1 else "")
    if c.arg(5) and c.arg(4):
        c.write(c.arg(4), out[: c.i32(5)].encode("utf-8", "replace"))
    return len(out.encode("utf-8", "replace"))


# --------------------------------------------------------------------------- #
# printf family (subset: %d %i %u %x %X %o %c %s %S %ls %p %f %e %g %%)
# --------------------------------------------------------------------------- #

class _Va:
    def __init__(self, c, first=None, va_list=None):
        self.c, self.i, self.va = c, first, va_list

    def next(self, size=None, is_float=False):
        c = self.c
        if self.va is not None:
            slot = 8 if c.is64 else 4
            sz = 8 if (is_float or size == 8) and not c.is64 else slot
            raw = c.rd(self.va, sz)
            self.va += sz
            if is_float:
                return struct.unpack("<d", raw.to_bytes(8, "little"))[0]
            return raw
        if is_float:
            v = c.farg(self.i)
            self.i += 1 if c.is64 else 2
            return v
        if not c.is64 and size == 8:
            lo, hi = c.arg(self.i), c.arg(self.i + 1)
            self.i += 2
            return lo | (hi << 32)
        v = c.arg(self.i)
        self.i += 1
        return v


def _format(c, fmt, va, wide):
    out, i, n = [], 0, len(fmt)
    while i < n:
        ch = fmt[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        j = i + 1
        flags = ""
        while j < n and fmt[j] in "-+ #0":
            flags += fmt[j]
            j += 1
        width = ""
        while j < n and (fmt[j].isdigit() or fmt[j] == "*"):
            width += str(va.next() & 0xFFFFFFFF) if fmt[j] == "*" else fmt[j]
            j += 1
        prec = ""
        if j < n and fmt[j] == ".":
            j += 1
            prec = "."
            while j < n and (fmt[j].isdigit() or fmt[j] == "*"):
                prec += str(va.next() & 0xFFFFFFFF) if fmt[j] == "*" else fmt[j]
                j += 1
        length = ""
        for L in ("I64", "I32", "ll", "hh", "l", "h", "z", "j", "t", "I", "L", "w"):
            if fmt.startswith(L, j):
                length = L
                j += len(L)
                break
        if j >= n:
            break
        conv = fmt[j]
        j += 1
        size = 8 if length in ("I64", "ll", "j") or (length in ("z", "t", "I") and c.is64) or (length == "l" and False) else None
        spec = "%" + flags + width + prec
        try:
            if conv == "%":
                out.append("%")
            elif conv in "di":
                v = va.next(size)
                bits = 64 if size == 8 else 32
                v &= (1 << bits) - 1
                v = v - (1 << bits) if v >> (bits - 1) else v
                out.append((spec + "d") % v)
            elif conv in "uxXo":
                v = va.next(size) & ((1 << (64 if size == 8 else 32)) - 1)
                out.append((spec + conv.replace("u", "d")) % v)
            elif conv == "p":
                out.append("%0*X" % (c.ptrsize * 2, va.next(c.ptrsize)))
            elif conv == "c" or conv == "C":
                out.append(chr(va.next() & 0xFFFF))
            elif conv in "sS":
                p = va.next(c.ptrsize)
                w = (conv == "s" and (length in ("l", "w") or wide and length != "h")) or (conv == "S" and not wide)
                s = c.cstr(p, wide=w) if p else "(null)"
                out.append((spec + "s") % (s or ""))
            elif conv in "feEgGaA":
                out.append((spec + conv) % va.next(is_float=True))
            elif conv == "n":
                va.next(c.ptrsize)
            else:
                out.append(fmt[i:j])
        except (TypeError, ValueError):
            out.append(fmt[i:j])
        i = j
    return "".join(out)


def _sprintf(c, buf_i, fmt_i, first, wide, limit_i=None, va_list=False, emit=False):
    fmt = (c.wstr(fmt_i) if wide else c.str(fmt_i)) or ""
    va = _Va(c, va_list=c.arg(first)) if va_list else _Va(c, first=first)
    s = _format(c, fmt, va, wide)
    if buf_i is not None and c.arg(buf_i):
        lim = c.arg(limit_i) if limit_i is not None else None
        s_out = s[: max(lim - 1, 0)] if lim is not None else s
        _put(c, c.arg(buf_i), s_out, wide)
    if emit:
        c.emit(s)
    c.note("formatted: %r" % s[:200])
    return len(s)


@api("sprintf", "wsprintfA", argc=None)
def _sprintfA(c):
    return _sprintf(c, 0, 1, 2, False)


@api("swprintf", "wsprintfW", "_swprintf", argc=None)
def _swprintf(c):
    return _sprintf(c, 0, 1, 2, True)


@api("snprintf", "_snprintf", "sprintf_s", argc=None)
def _snprintf(c):
    return _sprintf(c, 0, 2, 3, False, limit_i=1)


@api("_snwprintf", "swprintf_s", "_snwprintf_s", argc=None)
def _snwprintf(c):
    return _sprintf(c, 0, 2, 3, True, limit_i=1)


@api("vsprintf", "wvsprintfA", argc=3)
def _vsprintf(c):
    return _sprintf(c, 0, 1, 2, False, va_list=True)


@api("vsnprintf", "_vsnprintf", "vsprintf_s", argc=4)
def _vsnprintf(c):
    return _sprintf(c, 0, 2, 3, False, limit_i=1, va_list=True)


@api("vswprintf", "_vsnwprintf", "vswprintf_s", argc=4)
def _vsnwprintf(c):
    return _sprintf(c, 0, 2, 3, True, limit_i=1, va_list=True)


@api("printf", "printf_s", "vprintf", argc=None)
def _printf(c):
    return _sprintf(c, None, 0, 1, False, emit=True, va_list=c.stub.name.lower().startswith("v"))


@api("wprintf", "wprintf_s", "vwprintf", argc=None)
def _wprintf(c):
    return _sprintf(c, None, 0, 1, True, emit=True, va_list=c.stub.name.lower().startswith("v"))


@api("fprintf", "fwprintf", argc=None)
def _fprintf(c):
    return _sprintf(c, None, 1, 2, c.stub.name.startswith("fw"), emit=True)


@api("__stdio_common_vfprintf", "__stdio_common_vfwprintf", argc=None)
def _stdio_vfprintf(c):
    # (options, FILE*, format, locale, va_list) — format at arg 2, va_list at arg 4
    wide = "vfw" in c.stub.name
    return _sprintf(c, None, 2, 4, wide, emit=True, va_list=True)


@api("puts", argc=1)
def _puts(c):
    s = c.str(0) or ""
    c.emit(s + "\n")
    c.note("text: %r" % s[:300])
    return len(s) + 1


@api("OutputDebugStringA", argc=1)
def _ods(c):
    c.note("text: %r" % (c.str(0) or "")[:300])
    return 0


@api("_putws", argc=1)
def _putws(c):
    s = c.wstr(0) or ""
    c.emit(s + "\n")
    return len(s) + 1


@api("OutputDebugStringW", argc=1)
def _odsw(c):
    c.note("text: %r" % (c.wstr(0) or "")[:300])
    return 0


@api("fputs", argc=2)
def _fputs(c):
    s = c.str(0) or ""
    c.emit(s)
    return 0


@api("putchar", "fputc", "_fputc_nolock", argc=1)
def _putchar(c):
    c.emit(bytes([c.arg(0) & 0xFF]))
    return c.arg(0) & 0xFF


# --------------------------------------------------------------------------- #
# cross-process memory (self-targeted here: handle is GetCurrentProcess()). The
# buffer is copied in the emulated address space and captured for the report.
# --------------------------------------------------------------------------- #

_CAP_MAX = 1 << 20


def _copy(c, dst, src, n, api_name, capture=True):
    n = min(int(n), _CAP_MAX)
    data = c.read(src, n) if (src and n) else b""
    if dst and data:
        c.write(dst, data)
    if capture and data:
        c.capture_write(dst, data, api_name)
    return data


@api("WriteProcessMemory", argc=5)
def _wpm(c):
    data = _copy(c, c.arg(1), c.arg(2), c.arg(3), "WriteProcessMemory")
    if c.arg(4):
        c.wr(c.arg(4), c.ptrsize, len(data))
    c.note("wrote %d bytes to 0x%x" % (len(data), c.arg(1)))
    return 1


@api("NtWriteVirtualMemory", "ZwWriteVirtualMemory", argc=5)
def _ntwvm(c):
    data = _copy(c, c.arg(1), c.arg(2), c.arg(3), "NtWriteVirtualMemory")
    if c.arg(4):
        c.wr(c.arg(4), c.ptrsize, len(data))
    c.note("wrote %d bytes to 0x%x" % (len(data), c.arg(1)))
    return STATUS_SUCCESS


@api("ReadProcessMemory", argc=5)
def _rpm(c):
    data = _copy(c, c.arg(2), c.arg(1), c.arg(3), "ReadProcessMemory", capture=False)
    if c.arg(4):
        c.wr(c.arg(4), c.ptrsize, len(data))
    return 1


@api("NtReadVirtualMemory", "ZwReadVirtualMemory", argc=5)
def _ntrvm(c):
    data = _copy(c, c.arg(2), c.arg(1), c.arg(3), "NtReadVirtualMemory", capture=False)
    if c.arg(4):
        c.wr(c.arg(4), c.ptrsize, len(data))
    return STATUS_SUCCESS


@api("RtlComputeCrc32", argc=3)
def _crc32(c):
    import binascii

    data = c.read(c.arg(1), c.arg(2)) if c.arg(1) else b""
    return binascii.crc32(data, c.u32(0)) & 0xFFFFFFFF


# --------------------------------------------------------------------------- #
# process / thread / sync
# --------------------------------------------------------------------------- #

@api("GetCurrentProcess", "NtCurrentProcess", argc=0)
def _gcp(c):
    return c.m.arch.mask  # (HANDLE)-1


@api("GetCurrentThread", argc=0)
def _gct(c):
    return c.m.arch.mask - 1  # (HANDLE)-2


@api("GetCurrentProcessId", argc=0)
def _gcpid(c):
    return 0x1000


@api("GetCurrentThreadId", argc=0)
def _gctid(c):
    return 0x1004


@api("GetCurrentProcessorNumber", argc=0)
def _gcpn(c):
    return 0


@api("GetLastError", "RtlGetLastWin32Error", argc=0)
def _gle(c):
    return c.last_error()


@api("SetLastError", "RtlSetLastWin32Error", argc=1)
def _sle(c):
    c.set_last_error(c.u32(0))
    return 0


@api("TlsAlloc", argc=0)
def _tlsalloc(c):
    n = c.state.get("tls_next", 1)
    c.state["tls_next"] = n + 1
    return n


@api("TlsGetValue", argc=1)
def _tlsget(c):
    i = c.u32(0)
    if i < 64:
        return c.ptr(c.m.teb_tls_slots + i * c.ptrsize)
    return c.state.setdefault("tls_ext", {}).get(i, 0)


@api("TlsSetValue", argc=2)
def _tlsset(c):
    i = c.u32(0)
    if i < 64:
        c.wptr(c.m.teb_tls_slots + i * c.ptrsize, c.arg(1))
    else:
        c.state.setdefault("tls_ext", {})[i] = c.arg(1)
    return 1


@api("TlsFree", "FlsFree", argc=1)
def _tlsfree(c):
    return 1


@api("FlsAlloc", argc=1)
def _flsalloc(c):
    n = c.state.get("fls_next", 1)
    c.state["fls_next"] = n + 1
    return n


@api("FlsGetValue", "FlsGetValue2", argc=1)
def _flsget(c):
    return c.state.setdefault("fls", {}).get(c.u32(0), 0)


@api("FlsSetValue", argc=2)
def _flsset(c):
    c.state.setdefault("fls", {})[c.u32(0)] = c.arg(1)
    return 1


@api("InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
     "InitializeSRWLock", "AcquireSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockExclusive",
     "ReleaseSRWLockShared", "InitializeConditionVariable", "WakeConditionVariable", "WakeAllConditionVariable",
     "RtlInitializeCriticalSection", "RtlEnterCriticalSection", "RtlLeaveCriticalSection", "RtlDeleteCriticalSection",
     "InitializeSListHead", "_lock", "_unlock", "Sleep", "YieldProcessor", argc=1)
def _noop1(c):
    if c.stub.name.lower() == "sleep":
        c.state["tick"] = c.state.get("tick", 0x100000) + c.u32(0)
    return 0


@api("InitializeCriticalSectionAndSpinCount", "TryEnterCriticalSection", "TryAcquireSRWLockExclusive",
     "TryAcquireSRWLockShared", "SwitchToThread", argc=2)
def _true2(c):
    return 1


@api("InitializeCriticalSectionEx", argc=3)
def _icsex(c):
    return 1


@api("SleepConditionVariableSRW", "SleepConditionVariableCS", argc=4)
def _scv(c):
    return 1


@api("SleepEx", argc=2)
def _sleepex(c):
    c.state["tick"] = c.state.get("tick", 0x100000) + c.u32(0)
    return 0


@api("InitOnceBeginInitialize", argc=4)
def _iobi(c):
    if c.arg(2):
        c.wr(c.arg(2), 4, 1)
    return 1


@api("InitOnceComplete", argc=3)
def _ioc(c):
    return 1


@api("InitOnceExecuteOnce", argc=4)
def _ioeo(c):
    c.note("InitOnce callback 0x%x NOT executed" % c.arg(1))
    return 1


@api("WaitForSingleObject", "WaitForSingleObjectEx", argc=2)
def _wfso(c):
    return 0


@api("WaitForMultipleObjects", "WaitForMultipleObjectsEx", argc=4)
def _wfmo(c):
    return 0


@api("CreateEventA", "CreateEventW", "CreateMutexA", "CreateMutexW", argc=4)
def _cevent(c):
    name = (c.wstr(3) if c.stub.name.endswith("W") else c.str(3)) if c.arg(3) else None
    if name:
        c.note("named object %r" % name)
    return _handle(c, c.stub.name, name)


@api("CreateEventExA", "CreateEventExW", "CreateMutexExA", "CreateMutexExW", "CreateSemaphoreA",
     "CreateSemaphoreW", argc=4)
def _cevex(c):
    return _handle(c, c.stub.name)


@api("OpenMutexA", "OpenMutexW", "OpenEventA", "OpenEventW", argc=3)
def _openobj(c):
    name = c.wstr(2) if c.stub.name.endswith("W") else c.str(2)
    c.note("open named object %r -> not found" % name)
    c.set_last_error(ERROR_FILE_NOT_FOUND)
    return 0


@api("SetEvent", "ResetEvent", "ReleaseMutex", "CloseHandle", "NtClose", "FindClose", "FreeLibrary", argc=1)
def _true1(c):
    return 1 if c.stub.name != "NtClose" else STATUS_SUCCESS


@api("ReleaseSemaphore", argc=3)
def _relsem(c):
    return 1


@api("DuplicateHandle", argc=7)
def _duph(c):
    if c.arg(3):
        c.wptr(c.arg(3), c.arg(1))
    return 1


@api("CreateThread", argc=6)
def _cthread(c):
    c.note("thread NOT started: start=0x%x param=0x%x" % (c.arg(2), c.arg(3)))
    h = _handle(c, "thread", (c.arg(2), c.arg(3)))
    c.state.setdefault("threads", []).append({"start": c.arg(2), "param": c.arg(3)})
    if c.arg(5):
        c.wr(c.arg(5), 4, 0x2000 + len(c.state["threads"]))
    return h


@api("_beginthreadex", argc=6)
def _bthreadex(c):
    c.note("thread NOT started: start=0x%x arg=0x%x" % (c.arg(2), c.arg(3)))
    c.state.setdefault("threads", []).append({"start": c.arg(2), "param": c.arg(3)})
    return _handle(c, "thread", (c.arg(2), c.arg(3)))


@api("_beginthread", argc=3)
def _bthread(c):
    c.note("thread NOT started: start=0x%x arg=0x%x" % (c.arg(0), c.arg(2)))
    c.state.setdefault("threads", []).append({"start": c.arg(0), "param": c.arg(2)})
    return _handle(c, "thread")


@api("InterlockedIncrement", argc=1)
def _iinc(c):
    v = (c.rd(c.arg(0), 4) + 1) & 0xFFFFFFFF
    c.wr(c.arg(0), 4, v)
    return v


@api("InterlockedDecrement", argc=1)
def _idec(c):
    v = (c.rd(c.arg(0), 4) - 1) & 0xFFFFFFFF
    c.wr(c.arg(0), 4, v)
    return v


@api("InterlockedExchange", argc=2)
def _ixchg(c):
    old = c.rd(c.arg(0), 4)
    c.wr(c.arg(0), 4, c.arg(1))
    return old


@api("InterlockedCompareExchange", argc=3)
def _icmpxchg(c):
    old = c.rd(c.arg(0), 4)
    if old == c.u32(2):
        c.wr(c.arg(0), 4, c.arg(1))
    return old


@api("InterlockedExchangeAdd", argc=2)
def _ixadd(c):
    old = c.rd(c.arg(0), 4)
    c.wr(c.arg(0), 4, old + c.arg(1))
    return old


# --------------------------------------------------------------------------- #
# time
# --------------------------------------------------------------------------- #

@api("GetTickCount", "timeGetTime", argc=0)
def _gtc(c):
    return c.tick() & 0xFFFFFFFF


@api("GetTickCount64", argc=0)
def _gtc64(c):
    return c.tick()


@api("QueryPerformanceCounter", "RtlQueryPerformanceCounter", argc=1)
def _qpc(c):
    c.wr(c.arg(0), 8, c.tick() * 10000)
    return 1


@api("NtQueryPerformanceCounter", argc=2)
def _ntqpc(c):
    c.wr(c.arg(0), 8, c.tick() * 10000)
    if c.arg(1):
        c.wr(c.arg(1), 8, 10_000_000)
    return STATUS_SUCCESS


@api("QueryPerformanceFrequency", "RtlQueryPerformanceFrequency", argc=1)
def _qpf(c):
    c.wr(c.arg(0), 8, 10_000_000)
    return 1


_FT_BASE = 0x01DC_7B00_0000_0000  # ~2026


@api("GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime", argc=1)
def _gstaft(c):
    c.wr(c.arg(0), 8, _FT_BASE + c.tick() * 10000)
    return 0


@api("GetSystemTime", "GetLocalTime", argc=1)
def _gst(c):
    c.write(c.arg(0), struct.pack("<8H", 2026, 1, 4, 1, 12, 0, 0, 0))
    return 0


@api("time", "_time64", "_time32", argc=1)
def _time(c):
    t = 1767268800 + c.tick() // 1000
    if c.arg(0):
        c.wr(c.arg(0), 8 if c.stub.name != "_time32" else 4, t)
    return t


@api("clock", argc=0)
def _clock(c):
    return c.tick() & 0x7FFFFFFF


# --------------------------------------------------------------------------- #
# modules
# --------------------------------------------------------------------------- #

def _modname(c, i, wide):
    return (c.wstr(i) if wide else c.str(i)) if c.arg(i) else None


@api("GetModuleHandleA", argc=1)
def _gmha(c):
    return c.hv.module_handle(_modname(c, 0, False))


@api("GetModuleHandleW", argc=1)
def _gmhw(c):
    return c.hv.module_handle(_modname(c, 0, True))


@api("GetModuleHandleExA", "GetModuleHandleExW", argc=3)
def _gmhex(c):
    flags = c.u32(0)
    if flags & 4:  # FROM_ADDRESS
        h = c.m.imagebase if c.m.in_image(c.arg(1)) else 0
    else:
        h = c.hv.module_handle(_modname(c, 1, c.stub.name.endswith("W")))
    if c.arg(2):
        c.wptr(c.arg(2), h)
    return 1 if h else 0


@api("LoadLibraryA", argc=1)
def _lla(c):
    return c.hv.module_handle(c.str(0))


@api("LoadLibraryW", argc=1)
def _llw(c):
    return c.hv.module_handle(c.wstr(0))


@api("LoadLibraryExA", argc=3)
def _llxa(c):
    return c.hv.module_handle(c.str(0))


@api("LoadLibraryExW", argc=3)
def _llxw(c):
    return c.hv.module_handle(c.wstr(0))


@api("GetProcAddress", argc=2)
def _gpa(c):
    name = c.arg(1)
    if name < 0x10000:
        return c.hv.proc_address(c.arg(0), int(name))
    return c.hv.proc_address(c.arg(0), c.str(1))


@api("GetModuleFileNameA", "GetModuleFileNameW", argc=3)
def _gmfn(c):
    wide = c.stub.name.endswith("W")
    name = c.hv.module_name(c.arg(0)) if c.arg(0) else c.m.meta.get("root")
    path = "C:\\emu\\" + (name or "unknown.dll")
    n = c.u32(2)
    if c.arg(1) and n:
        _put(c, c.arg(1), path[: n - 1], wide)
    return min(len(path), max(n - 1, 0))


# --------------------------------------------------------------------------- #
# environment / system info / anti-debug
# --------------------------------------------------------------------------- #

@api("IsDebuggerPresent", argc=0)
def _idp(c):
    c.note("anti-debug check")
    return 0


@api("CheckRemoteDebuggerPresent", argc=2)
def _crdp(c):
    c.note("anti-debug check")
    if c.arg(1):
        c.wr(c.arg(1), 4, 0)
    return 1


@api("NtQueryInformationProcess", "ZwQueryInformationProcess", argc=5)
def _nqip(c):
    cls, buf, ln = c.u32(1), c.arg(2), c.u32(3)
    names = {0: "BasicInformation", 7: "DebugPort", 0x1E: "DebugObjectHandle", 0x1F: "DebugFlags",
             0x1A: "Wow64Information", 0x24: "ImageFileName", 0x2B: "ImageFileNameWin32"}
    c.note("ProcessInformationClass=%s" % names.get(cls, hex(cls)))
    if cls in (7, 0x1E, 0x1F):
        c.note("anti-debug check")
    if buf and ln:
        c.write(buf, bytes(ln))
    if cls == 0x1F and buf:
        c.wr(buf, 4, 1)  # NoDebugInherit = TRUE -> not debugged
    if cls == 0x1E:
        if c.arg(4):
            c.wr(c.arg(4), 4, c.ptrsize)
        return 0xC0000353  # STATUS_PORT_NOT_SET
    if c.arg(4):
        c.wr(c.arg(4), 4, ln)
    return STATUS_SUCCESS


@api("NtSetInformationThread", "ZwSetInformationThread", argc=4)
def _nsit(c):
    if c.u32(1) == 0x11:
        c.note("anti-debug: ThreadHideFromDebugger")
    return STATUS_SUCCESS


@api("NtQuerySystemInformation", "ZwQuerySystemInformation", argc=4)
def _nqsi(c):
    cls, buf, blen = c.u32(0), c.arg(1), c.u32(2)
    c.note("SystemInformationClass=0x%x" % cls)
    if cls == 0 and buf:  # SystemBasicInformation
        p = c.ptrsize
        data = struct.pack("<III", 0, 0x2710, 0x1000)  # Reserved, TimerResolution, PageSize=4096
        data += struct.pack("<III", 0x40000, 1, 0x3FFFFF)  # #physpages, lowest, highest
        data += struct.pack("<I", 0x10000)  # AllocationGranularity
        data += bytes((-len(data)) % p)  # align the ULONG_PTRs
        data += (0x10000).to_bytes(p, "little")  # MinimumUserModeAddress
        data += (0x7FFFFFFEFFFF if c.is64 else 0x7FFEFFFF).to_bytes(p, "little")  # Maximum
        data += (1).to_bytes(p, "little")  # ActiveProcessorsAffinityMask
        data += bytes([1])  # NumberOfProcessors
        if blen < len(data):
            if c.arg(3):
                c.wr(c.arg(3), 4, len(data))
            return 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
        c.write(buf, data[:blen])
        if c.arg(3):
            c.wr(c.arg(3), 4, len(data))
        return STATUS_SUCCESS
    if buf and blen:
        c.write(buf, bytes(blen))
    if c.arg(3):
        c.wr(c.arg(3), 4, blen)
    return STATUS_SUCCESS


def _sysinfo(c, p):
    if c.is64:
        data = struct.pack("<HHIQQQIIIHH", 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xFF, 8, 8664, 0x10000, 6, 0x9E0A)
    else:
        data = struct.pack("<HHIIIIIIIHH", 0, 0, 0x1000, 0x10000, 0x7FFEFFFF, 0xFF, 8, 586, 0x10000, 6, 0x9E0A)
    c.write(p, data)


@api("GetSystemInfo", "GetNativeSystemInfo", argc=1)
def _gsi(c):
    _sysinfo(c, c.arg(0))
    return 0


@api("IsProcessorFeaturePresent", argc=1)
def _ipfp(c):
    return 1


@api("GetVersion", argc=0)
def _getversion(c):
    return (19045 << 16) | 10


@api("GetVersionExA", "GetVersionExW", "RtlGetVersion", argc=1)
def _gvex(c):
    p = c.arg(0)
    c.write(p + 4, struct.pack("<IIII", 10, 0, 19045, 2))
    return 1 if c.stub.name != "RtlGetVersion" else STATUS_SUCCESS


@api("EncodePointer", "DecodePointer", "EncodeSystemPointer", "DecodeSystemPointer", "RtlEncodePointer",
     "RtlDecodePointer", argc=1)
def _encptr(c):
    return c.arg(0)


@api("GetCommandLineA", argc=0)
def _gcla(c):
    if "cmdA" not in c.state:
        c.state["cmdA"] = c.alloc_str('"C:\\emu\\%s"' % (c.m.meta.get("root") or "target.exe"))
    return c.state["cmdA"]


@api("GetCommandLineW", argc=0)
def _gclw(c):
    if "cmdW" not in c.state:
        c.state["cmdW"] = c.alloc_str('"C:\\emu\\%s"' % (c.m.meta.get("root") or "target.exe"), wide=True)
    return c.state["cmdW"]


@api("GetEnvironmentVariableA", "GetEnvironmentVariableW", argc=3)
def _gev(c):
    name = c.wstr(0) if c.stub.name.endswith("W") else c.str(0)
    c.note("env var %r -> not set" % name)
    c.set_last_error(ERROR_ENVVAR_NOT_FOUND)
    return 0


@api("SetEnvironmentVariableA", "SetEnvironmentVariableW", argc=2)
def _sev(c):
    return 1


@api("GetEnvironmentStringsW", "GetEnvironmentStrings", "GetEnvironmentStringsA", argc=0)
def _gesw(c):
    return c.alloc(16, tag="env")


@api("FreeEnvironmentStringsW", "FreeEnvironmentStringsA", argc=1)
def _fesw(c):
    return 1


@api("GetStartupInfoA", "GetStartupInfoW", argc=1)
def _gsui(c):
    n = 104 if c.is64 else 68
    c.write(c.arg(0), struct.pack("<I", n) + bytes(n - 4))
    return 0


@api("SetUnhandledExceptionFilter", "UnhandledExceptionFilter", "AddVectoredExceptionHandler",
     "RemoveVectoredExceptionHandler", argc=1)
def _seuf(c):
    return 0


@api("RtlCaptureContext", argc=1)
def _rcc(c):
    c.write(c.arg(0), bytes(0x4D0 if c.is64 else 0x2CC))
    return 0


@api("RtlLookupFunctionEntry", argc=3)
def _rlfe(c):
    return 0


# --------------------------------------------------------------------------- #
# files / registry / UI (deterministic "nothing there" defaults)
# --------------------------------------------------------------------------- #

@api("CreateFileA", "CreateFileW", argc=7)
def _createfile(c):
    name = c.wstr(0) if c.stub.name.endswith("W") else c.str(0)
    c.note("open %r access=0x%x disposition=%d -> not found" % (name, c.u32(1), c.u32(4)))
    c.set_last_error(ERROR_FILE_NOT_FOUND)
    return c.m.arch.mask  # INVALID_HANDLE_VALUE


@api("ReadFile", argc=5)
def _readfile(c):
    if c.arg(3):
        c.wr(c.arg(3), 4, 0)
    c.set_last_error(6)  # ERROR_INVALID_HANDLE
    return 0


_STD = {0xFFFFFFF4: "stdin", 0xFFFFFFF5: "stdout", 0xFFFFFFF6: "stderr"}


@api("GetStdHandle", argc=1)
def _getstd(c):
    nStdHandle = c.u32(0)
    return {0xFFFFFFF6: 0xF0000001, 0xFFFFFFF5: 0xF0000002, 0xFFFFFFF4: 0xF0000003}.get(nStdHandle, 0xF0000002)


@api("WriteFile", argc=5)
def _writefile(c):
    n = c.u32(2)
    data = c.read(c.arg(1), min(n, _CAP_MAX)) if c.arg(1) and n else b""
    if c.arg(0) in (0xF0000001, 0xF0000002):  # std out/err pseudo-handles
        c.emit(data)
    else:
        c.note("write %d bytes to handle 0x%x: %r" % (n, c.arg(0), data[:120]))
    if c.arg(3):
        c.wr(c.arg(3), 4, n)
    return 1


@api("_write", "_write_nolock", argc=3)
def _crt_write(c):
    fd, n = c.u32(0), c.u32(2)
    data = c.read(c.arg(1), min(n, _CAP_MAX)) if c.arg(1) and n else b""
    if fd in (1, 2):
        c.emit(data)
    return n


@api("GetFileAttributesA", "GetFileAttributesW", argc=1)
def _gfa(c):
    name = c.wstr(0) if c.stub.name.endswith("W") else c.str(0)
    c.note("stat %r -> not found" % name)
    c.set_last_error(ERROR_FILE_NOT_FOUND)
    return 0xFFFFFFFF


@api("RegOpenKeyExA", "RegOpenKeyExW", argc=5)
def _regopen(c):
    name = c.wstr(1) if c.stub.name.endswith("W") else c.str(1)
    c.note("registry open 0x%x\\%s -> not found" % (c.arg(0), name))
    return ERROR_FILE_NOT_FOUND


@api("RegQueryValueExA", "RegQueryValueExW", argc=6)
def _regq(c):
    name = c.wstr(1) if c.stub.name.endswith("W") else c.str(1)
    c.note("registry value %r -> not found" % name)
    return ERROR_FILE_NOT_FOUND


@api("RegCloseKey", argc=1)
def _regclose(c):
    return 0


@api("MessageBoxA", "MessageBoxW", argc=4)
def _msgbox(c):
    w = c.stub.name.endswith("W")
    c.note("MessageBox text=%r caption=%r" % (c.cstr(c.arg(1), wide=w), c.cstr(c.arg(2), wide=w)))
    return 1  # IDOK


# --------------------------------------------------------------------------- #
# termination / exceptions
# --------------------------------------------------------------------------- #

@api("ExitProcess", "exit", "_exit", "quick_exit", "_Exit", "RtlExitUserProcess", argc=1)
def _exitp(c):
    c.stop("exit", "%s(%d)" % (c.stub.name, c.i32(0)))


@api("TerminateProcess", "NtTerminateProcess", argc=2)
def _termp(c):
    c.stop("exit", "%s(code=%d)" % (c.stub.name, c.i32(1)))


@api("ExitThread", argc=1)
def _exitt(c):
    c.stop("exit", "ExitThread(%d)" % c.i32(0))


@api("abort", "terminate", "__std_terminate", "_invoke_watson", "__fastfail", argc=0)
def _abort(c):
    c.stop("abort", c.stub.name)


@api("_invalid_parameter_noinfo", "_invalid_parameter_noinfo_noreturn", "_invalid_parameter", argc=0)
def _invparam(c):
    c.stop("crt_invalid_parameter", c.stub.name)


@api("RaiseException", argc=4)
def _raise(c):
    c.stop("exception", "RaiseException(code=0x%x)" % c.u32(0))


@api("_CxxThrowException", argc=2)
def _cxxthrow(c):
    c.stop("cxx_throw", "_CxxThrowException(obj=0x%x, info=0x%x)" % (c.arg(0), c.arg(1)))


@api("RtlRaiseException", "RtlUnwindEx", "RtlUnwind", argc=1)
def _rtlraise(c):
    c.stop("exception", c.stub.name)


# --------------------------------------------------------------------------- #
# CRT misc
# --------------------------------------------------------------------------- #

def _static_cell(c, key, size=8):
    if key not in c.state:
        c.state[key] = c.alloc(size, tag=key)
    return c.state[key]


@api("_errno", "__doserrno", "__p___argc", "__p___argv", "__p___wargv", "__p__environ", "__p__wenviron",
     "__p__commode", "__p__fmode", "_get_initial_narrow_environment", "_get_initial_wide_environment",
     "__acrt_iob_func", "__local_stdio_printf_options", "__local_stdio_scanf_options", argc=0)
def _cells(c):
    return _static_cell(c, c.stub.name, 0x100)


@api("_initterm", argc=2)
def _initterm(c):
    c.note("_initterm table NOT executed")
    return 0


@api("_initterm_e", argc=2)
def _initterm_e(c):
    c.note("_initterm_e table NOT executed")
    return 0


@api("atexit", "_onexit", "_crt_atexit", "_register_onexit_function", "_initialize_onexit_table",
     "_configure_narrow_argv", "_configure_wide_argv", "_set_app_type", "_set_fmode", "__setusermatherr",
     "_configthreadlocale", "_set_new_mode", "_seh_filter_exe", "_seh_filter_dll", "_initialize_narrow_environment",
     "_initialize_wide_environment", "_crt_at_quick_exit", "_execute_onexit_table", "_cexit", "_c_exit",
     "_register_thread_local_exe_atexit_callback", "__vcrt_InitializeCriticalSectionEx", argc=1)
def _crt0(c):
    return 0


@api("getch", "_getch", "getchar", "_getch_nolock", "getwch", "_getwch", argc=0)
def _getch(c):
    return 13  # Enter


@api("system", argc=1)
def _system(c):
    c.note("system(%r) not run" % (c.str(0) or ""))
    return 0


@api("rand", argc=0)
def _rand(c):
    s = c.state.get("rand", 1)
    s = (s * 214013 + 2531011) & 0xFFFFFFFF
    c.state["rand"] = s
    return (s >> 16) & 0x7FFF


@api("srand", argc=1)
def _srand(c):
    c.state["rand"] = c.u32(0)
    return 0


# Extra model groups (registered on import; keep at end so they can override base models).
# libstdc++ ctype facet init helpers. The caller then does `vt = *this; call *(vt+0x30)` to
# invoke do_widen/do_narrow. Give the facet our ret-stub vtable so that indirect call is valid
# (the hooked getline/operator>> ignore the widened delimiter anyway).
@api("_ZNKSt5ctypeIcE13_M_widen_initEv", "_ZNKSt5ctypeIcE14_M_narrow_initEv", argc=1)
def _ctype_init(c):
    this = c.arg(0)
    vt = getattr(c.hv, "_fake_vtable", None)
    if this and vt:
        try:
            if c.ptr(this) == 0:
                c.wptr(this, vt)
        except Exception:  # noqa: BLE001
            pass
    return this


from . import models_win  # noqa: E402,F401  locale / console / codepage / CRT stdio
from . import models_io  # noqa: E402,F401  stdin feed + stdout/iostream I/O capture
