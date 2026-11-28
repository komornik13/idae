"""Windows / CRT models for locale, codepage, console and stdio initialisation.

Imported for its side effect: each ``@api`` below registers into
``apimodels.MODELS``. Last registration wins, so importing this module after
``apimodels`` replaces its existing ``__acrt_iob_func`` model (the per-index
FILE* version here supersedes the static-cell one).

Deterministic behaviour: US-English, ANSI codepage 1252, OEM codepage 437,
a console attached to stdout/stderr, and FILE* objects for stdin/stdout/stderr
whose fd is their index.
"""

import struct

from .apimodels import api

ACP = 1252
OEMCP = 437
LCID_EN_US = 0x409
KNOWN_CP = {437, 850, 1252, 28591, 65001}
CP_NAMES = {
    437: "OEM United States",
    850: "OEM Multilingual Latin 1",
    1252: "Western European (Windows)",
    28591: "Western European (ISO)",
    65001: "Unicode (UTF-8)",
}
ERROR_INVALID_PARAMETER = 87
ERROR_INSUFFICIENT_BUFFER = 122
INVALID_HANDLE_VALUE = 0xFFFFFFFF
STD_HANDLES = (0xF0000001, 0xF0000002, 0xF0000003)  # stdin, stdout, stderr
FILE_STRIDE = 0x30          # sizeof(FILE) on MSVC x64
READ_CAP = 0x100000        # cap on bytes read from program buffers

# GetLocaleInfo LCTYPE values (masked with 0xFFFF) -> US-English answers
LOCALE_INFO = {
    0x000B: "437",          # LOCALE_IDEFAULTCODEPAGE (OEM)
    0x000E: ".",            # LOCALE_SDECIMAL
    0x000F: ",",            # LOCALE_STHOUSAND
    0x1001: "English",      # LOCALE_SENGLANGUAGE
    0x1004: "1252",         # LOCALE_IDEFAULTANSICODEPAGE
    0x1009: "United States",  # LOCALE_SENGCOUNTRY
    0x1014: "en",           # LOCALE_SISO639LANGNAME
    0x1015: "US",           # LOCALE_SISO3166CTRYNAME
}

# LCMapString / CompareString flags
NORM_IGNORECASE = 0x1
LCMAP_LOWERCASE = 0x0100
LCMAP_UPPERCASE = 0x0200


def _cached(c, key, make):
    k = "win." + key
    if k not in c.state:
        c.state[k] = make()
    return c.state[k]


def _cp_cache_name(cp):
    return CP_NAMES.get(cp, "")


# --------------------------------------------------------------------------- #
# codepages
# --------------------------------------------------------------------------- #

@api("GetACP", argc=0)
def _getacp(c):
    return ACP


@api("GetOEMCP", "GetConsoleCP", "GetConsoleOutputCP", argc=0)
def _getoemcp(c):
    return OEMCP


@api("IsValidCodePage", argc=1)
def _isvalidcp(c):
    return 1 if c.u32(0) in KNOWN_CP else 0


@api("GetCPInfo", argc=2)
def _getcpinfo(c):
    cp, out = c.u32(0), c.arg(1)
    if not out or cp not in KNOWN_CP:
        c.set_last_error(ERROR_INVALID_PARAMETER)
        return 0
    maxc = 4 if cp == 65001 else 1
    # CPINFO: UINT MaxCharSize; BYTE DefaultChar[2]; BYTE LeadByte[12]
    c.write(out, struct.pack("<I", maxc) + bytes([0x3F, 0]) + bytes(12))
    return 1


def _cpinfoex(c, wide):
    cp, out = c.u32(0), c.arg(2)
    if not out or cp not in KNOWN_CP:
        c.set_last_error(ERROR_INVALID_PARAMETER)
        return 0
    size = 544 if wide else 284
    buf = bytearray(size)
    struct.pack_into("<I", buf, 0, 4 if cp == 65001 else 1)  # MaxCharSize
    buf[4], buf[5] = 0x3F, 0                                 # DefaultChar[2]
    struct.pack_into("<H", buf, 18, 0x3F)                    # UnicodeDefaultChar
    struct.pack_into("<I", buf, 20, cp)                      # CodePage
    name = _cp_cache_name(cp)
    if wide:
        raw = name.encode("utf-16-le")[: 259 * 2]
        buf[24:24 + len(raw)] = raw
    else:
        raw = name.encode("latin-1", "replace")[:259]
        buf[24:24 + len(raw)] = raw
    c.write(out, bytes(buf))
    return 1


@api("GetCPInfoExA", argc=3)
def _getcpinfoexa(c):
    return _cpinfoex(c, wide=False)


@api("GetCPInfoExW", argc=3)
def _getcpinfoexw(c):
    return _cpinfoex(c, wide=True)


# --------------------------------------------------------------------------- #
# locale / ctype tables
# --------------------------------------------------------------------------- #

@api("setlocale", "_wsetlocale", argc=2)
def _setlocale(c):
    # _wsetlocale takes wide strings but the result is still the static "C" name.
    return _cached(c, "C", lambda: c.alloc_str("C", tag="setlocale"))


@api("_create_locale", argc=2)
def _create_locale(c):
    return 0


@api("localeconv", argc=0)
def _localeconv(c):
    def make():
        ps = c.ptrsize
        empty = c.alloc_str("", tag="lconv")
        dot = c.alloc_str(".", tag="lconv")
        p = c.alloc(10 * ps + 16, tag="lconv")
        for i in range(10):  # the ten char* members
            c.wptr(p + i * ps, dot if i == 0 else empty)
        for i in range(8):   # the eight char members, CHAR_MAX = "unused"
            c.write(p + 10 * ps + i, bytes([0x7F]))
        return p
    return _cached(c, "lconv", make)


@api("___lc_codepage_func", "___lc_collate_cp_func", argc=0)
def _lc_cp(c):
    return ACP


@api("___mb_cur_max_func", argc=0)
def _mbcurmax(c):
    return 1


def _ctype_bits(ch):
    """MSVC-style _ctype bits for one character value (0..255)."""
    v = 0
    if "A" <= ch <= "Z":
        v |= 0x001 | 0x100
    elif "a" <= ch <= "z":
        v |= 0x002 | 0x100
    if "0" <= ch <= "9":
        v |= 0x004
    if ch in " \t\n\v\f\r":
        v |= 0x008
    if 0x21 <= ord(ch) <= 0x7E and not ch.isalnum():
        v |= 0x010
    if ord(ch) < 0x20 or ord(ch) == 0x7F:
        v |= 0x020
    if ch in " \t":
        v |= 0x040
    if ch in "0123456789abcdefABCDEF":
        v |= 0x080
    return v


def _pctype_table(c):
    def make():
        # Entries for -1 (EOF) .. 255, WORD each. The returned pointer points at
        # the entry for 0, so index c (-1..255) is valid when the table is used
        # as ``_pctype[c]``.
        raw = bytearray(257 * 2)
        struct.pack_into("<H", raw, 0, 0)  # index -1 (EOF) -> 0
        for v in range(256):
            struct.pack_into("<H", raw, (v + 1) * 2, _ctype_bits(chr(v)))
        base = c.alloc(len(raw), tag="pctype")
        c.write(base, bytes(raw))
        return base + 2
    return _cached(c, "pctype", make)


@api("__pctype_func", "__p__pctype", argc=0)
def _pctype(c):
    return _pctype_table(c)


# --------------------------------------------------------------------------- #
# string helpers
# --------------------------------------------------------------------------- #

def _text(c, ptr, cch, wide):
    """Return (text, nul) for a program string of cch units (-1 = NUL-terminated).

    ``text`` excludes the terminator; ``nul`` says whether a terminator was
    counted (the cch == -1 case)."""
    if not ptr:
        return "", False
    if cch == -1:
        return (c.cstr(ptr, wide=wide, limit=READ_CAP) or ""), True
    if cch <= 0:
        return "", False
    n = min(cch, READ_CAP)
    raw = c.read(ptr, n * 2 if wide else n)
    if wide:
        return raw.decode("utf-16-le", "surrogatepass"), False
    return raw.decode("latin-1"), False


def _encode(s, wide):
    return s.encode("utf-16-le", "surrogatepass") if wide else s.encode("latin-1", "replace")


def _char_type1(ch):
    """C1_* classification word for one UTF-16 unit."""
    v = 0
    o = ord(ch)
    if ch.isupper():
        v |= 0x0100 | 0x0001       # C1_ALPHA | C1_UPPER
    elif ch.islower():
        v |= 0x0100 | 0x0002       # C1_ALPHA | C1_LOWER
    elif ch.isalpha():
        v |= 0x0100
    if "0" <= ch <= "9":
        v |= 0x0004                # C1_DIGIT
    if ch in " \t\n\v\f\r":
        v |= 0x0008                # C1_SPACE
    if o < 0x20 or o == 0x7F:
        v |= 0x0020                # C1_CNTRL
    elif 0x21 <= o <= 0x7E and not ch.isalnum():
        v |= 0x0010                # C1_PUNCT
    return v


def _string_type(c, src, cch, out, wide):
    text, nul = _text(c, src, cch, wide)
    units = text + ("\0" if nul else "")
    if out:
        data = b"".join(struct.pack("<H", _char_type1(ch)) for ch in units)
        c.write(out, data)
    return 1


@api("GetStringTypeW", argc=4)
def _gstw(c):
    # GetStringTypeW(dwInfoType, lpSrcStr, cchSrc, lpCharType)
    return _string_type(c, c.arg(1), c.i32(2), c.arg(3), wide=True)


@api("GetStringTypeA", argc=5)
def _gsta(c):
    # GetStringTypeA(Locale, dwInfoType, lpSrcStr, cchSrc, lpCharType)
    return _string_type(c, c.arg(2), c.i32(3), c.arg(4), wide=False)


def _lcmap(c, src, cch, dst, cchd, flags, wide):
    text, nul = _text(c, src, cch, wide)
    if flags & LCMAP_UPPERCASE:
        text = "".join(ch.upper() if len(ch.upper()) == 1 else ch for ch in text)
    elif flags & LCMAP_LOWERCASE:
        text = "".join(ch.lower() if len(ch.lower()) == 1 else ch for ch in text)
    units = text + ("\0" if nul else "")
    data = _encode(units, wide)
    need = len(data) // (2 if wide else 1)
    if cchd == 0 or not dst:
        return need
    if need > cchd:
        c.set_last_error(ERROR_INSUFFICIENT_BUFFER)
        return 0
    c.write(dst, data)
    return need


@api("LCMapStringW", argc=6)
def _lcmapw(c):
    # LCMapStringW(Locale, dwMapFlags, lpSrc, cchSrc, lpDest, cchDest)
    return _lcmap(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=True)


@api("LCMapStringA", argc=6)
def _lcmapa(c):
    return _lcmap(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=False)


@api("LCMapStringEx", argc=9)
def _lcmapex(c):
    # LCMapStringEx(lpLocaleName, dwMapFlags, lpSrc, cchSrc, lpDest, cchDest, ...)
    return _lcmap(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=True)


def _compare(c, s1, n1, s2, n2, flags, wide):
    a, _ = _text(c, s1, n1, wide)
    b, _ = _text(c, s2, n2, wide)
    if flags & NORM_IGNORECASE:
        a, b = a.lower(), b.lower()
    # Ordinal (code point) comparison; not a linguistic collation.
    if a < b:
        return 1  # CSTR_LESS_THAN
    if a == b:
        return 2  # CSTR_EQUAL
    return 3      # CSTR_GREATER_THAN


@api("CompareStringW", argc=6)
def _cmpw(c):
    # CompareStringW(Locale, dwCmpFlags, lpS1, cch1, lpS2, cch2)
    return _compare(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=True)


@api("CompareStringA", argc=6)
def _cmpa(c):
    return _compare(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=False)


@api("CompareStringEx", argc=9)
def _cmpex(c):
    return _compare(c, c.arg(2), c.i32(3), c.arg(4), c.i32(5), c.u32(1), wide=True)


@api("GetUserDefaultLCID", "GetSystemDefaultLCID", "GetThreadLocale", argc=0)
def _lcid(c):
    return LCID_EN_US


@api("GetLocaleInfoW", argc=4)
def _gliw(c):
    # GetLocaleInfoW(Locale, LCTYPE, lpLCData, cchData)
    return _locale_info(c, c.u32(1), c.arg(2), c.i32(3), wide=True)


@api("GetLocaleInfoA", argc=4)
def _glia(c):
    return _locale_info(c, c.u32(1), c.arg(2), c.i32(3), wide=False)


def _locale_info(c, lctype, dst, cchd, wide):
    s = LOCALE_INFO.get(lctype & 0xFFFF, "1") + "\0"
    data = _encode(s, wide)
    need = len(data) // (2 if wide else 1)
    if cchd == 0 or not dst:
        return need
    if need > cchd:
        c.set_last_error(ERROR_INSUFFICIENT_BUFFER)
        return 0
    c.write(dst, data)
    return need


# --------------------------------------------------------------------------- #
# console
# --------------------------------------------------------------------------- #

@api("GetConsoleMode", argc=2)
def _gcm(c):
    if c.arg(1):
        c.wr(c.arg(1), 4, 0x3)  # ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
    return 1


@api("SetConsoleMode", "SetConsoleCtrlHandler", "SetConsoleTextAttribute",
     "FlushConsoleInputBuffer", argc=2)
def _console_ok(c):
    return 1


@api("GetConsoleScreenBufferInfo", argc=2)
def _gcsbi(c):
    # CONSOLE_SCREEN_BUFFER_INFO: COORD dwSize; COORD dwCursorPosition; WORD wAttributes;
    # SMALL_RECT srWindow; COORD dwMaximumWindowSize  (22 bytes)
    if c.arg(1):
        c.write(c.arg(1), struct.pack("<4hH6h",
                                      80, 25,      # dwSize
                                      0, 0,        # dwCursorPosition
                                      7,           # wAttributes
                                      0, 0, 79, 24,  # srWindow
                                      80, 25))     # dwMaximumWindowSize
    return 1


@api("WriteConsoleW", argc=5)
def _wcw(c):
    # WriteConsoleW(h, lpBuffer, nChars, lpWritten, lpReserved)
    buf, n = c.arg(1), c.u32(2)
    if buf and n:
        text = c.read(buf, min(n, READ_CAP) * 2).decode("utf-16-le", "replace")
        c.emit(text.encode("utf-8", "replace"))
    if c.arg(3):
        c.wr(c.arg(3), 4, n)
    return 1


@api("WriteConsoleA", argc=5)
def _wca(c):
    buf, n = c.arg(1), c.u32(2)
    if buf and n:
        c.emit(c.read(buf, min(n, READ_CAP)))
    if c.arg(3):
        c.wr(c.arg(3), 4, n)
    return 1


@api("GetFileType", argc=1)
def _gft(c):
    # FILE_TYPE_CHAR for the std pseudo-handles, FILE_TYPE_DISK otherwise
    return 2 if c.arg(0) in STD_HANDLES else 1


# --------------------------------------------------------------------------- #
# stdio FILE objects and fd helpers
# --------------------------------------------------------------------------- #

def _iob_state(c):
    def make():
        base = c.alloc(3 * FILE_STRIDE, tag="_iob")
        addrs = {}
        for fd in range(3):
            addrs[base + fd * FILE_STRIDE] = fd
        return {"base": base, "map": addrs, "extra": {}}
    return _cached(c, "iob", make)


def _file_for(c, idx):
    st = _iob_state(c)
    if 0 <= idx < 3:
        return st["base"] + idx * FILE_STRIDE
    if idx not in st["extra"]:
        p = c.alloc(FILE_STRIDE, tag="FILE")
        st["extra"][idx] = p
        st["map"][p] = idx
    return st["extra"][idx]


@api("__acrt_iob_func", argc=1)
def _acrt_iob(c):
    # __acrt_iob_func(unsigned idx) -> FILE* for stdin/stdout/stderr (idx 0..2)
    return _file_for(c, c.u32(0))


@api("__iob_func", "_iob", argc=0)
def _iob_base(c):
    return _iob_state(c)["base"]


@api("_fileno", argc=1)
def _fileno(c):
    return _iob_state(c)["map"].get(c.arg(0), -1) & 0xFFFFFFFF


@api("_isatty", argc=1)
def _isatty(c):
    return 1


@api("_setmode", argc=2)
def _setmode(c):
    return 0


@api("setvbuf", argc=4)
def _setvbuf(c):
    return 0


@api("_get_osfhandle", argc=1)
def _get_osfhandle(c):
    fd = c.i32(0)
    if fd < 0 or fd > 2:
        return INVALID_HANDLE_VALUE
    return 0xF0000001 + fd
