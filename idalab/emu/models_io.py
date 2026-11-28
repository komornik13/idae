"""Emulated stdin input and stdout / iostream output capture.

Input: every read funnels into one per-emulation buffer, ``c.state['stdin']``
(bytes), consumed from position ``c.state['stdin_pos']``. When the buffer is
exhausted reads return 0 bytes / EOF. Every stream argument (FILE*, istream)
is treated as stdin: files are not modelled, so anything that is not stdin
reads nothing.

Output: text is handed to ``c.emit`` (the same capture printf / WriteFile use).

Registration order matters: this module must be imported *after* the
definitions in ``apimodels`` (the bottom of that file is fine), so that the
models here replace the older ``ReadFile`` / ``getchar`` entries.

Optional state knobs:
  c.state['stdin_int_base']  10 / 16 forces the base for ``istream >> int``;
                             None (default) auto-detects: ``0x`` prefix means
                             hex, otherwise decimal, falling back to hex when
                             the decimal parse finds no digits.
"""

import struct

from .apimodels import api

STDIN_HANDLE = 0xF0000003
STD_HANDLES = (0, STDIN_HANDLE)
ERROR_INVALID_HANDLE = 6
_CAP = 1 << 20
_WS = (0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D)
_FLOAT_CHARS = b"+-0123456789.eE"
_DIGITS = {8: b"01234567", 10: b"0123456789", 16: b"0123456789abcdefABCDEF"}


# --------------------------------------------------------------------------- #
# safe memory helpers (models must never throw)
# --------------------------------------------------------------------------- #

def _w(c, addr, data):
    if not addr or not data:
        return
    try:
        c.write(addr, bytes(data))
    except Exception:  # noqa: BLE001
        pass


def _wr(c, addr, size, v):
    if not addr:
        return
    try:
        c.wr(addr, size, int(v))
    except Exception:  # noqa: BLE001
        pass


def _rd(c, addr, n):
    if not addr or n <= 0:
        return b""
    try:
        return bytes(c.read(addr, min(n, _CAP)))
    except Exception:  # noqa: BLE001
        return b""


def _rd_ptr(c, addr):
    try:
        return c.ptr(addr)
    except Exception:  # noqa: BLE001
        return 0


def _cstr_bytes(c, addr, limit=_CAP):
    if not addr:
        return b""
    try:
        s = c.cstr(addr, limit=limit)
    except Exception:  # noqa: BLE001
        return b""
    return (s or "").encode("latin-1", "replace")


def _arg64(c, i):
    if c.is64:
        return c.arg(i)
    return (c.arg(i) & 0xFFFFFFFF) | ((c.arg(i + 1) & 0xFFFFFFFF) << 32)


def _signed(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


# --------------------------------------------------------------------------- #
# stdin buffer
# --------------------------------------------------------------------------- #

def _stdin_data(c):
    d = c.state.get("stdin", b"")
    if isinstance(d, str):
        d = d.encode("latin-1", "replace")
    return bytes(d or b"")


def _stdin_pos(c):
    try:
        return int(c.state.get("stdin_pos", 0) or 0)
    except Exception:  # noqa: BLE001
        return 0


def _stdin_read(c, n):
    """Consume up to ``n`` bytes from the session stdin buffer.

    Returns the consumed bytes (``b""`` at EOF)."""
    buf = _stdin_data(c)
    pos = _stdin_pos(c)
    chunk = buf[pos:pos + max(0, n)]
    c.state["stdin_pos"] = pos + len(chunk)
    return chunk


def _take_until(c, delim, maxn, keep_delim):
    """Consume through the next ``delim`` byte (at most ``maxn`` bytes).

    Returns the body (with the delimiter only if ``keep_delim``), ``b""`` when
    ``maxn`` is 0, or ``None`` at EOF with nothing left to read."""
    buf = _stdin_data(c)
    pos = _stdin_pos(c)
    if pos >= len(buf):
        return None
    if maxn <= 0:
        return b""
    window = buf[pos:pos + maxn]
    i = window.find(bytes([delim]))
    if i >= 0:
        used = i + 1
        body = window[:i + 1] if keep_delim else window[:i]
    else:
        used = len(window)
        body = window
    c.state["stdin_pos"] = pos + used
    return body


def _stdin_line(c):
    """Consume through the next newline; returned without the newline.

    Returns ``None`` at EOF, ``b""`` for an empty line."""
    return _take_until(c, 0x0A, _CAP, False)


# --------------------------------------------------------------------------- #
# parsing feed (scanf / istream >> share this)
# --------------------------------------------------------------------------- #

class _Feed:
    __slots__ = ("data", "pos")

    def __init__(self, data, pos=0):
        self.data, self.pos = data, pos

    def peek(self):
        return self.data[self.pos] if self.pos < len(self.data) else -1

    def get(self):
        v = self.peek()
        if v >= 0:
            self.pos += 1
        return v

    def skip_ws(self):
        while self.peek() in _WS:
            self.pos += 1


def _stdin_feed(c):
    return _Feed(_stdin_data(c), _stdin_pos(c))


def _stdin_commit(c, f):
    c.state["stdin_pos"] = f.pos


def _scan_int(f, base):
    """Parse an integer at the feed. ``base`` 0 = C auto (0x hex, 0 octal),
    ``"auto"`` = 0x prefix hex else decimal with hex fallback. Returns None and
    leaves the feed where it was when no digit is found."""
    f.skip_ws()
    save = f.pos
    neg = False
    if f.peek() in (0x2B, 0x2D):  # + -
        neg = f.get() == 0x2D
    b = base
    hex_prefix = (f.peek() == 0x30 and f.pos + 1 < len(f.data) and f.data[f.pos + 1] in b"xX")
    if base == "auto":
        if hex_prefix:
            b = 16
        else:
            b = 10
    elif base == 0:
        b = 16 if hex_prefix else (8 if f.peek() == 0x30 else 10)
    elif base == 16 and hex_prefix:
        pass
    if hex_prefix and b == 16:
        f.pos += 2
    digits = _DIGITS[b]
    out = bytearray()
    while f.peek() >= 0 and f.peek() in digits:
        out.append(f.get())
    if not out and base == "auto" and b == 10:
        # decimal found nothing: retry as hex (e.g. "ff")
        f.pos = save
        if f.peek() in (0x2B, 0x2D):
            f.get()
        digits = _DIGITS[16]
        while f.peek() >= 0 and f.peek() in digits:
            out.append(f.get())
        if not out:
            f.pos = save
            return None
        val = int(bytes(out), 16)
        return -val if neg else val
    if not out:
        f.pos = save
        return None
    val = int(bytes(out).decode("ascii"), b)
    return -val if neg else val


def _scan_float(f):
    f.skip_ws()
    save = f.pos
    out = bytearray()
    while f.peek() >= 0 and f.peek() in _FLOAT_CHARS:
        out.append(f.get())
    try:
        return float(bytes(out).decode("ascii"))
    except ValueError:
        f.pos = save
        return None


def _read_word(f, width=None):
    f.skip_ws()
    out = bytearray()
    while width is None or len(out) < width:
        v = f.peek()
        if v < 0 or v in _WS:
            break
        out.append(f.get())
    return bytes(out)


# --------------------------------------------------------------------------- #
# scanf family
# --------------------------------------------------------------------------- #

_INT_CONV = {"d": 10, "u": 10, "i": 0, "x": 16, "X": 16, "o": 8}


def _scanf_core(c, f, fmt, nxt):
    """Run a scanf format over feed ``f``; ``nxt()`` yields the next dest pointer.

    Returns the number of items assigned, or -1 if EOF hit before the first
    conversion. Supports %d %i %u %x %X %o %s %c %f %e %g %n %% with the h / hh /
    l / ll / z / j / t / I64 length modifiers and %*; %[ and %p are not handled
    and stop the scan."""
    count = 0
    eof = False
    start = f.pos
    i, n = 0, len(fmt)
    while i < n:
        ch = fmt[i]
        if ch in " \t\r\n\v\f":
            f.skip_ws()
            i += 1
            continue
        if ch != "%":
            if f.peek() < 0:
                eof = True
                break
            if f.peek() != ord(ch):
                break
            f.get()
            i += 1
            continue
        i += 1
        if i < n and fmt[i] == "%":
            f.skip_ws()
            if f.get() != 0x25:
                break
            i += 1
            continue
        suppress = False
        if i < n and fmt[i] == "*":
            suppress = True
            i += 1
        width = ""
        while i < n and fmt[i].isdigit():
            width += fmt[i]
            i += 1
        width = int(width) if width else None
        length = ""
        while i < n and fmt[i] in "hlLzjtI":
            length += fmt[i]
            i += 1
        if i >= n:
            break
        conv = fmt[i]
        i += 1
        if conv == "n":
            if not suppress:
                _wr(c, nxt(), _int_size(length, c), f.pos - start)
            continue
        if conv in _INT_CONV or conv in "scfeEgG":
            if f.peek() < 0:
                eof = True
                break
        if conv in _INT_CONV:
            val = _scan_int(f, _INT_CONV[conv] if conv != "i" else 0)
            if val is None:
                break
            if not suppress:
                _wr(c, nxt(), _int_size(length, c), val)
                count += 1
        elif conv == "s":
            word = _read_word(f, width)
            if not word:
                break
            if not suppress:
                _w(c, nxt(), word + b"\0")
                count += 1
        elif conv == "c":
            want = width or 1
            data = bytearray()
            while len(data) < want and f.peek() >= 0:
                data.append(f.get())
            if not data:
                eof = True
                break
            if not suppress:
                _w(c, nxt(), bytes(data))
                count += 1
        elif conv in "feEgGa":
            val = _scan_float(f)
            if val is None:
                break
            if not suppress:
                dest = nxt()
                if "l" in length or "L" in length:
                    _w(c, dest, struct.pack("<d", val))
                else:
                    _w(c, dest, struct.pack("<f", val))
                count += 1
        else:
            break  # unsupported conversion
    if eof and count == 0:
        return -1
    return count


def _int_size(length, c):
    if "hh" in length:
        return 1
    if "h" in length:
        return 2
    if "ll" in length or "I64" in length or "j" in length:
        return 8
    if "z" in length or "t" in length:
        return c.ptrsize
    return 4  # int, and long (32-bit on Win64)


def _va_iter(c, va_slot):
    """Dest-pointer iterator for a va_list passed by value (its slot holds the cursor)."""
    cur = [c.arg(va_slot)]

    def nxt():
        p = _rd_ptr(c, cur[0])
        cur[0] += c.ptrsize
        return p
    return nxt


def _reg_iter(c, first):
    idx = [first]

    def nxt():
        p = c.arg(idx[0])
        idx[0] += 1
        return p
    return nxt


def _run_scanf_stdin(c, fmt_addr, nxt):
    fmt = _cstr_bytes(c, fmt_addr).decode("latin-1")
    f = _stdin_feed(c)
    ret = _scanf_core(c, f, fmt, nxt)
    _stdin_commit(c, f)
    return ret


def _run_scanf_str(c, src_addr, fmt_addr, nxt, count=None):
    src = _cstr_bytes(c, src_addr) if count is None else _rd(c, src_addr, count)
    fmt = _cstr_bytes(c, fmt_addr).decode("latin-1")
    return _scanf_core(c, _Feed(src, 0), fmt, nxt)


@api("scanf", "__isoc99_scanf", argc=None)
def _scanf(c):
    return _run_scanf_stdin(c, c.arg(0), _reg_iter(c, 1))


@api("fscanf", "__isoc99_fscanf", argc=None)
def _fscanf(c):
    return _run_scanf_stdin(c, c.arg(1), _reg_iter(c, 2))


@api("sscanf", "__isoc99_sscanf", argc=None)
def _sscanf(c):
    return _run_scanf_str(c, c.arg(0), c.arg(1), _reg_iter(c, 2))


@api("__stdio_common_vfscanf", argc=5)
def _vfscanf(c):
    return _run_scanf_stdin(c, c.arg(2), _va_iter(c, 4))


@api("__stdio_common_vsscanf", argc=6)
def _vsscanf(c):
    length = c.arg(2)
    count = None if length in (0, (1 << c.m.arch.bits) - 1) else length
    return _run_scanf_str(c, c.arg(1), c.arg(3), _va_iter(c, 5), count=count)


# --------------------------------------------------------------------------- #
# low-level reads
# --------------------------------------------------------------------------- #

@api("ReadFile", argc=5)
def _readfile_io(c):
    h = c.arg(0) & 0xFFFFFFFF
    if h not in STD_HANDLES:
        c.set_last_error(ERROR_INVALID_HANDLE)
        return 0
    n = min(c.u32(2), _CAP)
    data = _stdin_read(c, n)
    _w(c, c.arg(1), data)
    if c.arg(3):
        _wr(c, c.arg(3), 4, len(data))
    return 1


def _console_read(c, wide):
    h = c.arg(0) & 0xFFFFFFFF
    if h not in STD_HANDLES:
        c.set_last_error(ERROR_INVALID_HANDLE)
        return 0
    n = min(c.u32(2), _CAP)
    body = _take_until(c, 0x0A, n, True)
    body = body or b""
    if wide:
        _w(c, c.arg(1), body.decode("latin-1").encode("utf-16-le"))
        count = len(body)
    else:
        _w(c, c.arg(1), body)
        count = len(body)
    if c.arg(3):
        _wr(c, c.arg(3), 4, count)
    return 1


@api("ReadConsoleA", argc=5)
def _rconsole_a(c):
    return _console_read(c, False)


@api("ReadConsoleW", argc=5)
def _rconsole_w(c):
    return _console_read(c, True)


@api("_read", "_read_nolock", argc=3)
def _crt_read(c):
    fd = c.u32(0)
    if fd != 0:
        return 0xFFFFFFFF  # -1: EBADF, only stdin is readable here
    n = min(c.u32(2), _CAP)
    data = _stdin_read(c, n)
    _w(c, c.arg(1), data)
    return len(data)


@api("_fileno", argc=1)
def _fileno_io(c):
    return 0  # every stream is stdin here


# --------------------------------------------------------------------------- #
# C stdio input
# --------------------------------------------------------------------------- #

@api("fgets", argc=3)
def _fgets(c):
    buf, n = c.arg(0), c.i32(1)
    if n <= 0 or not buf:
        return 0
    if n == 1:
        _w(c, buf, b"\0")
        return buf
    body = _take_until(c, 0x0A, n - 1, True)
    if body is None:
        return 0
    _w(c, buf, body + b"\0")
    return buf


@api("gets", argc=1)
def _gets(c):
    buf = c.arg(0)
    body = _stdin_line(c)
    if body is None:
        return 0
    _w(c, buf, body + b"\0")
    return buf


@api("gets_s", argc=2)
def _gets_s(c):
    buf, size = c.arg(0), c.u32(1)
    if not buf or size == 0:
        return 0
    body = _take_until(c, 0x0A, size - 1, False)
    if body is None:
        return 0
    _w(c, buf, body + b"\0")
    return buf


@api("fgetc", "getc", "_fgetc_nolock", "_getc_nolock", argc=1)
def _fgetc(c):
    d = _stdin_read(c, 1)
    return d[0] if d else 0xFFFFFFFF  # EOF = -1


@api("getchar", "_getchar_nolock", argc=0)
def _getchar(c):
    d = _stdin_read(c, 1)
    return d[0] if d else 0xFFFFFFFF


@api("fread", "_fread_nolock", argc=4)
def _fread(c):
    buf, size, count = c.arg(0), c.arg(1), c.arg(2)
    total = min(size * count, _CAP)
    if total <= 0:
        return 0
    data = _stdin_read(c, total)
    _w(c, buf, data)
    return len(data) // size if size else 0


# --------------------------------------------------------------------------- #
# iostream input (libstdc++ / MinGW mangled names)
# --------------------------------------------------------------------------- #

def _set_std_string(c, obj, data):
    """Store ``data`` into a libstdc++ (C++11 ABI) std::string at ``obj``.

    Layout: {char* ptr; size_t len; union { size_t cap; char local[16]; }}."""
    p = c.ptrsize
    local = obj + 2 * p
    old = _rd_ptr(c, obj)
    if len(data) <= 15:
        target = local
    else:
        target = c.alloc(len(data) + 1, tag="std::string")
    if old and old != local and old != target:
        try:
            c.free(old)
        except Exception:  # noqa: BLE001
            pass
    _w(c, target, data + b"\0")
    _w(c, obj, target.to_bytes(p, "little"))
    _w(c, obj + p, len(data).to_bytes(p, "little"))
    if target != local:
        _w(c, local, len(data).to_bytes(p, "little"))


@api("_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EES4_",
     # GCC mangles the return-type substitution differently across versions: ...ES4_ and ...EE
     # are both the 2-arg std::getline(istream&, string&).
     "_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE",
     argc=2)
def _getline2(c):
    body = _stdin_line(c)
    _set_std_string(c, c.arg(1), body or b"")
    return c.arg(0)


@api("_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EET_",
     argc=3)
def _getline3(c):
    body = _take_until(c, c.arg(2) & 0xFF, _CAP, False)
    _set_std_string(c, c.arg(1), body or b"")
    return c.arg(0)


def _extract_word_into_string(c):
    f = _stdin_feed(c)
    word = _read_word(f)
    _stdin_commit(c, f)
    _set_std_string(c, c.arg(1), word)
    return c.arg(0)


@api("_ZStrsIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE",
     argc=2)
def _extract_string(c):
    return _extract_word_into_string(c)


@api("_ZStrsIcSt11char_traitsIcEERSt13basic_istreamIT_T0_ES6_RS3_", argc=2)
def _extract_char(c):
    f = _stdin_feed(c)
    f.skip_ws()
    v = f.get()
    _stdin_commit(c, f)
    if v >= 0:
        _w(c, c.arg(1), bytes([v]))
    return c.arg(0)


def _extract_int(c, size, signed):
    dest = c.arg(1)
    f = _stdin_feed(c)
    base = c.state.get("stdin_int_base")
    if base not in (10, 16):
        base = "auto"
    val = _scan_int(f, base)
    if val is None:
        val = 0
    else:
        _stdin_commit(c, f)
    _wr(c, dest, size, val)
    return c.arg(0)


def _extract_float(c, size):
    dest = c.arg(1)
    f = _stdin_feed(c)
    val = _scan_float(f)
    if val is None:
        val = 0.0
    else:
        _stdin_commit(c, f)
    _w(c, dest, struct.pack("<d" if size == 8 else "<f", val))
    return c.arg(0)


# member istream::operator>>(T&) and the explicit _M_extract<T> instantiations
# that libstdc++ exports (id_password.exe imports _M_extract<unsigned int>).
_EXTRACT_INT = {
    "s": (2, True), "t": (2, False), "i": (4, True), "j": (4, False),
    "l": (4, True), "m": (4, False), "x": (8, True), "y": (8, False),
}


def _mk_extract_int(size, signed):
    def fn(c):
        return _extract_int(c, size, signed)
    return fn


for _code, (_size, _signed_flag) in _EXTRACT_INT.items():
    _fn = _mk_extract_int(_size, _signed_flag)
    api("_ZNSirsER%s" % _code, argc=2)(_fn)  # member operator>>(T&) (keyed by type code)
    api("_ZNSi10_M_extractI%sEERSiRT_" % {"s": "s", "t": "t", "i": "i", "j": "j", "l": "l", "m": "m",
                                          "x": "x", "y": "y"}[_code], argc=2)(_fn)


@api("_ZNSirsERf", argc=2)
def _extract_f(c):
    return _extract_float(c, 4)


@api("_ZNSirsERd", argc=2)
def _extract_d(c):
    return _extract_float(c, 8)


@api("_ZNSi10_M_extractIfEERSiRT_", argc=2)
def _extract_mf(c):
    return _extract_float(c, 4)


@api("_ZNSi10_M_extractIdEERSiRT_", argc=2)
def _extract_md(c):
    return _extract_float(c, 8)


# istream sentry: skips leading whitespace unless noskipws; ok flag is byte 0.
@api("_ZNSi6sentryC1ERSib", "_ZNSi6sentryC2ERSib", argc=3)
def _isentry_ctor(c):
    this = c.arg(0)
    if not (c.arg(2) & 0xFF):
        f = _stdin_feed(c)
        f.skip_ws()
        _stdin_commit(c, f)
    _w(c, this, b"\x01")
    return 0


@api("_ZNSi6sentryD1Ev", "_ZNSi6sentryD2Ev", argc=1)
def _isentry_dtor(c):
    return 0


# --------------------------------------------------------------------------- #
# iostream output (libstdc++ / MinGW mangled names)
# --------------------------------------------------------------------------- #

def _emit_bytes(c, data):
    if data:
        c.emit(bytes(data))


@api("_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_x", argc=3)
def _ostream_insert_x(c):
    s, n = c.arg(1), _signed(c.arg(2), c.m.arch.bits)
    if s and 0 < n:
        _emit_bytes(c, _rd(c, s, n))
    return c.arg(0)


@api("_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l", argc=3)
def _ostream_insert_l(c):
    s, n = c.arg(1), _signed(c.arg(2) & 0xFFFFFFFF, 32)
    if s and 0 < n:
        _emit_bytes(c, _rd(c, s, n))
    return c.arg(0)


@api("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc", argc=2)
def _ostream_cstr(c):
    s = c.arg(1)
    if s:
        _emit_bytes(c, _cstr_bytes(c, s))
    return c.arg(0)


@api("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_c", argc=2)
def _ostream_char(c):
    _emit_bytes(c, bytes([c.arg(1) & 0xFF]))
    return c.arg(0)


@api("_ZStlsIcSt11char_traitsIcESaIcEERSt13basic_ostreamIT_T0_ES7_RKNSt7__cxx1112basic_stringIS4_S5_T1_EE",
     argc=2)
def _ostream_string(c):
    obj = c.arg(1)
    p = c.ptrsize
    ptr = _rd_ptr(c, obj)
    ln = _rd_ptr(c, obj + p)
    if ptr and 0 < ln:
        _emit_bytes(c, _rd(c, ptr, ln))
    return c.arg(0)


def _ostream_int(size, signed):
    def fn(c):
        if size == 8:
            v = _arg64(c, 1)
        else:
            v = c.arg(1) & 0xFFFFFFFF
        if signed:
            v = _signed(v, size * 8)
        else:
            v &= (1 << (size * 8)) - 1
        _emit_bytes(c, str(v).encode("ascii"))
        return c.arg(0)
    return fn


_OSTREAM_INT = {
    "_ZNSolsEi": (4, True), "_ZNSolsEj": (4, False),
    "_ZNSolsEl": (4, True), "_ZNSolsEm": (4, False),   # long is 32-bit on Win64
    "_ZNSolsEx": (8, True), "_ZNSolsEy": (8, False),
}
for _name, (_size, _sig) in _OSTREAM_INT.items():
    api(_name, argc=2)(_ostream_int(_size, _sig))


@api("_ZNSolsEs", argc=2)
def _ostream_short(c):
    _emit_bytes(c, str(_signed(c.arg(1), 16)).encode("ascii"))
    return c.arg(0)


@api("_ZNSolsEt", argc=2)
def _ostream_ushort(c):
    _emit_bytes(c, str(c.arg(1) & 0xFFFF).encode("ascii"))
    return c.arg(0)


@api("_ZNSolsEd", argc=2)
def _ostream_double(c):
    # default ostream formatting is %g with precision 6
    _emit_bytes(c, ("%g" % c.farg(1)).encode("ascii"))
    return c.arg(0)


@api("_ZNSolsEPFRSoS_E", argc=2)
def _ostream_manip(c):
    # operator<<(ostream& (*)(ostream&)). The target is a user-binary template
    # (std::endl / std::flush / std::ends), so it cannot be identified from the
    # pointer alone; endl is assumed, which is the one that shows up as output.
    c.note("ostream manipulator: assumed std::endl (newline)")
    _emit_bytes(c, b"\n")
    return c.arg(0)


@api("_ZNSo3putEc", argc=2)
def _ostream_put(c):
    _emit_bytes(c, bytes([c.arg(1) & 0xFF]))
    return c.arg(0)


@api("_ZNSo5writeEPKcl", argc=3)
def _ostream_write(c):
    n = _signed(c.arg(2) & 0xFFFFFFFF, 32)
    if c.arg(1) and n > 0:
        _emit_bytes(c, _rd(c, c.arg(1), n))
    return c.arg(0)


@api("_ZNSo5flushEv", "_ZSt5flushIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_", argc=1)
def _ostream_flush(c):
    return c.arg(0)


@api("_ZSt4endlIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_", argc=1)
def _endl(c):
    _emit_bytes(c, b"\n")
    return c.arg(0)


@api("_ZSt4endsIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_", argc=1)
def _ends(c):
    _emit_bytes(c, b"\0")
    return c.arg(0)


# ostream sentry: ok flag is byte 0, set so the caller's write path runs.
@api("_ZNSo6sentryC1ERSo", "_ZNSo6sentryC2ERSo", argc=2)
def _osentry_ctor(c):
    _w(c, c.arg(0), b"\x01")
    return 0


@api("_ZNSo6sentryD1Ev", "_ZNSo6sentryD2Ev", argc=1)
def _osentry_dtor(c):
    return 0
