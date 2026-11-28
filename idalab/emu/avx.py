"""Software fallback for AVX/AVX2/FMA instructions Unicorn (QEMU 5 TCG) cannot execute.

Unicorn raises UC_HOOK_INSN_INVALID on 256-bit VEX ops (and some VEX.128 ones);
we decode with capstone, compute in Python on YMM register images, write back
and advance RIP. Unicorn also does not zero YMM[255:128] when it executes a
VEX.128 instruction natively; the tracer records such writers per block and we
apply the zeroing before any shimmed instruction reads the register.
"""

import math
import struct
from collections import Counter

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_FS, X86_REG_GS, X86_REG_RIP
from unicorn import UC_HOOK_CODE, UC_HOOK_INSN_INVALID
from unicorn import x86_const as ucx

from .arch import uc_reg

M = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: (1 << 64) - 1}


def lanes(b, size):
    return [int.from_bytes(b[i:i + size], "little") for i in range(0, len(b), size)]


def pack(vals, size):
    return b"".join((v & M[size]).to_bytes(size, "little") for v in vals)


def sgn(v, size):
    v &= M[size]
    return v - (1 << (size * 8)) if v >> (size * 8 - 1) else v


def sat(v, size, signed):
    if signed:
        lo, hi = -(1 << (size * 8 - 1)), (1 << (size * 8 - 1)) - 1
    else:
        lo, hi = 0, M[size]
    return max(lo, min(hi, v))


def fl(b, double):
    n = len(b) // (8 if double else 4)
    return list(struct.unpack("<%d%s" % (n, "d" if double else "f"), b))


def unfl(vals, double):
    return struct.pack("<%d%s" % (len(vals), "d" if double else "f"), *vals)


def halves(b):
    return [b[i:i + 16] for i in range(0, len(b), 16)]


_LEGACY_PREFIX = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67}


def vex_info(b, bits):
    """(is_vex, L, vvvv) for raw instruction bytes."""
    i = 0
    while i < len(b) and b[i] in _LEGACY_PREFIX:
        i += 1
    if i + 2 >= len(b) or b[i] not in (0xC4, 0xC5):
        return False, 0, 0
    if bits == 32 and b[i + 1] < 0xC0:
        return False, 0, 0  # LES/LDS in 32-bit mode
    x = b[i + 1] if b[i] == 0xC5 else b[i + 2]
    return True, (x >> 2) & 1, (~x >> 3) & 0xF


class AvxShim:
    """Executes VEX-encoded SIMD instructions in Python.

    Unicorn 2 (QEMU 5) has no AVX: 256-bit forms raise #UD, and VEX.128 forms are
    *silently executed as their legacy SSE 2-operand encoding* (vvvv ignored, upper
    YMM bits kept) -- e.g. ``vpaddd xmm2, xmm1, xmm1`` computes ``xmm2 += xmm1``.
    The tracer therefore routes every VEX instruction that touches an XMM/YMM
    register here (code hook installed the first time its block is seen; the
    block is then retranslated). VEX-encoded BMI1/BMI2 GPR instructions are
    handled correctly by Unicorn and stay native.
    """

    def __init__(self, m):
        self.m = m
        self.cs = m.arch.cs
        self.handled = Counter()
        self.unsupported = Counter()
        self.native = Counter()
        self.hooked = set()
        self.pending = []
        m.uc.hook_add(UC_HOOK_INSN_INVALID, self._on_invalid)

    # ------------------------------------------------------------------ #
    def wants(self, ins):
        """True if this decoded instruction must be executed by the shim."""
        is_vex, _, _ = vex_info(ins.bytes, self.m.arch.bits)
        if not is_vex:
            return False
        for op in ins.operands:
            if op.type == X86_OP_REG and ins.reg_name(op.reg)[:3] in ("xmm", "ymm"):
                return True
        return ins.mnemonic in ("vzeroupper", "vzeroall", "vldmxcsr", "vstmxcsr")

    def hook(self, addr):
        if addr in self.hooked:
            return False
        self.hooked.add(addr)
        self.m.uc.hook_add(UC_HOOK_CODE, self._on_vex, begin=addr, end=addr)
        return True

    def flush_pending(self, tracer=None, upto=None):
        if not self.pending:
            return
        for ymm in self.pending:
            rid = uc_reg(ymm)
            self.m.uc.reg_write(rid, self.m.uc.reg_read(rid) & ((1 << 128) - 1))
        self.pending = []

    def _decode(self, pc):
        code = self.m.try_read(pc, 16)
        return next(self.cs.disasm(code, pc), None) if code else None

    def _on_vex(self, uc, addr, size, ud):
        self.flush_pending()
        insn = self._decode(addr)
        if insn is None:
            return
        if self._exec(insn):
            self.m.pc = addr + insn.size
            return
        # Not implemented: running it natively is only correct when the legacy
        # 2-operand reading means the same thing (no distinct vvvv source).
        regs = [o for o in insn.operands if o.type != X86_OP_IMM]
        is_vex, L, vvvv = vex_info(insn.bytes, self.m.arch.bits)
        same = len(regs) <= 2 or (regs[1].type == X86_OP_REG and regs[0].type == X86_OP_REG
                                  and regs[0].reg == regs[1].reg)
        if is_vex and L == 0 and same:
            self.native[insn.mnemonic] += 1
            d = regs[0] if regs else None
            if d is not None and d.type == X86_OP_REG and insn.reg_name(d.reg).startswith("xmm"):
                self.pending.append("ymm" + insn.reg_name(d.reg)[3:])
            return
        self.m.request_stop("unsupported_insn", detail="%s %s" % (insn.mnemonic, insn.op_str))

    def _on_invalid(self, uc, ud):
        m = self.m
        pc = m.pc
        self.flush_pending()
        insn = self._decode(pc)
        if insn is None:
            return False
        if self._exec(insn):
            m.pc = pc + insn.size
            return True
        return False

    def _exec(self, insn):
        mn = insn.mnemonic
        fn = HANDLERS.get(mn)
        if fn is None:
            self.unsupported[mn] += 1
            note = "unsupported instruction at 0x%x: %s %s" % (insn.address, mn, insn.op_str)
            if note not in self.m.notes:
                self.m.notes.append(note)
            return False
        try:
            fn(self, insn)
        except Exception as e:  # noqa: BLE001
            self.m.notes.append("AVX shim failed at 0x%x (%s %s): %s" % (insn.address, mn, insn.op_str, e))
            return False
        self.handled[mn] += 1
        return True

    # ------------------------------------------------------------------ #
    # operands
    # ------------------------------------------------------------------ #
    def ea(self, insn, op):
        a, m = self.m.arch, self.m
        mem = op.mem
        addr = mem.disp
        if mem.base == X86_REG_RIP:
            addr += insn.address + insn.size
        elif mem.base:
            addr += m.uc.reg_read(a.cs_to_uc(mem.base))
        if mem.index:
            addr += m.uc.reg_read(a.cs_to_uc(mem.index)) * mem.scale
        if mem.segment == X86_REG_GS and a.bits == 64:
            addr += m.uc.reg_read(ucx.UC_X86_REG_GS_BASE)
        elif mem.segment == X86_REG_FS:
            addr += m.teb_base if a.bits == 32 else m.uc.reg_read(ucx.UC_X86_REG_FS_BASE)
        return addr & a.mask

    def rd(self, insn, op, size=None):
        if op.type == X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name.startswith(("xmm", "ymm")):
                v = self.m.uc.reg_read(uc_reg("ymm" + name[3:]))
                n = 32 if name.startswith("ymm") else 16
                return (v & ((1 << (n * 8)) - 1)).to_bytes(n, "little")
            v = self.m.uc.reg_read(uc_reg(name))
            return (v & M.get(op.size, (1 << 64) - 1)).to_bytes(op.size, "little")
        if op.type == X86_OP_MEM:
            return self.m.read(self.ea(insn, op), size or op.size)
        if op.type == X86_OP_IMM:
            return (op.imm & 0xFF).to_bytes(1, "little")
        raise ValueError("bad operand")

    def wr(self, insn, op, data):
        """Write a destination. XMM destinations zero YMM[255:128] (VEX semantics)."""
        if op.type == X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name.startswith(("xmm", "ymm")):
                self.m.uc.reg_write(uc_reg("ymm" + name[3:]), int.from_bytes(data.ljust(32, b"\0")[:32], "little"))
                return
            v = int.from_bytes(data, "little")
            if self.m.arch.bits == 64 and op.size == 4:
                full = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi",
                        "ebp": "rbp", "esp": "rsp"}.get(name, name[:-1] if name.endswith("d") else name)
                self.m.uc.reg_write(uc_reg(full), v)
            else:
                self.m.uc.reg_write(uc_reg(name), v)
            return
        if op.type == X86_OP_MEM:
            self.m.write(self.ea(insn, op), data)
            return
        raise ValueError("bad destination")

    @staticmethod
    def width(insn):
        op = insn.operands[0]
        name = insn.reg_name(op.reg) if op.type == X86_OP_REG else ""
        if name.startswith("ymm") or (op.type == X86_OP_MEM and op.size == 32):
            return 32
        return 16

    def imm(self, insn):
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                return op.imm & 0xFF
        return 0

    def srcs(self, insn):
        """Return (dst_op, [src bytes...]) for 2/3/4-operand forms (imm excluded)."""
        ops = [o for o in insn.operands if o.type != X86_OP_IMM]
        return ops[0], [self.rd(insn, o) for o in ops[1:]]


# ---------------------------------------------------------------------- #
# handlers
# ---------------------------------------------------------------------- #
HANDLERS = {}


def h(*names):
    def deco(fn):
        for n in names:
            HANDLERS[n] = fn
        return fn

    return deco


@h("vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu", "vmovdqa", "vlddqu", "vmovntdq", "vmovntps",
   "vmovntpd", "vmovntdqa", "vmovdqu8", "vmovdqu16", "vmovdqu32", "vmovdqu64", "vmovdqa32", "vmovdqa64")
def _mov(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    w = 32 if (d.type == X86_OP_REG and insn.reg_name(d.reg).startswith("ymm")) or \
        (src.type == X86_OP_REG and insn.reg_name(src.reg).startswith("ymm")) else 16
    s.wr(insn, d, s.rd(insn, src, w)[:w])


def _bitwise(fn):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        x, y = int.from_bytes(a[:w], "little"), int.from_bytes(b[:w], "little")
        s.wr(insn, d, (fn(x, y, (1 << (w * 8)) - 1)).to_bytes(w, "little"))

    return handler


for _n in ("vpxor", "vxorps", "vxorpd", "vpxord", "vpxorq"):
    HANDLERS[_n] = _bitwise(lambda x, y, mk: x ^ y)
for _n in ("vpand", "vandps", "vandpd", "vpandd", "vpandq"):
    HANDLERS[_n] = _bitwise(lambda x, y, mk: x & y)
for _n in ("vpor", "vorps", "vorpd", "vpord", "vporq"):
    HANDLERS[_n] = _bitwise(lambda x, y, mk: x | y)
for _n in ("vpandn", "vandnps", "vandnpd", "vpandnd", "vpandnq"):
    HANDLERS[_n] = _bitwise(lambda x, y, mk: (~x & mk) & y)


def _lanewise(size, fn, signed=False):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        xs, ys = lanes(a[:w], size), lanes(b[:w], size)
        if signed:
            xs, ys = [sgn(v, size) for v in xs], [sgn(v, size) for v in ys]
        s.wr(insn, d, pack([fn(x, y) for x, y in zip(xs, ys)], size))

    return handler


for _sfx, _sz in (("b", 1), ("w", 2), ("d", 4), ("q", 8)):
    HANDLERS["vpadd" + _sfx] = _lanewise(_sz, lambda x, y: x + y)
    HANDLERS["vpsub" + _sfx] = _lanewise(_sz, lambda x, y: x - y)
    HANDLERS["vpcmpeq" + _sfx] = _lanewise(_sz, lambda x, y, _s=_sz: M[_s] if x == y else 0)
    HANDLERS["vpcmpgt" + _sfx] = _lanewise(_sz, lambda x, y, _s=_sz: M[_s] if x > y else 0, signed=True)
for _sfx, _sz in (("b", 1), ("w", 2), ("d", 4)):
    HANDLERS["vpminu" + _sfx] = _lanewise(_sz, min)
    HANDLERS["vpmaxu" + _sfx] = _lanewise(_sz, max)
    HANDLERS["vpmins" + _sfx] = _lanewise(_sz, min, signed=True)
    HANDLERS["vpmaxs" + _sfx] = _lanewise(_sz, max, signed=True)
HANDLERS["vpmulld"] = _lanewise(4, lambda x, y: x * y, signed=True)
HANDLERS["vpmullw"] = _lanewise(2, lambda x, y: x * y, signed=True)
HANDLERS["vpmulhw"] = _lanewise(2, lambda x, y: (x * y) >> 16, signed=True)
HANDLERS["vpmulhuw"] = _lanewise(2, lambda x, y: (x * y) >> 16)
HANDLERS["vpaddusb"] = _lanewise(1, lambda x, y: sat(x + y, 1, False))
HANDLERS["vpaddusw"] = _lanewise(2, lambda x, y: sat(x + y, 2, False))
HANDLERS["vpsubusb"] = _lanewise(1, lambda x, y: sat(x - y, 1, False))
HANDLERS["vpsubusw"] = _lanewise(2, lambda x, y: sat(x - y, 2, False))
HANDLERS["vpaddsb"] = _lanewise(1, lambda x, y: sat(x + y, 1, True), signed=True)
HANDLERS["vpaddsw"] = _lanewise(2, lambda x, y: sat(x + y, 2, True), signed=True)
HANDLERS["vpsubsb"] = _lanewise(1, lambda x, y: sat(x - y, 1, True), signed=True)
HANDLERS["vpsubsw"] = _lanewise(2, lambda x, y: sat(x - y, 2, True), signed=True)
HANDLERS["vpavgb"] = _lanewise(1, lambda x, y: (x + y + 1) >> 1)
HANDLERS["vpavgw"] = _lanewise(2, lambda x, y: (x + y + 1) >> 1)


@h("vpmuludq")
def _pmuludq(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    s.wr(insn, d, pack([(x & 0xFFFFFFFF) * (y & 0xFFFFFFFF) for x, y in zip(lanes(a[:w], 8), lanes(b[:w], 8))], 8))


@h("vpabsb", "vpabsw", "vpabsd")
def _pabs(s, insn):
    size = {"b": 1, "w": 2, "d": 4}[insn.mnemonic[-1]]
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    s.wr(insn, d, pack([abs(sgn(v, size)) for v in lanes(a[:w], size)], size))


def _shift(size, kind):
    def handler(s, insn):
        ops = insn.operands
        d = ops[0]
        w = s.width(insn)
        src = s.rd(insn, ops[1])[:w]
        if ops[-1].type == X86_OP_IMM:
            cnt = ops[-1].imm & 0xFF
        else:
            cnt = int.from_bytes(s.rd(insn, ops[2])[:8], "little")
        bits = size * 8
        out = []
        for v in lanes(src, size):
            if kind == "l":
                out.append(0 if cnt >= bits else v << cnt)
            elif kind == "r":
                out.append(0 if cnt >= bits else v >> cnt)
            else:
                out.append(sgn(v, size) >> min(cnt, bits - 1))
        s.wr(insn, d, pack(out, size))

    return handler


for _sfx, _sz in (("w", 2), ("d", 4), ("q", 8)):
    HANDLERS["vpsll" + _sfx] = _shift(_sz, "l")
    HANDLERS["vpsrl" + _sfx] = _shift(_sz, "r")
    if _sz != 8:
        HANDLERS["vpsra" + _sfx] = _shift(_sz, "a")


def _varshift(size, kind):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        bits = size * 8
        out = []
        for v, c in zip(lanes(a[:w], size), lanes(b[:w], size)):
            if kind == "l":
                out.append(0 if c >= bits else v << c)
            elif kind == "r":
                out.append(0 if c >= bits else v >> c)
            else:
                out.append(sgn(v, size) >> min(c, bits - 1))
        s.wr(insn, d, pack(out, size))

    return handler


HANDLERS["vpsllvd"], HANDLERS["vpsllvq"] = _varshift(4, "l"), _varshift(8, "l")
HANDLERS["vpsrlvd"], HANDLERS["vpsrlvq"] = _varshift(4, "r"), _varshift(8, "r")
HANDLERS["vpsravd"] = _varshift(4, "a")


@h("vpslldq", "vpsrldq")
def _pbyteshift(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    n = min(s.imm(insn), 16)
    out = b""
    for hlf in halves(a[:w]):
        out += (bytes(n) + hlf)[:16] if insn.mnemonic == "vpslldq" else (hlf[n:] + bytes(n))[:16]
    s.wr(insn, d, out)


@h("vpmovmskb")
def _pmovmskb(s, insn):
    src = s.rd(insn, insn.operands[1])
    v = 0
    for i, b in enumerate(src):
        v |= ((b >> 7) & 1) << i
    s.wr(insn, insn.operands[0], v.to_bytes(insn.operands[0].size, "little"))


@h("vmovmskps", "vmovmskpd")
def _movmskp(s, insn):
    size = 4 if insn.mnemonic.endswith("ps") else 8
    src = s.rd(insn, insn.operands[1])
    v = 0
    for i, x in enumerate(lanes(src, size)):
        v |= ((x >> (size * 8 - 1)) & 1) << i
    s.wr(insn, insn.operands[0], v.to_bytes(insn.operands[0].size, "little"))


def _set_zc(s, zf, cf):
    rid = ucx.UC_X86_REG_EFLAGS
    fl_ = s.m.uc.reg_read(rid)
    fl_ &= ~((1 << 6) | 1 | (1 << 11) | (1 << 7) | (1 << 4) | (1 << 2))
    fl_ |= (1 << 6) if zf else 0
    fl_ |= 1 if cf else 0
    s.m.uc.reg_write(rid, fl_)


@h("vptest")
def _ptest(s, insn):
    a, b = s.rd(insn, insn.operands[0]), s.rd(insn, insn.operands[1])
    x, y = int.from_bytes(a, "little"), int.from_bytes(b[:len(a)], "little")
    mk = (1 << (len(a) * 8)) - 1
    _set_zc(s, (x & y) == 0, ((~x & mk) & y) == 0)


@h("vtestps", "vtestpd")
def _testp(s, insn):
    size = 4 if insn.mnemonic.endswith("ps") else 8
    a, b = s.rd(insn, insn.operands[0]), s.rd(insn, insn.operands[1])
    sign = 1 << (size * 8 - 1)
    xs, ys = lanes(a, size), lanes(b[:len(a)], size)
    _set_zc(s, all(not (x & y & sign) for x, y in zip(xs, ys)), all(not (~x & y & sign) for x, y in zip(xs, ys)))


def _bcast(size):
    def handler(s, insn):
        d, src = insn.operands[0], insn.operands[1]
        w = s.width(insn)
        b = s.rd(insn, src, size)[:size]
        s.wr(insn, d, (b * (w // size))[:w])

    return handler


HANDLERS["vbroadcastss"] = _bcast(4)
HANDLERS["vbroadcastsd"] = _bcast(8)
HANDLERS["vbroadcastf128"] = _bcast(16)
HANDLERS["vbroadcasti128"] = _bcast(16)
HANDLERS["vpbroadcastb"] = _bcast(1)
HANDLERS["vpbroadcastw"] = _bcast(2)
HANDLERS["vpbroadcastd"] = _bcast(4)
HANDLERS["vpbroadcastq"] = _bcast(8)
HANDLERS["vmovddup"] = None


@h("vinsertf128", "vinserti128")
def _insert128(s, insn):
    d, (a, b) = s.srcs(insn)
    a = bytearray(a[:32].ljust(32, b"\0"))
    i = s.imm(insn) & 1
    a[i * 16:(i + 1) * 16] = b[:16]
    s.wr(insn, d, bytes(a))


@h("vextractf128", "vextracti128")
def _extract128(s, insn):
    d, (a,) = s.srcs(insn)
    i = s.imm(insn) & 1
    s.wr(insn, d, a[i * 16:(i + 1) * 16])


@h("vperm2f128", "vperm2i128")
def _perm2(s, insn):
    d, (a, b) = s.srcs(insn)
    imm = s.imm(insn)
    src = [a[:16], a[16:32], b[:16], b[16:32]]
    lo = bytes(16) if imm & 0x08 else src[imm & 3]
    hi = bytes(16) if imm & 0x80 else src[(imm >> 4) & 3]
    s.wr(insn, d, lo + hi)


@h("vpermq", "vpermpd")
def _permq(s, insn):
    d, (a,) = s.srcs(insn)
    imm = s.imm(insn)
    q = lanes(a[:32], 8)
    s.wr(insn, d, pack([q[(imm >> (2 * i)) & 3] for i in range(4)], 8))


@h("vpermd", "vpermps")
def _permd(s, insn):
    d, (idx, src) = s.srcs(insn)
    ii, vv = lanes(idx[:32], 4), lanes(src[:32], 4)
    s.wr(insn, d, pack([vv[i & 7] for i in ii], 4))


@h("vpermilps")
def _permilps(s, insn):
    d = insn.operands[0]
    w = s.width(insn)
    if insn.operands[-1].type == X86_OP_IMM:
        a = s.rd(insn, insn.operands[1])[:w]
        imm = s.imm(insn)
        out = b""
        for hlf in halves(a):
            v = lanes(hlf, 4)
            out += pack([v[(imm >> (2 * i)) & 3] for i in range(4)], 4)
    else:
        a, c = s.rd(insn, insn.operands[1])[:w], s.rd(insn, insn.operands[2])[:w]
        out = b""
        for hlf, ch in zip(halves(a), halves(c)):
            v, cc = lanes(hlf, 4), lanes(ch, 4)
            out += pack([v[x & 3] for x in cc], 4)
    s.wr(insn, d, out)


@h("vpshufd")
def _pshufd(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    out = b""
    for hlf in halves(a[:w]):
        v = lanes(hlf, 4)
        out += pack([v[(imm >> (2 * i)) & 3] for i in range(4)], 4)
    s.wr(insn, d, out)


@h("vpshufhw", "vpshuflw")
def _pshufhlw(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    out = b""
    for hlf in halves(a[:w]):
        v = lanes(hlf, 2)
        part = v[4:] if insn.mnemonic == "vpshufhw" else v[:4]
        sh = [part[(imm >> (2 * i)) & 3] for i in range(4)]
        v = v[:4] + sh if insn.mnemonic == "vpshufhw" else sh + v[4:]
        out += pack(v, 2)
    s.wr(insn, d, out)


@h("vpshufb")
def _pshufb(s, insn):
    d, (a, c) = s.srcs(insn)
    w = s.width(insn)
    out = b""
    for hlf, ch in zip(halves(a[:w]), halves(c[:w])):
        out += bytes(0 if x & 0x80 else hlf[x & 15] for x in ch)
    s.wr(insn, d, out)


@h("vshufps")
def _shufps(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    out = b""
    for ha, hb in zip(halves(a[:w]), halves(b[:w])):
        x, y = lanes(ha, 4), lanes(hb, 4)
        out += pack([x[imm & 3], x[(imm >> 2) & 3], y[(imm >> 4) & 3], y[(imm >> 6) & 3]], 4)
    s.wr(insn, d, out)


@h("vshufpd")
def _shufpd(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    out = b""
    for i, (ha, hb) in enumerate(zip(halves(a[:w]), halves(b[:w]))):
        x, y = lanes(ha, 8), lanes(hb, 8)
        out += pack([x[(imm >> (2 * i)) & 1], y[(imm >> (2 * i + 1)) & 1]], 8)
    s.wr(insn, d, out)


def _unpack(size, high):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        out = b""
        for ha, hb in zip(halves(a[:w]), halves(b[:w])):
            x, y = lanes(ha, size), lanes(hb, size)
            n = len(x) // 2
            x, y = (x[n:], y[n:]) if high else (x[:n], y[:n])
            res = []
            for p, q in zip(x, y):
                res += [p, q]
            out += pack(res, size)
        s.wr(insn, d, out)

    return handler


for _sfx, _sz in (("bw", 1), ("wd", 2), ("dq", 4), ("qdq", 8)):
    HANDLERS["vpunpckl" + _sfx] = _unpack(_sz, False)
    HANDLERS["vpunpckh" + _sfx] = _unpack(_sz, True)
HANDLERS["vunpcklps"], HANDLERS["vunpckhps"] = _unpack(4, False), _unpack(4, True)
HANDLERS["vunpcklpd"], HANDLERS["vunpckhpd"] = _unpack(8, False), _unpack(8, True)


def _packs(src_size, signed_out, dst_size):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        out = b""
        for ha, hb in zip(halves(a[:w]), halves(b[:w])):
            vals = [sgn(v, src_size) for v in lanes(ha, src_size) + lanes(hb, src_size)]
            out += pack([sat(v, dst_size, signed_out) for v in vals], dst_size)
        s.wr(insn, d, out)

    return handler


HANDLERS["vpacksswb"] = _packs(2, True, 1)
HANDLERS["vpackuswb"] = _packs(2, False, 1)
HANDLERS["vpackssdw"] = _packs(4, True, 2)
HANDLERS["vpackusdw"] = _packs(4, False, 2)


@h("vpalignr")
def _palignr(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    n = s.imm(insn)
    out = b""
    for ha, hb in zip(halves(a[:w]), halves(b[:w])):
        cat = hb + ha
        out += (cat[n:] + bytes(32))[:16]
    s.wr(insn, d, out)


@h("vpblendd")
def _pblendd(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    x, y = lanes(a[:w], 4), lanes(b[:w], 4)
    s.wr(insn, d, pack([y[i] if (imm >> i) & 1 else x[i] for i in range(len(x))], 4))


@h("vpblendw")
def _pblendw(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    x, y = lanes(a[:w], 2), lanes(b[:w], 2)
    s.wr(insn, d, pack([y[i] if (imm >> (i % 8)) & 1 else x[i] for i in range(len(x))], 2))


@h("vblendps", "vblendpd")
def _blendp(s, insn):
    size = 4 if insn.mnemonic.endswith("ps") else 8
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    x, y = lanes(a[:w], size), lanes(b[:w], size)
    s.wr(insn, d, pack([y[i] if (imm >> i) & 1 else x[i] for i in range(len(x))], size))


@h("vpblendvb", "vblendvps", "vblendvpd")
def _blendv(s, insn):
    size = {"vpblendvb": 1, "vblendvps": 4, "vblendvpd": 8}[insn.mnemonic]
    d, (a, b, mk) = s.srcs(insn)
    w = s.width(insn)
    top = 1 << (size * 8 - 1)
    x, y, z = lanes(a[:w], size), lanes(b[:w], size), lanes(mk[:w], size)
    s.wr(insn, d, pack([q if r & top else p for p, q, r in zip(x, y, z)], size))


def _fbin(fn, double, scalar=False):
    def handler(s, insn):
        d, (a, b) = s.srcs(insn)
        w = s.width(insn)
        esz = 8 if double else 4
        if scalar:
            x, y = fl(a[:16], double), fl(b[:esz].ljust(16, b"\0"), double)
            x[0] = fn(x[0], y[0])
            s.wr(insn, d, unfl(x, double))
            return
        x, y = fl(a[:w], double), fl(b[:w], double)
        s.wr(insn, d, unfl([fn(p, q) for p, q in zip(x, y)], double))

    return handler


def _fdiv(p, q):
    if q == 0:
        return math.copysign(math.inf, p) if p else math.nan
    return p / q


def _f32(v):
    try:
        return struct.unpack("<f", struct.pack("<f", v))[0]
    except OverflowError:
        return math.copysign(math.inf, v)


for _sfx, _dbl in (("ps", False), ("pd", True)):
    rnd = (lambda v: v) if _dbl else _f32
    HANDLERS["vadd" + _sfx] = _fbin(lambda p, q, r=rnd: r(p + q), _dbl)
    HANDLERS["vsub" + _sfx] = _fbin(lambda p, q, r=rnd: r(p - q), _dbl)
    HANDLERS["vmul" + _sfx] = _fbin(lambda p, q, r=rnd: r(p * q), _dbl)
    HANDLERS["vdiv" + _sfx] = _fbin(lambda p, q, r=rnd: r(_fdiv(p, q)), _dbl)
    HANDLERS["vmin" + _sfx] = _fbin(lambda p, q: p if p < q else q, _dbl)
    HANDLERS["vmax" + _sfx] = _fbin(lambda p, q: p if p > q else q, _dbl)


@h("vsqrtps", "vsqrtpd")
def _sqrtp(s, insn):
    dbl = insn.mnemonic.endswith("pd")
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    vals = [math.sqrt(v) if v >= 0 else math.nan for v in fl(a[:w], dbl)]
    s.wr(insn, d, unfl(vals if dbl else [_f32(v) for v in vals], dbl))


@h("vcvtdq2ps")
def _cvtdq2ps(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    s.wr(insn, d, unfl([float(sgn(v, 4)) for v in lanes(a[:w], 4)], False))


@h("vcvttps2dq", "vcvtps2dq")
def _cvtps2dq(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    out = []
    for v in fl(a[:w], False):
        if math.isnan(v) or math.isinf(v) or abs(v) >= 2 ** 31:
            out.append(0x80000000)
        else:
            out.append(int(v) if insn.mnemonic == "vcvttps2dq" else int(round(v)))
    s.wr(insn, d, pack(out, 4))


@h("vcvtps2pd")
def _cvtps2pd(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    w = s.width(insn)
    a = s.rd(insn, src, w // 2)[: w // 2]
    s.wr(insn, d, unfl(fl(a, False), True))


@h("vcvtpd2ps")
def _cvtpd2ps(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    a = s.rd(insn, src)
    s.wr(insn, d, unfl([_f32(v) for v in fl(a, True)], False)[:16])


@h("vcvtdq2pd")
def _cvtdq2pd(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    w = s.width(insn)
    a = s.rd(insn, src, w // 2)[: w // 2]
    s.wr(insn, d, unfl([float(sgn(v, 4)) for v in lanes(a, 4)], True))


def _pmovx(src_size, dst_size, signed):
    def handler(s, insn):
        d, src = insn.operands[0], insn.operands[1]
        w = s.width(insn)
        n = w // dst_size
        a = s.rd(insn, src, n * src_size)[: n * src_size]
        vals = [sgn(v, src_size) if signed else v for v in lanes(a, src_size)]
        s.wr(insn, d, pack(vals, dst_size))

    return handler


for _sx, _s in (("s", True), ("z", False)):
    HANDLERS["vpmov%sxbw" % _sx] = _pmovx(1, 2, _s)
    HANDLERS["vpmov%sxbd" % _sx] = _pmovx(1, 4, _s)
    HANDLERS["vpmov%sxbq" % _sx] = _pmovx(1, 8, _s)
    HANDLERS["vpmov%sxwd" % _sx] = _pmovx(2, 4, _s)
    HANDLERS["vpmov%sxwq" % _sx] = _pmovx(2, 8, _s)
    HANDLERS["vpmov%sxdq" % _sx] = _pmovx(4, 8, _s)


# FMA3: vfmadd132/213/231 + vfmsub/vfnmadd/vfnmsub, packed and scalar
def _fma1(p, q, r, neg_mul, neg_add, double):
    """A single fused multiply-add lane: ±(p*q) ± r with ONE rounding, like the hardware.

    Doing ``p*q`` then ``+r`` in Python rounds twice and is off by a ULP on some inputs, so the
    product+sum is evaluated exactly with Fraction and rounded once to the result type."""
    if not (math.isfinite(p) and math.isfinite(q) and math.isfinite(r)):
        v = p * q
        v = -v if neg_mul else v
        v = (v - r) if neg_add else (v + r)
        return v if double else _f32(v)
    from fractions import Fraction

    pq = Fraction(p) * Fraction(q)
    if neg_mul:
        pq = -pq
    exact = (pq - Fraction(r)) if neg_add else (pq + Fraction(r))
    try:
        v = float(exact)  # Fraction -> float is correctly rounded to nearest-even (x86 default)
    except OverflowError:
        v = math.inf if exact > 0 else -math.inf
    return v if double else _f32(v)


def _fma(order, neg_mul, neg_add, double, scalar):
    def handler(s, insn):
        ops = insn.operands
        w = s.width(insn)
        esz = 8 if double else 4
        r1, r2, r3 = s.rd(insn, ops[0]), s.rd(insn, ops[1]), s.rd(insn, ops[2])
        n = esz if scalar else w
        a, b, c = (fl(x[:n].ljust(n, b"\0"), double) for x in (r1, r2, r3))
        if order == "132":
            m1, m2, ad = a, c, b
        elif order == "213":
            m1, m2, ad = b, a, c
        else:
            m1, m2, ad = b, c, a
        res = []
        for p, q, r in zip(m1, m2, ad):
            res.append(_fma1(p, q, r, neg_mul, neg_add, double))
        if scalar:
            full = fl(r1[:16], double)  # FMA scalar preserves DEST[127:32] (unlike vaddss, which takes SRC1)
            full[0] = res[0]
            s.wr(insn, ops[0], unfl(full, double))
        else:
            s.wr(insn, ops[0], unfl(res, double))

    return handler


for _op, _nm, _na in (("fmadd", False, False), ("fmsub", False, True), ("fnmadd", True, False), ("fnmsub", True, True)):
    for _ord in ("132", "213", "231"):
        for _sfx, _dbl, _sc in (("ps", False, False), ("pd", True, False), ("ss", False, True), ("sd", True, True)):
            HANDLERS["v%s%s%s" % (_op, _ord, _sfx)] = _fma(_ord, _nm, _na, _dbl, _sc)

HANDLERS = {k: v for k, v in HANDLERS.items() if v is not None}

from . import avx_more  # noqa: E402,F401  (registers more handlers)
