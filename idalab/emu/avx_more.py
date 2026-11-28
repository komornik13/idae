"""More VEX handlers: scalar FP, moves to/from GPRs, conversions, compares, inserts/extracts, misc.

These matter because Unicorn mis-executes *every* VEX.128 instruction with a
distinct second source (it runs the legacy 2-operand SSE form), so compiled
/arch:AVX code (vmovss/vaddss/vcvtsi2ss/vxorps ...) must be done here.
"""

import math
import struct

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from unicorn import x86_const as ucx

from .arch import uc_reg
from .avx import HANDLERS, M, _f32, fl, halves, lanes, pack, sgn, unfl


def h(*names):
    def deco(fn):
        for n in names:
            HANDLERS[n] = fn
        return fn

    return deco


def _regs(insn):
    return [o for o in insn.operands if o.type != X86_OP_IMM]


def _is_xmm(insn, op):
    return op.type == X86_OP_REG and insn.reg_name(op.reg)[:3] in ("xmm", "ymm")


# ---------------------------------------------------------------------- #
# scalar floating point
# ---------------------------------------------------------------------- #

def _scalar(fn, double):
    esz = 8 if double else 4

    def handler(s, insn):
        ops = _regs(insn)
        d = ops[0]
        if len(ops) == 2:  # (shouldn't happen for VEX, but be safe)
            a, b = s.rd(insn, d)[:16], s.rd(insn, ops[1], esz)
        else:
            a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], esz)
        x = fl(a, double)
        y = fl(b[:esz], double)[0]
        x[0] = fn(x[0], y)
        s.wr(insn, d, unfl(x, double))

    return handler


def _fdiv(p, q):
    if q == 0:
        return math.copysign(math.inf, p) if p else math.nan
    return p / q


for _sfx, _dbl in (("ss", False), ("sd", True)):
    r = (lambda v: v) if _dbl else _f32
    HANDLERS["vadd" + _sfx] = _scalar(lambda p, q, r=r: r(p + q), _dbl)
    HANDLERS["vsub" + _sfx] = _scalar(lambda p, q, r=r: r(p - q), _dbl)
    HANDLERS["vmul" + _sfx] = _scalar(lambda p, q, r=r: r(p * q), _dbl)
    HANDLERS["vdiv" + _sfx] = _scalar(lambda p, q, r=r: r(_fdiv(p, q)), _dbl)
    HANDLERS["vmin" + _sfx] = _scalar(lambda p, q: p if p < q else q, _dbl)
    HANDLERS["vmax" + _sfx] = _scalar(lambda p, q: p if p > q else q, _dbl)
    HANDLERS["vsqrt" + _sfx] = _scalar(lambda p, q, r=r: r(math.sqrt(q)) if q >= 0 else math.nan, _dbl)
    HANDLERS["vrcp" + _sfx] = _scalar(lambda p, q: _f32(_fdiv(1.0, q)), False) if not _dbl else None
    HANDLERS["vrsqrt" + _sfx] = _scalar(lambda p, q: _f32(1.0 / math.sqrt(q)) if q > 0 else math.inf, False) if not _dbl else None


@h("vrcpps")
def _rcpps(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    s.wr(insn, d, unfl([_f32(_fdiv(1.0, v)) for v in fl(a[:w], False)], False))


@h("vrsqrtps")
def _rsqrtps(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    s.wr(insn, d, unfl([_f32(1.0 / math.sqrt(v)) if v > 0 else math.inf for v in fl(a[:w], False)], False))


@h("vmovss", "vmovsd")
def _movs(s, insn):
    esz = 4 if insn.mnemonic == "vmovss" else 8
    ops = _regs(insn)
    if len(ops) == 3:  # reg, reg, reg: low from src2, rest from src1
        a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2])[:16]
        s.wr(insn, ops[0], b[:esz] + a[esz:16])
    elif ops[0].type == X86_OP_MEM:
        s.wr(insn, ops[0], s.rd(insn, ops[1])[:esz])
    else:
        s.wr(insn, ops[0], s.rd(insn, ops[1], esz)[:esz].ljust(16, b"\0"))


@h("vmovd", "vmovq")
def _movdq(s, insn):
    n = 4 if insn.mnemonic == "vmovd" else 8
    d, src = insn.operands[0], insn.operands[1]
    if _is_xmm(insn, d):
        s.wr(insn, d, s.rd(insn, src, n)[:n].ljust(16, b"\0"))
    else:
        data = s.rd(insn, src)[:n]
        if d.type == X86_OP_REG and n == 4 and s.m.arch.bits == 64:
            s.wr(insn, d, data)
        else:
            s.wr(insn, d, data)


@h("vmovhlps")
def _movhlps(s, insn):
    d, (a, b) = s.srcs(insn)
    s.wr(insn, d, b[8:16] + a[8:16])


@h("vmovlhps")
def _movlhps(s, insn):
    d, (a, b) = s.srcs(insn)
    s.wr(insn, d, a[:8] + b[:8])


@h("vmovhps", "vmovhpd")
def _movhp(s, insn):
    ops = _regs(insn)
    if ops[0].type == X86_OP_MEM:
        s.wr(insn, ops[0], s.rd(insn, ops[1])[8:16])
    else:
        a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], 8)
        s.wr(insn, ops[0], a[:8] + b[:8])


@h("vmovlps", "vmovlpd")
def _movlp(s, insn):
    ops = _regs(insn)
    if ops[0].type == X86_OP_MEM:
        s.wr(insn, ops[0], s.rd(insn, ops[1])[:8])
    else:
        a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], 8)
        s.wr(insn, ops[0], b[:8] + a[8:16])


@h("vmovddup")
def _movddup(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    w = s.width(insn)
    a = s.rd(insn, src, 8 if w == 16 else 32)
    if w == 16:
        s.wr(insn, d, a[:8] * 2)
    else:
        s.wr(insn, d, a[:8] * 2 + a[16:24] * 2)


@h("vmovshdup", "vmovsldup")
def _movsxdup(s, insn):
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    v = lanes(a[:w], 4)
    pick = 1 if insn.mnemonic == "vmovshdup" else 0
    s.wr(insn, d, pack([v[i - (i % 2) + pick] for i in range(len(v))], 4))


# ---------------------------------------------------------------------- #
# conversions
# ---------------------------------------------------------------------- #

@h("vcvtsi2ss", "vcvtsi2sd", "vcvtusi2ss", "vcvtusi2sd")
def _cvtsi2s(s, insn):
    dbl = insn.mnemonic.endswith("sd")
    ops = _regs(insn)
    a = s.rd(insn, ops[1])[:16]
    src = ops[2]
    n = src.size or 4
    v = int.from_bytes(s.rd(insn, src, n)[:n], "little")
    v = v if "usi" in insn.mnemonic else sgn(v, n)
    x = fl(a, dbl)
    x[0] = float(v) if dbl else _f32(float(v))
    s.wr(insn, ops[0], unfl(x, dbl))


@h("vcvtss2sd")
def _cvtss2sd(s, insn):
    ops = _regs(insn)
    a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], 4)
    s.wr(insn, ops[0], struct.pack("<d", fl(b[:4], False)[0]) + a[8:16])


@h("vcvtsd2ss")
def _cvtsd2ss(s, insn):
    ops = _regs(insn)
    a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], 8)
    s.wr(insn, ops[0], struct.pack("<f", _f32(fl(b[:8], True)[0])) + a[4:16])


def _to_int(v, n, trunc):
    lim = 1 << (n * 8 - 1)
    if math.isnan(v) or math.isinf(v):
        return lim
    iv = int(v) if trunc else int(round(v))
    if iv >= lim or iv < -lim:
        return lim
    return iv & M[n]


@h("vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si")
def _cvts2si(s, insn):
    dbl = "sd2" in insn.mnemonic
    d, src = insn.operands[0], insn.operands[1]
    v = fl(s.rd(insn, src, 8 if dbl else 4)[: 8 if dbl else 4], dbl)[0]
    n = d.size
    s.wr(insn, d, _to_int(v, n, insn.mnemonic.startswith("vcvtt")).to_bytes(n, "little"))


@h("vcvttpd2dq", "vcvtpd2dq")
def _cvtpd2dq(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    a = s.rd(insn, src)
    vals = [_to_int(v, 4, insn.mnemonic == "vcvttpd2dq") for v in fl(a, True)]
    s.wr(insn, d, pack(vals, 4)[:16])


@h("vcvtph2ps")
def _cvtph2ps(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    w = s.width(insn)
    a = s.rd(insn, src, w // 2)[: w // 2]
    s.wr(insn, d, pack([_half_to_f32_bits(hv) for hv in lanes(a, 2)], 4))


def _half_to_f32_bits(hv):
    """Exact IEEE half -> single conversion on bit patterns (keeps NaN payloads, quiets sNaN)."""
    sign, exp, man = (hv >> 15) & 1, (hv >> 10) & 0x1F, hv & 0x3FF
    if exp == 0x1F:
        return (sign << 31) | (0xFF << 23) | (man << 13) | (0x400000 if man else 0)
    if exp == 0:
        if man == 0:
            return sign << 31
        e = -14
        while not man & 0x400:
            man <<= 1
            e -= 1
        return (sign << 31) | ((e + 127) << 23) | ((man & 0x3FF) << 13)
    return (sign << 31) | ((exp - 15 + 127) << 23) | (man << 13)


@h("vcvtps2ph")
def _cvtps2ph(s, insn):
    d, src = insn.operands[0], insn.operands[1]
    a = s.rd(insn, src)
    vals = fl(a, False)
    out = b""
    for v in vals:
        try:
            out += struct.pack("<e", v)
        except OverflowError:
            out += struct.pack("<e", math.copysign(math.inf, v))
    s.wr(insn, d, out)


# ---------------------------------------------------------------------- #
# compares
# ---------------------------------------------------------------------- #

def _set_flags(s, zf, pf, cf):
    rid = ucx.UC_X86_REG_EFLAGS
    f = s.m.uc.reg_read(rid)
    f &= ~((1 << 6) | (1 << 2) | 1 | (1 << 11) | (1 << 7) | (1 << 4))
    f |= ((1 << 6) if zf else 0) | ((1 << 2) if pf else 0) | (1 if cf else 0)
    s.m.uc.reg_write(rid, f)


@h("vcomiss", "vucomiss", "vcomisd", "vucomisd")
def _comis(s, insn):
    dbl = insn.mnemonic.endswith("sd")
    n = 8 if dbl else 4
    a = fl(s.rd(insn, insn.operands[0])[:n], dbl)[0]
    b = fl(s.rd(insn, insn.operands[1], n)[:n], dbl)[0]
    if math.isnan(a) or math.isnan(b):
        _set_flags(s, 1, 1, 1)
    elif a < b:
        _set_flags(s, 0, 0, 1)
    elif a == b:
        _set_flags(s, 1, 0, 0)
    else:
        _set_flags(s, 0, 0, 0)


def _pred(p, a, b):
    un = math.isnan(a) or math.isnan(b)
    base = p & 7
    r = [a == b, a < b, a <= b, un, a != b or un, not (a < b), not (a <= b), not un][base]
    if p & 8:  # 8..15: EQ_UQ, NGE, NGT, FALSE, NEQ_OQ, GE, GT, TRUE
        r = [a == b or un, not (a >= b), not (a > b), False, (a != b) and not un, a >= b, a > b, True][base]
    if base in (0, 1, 2) and not (p & 8) and un:
        r = False
    return r


def _cmpp(double, scalar):
    def handler(s, insn):
        ops = _regs(insn)
        esz = 8 if double else 4
        w = s.width(insn)
        a = s.rd(insn, ops[1])[: 16 if scalar else w]
        b = s.rd(insn, ops[2], esz if scalar else w)
        p = s.imm(insn) & 31
        x, y = fl(a, double), fl(b[: (esz if scalar else w)].ljust(esz, b"\0"), double)
        ones = M[esz]
        if scalar:
            res = bytearray(a[:16])
            res[:esz] = (ones if _pred(p, x[0], y[0]) else 0).to_bytes(esz, "little")
            s.wr(insn, ops[0], bytes(res))
        else:
            s.wr(insn, ops[0], pack([ones if _pred(p, u, v) else 0 for u, v in zip(x, y)], esz))

    return handler


HANDLERS["vcmpps"] = _cmpp(False, False)
HANDLERS["vcmppd"] = _cmpp(True, False)
HANDLERS["vcmpss"] = _cmpp(False, True)
HANDLERS["vcmpsd"] = _cmpp(True, True)
_PRED_NAMES = ["eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false", "neq_oq", "ge", "gt",
               "true"]
for _i, _n in enumerate(_PRED_NAMES):
    for _sfx, _dbl, _sc in (("ps", False, False), ("pd", True, False), ("ss", False, True), ("sd", True, True)):
        HANDLERS["vcmp%s%s" % (_n, _sfx)] = (lambda i, d, sc: (lambda s, insn: _cmp_named(s, insn, i, d, sc)))(_i, _dbl, _sc)


def _cmp_named(s, insn, p, double, scalar):
    ops = _regs(insn)
    esz = 8 if double else 4
    w = s.width(insn)
    a = s.rd(insn, ops[1])[: 16 if scalar else w]
    b = s.rd(insn, ops[2], esz if scalar else w)
    x, y = fl(a, double), fl(b[: (esz if scalar else w)].ljust(esz, b"\0"), double)
    ones = M[esz]
    if scalar:
        res = bytearray(a[:16])
        res[:esz] = (ones if _pred(p, x[0], y[0]) else 0).to_bytes(esz, "little")
        s.wr(insn, ops[0], bytes(res))
    else:
        s.wr(insn, ops[0], pack([ones if _pred(p, u, v) else 0 for u, v in zip(x, y)], esz))


# ---------------------------------------------------------------------- #
# inserts / extracts
# ---------------------------------------------------------------------- #

@h("vpextrb", "vpextrw", "vpextrd", "vpextrq", "vextractps")
def _pextr(s, insn):
    n = {"b": 1, "w": 2, "d": 4, "q": 8, "s": 4}[insn.mnemonic[-1]]
    d, src = insn.operands[0], insn.operands[1]
    a = s.rd(insn, src)[:16]
    i = s.imm(insn) & (16 // n - 1)
    v = a[i * n:(i + 1) * n]
    if d.type == X86_OP_REG:
        s.wr(insn, d, v.ljust(d.size, b"\0")[: d.size])
    else:
        s.wr(insn, d, v)


@h("vpinsrb", "vpinsrw", "vpinsrd", "vpinsrq")
def _pinsr(s, insn):
    n = {"b": 1, "w": 2, "d": 4, "q": 8}[insn.mnemonic[-1]]
    ops = _regs(insn)
    a = bytearray(s.rd(insn, ops[1])[:16])
    v = s.rd(insn, ops[2], n)[:n]
    i = s.imm(insn) & (16 // n - 1)
    a[i * n:(i + 1) * n] = v
    s.wr(insn, ops[0], bytes(a))


@h("vinsertps")
def _insertps(s, insn):
    ops = _regs(insn)
    imm = s.imm(insn)
    a = bytearray(s.rd(insn, ops[1])[:16])
    if ops[2].type == X86_OP_MEM:
        v = s.rd(insn, ops[2], 4)[:4]
    else:
        b = s.rd(insn, ops[2])[:16]
        cs_ = (imm >> 6) & 3
        v = b[cs_ * 4:cs_ * 4 + 4]
    cd = (imm >> 4) & 3
    a[cd * 4:cd * 4 + 4] = v
    for i in range(4):
        if imm & (1 << i):
            a[i * 4:i * 4 + 4] = bytes(4)
    s.wr(insn, ops[0], bytes(a))


# ---------------------------------------------------------------------- #
# misc
# ---------------------------------------------------------------------- #

@h("vzeroupper")
def _zeroupper(s, insn):
    for i in range(16 if s.m.arch.bits == 64 else 8):
        rid = uc_reg("ymm%d" % i)
        s.m.uc.reg_write(rid, s.m.uc.reg_read(rid) & ((1 << 128) - 1))


@h("vzeroall")
def _zeroall(s, insn):
    for i in range(16 if s.m.arch.bits == 64 else 8):
        s.m.uc.reg_write(uc_reg("ymm%d" % i), 0)


@h("vstmxcsr")
def _stmxcsr(s, insn):
    s.wr(insn, insn.operands[0], (0x1F80).to_bytes(4, "little"))


@h("vldmxcsr")
def _ldmxcsr(s, insn):
    pass


def _round(v, mode):
    if math.isnan(v) or math.isinf(v):
        return v
    if mode == 1:
        r = float(math.floor(v))
    elif mode == 2:
        r = float(math.ceil(v))
    elif mode == 3:
        r = float(math.trunc(v))
    else:
        r = float(round(v))
    return math.copysign(0.0, v) if r == 0 else r  # keep the sign of zero (ceil(-0.5) == -0.0)


@h("vroundps", "vroundpd")
def _roundp(s, insn):
    dbl = insn.mnemonic.endswith("pd")
    d, (a,) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    mode = 0 if imm & 4 else imm & 3
    vals = [_round(v, mode) for v in fl(a[:w], dbl)]
    s.wr(insn, d, unfl(vals if dbl else [_f32(v) for v in vals], dbl))


@h("vroundss", "vroundsd")
def _rounds(s, insn):
    dbl = insn.mnemonic.endswith("sd")
    ops = _regs(insn)
    n = 8 if dbl else 4
    a, b = s.rd(insn, ops[1])[:16], s.rd(insn, ops[2], n)
    imm = s.imm(insn)
    mode = 0 if imm & 4 else imm & 3
    x = fl(a, dbl)
    x[0] = _round(fl(b[:n], dbl)[0], mode)
    s.wr(insn, ops[0], unfl(x if dbl else [_f32(v) for v in x], dbl))


@h("vhaddps", "vhaddpd", "vhsubps", "vhsubpd")
def _hadd(s, insn):
    dbl = insn.mnemonic.endswith("pd")
    sub = "hsub" in insn.mnemonic
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    out = b""
    for ha, hb in zip(halves(a[:w]), halves(b[:w])):
        x, y = fl(ha, dbl), fl(hb, dbl)
        op = (lambda p, q: p - q) if sub else (lambda p, q: p + q)
        res = [op(x[i], x[i + 1]) for i in range(0, len(x), 2)] + [op(y[i], y[i + 1]) for i in range(0, len(y), 2)]
        out += unfl(res if dbl else [_f32(v) for v in res], dbl)
    s.wr(insn, d, out)


@h("vdpps")
def _dpps(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    imm = s.imm(insn)
    out = b""
    for ha, hb in zip(halves(a[:w]), halves(b[:w])):
        x, y = fl(ha, False), fl(hb, False)
        # Intel order: products rounded to f32, then (p0+p1) + (p2+p3), each sum rounded
        p = [_f32(x[i] * y[i]) if imm & (0x10 << i) else 0.0 for i in range(4)]
        tot = _f32(_f32(p[0] + p[1]) + _f32(p[2] + p[3]))
        out += unfl([tot if imm & (1 << i) else 0.0 for i in range(4)], False)
    s.wr(insn, d, out)


@h("vpmaddwd")
def _pmaddwd(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    x, y = [sgn(v, 2) for v in lanes(a[:w], 2)], [sgn(v, 2) for v in lanes(b[:w], 2)]
    s.wr(insn, d, pack([x[i] * y[i] + x[i + 1] * y[i + 1] for i in range(0, len(x), 2)], 4))


@h("vpmaddubsw")
def _pmaddubsw(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    x, y = lanes(a[:w], 1), [sgn(v, 1) for v in lanes(b[:w], 1)]
    vals = [max(-32768, min(32767, x[i] * y[i] + x[i + 1] * y[i + 1])) for i in range(0, len(x), 2)]
    s.wr(insn, d, pack(vals, 2))


@h("vpsadbw")
def _psadbw(s, insn):
    d, (a, b) = s.srcs(insn)
    w = s.width(insn)
    x, y = lanes(a[:w], 1), lanes(b[:w], 1)
    s.wr(insn, d, pack([sum(abs(x[i + j] - y[i + j]) for j in range(8)) for i in range(0, len(x), 8)], 8))


@h("vpermilpd")
def _permilpd(s, insn):
    d = insn.operands[0]
    w = s.width(insn)
    a = s.rd(insn, insn.operands[1])[:w]
    if insn.operands[-1].type == X86_OP_IMM:
        imm = s.imm(insn)
        q = lanes(a, 8)
        s.wr(insn, d, pack([q[(i // 2) * 2 + ((imm >> i) & 1)] for i in range(len(q))], 8))
    else:
        c = lanes(s.rd(insn, insn.operands[2])[:w], 8)
        q = lanes(a, 8)
        s.wr(insn, d, pack([q[(i // 2) * 2 + ((c[i] >> 1) & 1)] for i in range(len(q))], 8))


@h("vpclmulqdq")
def _pclmul(s, insn):
    d, (a, b) = s.srcs(insn)
    imm = s.imm(insn)
    w = s.width(insn)
    out = b""
    for ha, hb in zip(halves(a[:w]), halves(b[:w])):
        x = lanes(ha, 8)[imm & 1]
        y = lanes(hb, 8)[(imm >> 4) & 1]
        r = 0
        for i in range(64):
            if (y >> i) & 1:
                r ^= x << i
        out += r.to_bytes(16, "little")
    s.wr(insn, d, out)


@h("vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq")
def _maskmov(s, insn):
    esz = 8 if insn.mnemonic[-1] in "dq" and insn.mnemonic.endswith(("pd", "q")) else 4
    ops = _regs(insn)
    w = 32 if any(o.type == X86_OP_REG and insn.reg_name(o.reg).startswith("ymm") for o in ops) else 16
    if ops[0].type == X86_OP_MEM:  # store: mem, mask, src
        mk, src = lanes(s.rd(insn, ops[1])[:w], esz), lanes(s.rd(insn, ops[2])[:w], esz)
        base = s.ea(insn, ops[0])
        for i, (m_, v) in enumerate(zip(mk, src)):
            if m_ >> (esz * 8 - 1):
                s.m.write(base + i * esz, (v & M[esz]).to_bytes(esz, "little"))
    else:  # load: dst, mask, mem
        mk = lanes(s.rd(insn, ops[1])[:w], esz)
        base = s.ea(insn, ops[2])
        vals = []
        for i, m_ in enumerate(mk):
            vals.append(int.from_bytes(s.m.read(base + i * esz, esz), "little") if m_ >> (esz * 8 - 1) else 0)
        s.wr(insn, ops[0], pack(vals, esz))


# vmovddup was registered as a placeholder None in avx.py
for _k in [k for k, v in HANDLERS.items() if v is None]:
    del HANDLERS[_k]
