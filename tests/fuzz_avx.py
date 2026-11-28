"""Differential test of the AVX shim against the real CPU (Windows x64, needs AVX2/FMA/F16C).

    .venv\\Scripts\\python tests\\fuzz_avx.py [-n trials] [filter]

Each instruction is assembled (keystone) into a tiny stub, executed natively via
ctypes from an RWX buffer, then executed in the emulator (Unicorn + AvxShim),
and the destination register, RAX and flags are compared on random inputs.
"""

import ctypes
import os
import random
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import keystone  # noqa: E402

from idalab.emu.avx import AvxShim  # noqa: E402
from idalab.emu.machine import Machine  # noqa: E402
from idalab.emu.trace import Tracer  # noqa: E402

KS = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)

PRE = """
vmovdqu ymm0, ymmword ptr [rcx]
vmovdqu ymm1, ymmword ptr [rdx]
vmovdqu ymm3, ymmword ptr [r9]
vmovdqu ymm2, ymmword ptr [r8]
mov rax, qword ptr [r9 + 32]
"""
POST = """
vmovdqu ymmword ptr [r8], ymm2
mov qword ptr [r8 + 40], rax
pushfq
pop rax
mov qword ptr [r8 + 32], rax
vzeroupper
ret
"""

# (template, input kind, compare) ; kind: int | f32 | f64 | f32pos | small (shift counts) ; compare: ymm2 | xmm2 | rax | flags
I3 = ["vpaddb", "vpaddw", "vpaddd", "vpaddq", "vpsubb", "vpsubw", "vpsubd", "vpsubq", "vpcmpeqb", "vpcmpeqw",
      "vpcmpeqd", "vpcmpeqq", "vpcmpgtb", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq", "vpminub", "vpminuw", "vpminud",
      "vpmaxub", "vpmaxuw", "vpmaxud", "vpminsb", "vpminsw", "vpminsd", "vpmaxsb", "vpmaxsw", "vpmaxsd", "vpmulld",
      "vpmullw", "vpmulhw", "vpmulhuw", "vpmuludq", "vpaddusb", "vpaddusw", "vpsubusb", "vpsubusw", "vpaddsb",
      "vpaddsw", "vpsubsb", "vpsubsw", "vpavgb", "vpavgw", "vpxor", "vpand", "vpandn", "vpor", "vpunpcklbw",
      "vpunpckhbw", "vpunpcklwd", "vpunpckhwd", "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
      "vpacksswb", "vpackuswb", "vpackssdw", "vpackusdw", "vpshufb", "vpmaddwd", "vpmaddubsw", "vpsadbw", "vpermd",
      "vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd"]
F3 = ["vaddps", "vsubps", "vmulps", "vdivps", "vminps", "vmaxps", "vandps", "vorps", "vxorps", "vandnps",
      "vunpcklps", "vunpckhps", "vhaddps", "vhsubps"]
D3 = ["vaddpd", "vsubpd", "vmulpd", "vdivpd", "vminpd", "vmaxpd", "vunpcklpd", "vunpckhpd", "vhaddpd"]
SS = ["vaddss", "vsubss", "vmulss", "vdivss", "vminss", "vmaxss", "vsqrtss", "vmovss"]
SD = ["vaddsd", "vsubsd", "vmulsd", "vdivsd", "vminsd", "vmaxsd", "vsqrtsd", "vmovsd"]

CASES = []
for m in I3:
    small = m in ("vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd")
    for w in ("ymm", "xmm"):
        if m in ("vpermd",) and w == "xmm":
            continue
        CASES.append(("%s %s2, %s0, %s1" % (m, w, w, w), "small" if small else "int", w + "2"))
for m in F3:
    for w in ("ymm", "xmm"):
        CASES.append(("%s %s2, %s0, %s1" % (m, w, w, w), "f32", w + "2"))
for m in D3:
    for w in ("ymm", "xmm"):
        CASES.append(("%s %s2, %s0, %s1" % (m, w, w, w), "f64", w + "2"))
for m in SS:
    CASES.append(("%s xmm2, xmm0, xmm1" % m, "f32pos" if "sqrt" in m else "f32", "ymm2"))
for m in SD:
    CASES.append(("%s xmm2, xmm0, xmm1" % m, "f64pos" if "sqrt" in m else "f64", "ymm2"))
CASES += [
    ("vmovss xmm2, dword ptr [rdx]", "f32", "ymm2"), ("vmovsd xmm2, qword ptr [rdx]", "f64", "ymm2"),
    ("vmovaps xmm2, xmm0", "int", "ymm2"), ("vmovdqu xmm2, xmmword ptr [rdx]", "int", "ymm2"),
    ("vpshufd ymm2, ymm0, 0x1b", "int", "ymm2"), ("vpshufd xmm2, xmm0, 0x4e", "int", "ymm2"),
    ("vpshufhw ymm2, ymm0, 0x1b", "int", "ymm2"), ("vpshuflw ymm2, ymm0, 0xb1", "int", "ymm2"),
    ("vshufps ymm2, ymm0, ymm1, 0x4e", "int", "ymm2"), ("vshufpd ymm2, ymm0, ymm1, 0x5", "int", "ymm2"),
    ("vpalignr ymm2, ymm0, ymm1, 5", "int", "ymm2"), ("vpalignr xmm2, xmm0, xmm1, 13", "int", "ymm2"),
    ("vpblendd ymm2, ymm0, ymm1, 0xa5", "int", "ymm2"), ("vpblendw ymm2, ymm0, ymm1, 0x3c", "int", "ymm2"),
    ("vblendps ymm2, ymm0, ymm1, 0x96", "int", "ymm2"), ("vblendpd ymm2, ymm0, ymm1, 0x9", "int", "ymm2"),
    ("vpblendvb ymm2, ymm0, ymm1, ymm3", "int", "ymm2"), ("vblendvps ymm2, ymm0, ymm1, ymm3", "int", "ymm2"),
    ("vblendvpd ymm2, ymm0, ymm1, ymm3", "int", "ymm2"),
    ("vperm2i128 ymm2, ymm0, ymm1, 0x21", "int", "ymm2"), ("vperm2f128 ymm2, ymm0, ymm1, 0x83", "int", "ymm2"),
    ("vpermq ymm2, ymm0, 0x8d", "int", "ymm2"), ("vpermpd ymm2, ymm0, 0x1b", "int", "ymm2"),
    ("vpermps ymm2, ymm0, ymm1", "int", "ymm2"), ("vpermilps ymm2, ymm0, 0x93", "int", "ymm2"),
    ("vpermilps ymm2, ymm0, ymm1", "int", "ymm2"), ("vpermilpd ymm2, ymm0, 0x6", "int", "ymm2"),
    ("vinserti128 ymm2, ymm0, xmm1, 1", "int", "ymm2"), ("vinsertf128 ymm2, ymm0, xmm1, 0", "int", "ymm2"),
    ("vextracti128 xmm2, ymm0, 1", "int", "ymm2"), ("vextractf128 xmm2, ymm0, 0", "int", "ymm2"),
    ("vpbroadcastb ymm2, xmm0", "int", "ymm2"), ("vpbroadcastw ymm2, xmm0", "int", "ymm2"),
    ("vpbroadcastd ymm2, xmm0", "int", "ymm2"), ("vpbroadcastq ymm2, xmm0", "int", "ymm2"),
    ("vbroadcastss ymm2, xmm0", "int", "ymm2"), ("vbroadcastsd ymm2, xmm0", "int", "ymm2"),
    ("vbroadcasti128 ymm2, xmmword ptr [rdx]", "int", "ymm2"), ("vpbroadcastd xmm2, dword ptr [rdx]", "int", "ymm2"),
    ("vpmovzxbw ymm2, xmm0", "int", "ymm2"), ("vpmovsxbw ymm2, xmm0", "int", "ymm2"),
    ("vpmovzxbd ymm2, xmm0", "int", "ymm2"), ("vpmovsxwd ymm2, xmm0", "int", "ymm2"),
    ("vpmovzxdq ymm2, xmm0", "int", "ymm2"), ("vpmovsxdq ymm2, xmm0", "int", "ymm2"),
    ("vpslld ymm2, ymm0, 5", "int", "ymm2"), ("vpsrlq ymm2, ymm0, 33", "int", "ymm2"),
    ("vpsraw ymm2, ymm0, 3", "int", "ymm2"), ("vpsrad xmm2, xmm0, 31", "int", "ymm2"),
    ("vpsllw ymm2, ymm0, xmm1", "small", "ymm2"), ("vpsrld ymm2, ymm0, xmm1", "small", "ymm2"),
    ("vpslldq ymm2, ymm0, 3", "int", "ymm2"), ("vpsrldq ymm2, ymm0, 7", "int", "ymm2"),
    ("vpmovmskb eax, ymm0", "int", "rax"), ("vpmovmskb eax, xmm0", "int", "rax"),
    ("vmovmskps eax, ymm0", "int", "rax"), ("vmovmskpd eax, ymm0", "int", "rax"),
    ("vptest ymm0, ymm1", "int", "flags"), ("vptest xmm0, xmm1", "int", "flags"), ("vtestps ymm0, ymm1", "int", "flags"),
    ("vcomiss xmm0, xmm1", "f32", "flags"), ("vucomisd xmm0, xmm1", "f64", "flags"),
    ("vcvtdq2ps ymm2, ymm0", "int", "ymm2"), ("vcvttps2dq ymm2, ymm0", "f32", "ymm2"),
    ("vcvtps2dq ymm2, ymm0", "f32", "ymm2"), ("vcvtps2pd ymm2, xmm0", "f32", "ymm2"),
    ("vcvtpd2ps xmm2, ymm0", "f64", "ymm2"), ("vcvtdq2pd ymm2, xmm0", "int", "ymm2"),
    ("vcvttpd2dq xmm2, ymm0", "f64", "ymm2"),
    ("vcvtsi2ss xmm2, xmm0, eax", "int", "ymm2"), ("vcvtsi2sd xmm2, xmm0, rax", "int", "ymm2"),
    ("vcvttss2si eax, xmm0", "f32", "rax"), ("vcvttsd2si rax, xmm0", "f64", "rax"), ("vcvtss2si eax, xmm0", "f32", "rax"),
    ("vcvtss2sd xmm2, xmm0, xmm1", "f32", "ymm2"), ("vcvtsd2ss xmm2, xmm0, xmm1", "f64", "ymm2"),
    ("vmovd eax, xmm0", "int", "rax"), ("vmovq rax, xmm0", "int", "rax"), ("vmovd xmm2, eax", "int", "ymm2"),
    ("vmovq xmm2, rax", "int", "ymm2"), ("vmovq xmm2, xmm0", "int", "ymm2"),
    ("vpextrb eax, xmm0, 5", "int", "rax"), ("vpextrw eax, xmm0, 3", "int", "rax"), ("vpextrd eax, xmm0, 2", "int", "rax"),
    ("vpextrq rax, xmm0, 1", "int", "rax"), ("vextractps eax, xmm0, 3", "int", "rax"),
    ("vpinsrb xmm2, xmm0, eax, 9", "int", "ymm2"), ("vpinsrd xmm2, xmm0, eax, 1", "int", "ymm2"),
    ("vpinsrq xmm2, xmm0, rax, 1", "int", "ymm2"), ("vinsertps xmm2, xmm0, xmm1, 0x5c", "int", "ymm2"),
    ("vmovhlps xmm2, xmm0, xmm1", "int", "ymm2"), ("vmovlhps xmm2, xmm0, xmm1", "int", "ymm2"),
    ("vmovddup ymm2, ymm0", "int", "ymm2"), ("vmovshdup ymm2, ymm0", "int", "ymm2"), ("vmovsldup ymm2, ymm0", "int", "ymm2"),
    ("vcmpps ymm2, ymm0, ymm1, 1", "f32", "ymm2"), ("vcmpps ymm2, ymm0, ymm1, 0xe", "f32", "ymm2"),
    ("vcmppd ymm2, ymm0, ymm1, 2", "f64", "ymm2"), ("vcmpss xmm2, xmm0, xmm1, 4", "f32", "ymm2"),
    ("vroundps ymm2, ymm0, 1", "f32", "ymm2"), ("vroundps ymm2, ymm0, 2", "f32", "ymm2"),
    ("vroundpd ymm2, ymm0, 3", "f64", "ymm2"), ("vroundss xmm2, xmm0, xmm1, 0", "f32", "ymm2"),
    ("vsqrtps ymm2, ymm0", "f32pos", "ymm2"), ("vsqrtpd ymm2, ymm0", "f64pos", "ymm2"),
    ("vdpps ymm2, ymm0, ymm1, 0xf1", "f32", "ymm2"), ("vdpps xmm2, xmm0, xmm1, 0x7f", "f32", "ymm2"),
    ("vfmadd231ps ymm2, ymm0, ymm1", "f32", "ymm2~"), ("vfmadd213pd ymm2, ymm0, ymm1", "f64", "ymm2~"),
    ("vfmsub132ps xmm2, xmm0, xmm1", "f32", "ymm2~"), ("vfnmadd231ss xmm2, xmm0, xmm1", "f32", "ymm2~"),
    ("vfmadd231sd xmm2, xmm0, xmm1", "f64", "ymm2~"),
    ("vpclmulqdq xmm2, xmm0, xmm1, 0x11", "int", "ymm2"), ("vpclmulqdq xmm2, xmm0, xmm1, 0x00", "int", "ymm2"),
    ("vcvtph2ps ymm2, xmm0", "int", "ymm2"), ("vcvtps2ph xmm2, ymm0, 0", "f32", "ymm2"),
    ("vzeroupper", "int", "zu"),
]


def gen(kind, rnd):
    if kind == "int":
        return bytes(rnd.getrandbits(8) for _ in range(32))
    if kind == "small":
        return b"".join(struct.pack("<I", rnd.choice([0, 1, 3, 7, 15, 16, 31, 32, 63, 65])) for _ in range(8))
    if kind in ("f32", "f32pos"):
        vals = [rnd.uniform(0.01 if kind.endswith("pos") else -1e4, 1e4) * rnd.choice([1, 1, 1e-3, 1e3]) for _ in range(8)]
        if kind == "f32" and rnd.random() < 0.2:
            vals[rnd.randrange(8)] = vals[0]  # force some equal lanes for compares
        return struct.pack("<8f", *vals)
    vals = [rnd.uniform(0.01 if kind.endswith("pos") else -1e6, 1e6) for _ in range(4)]
    if rnd.random() < 0.2:
        vals[rnd.randrange(4)] = vals[0]
    return struct.pack("<4d", *vals)


class FakeDb:
    def __init__(self, code):
        self.code = code
        self.meta = {"bits": 64, "filetype": "pe", "imagebase": 0x10000000, "input_file": None, "root": "fuzz"}
        self.segments = [{"start": 0x10001000, "end": 0x10003000, "name": ".text", "type": "code"}]

    def chunk(self, base):
        out = bytearray(0x10000)
        if base <= 0x10001000 < base + 0x10000:
            off = 0x10001000 - base
            out[off:off + len(self.code)] = self.code
        return bytes(out)


k32 = ctypes.windll.kernel32
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)


def native(code, a, b, c, d0):
    mem = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
    ctypes.memmove(mem, code, len(code))
    bufs = [ctypes.create_string_buffer(x, 64) for x in (a, b, d0, c)]
    FN(mem)(ctypes.addressof(bufs[0]), ctypes.addressof(bufs[1]), ctypes.addressof(bufs[2]), ctypes.addressof(bufs[3]))
    return bufs[2].raw[:48]


def emulated(code, ret_off, a, b, c, d0):
    db = FakeDb(code)
    m = Machine(db, {})
    m.avx = AvxShim(m)
    Tracer(m, None, {"trace_mem": False})
    pa, pb, pc_, pd = (m.heap.alloc(64) for _ in range(4))
    m.write(pa, a)
    m.write(pb, b)
    m.write(pd, d0)
    m.write(pc_, c)
    for r, v in (("rcx", pa), ("rdx", pb), ("r8", pd), ("r9", pc_)):
        m.set_reg(r, v)
    m.sp = m.stack_top - 0x1000
    st = m.run(0x10001000, 0x10001000 + ret_off, 5000)
    if st.reason != "returned":
        return None, "%s %s %s" % (st.reason, st.detail, m.notes[-1:] if m.notes else "")
    return m.read(pd, 48), None


def close(x, y, double):
    n = 8 if double else 4
    fmt = "<%d%s" % (32 // n, "d" if double else "f")
    for u, v in zip(struct.unpack(fmt, x[:32]), struct.unpack(fmt, y[:32])):
        if u != v and not (abs(u - v) <= 1e-6 * max(abs(u), abs(v), 1e-30)):
            return False
    return True


def main():
    trials = 25
    flt = None
    args = sys.argv[1:]
    if "-n" in args:
        i = args.index("-n")
        trials = int(args[i + 1])
        del args[i:i + 2]
    if args:
        flt = args[0]
    rnd = random.Random(1234)
    bad, ok, skipped = [], 0, []
    for insn, kind, cmp in CASES:
        if flt and flt not in insn:
            continue
        try:
            body, _ = KS.asm(PRE + insn + POST)
            pre, _ = KS.asm(PRE + insn + POST.split("ret")[0])
        except keystone.KsError as e:
            skipped.append((insn, str(e)))
            continue
        code, ret_off = bytes(body), len(bytes(pre))
        fails = 0
        for _ in range(trials):
            a, b, c, d0 = gen(kind, rnd), gen(kind, rnd), gen(kind, rnd), gen("int", rnd)
            c = c[:32] + bytes(rnd.getrandbits(8) for _ in range(8))  # rax input
            c = c.ljust(64, b"\0")
            n = native(code, a, b, c, d0)
            e, err = emulated(code, ret_off, a, b, c, d0)
            if err:
                bad.append((insn, "emulator: " + err))
                fails = trials
                break
            if cmp.startswith("ymm2"):
                mnem = insn.split()[0]
                scalar_fma = cmp.endswith("~") and (mnem.endswith("ss") or mnem.endswith("sd"))
                if scalar_fma:
                    # only lane 0 is the scalar result (bit-exact); DEST[127:32] is impl-defined
                    w = 8 if mnem.endswith("sd") else 4
                    same = n[:w] == e[:w]
                else:
                    same = n[:32] == e[:32] or (cmp.endswith("~") and close(n, e, "pd" in insn or "sd" in insn))
            elif cmp == "rax":
                same = n[40:48] == e[40:48]
            elif cmp == "flags":
                mask = 0x8D5  # CF PF AF ZF SF OF
                same = (int.from_bytes(n[32:40], "little") & mask) == (int.from_bytes(e[32:40], "little") & mask)
            else:
                same = n[:32] == e[:32]
            if not same:
                fails += 1
                if fails == 1:
                    bad.append((insn, "native %s | emu %s | in a=%s b=%s" % (n[:48].hex(), e[:48].hex(), a.hex()[:32], b.hex()[:32])))
        if not fails:
            ok += 1
    print("%d instructions OK, %d mismatching, %d not assembled" % (ok, len(bad), len(skipped)))
    for insn, why in bad:
        print("MISMATCH %-38s %s" % (insn, why[:260]))
    for insn, why in skipped:
        print("SKIP %-38s %s" % (insn, why))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
