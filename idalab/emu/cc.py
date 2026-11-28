"""Calling conventions: placing arguments for a root call and reading them at a hooked entry."""

import struct

from .arch import uc_reg


class ArgVal:
    """A concrete argument: an integer (pointer-sized or 64-bit) or a float/double."""

    __slots__ = ("value", "kind", "label")

    def __init__(self, value, kind="int", label=None):
        self.value, self.kind, self.label = value, kind, label  # kind: int | int64 | float | double

    def __repr__(self):
        return "ArgVal(%r, %s)" % (self.value, self.kind)


class CC:
    def __init__(self, name, int_regs, float_regs, positional, stack_start, slot, callee_cleans=False, shadow=0):
        self.name = name
        self.int_regs, self.float_regs = int_regs, float_regs
        self.positional = positional  # win64: arg i uses rcx/xmm0 by *position*
        self.stack_start = stack_start  # offset of first stack arg from SP at entry
        self.slot = slot
        self.callee_cleans = callee_cleans
        self.shadow = shadow

    # -------------------------------------------------------------- #
    def _assign(self, kinds):
        """For each arg kind decide ('reg', name) or ('stack', offset_from_first_stack_arg)."""
        out, gi, fi, so = [], 0, 0, 0
        for i, k in enumerate(kinds):
            is_f = k in ("float", "double")
            if self.positional:
                regs = self.float_regs if is_f else self.int_regs
                if i < len(regs):
                    out.append(("reg", regs[i]))
                    continue
            elif is_f and fi < len(self.float_regs):
                out.append(("reg", self.float_regs[fi]))
                fi += 1
                continue
            elif not is_f and gi < len(self.int_regs) and not (k == "int64" and self.slot == 4):
                out.append(("reg", self.int_regs[gi]))
                gi += 1
                continue
            size = 8 if (k in ("int64", "double") and self.slot == 4) else self.slot
            out.append(("stack", so, size))
            so += size
        return out, so

    def setup(self, m, args, ret_addr):
        """Write args + return address; set SP. Leaves PC to the caller."""
        a = m.arch
        kinds = [x.kind for x in args]
        plan, stack_bytes = self._assign(kinds)
        top = m.stack_top - 0x1000
        frame = self.stack_start + stack_bytes
        sp = (top - frame) & ~0xF
        if a.bits == 64:
            sp -= 8  # at entry RSP % 16 == 8 (as if just CALLed)
            if (sp + 8) % 16:
                sp -= 8
        else:
            sp -= 4
        m.write(sp, a.pack(ret_addr))
        if self.shadow:
            m.write(sp + a.ptr, bytes(self.shadow))
        for x, where in zip(args, plan):
            if where[0] == "reg":
                self._set_reg(m, where[1], x)
            else:
                off = sp + self.stack_start + where[1]
                m.write(off, self._pack(x, where[2]))
        m.sp = sp
        if a.bits == 64 and self.name == "win64":
            # varargs callees read float args from the GPR too
            for i, x in enumerate(args[:4]):
                if x.kind in ("float", "double"):
                    m.uc.reg_write(uc_reg(self.int_regs[i]), self._bits(x))
        return sp

    @staticmethod
    def _bits(x):
        if x.kind == "float":
            return struct.unpack("<I", struct.pack("<f", float(x.value)))[0]
        if x.kind == "double":
            return struct.unpack("<Q", struct.pack("<d", float(x.value)))[0]
        return int(x.value)

    def _set_reg(self, m, reg, x):
        v = self._bits(x)
        if reg.startswith("xmm"):
            m.uc.reg_write(uc_reg(reg), v)
        else:
            m.uc.reg_write(uc_reg(reg), v & m.arch.mask)

    def _pack(self, x, size):
        v = self._bits(x)
        return (v & ((1 << (size * 8)) - 1)).to_bytes(size, "little")

    # -------------------------------------------------------------- #
    def read_args(self, m, kinds):
        """Read args at function entry (SP points at the return address)."""
        plan, _ = self._assign(kinds)
        sp = m.sp
        out = []
        for k, where in zip(kinds, plan):
            if where[0] == "reg":
                raw = m.uc.reg_read(uc_reg(where[1]))
                if where[1].startswith("xmm"):
                    raw &= (1 << 64) - 1
            else:
                b = m.try_read(sp + self.stack_start + where[1], where[2]) or bytes(where[2])
                raw = int.from_bytes(b, "little")
            if k == "float":
                out.append(struct.unpack("<f", struct.pack("<I", raw & 0xFFFFFFFF))[0])
            elif k == "double":
                out.append(struct.unpack("<d", struct.pack("<Q", raw & ((1 << 64) - 1)))[0])
            else:
                out.append(raw)
        return out

    def stack_bytes(self, kinds):
        return self._assign(kinds)[1]

    def set_return(self, m, value, kind="int"):
        a = m.arch
        if kind in ("float", "double"):
            if a.bits == 64:
                bits = struct.unpack("<Q", struct.pack("<d", float(value)))[0] if kind == "double" else \
                    struct.unpack("<I", struct.pack("<f", float(value)))[0]
                m.uc.reg_write(uc_reg("xmm0"), bits)
            else:
                m.notes.append("x87 float return not modelled; eax set to 0")
                m.uc.reg_write(a.RET, 0)
            return
        v = int(value)
        if a.bits == 32 and kind == "int64":
            m.uc.reg_write(uc_reg("eax"), v & 0xFFFFFFFF)
            m.uc.reg_write(uc_reg("edx"), (v >> 32) & 0xFFFFFFFF)
        else:
            m.uc.reg_write(a.RET, v & a.mask)

    def get_return(self, m, kind="int"):
        a = m.arch
        if kind in ("float", "double"):
            if a.bits == 64:
                raw = m.uc.reg_read(uc_reg("xmm0"))
                if kind == "float":
                    return struct.unpack("<f", struct.pack("<I", raw & 0xFFFFFFFF))[0]
                return struct.unpack("<d", struct.pack("<Q", raw & ((1 << 64) - 1)))[0]
            return None
        if a.bits == 32 and kind == "int64":
            return m.uc.reg_read(uc_reg("eax")) | (m.uc.reg_read(uc_reg("edx")) << 32)
        return m.uc.reg_read(a.RET)

    def do_return(self, m, value, kind="int", cleanup=None, arg_kinds=None):
        """Emulate `ret` from a hooked function entry: set return value, pop, jump back."""
        a = m.arch
        sp = m.sp
        ret = m.read_ptr(sp)
        if value is not None:
            self.set_return(m, value, kind)
        if cleanup is None:
            cleanup = self.stack_bytes(arg_kinds or []) if self.callee_cleans else 0
        m.sp = sp + a.ptr + cleanup
        m.pc = ret
        return ret


WIN64 = CC("win64", ["rcx", "rdx", "r8", "r9"], ["xmm0", "xmm1", "xmm2", "xmm3"], True, 0x28, 8, shadow=0x20)
# x64 syscall: arg1 moved rcx->r10 before `syscall`; the rest match win64 (stack args at +0x28).
SYSCALL = CC("syscall", ["r10", "rdx", "r8", "r9"], ["xmm0", "xmm1", "xmm2", "xmm3"], True, 0x28, 8, shadow=0x20)
SYSV = CC("sysv", ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], ["xmm%d" % i for i in range(8)], False, 8, 8)
CDECL = CC("cdecl", [], [], False, 4, 4)
STDCALL = CC("stdcall", [], [], False, 4, 4, callee_cleans=True)
FASTCALL = CC("fastcall", ["ecx", "edx"], [], False, 4, 4, callee_cleans=True)
THISCALL = CC("thiscall", ["ecx"], [], False, 4, 4, callee_cleans=True)

_BY_NAME = {"cdecl": CDECL, "cdecl_vararg": CDECL, "stdcall": STDCALL, "pascal": STDCALL, "fastcall": FASTCALL,
            "thiscall": THISCALL}


def cc_for(m, proto=None, default32="cdecl"):
    """Pick the convention for a function given its IDA prototype (may be None)."""
    if m.arch.bits == 64:
        return SYSV if m.filetype in ("elf", "macho") else WIN64
    name = (proto or {}).get("cc") or default32
    return _BY_NAME.get(name, _BY_NAME.get(default32, CDECL))


def cc_named(name):
    return {"win64": WIN64, "sysv": SYSV, "syscall": SYSCALL}.get(name) or _BY_NAME[name]


def arg_kinds(proto, n=None, bits=64):
    """Argument kinds from a prototype dict (as produced by the bridge)."""
    kinds = []
    for a in (proto or {}).get("args") or []:
        if a.get("float"):
            kinds.append("float" if a.get("size") == 4 else "double")
        elif bits == 32 and a.get("size") == 8:
            kinds.append("int64")
        else:
            kinds.append("int")
    if n is not None and n > len(kinds):
        kinds += ["int"] * (n - len(kinds))
    return kinds


def ret_kind(proto, bits=64):
    r = (proto or {}).get("ret")
    if not r:
        return "int"
    if r.get("float"):
        return "float" if r.get("size") == 4 else "double"
    if bits == 32 and r.get("size") == 8:
        return "int64"
    return "int"
