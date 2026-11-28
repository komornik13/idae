"""x86 / x86-64 register maps and disassembler setup shared by the emulator."""

import os

os.environ.setdefault("UC_IGNORE_REG_BREAK", "1")

import capstone  # noqa: E402
from capstone import x86_const as csx  # noqa: E402
from unicorn import UC_MODE_32, UC_MODE_64  # noqa: E402
from unicorn import x86_const as ucx  # noqa: E402

GPR64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
GPR32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]

_FLAG_MODIFY = 0
for _n in ("ZF", "CF", "SF", "OF", "PF", "AF"):
    _FLAG_MODIFY |= getattr(csx, "X86_EFLAGS_MODIFY_" + _n, 0)
for _n in ("ZF", "CF", "SF", "OF", "PF"):
    _FLAG_MODIFY |= getattr(csx, "X86_EFLAGS_RESET_" + _n, 0) | getattr(csx, "X86_EFLAGS_SET_" + _n, 0)
FLAG_MODIFY_MASK = _FLAG_MODIFY


def uc_reg(name):
    """Unicorn register id for a register name ('rax', 'xmm0', 'gs_base', ...)."""
    rid = getattr(ucx, "UC_X86_REG_" + name.upper(), None)
    if rid is None:
        raise KeyError("unknown register '%s'" % name)
    return rid


class Arch:
    def __init__(self, bits):
        self.bits = bits
        self.ptr = bits // 8
        self.mask = (1 << bits) - 1
        self.uc_mode = UC_MODE_64 if bits == 64 else UC_MODE_32
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)
        self.cs.detail = True
        self.cs_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)
        if bits == 64:
            self.PC, self.SP, self.RET, self.FP = ucx.UC_X86_REG_RIP, ucx.UC_X86_REG_RSP, ucx.UC_X86_REG_RAX, ucx.UC_X86_REG_RBP
            self.gprs = GPR64
        else:
            self.PC, self.SP, self.RET, self.FP = ucx.UC_X86_REG_EIP, ucx.UC_X86_REG_ESP, ucx.UC_X86_REG_EAX, ucx.UC_X86_REG_EBP
            self.gprs = GPR32
        self.gpr_ids = [uc_reg(n) for n in self.gprs]
        self._cs2uc = {}

    def cs_to_uc(self, cs_reg):
        """Map a capstone register id to a unicorn register id (cached)."""
        rid = self._cs2uc.get(cs_reg)
        if rid is None:
            name = self.cs.reg_name(cs_reg)
            try:
                rid = uc_reg(name)
            except KeyError:
                rid = -1
            self._cs2uc[cs_reg] = rid
        return rid

    def pack(self, v):
        return (v & self.mask).to_bytes(self.ptr, "little")

    def unpack(self, b):
        return int.from_bytes(b[: self.ptr], "little")

    def signed(self, v, bits=None):
        bits = bits or self.bits
        v &= (1 << bits) - 1
        return v - (1 << bits) if v >> (bits - 1) else v
