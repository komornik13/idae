"""Unicorn-backed machine: memory layout, lazy paging from the IDB, OS scaffolding, run loop.

Image memory is *not* copied up front. Every IDB segment is backed lazily: the
first access to an unmapped address inside a segment maps the surrounding
64 KiB chunk and fills it from the bridge's page cache (shared across sessions).
"""

import bisect
import os
import struct
import time

from unicorn import (UC_ARCH_X86, UC_ERR_EXCEPTION, UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED, UC_ERR_INSN_INVALID,
                     UC_ERR_READ_PROT, UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_PROT, UC_ERR_WRITE_UNMAPPED, UC_HOOK_CODE,
                     UC_HOOK_INSN, UC_HOOK_INTR, UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED,
                     UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ_UNMAPPED,
                     UC_MEM_WRITE_UNMAPPED, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError)
from unicorn import x86_const as ucx

from .arch import Arch

PAGE = 0x1000
CHUNK = 0x10000


class EmuError(Exception):
    pass


class Stop:
    """Why a run ended."""

    def __init__(self, reason, pc=None, detail=None, **extra):
        self.reason, self.pc, self.detail = reason, pc, detail
        self.extra = extra

    def as_dict(self):
        d = {"reason": self.reason}
        if self.pc is not None:
            d["pc"] = self.pc
        if self.detail:
            d["detail"] = self.detail
        d.update(self.extra)
        return d


def _align_up(v, a):
    return (v + a - 1) & ~(a - 1)


_ACCESS = {UC_MEM_READ_UNMAPPED: "read", UC_MEM_WRITE_UNMAPPED: "write", UC_MEM_FETCH_UNMAPPED: "fetch"}
_ERRS = {UC_ERR_READ_UNMAPPED: "read_unmapped", UC_ERR_WRITE_UNMAPPED: "write_unmapped",
         UC_ERR_FETCH_UNMAPPED: "fetch_unmapped", UC_ERR_READ_PROT: "read_prot", UC_ERR_WRITE_PROT: "write_prot",
         UC_ERR_FETCH_PROT: "fetch_prot", UC_ERR_INSN_INVALID: "invalid_insn", UC_ERR_EXCEPTION: "cpu_exception"}


class Heap:
    """Bump allocator with exact-size reuse; tracks live blocks for reporting."""

    def __init__(self, m, base, size):
        self.m, self.base, self.limit = m, base, base + size
        self.cur = base + 0x100
        self.mapped_to = base
        self.live = {}  # addr -> (size, tag)
        self.freed = {}  # size -> [addr]

    def _ensure(self, end):
        while self.mapped_to < end:
            step = 0x400000
            if self.mapped_to + step > self.limit:
                raise EmuError("emulated heap exhausted")
            self.m.uc.mem_map(self.mapped_to, step, UC_PROT_ALL)
            self.mapped_to += step

    def alloc(self, size, tag=None, zero=True, align=16):
        size = max(int(size), 1)
        bucket = self.freed.get(size)
        if bucket:
            addr = bucket.pop()
        else:
            addr = _align_up(self.cur, align)
            self.cur = addr + _align_up(size, 16) + 16  # 16-byte red zone between blocks
            self._ensure(self.cur)
        if zero:
            self.m.uc.mem_write(addr, bytes(size))
        self.live[addr] = (size, tag)
        return addr

    def free(self, addr):
        blk = self.live.pop(addr, None)
        if blk is None:
            return False
        self.freed.setdefault(blk[0], []).append(addr)
        return True

    def size_of(self, addr):
        blk = self.live.get(addr)
        return blk[0] if blk else None

    def contains(self, addr):
        return self.base <= addr < self.limit


class Machine:
    def __init__(self, db, opts=None):
        self.db = db
        self.opts = opts or {}
        meta = db.meta
        self.meta = meta
        self.filetype = meta.get("filetype", "pe")
        self.arch = Arch(meta["bits"])
        a = self.arch
        self.uc = Uc(UC_ARCH_X86, a.uc_mode)
        self.segs = sorted((s["start"], s["end"], s["name"], s["type"]) for s in db.segments)
        self._seg_starts = [s[0] for s in self.segs]
        self.img_lo = min(s[0] for s in self.segs)
        self.img_hi = max(s[1] for s in self.segs)
        self.imagebase = meta.get("imagebase", self.img_lo)
        if self.filetype == "pe" and self.imagebase < self.img_lo:
            self.img_lo = self.imagebase  # PE header lives at imagebase
        self.mapped_chunks = set()
        self.regions = []  # (start, end, name)
        self.phantom = []  # wild accesses we auto-mapped
        self.auto_map = bool(self.opts.get("auto_map", False))
        self.fault = None
        self.stop = None
        self.notes = []
        self._skip_bp = None
        self.breakpoints = {}
        self.syscall_handler = None
        self.interrupt_handler = None
        self.fault_handlers = []
        self.avx = None
        self._header = None

        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        if a.bits == 64:
            self.uc.hook_add(UC_HOOK_INSN, self._on_syscall, aux1=ucx.UC_X86_INS_SYSCALL)
        else:
            self.uc.hook_add(UC_HOOK_INSN, self._on_syscall, aux1=ucx.UC_X86_INS_SYSENTER)
        self._layout()

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #
    def _free(self, start, size):
        end = start + size
        lo, hi = self.img_lo & ~(CHUNK - 1), _align_up(self.img_hi, CHUNK)
        if start < hi and end > lo:
            return False
        if start < 0x7FFF0000 and end > 0x7FFE0000:
            return False  # KUSER_SHARED_DATA
        return all(end <= r0 or start >= r1 for r0, r1, _ in self.regions)

    def place(self, name, size, candidates, map_now=True):
        size = _align_up(size, CHUNK)
        for c in candidates:
            if self._free(c, size):
                if map_now:
                    self.uc.mem_map(c, size, UC_PROT_ALL)
                self.regions.append((c, c + size, name))
                return c
        raise EmuError("no room for %s region" % name)

    def _layout(self):
        a = self.arch
        stack_size = _align_up(int(self.opts.get("stack_size", 0x100000)), CHUNK)
        if a.bits == 64:
            cands = lambda base: [base + i * 0x10_0000_0000 for i in range(8)]  # noqa: E731
            self.stack_base = self.place("stack", stack_size, cands(0x0000_00E0_0000_0000))
            heap_base = self.place("heap", 0x4000_0000, cands(0x0000_00F0_0000_0000), map_now=False)
            self.teb_base = self.place("teb", 0x10000, cands(0x0000_00D0_0000_0000))
            self.hv_base = self.place("hv", 0x100000, cands(0x0000_00C0_0000_0000))
            self.mod_base = self.place("modules", 0x1000000, cands(0x0000_00B0_0000_0000))
        else:
            c32 = [0x70000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000, 0x20000000, 0x08000000]
            self.stack_base = self.place("stack", stack_size, [c + 0x0C000000 for c in c32])
            heap_base = self.place("heap", 0x08000000, c32, map_now=False)
            self.teb_base = self.place("teb", 0x10000, [c + 0x0D000000 for c in c32])
            self.hv_base = self.place("hv", 0x100000, [c + 0x0D100000 for c in c32])
            self.mod_base = self.place("modules", 0x1000000, [c + 0x0E000000 for c in c32])
        self.stack_top = self.stack_base + stack_size
        self.heap = Heap(self, heap_base, 0x4000_0000 if a.bits == 64 else 0x08000000)
        # Low guard: readable/writable but NON-executable zero memory. Dereferencing a null or
        # near-null pointer (common when a C++ object is only partially faked, e.g. a facet whose
        # vtable word is 0) then reads/writes 0 instead of faulting, while a CALL/jump through null
        # still faults on fetch and is caught as a wild call (see Hypervisor._on_fault).
        self.uc.mem_map(0, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.regions.append((0, 0x10000, "lowguard"))
        self._kuser()
        self._teb_peb()

    def _kuser(self):
        base = 0x7FFE0000
        self.uc.mem_map(base, PAGE, UC_PROT_ALL)
        self.regions.append((base, base + PAGE, "kuser_shared"))
        k = bytearray(PAGE)
        struct.pack_into("<I", k, 0x4, 0x0FA00000)  # TickCountMultiplier
        struct.pack_into("<Q", k, 0x14, 0x01DA_0000_0000_0000)  # SystemTime
        k[0x30:0x30 + 22] = "C:\\Windows".encode("utf-16-le") + b"\0\0"
        struct.pack_into("<I", k, 0x260, 19045)  # NtBuildNumber
        struct.pack_into("<I", k, 0x264, 1)  # NtProductType = WinNt
        struct.pack_into("<I", k, 0x26C, 10)  # NtMajorVersion
        struct.pack_into("<I", k, 0x270, 0)  # NtMinorVersion
        for f in (0x274 + i for i in (3, 6, 7, 10, 13, 17, 20, 23)):
            k[f] = 1  # ProcessorFeatures: SSE/SSE2/SSE3/RDTSC/... present
        struct.pack_into("<Q", k, 0x320, 0x1000)  # TickCount
        self.uc.mem_write(base, bytes(k))

    def _teb_peb(self):
        a = self.arch
        teb, peb = self.teb_base, self.teb_base + 0x8000
        tls_array = self.heap.alloc(64 * a.ptr, tag="tls_array")
        for i in range(64):
            blk = self.heap.alloc(0x1000, tag="tls_block%d" % i)
            self.uc.mem_write(tls_array + i * a.ptr, a.pack(blk))
        self.process_heap = self.heap.base + 0x10
        if a.bits == 64:
            w = lambda off, v, n=8: self.uc.mem_write(teb + off, (v & ((1 << (n * 8)) - 1)).to_bytes(n, "little"))  # noqa: E731
            w(0x08, self.stack_top)
            w(0x10, self.stack_base)
            w(0x30, teb)
            w(0x40, 0x1000)
            w(0x48, 0x1004)
            w(0x58, tls_array)
            w(0x60, peb)
            p = lambda off, v, n=8: self.uc.mem_write(peb + off, (v & ((1 << (n * 8)) - 1)).to_bytes(n, "little"))  # noqa: E731
            p(0x10, self.imagebase)
            p(0x30, self.process_heap)
            p(0x118, 10, 4)
            p(0x120, 19045, 2)
            self.uc.reg_write(ucx.UC_X86_REG_GS_BASE, teb)
            self.teb_last_error = teb + 0x68
            self.teb_tls_slots = teb + 0x1480
        else:
            w = lambda off, v, n=4: self.uc.mem_write(teb + off, (v & ((1 << (n * 8)) - 1)).to_bytes(n, "little"))  # noqa: E731
            w(0x00, 0xFFFFFFFF)  # end of SEH chain
            w(0x04, self.stack_top)
            w(0x08, self.stack_base)
            w(0x18, teb)
            w(0x20, 0x1000)
            w(0x24, 0x1004)
            w(0x2C, tls_array)
            w(0x30, peb)
            p = lambda off, v, n=4: self.uc.mem_write(peb + off, (v & ((1 << (n * 8)) - 1)).to_bytes(n, "little"))  # noqa: E731
            p(0x08, self.imagebase)
            p(0x18, self.process_heap)
            p(0xA4, 10)
            p(0xAC, 19045, 2)
            self._gdt32(teb)
            self.teb_last_error = teb + 0x34
            self.teb_tls_slots = teb + 0xE10
        self.peb_base = peb

    def _gdt32(self, teb):
        gdt = self.teb_base + 0x7000

        def desc(base, limit, access, flags):
            e = limit & 0xFFFF
            e |= (base & 0xFFFFFF) << 16
            e |= (access & 0xFF) << 40
            e |= ((limit >> 16) & 0xF) << 48
            e |= (flags & 0xF) << 52
            e |= ((base >> 24) & 0xFF) << 56
            return e.to_bytes(8, "little")

        table = bytes(8) + desc(0, 0xFFFFF, 0x9A, 0xC) + desc(0, 0xFFFFF, 0x92, 0xC) + desc(teb, 0xFFFFF, 0x92, 0xC)
        self.uc.mem_write(gdt, table)
        self.uc.reg_write(ucx.UC_X86_REG_GDTR, (0, gdt, len(table) - 1, 0))
        # Loading a GDT invalidates the default hidden segment state (SS becomes 16-bit),
        # so load flat 32-bit selectors for everything, then FS -> TEB.
        self.uc.reg_write(ucx.UC_X86_REG_CS, 1 << 3)
        for r in (ucx.UC_X86_REG_DS, ucx.UC_X86_REG_ES, ucx.UC_X86_REG_SS, ucx.UC_X86_REG_GS):
            self.uc.reg_write(r, 2 << 3)
        self.uc.reg_write(ucx.UC_X86_REG_FS, 3 << 3)

    # ------------------------------------------------------------------ #
    # memory
    # ------------------------------------------------------------------ #
    def in_image(self, addr):
        i = bisect.bisect_right(self._seg_starts, addr) - 1
        if i >= 0 and addr < self.segs[i][1]:
            return True
        return self.filetype == "pe" and self.imagebase <= addr < self.imagebase + PAGE

    def segment_of(self, addr):
        i = bisect.bisect_right(self._seg_starts, addr) - 1
        if i >= 0 and addr < self.segs[i][1]:
            return self.segs[i]
        return None

    def _pe_header(self):
        if self._header is None:
            data = b""
            path = self.meta.get("input_file")
            try:
                if path and os.path.exists(path):
                    with open(path, "rb") as f:
                        data = f.read(PAGE)
            except OSError:
                data = b""
            if not data.startswith(b"MZ"):
                data = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x80) + bytes(0x80 - 0x40) + b"PE\0\0"
            self._header = data.ljust(PAGE, b"\0")
        return self._header

    def _map_chunk(self, addr):
        base = addr & ~(CHUNK - 1)
        if base in self.mapped_chunks:
            return False
        self.uc.mem_map(base, CHUNK, UC_PROT_ALL)
        self.mapped_chunks.add(base)
        data = bytearray(self.db.chunk(base))
        if self.filetype == "pe" and base <= self.imagebase < base + CHUNK and not self.segment_of(self.imagebase):
            off = self.imagebase - base
            data[off:off + PAGE] = self._pe_header()
        self.uc.mem_write(base, bytes(data))
        return True

    def _on_unmapped(self, uc, access, addr, size, value, ud):
        try:
            if self.in_image(addr) and self._map_chunk(addr):
                return True
            end = addr + max(size, 1) - 1
            if end != addr and self.in_image(end) and self._map_chunk(end):
                return True
        except Exception as e:  # noqa: BLE001
            self.notes.append("lazy map failed at 0x%x: %s" % (addr, e))
        pc = self.pc
        # Never auto-map the low pages: a call/read through a null or near-null pointer (e.g. a
        # virtual call on an incompletely-faked C++ object) must keep faulting so the wild-call
        # handler can catch it and return, instead of executing a mapped page of zeros.
        if self.auto_map and access != UC_MEM_FETCH_UNMAPPED and addr >= 0x10000:
            page = addr & ~(PAGE - 1)
            try:
                uc.mem_map(page, _align_up(addr + max(size, 1), PAGE) - page, UC_PROT_ALL)
                self.regions.append((page, page + PAGE, "auto"))
                self.phantom.append({"addr": addr, "access": _ACCESS.get(access, str(access)), "pc": pc})
                return True
            except UcError:
                pass
        self.fault = {"access": _ACCESS.get(access, str(access)), "addr": addr, "size": size, "pc": pc,
                      "value": value if access == UC_MEM_WRITE_UNMAPPED else None}
        return False

    def is_mapped(self, addr):
        if (addr & ~(CHUNK - 1)) in self.mapped_chunks:
            return True
        for r0, r1, _ in self.regions:
            if r0 <= addr < r1:
                return True
        return self.heap.base <= addr < self.heap.mapped_to

    def ensure(self, addr, size):
        a = addr
        end = addr + max(size, 1)
        while a < end:
            if not self.is_mapped(a):
                if self.in_image(a):
                    self._map_chunk(a)
                else:
                    raise EmuError("address 0x%x is not mapped" % a)
            a = (a & ~(PAGE - 1)) + PAGE

    def read(self, addr, size):
        self.ensure(addr, size)
        return bytes(self.uc.mem_read(addr, size))

    def write(self, addr, data):
        if not data:
            return
        self.ensure(addr, len(data))
        self.uc.mem_write(addr, bytes(data))

    def read_ptr(self, addr):
        return self.arch.unpack(self.read(addr, self.arch.ptr))

    def write_ptr(self, addr, v):
        self.write(addr, self.arch.pack(v))

    def try_read(self, addr, size):
        try:
            return self.read(addr, size)
        except (EmuError, UcError):
            return None

    def cstr(self, addr, limit=512, wide=False):
        if not addr:
            return None
        out = bytearray()
        step = 2 if wide else 1
        a = addr
        while len(out) < limit * step:
            chunk = self.try_read(a, 64)
            if chunk is None:
                chunk = self.try_read(a, step)
                if chunk is None:
                    break
            for i in range(0, len(chunk) - step + 1, step):
                c = chunk[i:i + step]
                if c == b"\0" * step:
                    return out.decode("utf-16-le" if wide else "latin-1", errors="replace")
                out += c
            a += len(chunk)
        return out.decode("utf-16-le" if wide else "latin-1", errors="replace") if out else ("" if self.try_read(addr, step) else None)

    def region_of(self, addr):
        if self.heap.contains(addr):
            return "heap"
        for r0, r1, n in self.regions:
            if r0 <= addr < r1:
                return n
        if self.in_image(addr):
            return "image"
        return None

    # ------------------------------------------------------------------ #
    # registers
    # ------------------------------------------------------------------ #
    @property
    def pc(self):
        return self.uc.reg_read(self.arch.PC)

    @pc.setter
    def pc(self, v):
        self.uc.reg_write(self.arch.PC, v)

    @property
    def sp(self):
        return self.uc.reg_read(self.arch.SP)

    @sp.setter
    def sp(self, v):
        self.uc.reg_write(self.arch.SP, v)

    def reg(self, name):
        from .arch import uc_reg

        return self.uc.reg_read(uc_reg(name))

    def set_reg(self, name, v):
        from .arch import uc_reg

        rid = uc_reg(name)
        if name.lower().startswith(("xmm", "ymm")) and isinstance(v, float):
            v = struct.unpack("<Q", struct.pack("<d", v))[0]
        self.uc.reg_write(rid, v)

    def gprs(self):
        return {n: self.uc.reg_read(r) for n, r in zip(self.arch.gprs, self.arch.gpr_ids)}

    # ------------------------------------------------------------------ #
    # stops / breakpoints / interrupts
    # ------------------------------------------------------------------ #
    def request_stop(self, reason, **kw):
        if self.stop is None:
            self.stop = Stop(reason, pc=self.pc, **kw)
        self.uc.emu_stop()

    def add_breakpoint(self, addr):
        if addr in self.breakpoints:
            return
        self.breakpoints[addr] = self.uc.hook_add(UC_HOOK_CODE, self._on_bp, begin=addr, end=addr)

    def del_breakpoint(self, addr):
        h = self.breakpoints.pop(addr, None)
        if h is not None:
            self.uc.hook_del(h)

    def _on_bp(self, uc, addr, size, ud):
        if self._skip_bp == addr:
            self._skip_bp = None
            return
        self.request_stop("breakpoint", detail="0x%x" % addr)

    def _on_intr(self, uc, intno, ud):
        if self.interrupt_handler and self.interrupt_handler(intno):
            return
        names = {0: "divide_error", 1: "debug", 3: "int3", 4: "overflow", 6: "invalid_opcode", 13: "general_protection",
                 14: "page_fault", 0x29: "fastfail(int 29h)", 0x2C: "assert(int 2ch)", 0x2D: "debug_service(int 2dh)"}
        self.request_stop("interrupt", detail=names.get(intno, "int 0x%x" % intno), intno=intno)

    def _on_syscall(self, uc, ud):
        if self.syscall_handler:
            self.syscall_handler()
        else:
            self.request_stop("syscall", detail="eax=0x%x" % (self.uc.reg_read(self.arch.RET) & 0xFFFFFFFF))

    # ------------------------------------------------------------------ #
    # execution
    # ------------------------------------------------------------------ #
    def run(self, start, until, timeout_ms=10000, count=0):
        """Run from start until PC == until, a hook stops us, a fault, or timeout.

        Faults are offered to ``fault_handlers`` first (e.g. the hypervisor turns a
        call into unmapped memory into a logged no-op); when one returns True the
        run resumes from the (possibly modified) PC.
        """
        self.stop = None
        if self._skip_bp is None and start in self.breakpoints:
            self._skip_bp = start
        deadline = time.time() + timeout_ms / 1000.0
        pc = start
        resumes = 0
        while True:
            left = int((deadline - time.time()) * 1e6)
            if left <= 0:
                self.stop = self.stop or Stop("timeout", pc=self.pc, detail="%d ms" % timeout_ms)
                break
            self.fault = None
            try:
                self.uc.emu_start(pc, until, timeout=left, count=count)
            except UcError as e:
                kind = _ERRS.get(e.errno, "uc_error_%d" % e.errno)
                fault = dict(self.fault or {}, kind=kind, pc=self.pc, message=str(e))
                if self.stop is not None:
                    break
                handled = False
                for h in self.fault_handlers:
                    if h(fault):
                        handled = True
                        break
                if handled and resumes < 10000:
                    resumes += 1
                    pc = self.pc
                    if self.stop is not None:
                        break
                    continue
                self.stop = Stop("fault", pc=self.pc, detail=kind, fault=fault)
                break
            if self.stop is not None:
                break
            cur = self.pc
            if cur == until:
                self.stop = Stop("returned", pc=cur)
            elif count:
                self.stop = Stop("count", pc=cur)
            else:
                self.stop = Stop("timeout", pc=cur, detail="%d ms" % timeout_ms)
            break
        self._skip_bp = None
        return self.stop
