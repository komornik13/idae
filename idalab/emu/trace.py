"""Flow tracer: basic blocks, branch decisions (with operand values), call tree, globals, coverage.

Cheap by construction: one block hook (decoded once per block and cached), a
code hook only on the flag-setting instruction of each conditional branch in
the functions being studied, and memory hooks restricted to the image range.
"""

from collections import Counter, deque

from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_FS, X86_REG_GS, X86_REG_RIP
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import x86_const as ucx

from .arch import FLAG_MODIFY_MASK

_COND_NO_FLAGS = ("jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne")


class Block:
    __slots__ = ("addr", "size", "n", "kind", "target", "fall", "last_addr", "last_size", "last_text", "vexw")

    def __init__(self, addr, size):
        self.addr, self.size = addr, size
        self.n, self.kind, self.target, self.fall = 0, "fall", None, None
        self.last_addr = self.last_size = None
        self.last_text = ""
        self.vexw = None


class Site:
    """A conditional branch whose operands we capture."""

    __slots__ = ("addr", "jcc", "setter_addr", "setter_text", "setter", "block", "taken", "not_taken", "samples",
                 "pending", "target", "fall")

    def __init__(self, addr, jcc_text, setter, block, target, fall):
        self.addr, self.jcc = addr, jcc_text
        self.setter = setter
        self.setter_addr = setter.address if setter is not None else None
        self.setter_text = ("%s %s" % (setter.mnemonic, setter.op_str)).strip() if setter is not None else None
        self.block = block
        self.target, self.fall = target, fall
        self.taken = self.not_taken = 0
        self.samples = []  # (taken, vals) first few distinct + last
        self.pending = None


class Frame:
    __slots__ = ("ret", "callee", "site", "sp", "depth", "icount", "args", "event")

    def __init__(self, ret, callee, site, sp, depth, icount, args, event):
        self.ret, self.callee, self.site, self.sp, self.depth = ret, callee, site, sp, depth
        self.icount, self.args, self.event = icount, args, event


class Tracer:
    def __init__(self, m, hv=None, opts=None):
        self.m, self.hv = m, hv
        self.opts = opts or {}
        self.cs = m.arch.cs
        self.blocks = {}
        self.hits = Counter()
        self.edges = Counter()
        self.decisions = Counter()  # (jcc_addr, taken) for every conditional branch executed
        self.sites = {}
        self.icount = 0
        self.max_insns = int(self.opts.get("max_insns", 2_000_000))
        self.prev = None
        self.ring = deque(maxlen=int(self.opts.get("ring", 32)))
        self.frames = []
        self.events = []
        self.max_events = int(self.opts.get("max_call_events", 1500))
        self.callee_stats = {}
        self.indirect = {}
        self.mem = {}
        self.mem_overflow = 0
        self.max_mem = int(self.opts.get("max_mem_sites", 4000))
        self.iat = set()
        self.observe = {}
        m.tracer = self
        self._h = [m.uc.hook_add(UC_HOOK_BLOCK, self._on_block)]
        if self.opts.get("trace_mem", True):
            self._h.append(m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_mem, begin=m.img_lo,
                                         end=max(m.img_hi - 1, m.img_lo)))
        if hv is not None:
            hv.tracer = self
            self.iat = {st.slot for st in hv.stubs if st.slot is not None}

    @property
    def depth(self):
        return len(self.frames)

    # ------------------------------------------------------------------ #
    # decoding
    # ------------------------------------------------------------------ #
    def _decode(self, addr, size):
        b = Block(addr, size)
        try:
            code = bytes(self.m.uc.mem_read(addr, size))
        except Exception:  # noqa: BLE001
            code = b""
        insns = list(self.cs.disasm(code, addr)) if code else []
        b.n = max(len(insns), 1)
        if insns:
            li = insns[-1]
            b.last_addr, b.last_size = li.address, li.size
            b.last_text = ("%s %s" % (li.mnemonic, li.op_str)).strip()
            mn = li.mnemonic
            if li.group(CS_GRP_CALL):
                b.kind = "call"
                if li.operands and li.operands[0].type == X86_OP_IMM:
                    b.target = li.operands[0].imm
            elif li.group(CS_GRP_RET) or mn.startswith("ret"):
                b.kind = "ret"
            elif li.group(CS_GRP_JUMP):
                imm = li.operands[0].imm if li.operands and li.operands[0].type == X86_OP_IMM else None
                if mn == "jmp":
                    b.kind, b.target = ("jmp", imm) if imm is not None else ("ijmp", None)
                else:
                    b.kind, b.target, b.fall = "jcc", imm, li.address + li.size
            if self.m.avx is not None:
                vex = [ins.address for ins in insns if self.m.avx.wants(ins)]
                b.vexw = vex or None
        self.blocks[addr] = b
        return b

    # ------------------------------------------------------------------ #
    # branch probes
    # ------------------------------------------------------------------ #
    def probe_function(self, flow):
        """Install operand-capture hooks on every conditional branch of a function (IDA flowchart)."""
        n = 0
        by_start = {b["start"]: b for b in flow.get("blocks", [])}
        for blk in flow.get("blocks", []):
            s, e = blk["start"], blk["end"]
            if e <= s or e - s > 0x10000:
                continue
            try:
                code = self.m.read(s, e - s)
            except Exception:  # noqa: BLE001
                continue
            insns = list(self.cs.disasm(code, s))
            if not insns:
                continue
            li = insns[-1]
            if not li.group(CS_GRP_JUMP) or li.mnemonic == "jmp":
                continue
            if li.address in self.sites:
                continue
            setter = None
            if li.mnemonic not in _COND_NO_FLAGS:
                setter = self._find_setter(insns[:-1])
                if setter is None and len(blk.get("preds") or []) == 1:
                    # flags reused from the single predecessor (e.g. test; jns ...; jne)
                    pb = by_start.get(blk["preds"][0])
                    if pb is not None:
                        pcode = self.m.try_read(pb["start"], pb["end"] - pb["start"])
                        if pcode:
                            setter = self._find_setter(list(self.cs.disasm(pcode, pb["start"])))
            else:
                setter = li
            target = li.operands[0].imm if li.operands and li.operands[0].type == X86_OP_IMM else None
            site = Site(li.address, ("%s %s" % (li.mnemonic, li.op_str)).strip(), setter, s, target, li.address + li.size)
            self.sites[li.address] = site
            if setter is not None:
                self._h.append(self.m.uc.hook_add(UC_HOOK_CODE, self._on_setter, user_data=site,
                                                  begin=setter.address, end=setter.address))
            n += 1
        return n

    @staticmethod
    def _find_setter(insns):
        for ins in reversed(insns):
            if ins.group(CS_GRP_JUMP) and ins.mnemonic != "jmp":
                continue  # a jcc does not change flags; keep looking
            try:
                if ins.eflags & FLAG_MODIFY_MASK:
                    return ins
            except Exception:  # noqa: BLE001
                return None
            if ins.group(CS_GRP_CALL):
                return None
        return None

    def _seg_base(self, seg):
        if seg == X86_REG_GS:
            return self.m.uc.reg_read(ucx.UC_X86_REG_GS_BASE) if self.m.arch.bits == 64 else 0
        if seg == X86_REG_FS:
            return self.m.teb_base if self.m.arch.bits == 32 else self.m.uc.reg_read(ucx.UC_X86_REG_FS_BASE)
        return 0

    def eval_operands(self, insn):
        a = self.m.arch
        out = []
        for op in insn.operands:
            if op.type == X86_OP_REG:
                rid = a.cs_to_uc(op.reg)
                v = self.m.uc.reg_read(rid) if rid >= 0 else None
                if isinstance(v, int) and op.size and op.size < 16:
                    v &= (1 << (op.size * 8)) - 1
                out.append((insn.reg_name(op.reg), v, op.size))
            elif op.type == X86_OP_IMM:
                out.append(("imm", op.imm & ((1 << (op.size * 8)) - 1) if op.size else op.imm, op.size))
            elif op.type == X86_OP_MEM:
                mem = op.mem
                addr = mem.disp
                if mem.base == X86_REG_RIP:
                    addr += insn.address + insn.size
                elif mem.base:
                    addr += self.m.uc.reg_read(a.cs_to_uc(mem.base))
                if mem.index:
                    addr += self.m.uc.reg_read(a.cs_to_uc(mem.index)) * mem.scale
                addr = (addr + self._seg_base(mem.segment)) & a.mask
                raw = self.m.try_read(addr, op.size or a.ptr)
                v = int.from_bytes(raw, "little") if raw is not None else None
                out.append(("[0x%x]" % addr, v, op.size))
        return out

    def _on_setter(self, uc, addr, size, site):
        try:
            site.pending = self.eval_operands(site.setter)
        except Exception:  # noqa: BLE001
            site.pending = None

    def _branch(self, prev, addr):
        if prev.target is not None and addr == prev.target and addr != prev.fall:
            taken = True
        elif addr == prev.fall:
            taken = False
        else:
            taken = prev.target is None  # indirect / unknown: treat as taken
        self.decisions[(prev.last_addr, taken)] += 1
        site = self.sites.get(prev.last_addr)
        if site is None:
            return
        if taken:
            site.taken += 1
        else:
            site.not_taken += 1
        vals = site.pending
        site.pending = None
        sample = (taken, tuple(vals) if vals else None)
        if len(site.samples) < 4:
            if sample not in site.samples:
                site.samples.append(sample)
        else:
            if sample not in site.samples[:3]:
                site.samples[3] = sample

    # ------------------------------------------------------------------ #
    # hooks
    # ------------------------------------------------------------------ #
    def _on_block(self, uc, addr, size, ud):
        b = self.blocks.get(addr)
        if b is None or b.size != size:
            b = self._decode(addr, size)
        avx = self.m.avx
        if avx is not None:
            avx.flush_pending()
            if b.vexw:
                fresh = [a for a in b.vexw if avx.hook(a)]
                if fresh:
                    # first sight of VEX SIMD code: hook it, drop the cached translation and
                    # restart this block so the hooks are in place before anything executes
                    uc.ctl_remove_cache(addr, addr + size)
                    self.m.pc = addr
                    return
        self.icount += b.n
        if self.icount > self.max_insns:
            self.m.request_stop("max_insns", detail="%d instructions" % self.max_insns)
        prev = self.prev
        if prev is not None:
            if len(self.edges) < 20000 or (prev.addr, addr) in self.edges:
                self.edges[(prev.addr, addr)] += 1
            k = prev.kind
            if k == "jcc":
                self._branch(prev, addr)
            elif k == "call":
                self._enter(prev, addr)
            elif k == "ijmp":
                d = self.indirect.setdefault(prev.last_addr, Counter())
                if len(d) < 32:
                    d[addr] += 1
        if self.frames:
            self._maybe_return(addr)
        self.hits[addr] += 1
        self.ring.append(addr)
        self.prev = b

    def _arg_snapshot(self):
        m = self.m
        if m.arch.bits == 64:
            regs = ("rdi", "rsi", "rdx", "rcx") if m.filetype in ("elf", "macho") else ("rcx", "rdx", "r8", "r9")
            return [m.reg(r) for r in regs]
        vals = [m.reg("ecx"), m.reg("edx")]
        raw = m.try_read(m.sp + 4, 16) or bytes(16)
        return vals + [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 16, 4)]

    def _enter(self, prev, addr):
        ret = prev.last_addr + prev.last_size
        callee = addr
        ev = None
        in_hv = self.hv is not None and self.hv.base <= addr < self.hv.base + self.hv.size
        args = self._arg_snapshot() if not in_hv else None
        if not in_hv:
            st = self.callee_stats.get(callee)
            if st is None:
                st = self.callee_stats[callee] = {"count": 0, "sites": Counter(), "rets": [], "args": args, "insns": 0}
            st["count"] += 1
            st["sites"][prev.last_addr] += 1
            if len(self.events) < self.max_events:
                ev = {"callee": callee, "site": prev.last_addr, "depth": len(self.frames) + 1, "args": args,
                      "at": self.icount}
                self.events.append(ev)
        self.frames.append(Frame(ret, callee, prev.last_addr, self.m.sp, len(self.frames) + 1, self.icount, args, ev))
        if len(self.frames) > 4096:
            self.frames = self.frames[-2048:]

    def _maybe_return(self, addr):
        for i in range(len(self.frames) - 1, max(len(self.frames) - 6, -1), -1):
            f = self.frames[i]
            if f.ret == addr:
                rax = self.m.uc.reg_read(self.m.arch.RET)
                del self.frames[i:]
                if f.event is not None:
                    f.event["ret"] = rax
                    f.event["insns"] = self.icount - f.icount
                st = self.callee_stats.get(f.callee)
                if st is not None:
                    st["insns"] += self.icount - f.icount
                    if len(st["rets"]) < 6 and rax not in st["rets"]:
                        st["rets"].append(rax)
                obs = self.observe.pop(addr, None)
                if obs is not None:
                    obs["ret"] = rax
                return

    def mark_observe(self, ret_addr, entry):
        if entry is not None:
            self.observe[ret_addr] = entry

    def _on_mem(self, uc, access, addr, size, value, ud):
        if addr in self.iat:
            return
        rec = self.mem.get(addr)
        if rec is None:
            if len(self.mem) >= self.max_mem:
                self.mem_overflow += 1
                return
            rec = self.mem[addr] = [0, 0, None, None, size, self.m.uc.reg_read(self.m.arch.PC), None]
        if access == UC_MEM_WRITE:
            v = value & ((1 << (size * 8)) - 1)
            rec[1] += 1
            if rec[6] is None:
                rec[6] = "w"
        else:
            try:
                v = int.from_bytes(uc.mem_read(addr, size), "little")
            except Exception:  # noqa: BLE001
                v = None
            rec[0] += 1
            if rec[6] is None:
                rec[6] = "r"
        if rec[2] is None:
            rec[2] = v
        rec[3] = v
        if size > rec[4]:
            rec[4] = size

    # ------------------------------------------------------------------ #
    # results
    # ------------------------------------------------------------------ #
    def coverage(self, flow, ranges_hint=None):
        """Coverage of an IDA flowchart; uncovered blocks with the branch that skipped them."""
        execd = sorted((a, a + self.blocks[a].size) for a in self.hits if a in self.blocks)
        starts = [r[0] for r in execd]
        import bisect

        def covered(s, e):
            i = bisect.bisect_right(starts, e - 1) - 1
            while i >= 0:
                a0, a1 = execd[i]
                if a1 > s:
                    return True
                if a0 < s - 0x10000:
                    break
                i -= 1
            return False

        blocks = flow.get("blocks", [])
        cov = {b["start"]: covered(b["start"], b["end"]) for b in blocks if b["end"] > b["start"]}
        site_by_block = {s.block: s for s in self.sites.values()}
        uncovered = []
        for b in blocks:
            if b["end"] <= b["start"] or cov.get(b["start"]):
                continue
            via = []
            for p in b.get("preds", []):
                if cov.get(p):
                    s = site_by_block.get(p)
                    if s is not None:
                        need = "taken" if s.target == b["start"] else "not taken"
                        via.append({"branch": s.addr, "cond": (s.setter_text + " ; " if s.setter_text else "") + s.jcc,
                                    "needs": need})
                    else:
                        via.append({"from": p})
            uncovered.append({"start": b["start"], "end": b["end"], "reachable_via": via})
        return {"blocks": len(cov), "covered": sum(1 for v in cov.values() if v), "uncovered": uncovered}

    def path_signature(self, scope=None):
        if scope is None:
            keys = [k for k in self.decisions]
        else:
            keys = [k for k in self.decisions if k[0] in scope]
        return tuple(sorted((a, t) for a, t in keys))
