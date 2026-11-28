"""Emulation sessions: prepare a call, run / step it, and collect structured results."""

import itertools
import threading
import time
import uuid

from capstone import CS_GRP_JUMP
from unicorn import UC_HOOK_CODE

from .cc import ArgVal, cc_for, ret_kind
from .hv import Hypervisor
from .machine import EmuError, Machine
from .spec import SpecBuilder
from .trace import Tracer

DEFAULTS = {
    "max_insns": 2_000_000,
    "timeout_ms": 20000,
    "trace_mem": True,
    "auto_map": False,
    "unknown_api": "zero",
    "unknown_call": "return",
    "avx": True,
    "max_api_log": 400,
    "decompile_proto": True,
    "branch_funcs": [],
    "stdin": None,      # bytes/str fed to emulated stdin (ReadFile/getline/scanf/operator>>)
    "stdin_int_base": None,  # force base for `istream >> int` (10 or 16); None = auto
    "init": False,      # run CRT/C++ static initializers (global ctors) before the call
}


class Session:
    def __init__(self, db, hooks=None, opts=None):
        self.id = uuid.uuid4().hex[:8]
        self.db = db
        self.opts = dict(DEFAULTS)
        self.opts.update({k: v for k, v in (opts or {}).items() if v is not None})
        self.lock = threading.RLock()
        db.sync()
        self.m = Machine(db, self.opts)
        if self.opts.get("avx"):
            from .avx import AvxShim

            self.m.avx = AvxShim(self.m)
        self.builder = SpecBuilder(self.m, db)
        self.hv = Hypervisor(self.m, db, hooks, self.opts, builder=self.builder)
        self.builder.hv = self.hv
        self.hv.install_imports()
        self.hv.install_hooks()
        si = self.opts.get("stdin")
        if si is not None:
            self.hv.state["stdin"] = si.encode("latin-1", "replace") if isinstance(si, str) else bytes(si)
            self.hv.state["stdin_pos"] = 0
        if self.opts.get("stdin_int_base"):
            self.hv.state["stdin_int_base"] = int(self.opts["stdin_int_base"])
        self.tracer = Tracer(self.m, self.hv, self.opts)
        self.init_report = None
        if self.opts.get("init"):
            from .crt import run_static_init

            self.init_report = run_static_init(self)
        self.func = self.proto = self.cc = None
        self.args = []
        self.writes = []
        self.flows = {}
        self.stops = []
        self.run_ms = 0.0
        self.created = time.time()
        self.returned = False
        self.has_run = False

    # ------------------------------------------------------------------ #
    def prepare(self, func, args=None, memory=None, regs=None):
        db = self.db
        f = db.func(func, decompile_proto=self.opts.get("decompile_proto", True))
        self.func = f
        self.proto = f.get("proto")
        self.cc = cc_for(self.m, self.proto)
        pargs = (self.proto or {}).get("args") or []
        vals = [self.builder.arg(spec, i, pargs[i] if i < len(pargs) else None) for i, spec in enumerate(args or [])]
        for i in range(len(vals), len(pargs)):
            pa = pargs[i]
            kind = ("float" if pa.get("size") == 4 else "double") if pa.get("float") else "int"
            vals.append(ArgVal(0.0 if pa.get("float") else 0, kind, "arg%d" % i))
        self.args = vals
        self.writes = self.builder.memory(memory)
        self.cc.setup(self.m, vals, self.hv.sentinel)
        for k, v in (regs or {}).items():
            self.m.set_reg(k, v if isinstance(v, float) else self.builder.scalar(v, "reg_" + k))
        self.m.pc = f["start"]
        self.builder.finalize()
        self._watch_allocs()
        targets = [f["start"]] + [db.resolve1(t) for t in (self.opts.get("branch_funcs") or [])]
        for ea in targets:
            try:
                flow = db.flowchart(ea)
            except Exception:  # noqa: BLE001
                continue
            self.flows[flow["func"]] = flow
            self.tracer.probe_function(flow)
        return self

    def _watch_allocs(self):
        """Record every access inside memory we allocated for args (struct layout recovery)."""
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE

        self.fields = {}
        for a in self.builder.allocs:
            if a.kind in ("vtable",) or a.size > 0x100000:
                continue
            rec = self.fields[a.label] = {"alloc": a, "offs": {}}

            def hook(uc, access, addr, size, value, rec):
                al = rec["alloc"]
                off = addr - al.addr
                e = rec["offs"].get(off)
                if e is None:
                    if len(rec["offs"]) >= 512:
                        return
                    e = rec["offs"][off] = [size, 0, 0, [], uc.reg_read(self.m.arch.PC)]
                e[0] = max(e[0], size)
                if access == UC_MEM_WRITE:
                    e[2] += 1
                    v = value & ((1 << (size * 8)) - 1)
                else:
                    e[1] += 1
                    try:
                        v = int.from_bytes(uc.mem_read(addr, size), "little")
                    except Exception:  # noqa: BLE001
                        v = None
                if v is not None and len(e[3]) < 3 and v not in e[3]:
                    e[3].append(v)

            self.m.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook, user_data=rec, begin=a.addr,
                               end=a.addr + a.size - 1)

    def field_access(self):
        out = []
        for label, rec in (getattr(self, "fields", None) or {}).items():
            if not rec["offs"]:
                continue
            a = rec["alloc"]
            if a.kind in ("str", "wstr") and all(e[1] and not e[2] for e in rec["offs"].values()):
                continue  # plain string reads: not interesting as a layout
            fields = [{"off": off, "size": e[0], "r": e[1], "w": e[2], "vals": e[3], "pc": e[4]}
                      for off, e in sorted(rec["offs"].items())]
            out.append({"label": label, "kind": a.kind, "addr": a.addr, "fields": fields})
        return out

    def _flush_tb(self):
        try:
            self.m.uc.ctl_flush_tb()
        except Exception:  # noqa: BLE001
            pass

    def run(self, until=None, max_insns=None, timeout_ms=None, count=0, breakpoints=None):
        with self.lock:
            if self.returned:
                raise EmuError("the function already returned; create a new session")
            for b in breakpoints or []:
                self.m.add_breakpoint(self.builder.address(b))
            if self.has_run:
                self._flush_tb()
            self.tracer.max_insns = self.tracer.icount + int(max_insns or self.opts["max_insns"])
            stop_at = self.builder.address(until) if until is not None else self.hv.sentinel
            t0 = time.time()
            st = self.m.run(self.m.pc, stop_at, int(timeout_ms or self.opts["timeout_ms"]), count)
            self.run_ms += (time.time() - t0) * 1000
            self.has_run = True
            if st.reason == "returned" and stop_at != self.hv.sentinel:
                st.reason = "reached"
            if st.reason == "returned":
                self.returned = True
            self.stops.append(st)
            return st

    def step(self, n=1):
        """Single-step n instructions; returns per-instruction lines with register changes."""
        with self.lock:
            if self.returned:
                raise EmuError("the function already returned")
            m = self.m
            snaps = []

            def hook(uc, addr, size, ud):
                snaps.append((addr, size, m.gprs()))

            h = m.uc.hook_add(UC_HOOK_CODE, hook)
            self._flush_tb()
            try:
                st = self.run(count=int(n))
            finally:
                m.uc.hook_del(h)
                self._flush_tb()
            final = m.gprs()
            lines = []
            for i, (addr, size, regs) in enumerate(snaps):
                after = snaps[i + 1][2] if i + 1 < len(snaps) else final
                code = m.try_read(addr, size) or b""
                ins = next(m.arch.cs_lite.disasm(code, addr), None)
                txt = ("%s %s" % (ins.mnemonic, ins.op_str)).strip() if ins else code.hex()
                changed = {k: v for k, v in after.items() if regs.get(k) != v and k not in ("rip", "eip")}
                lines.append({"ea": addr, "insn": txt, "changes": changed})
            return st, lines

    # ------------------------------------------------------------------ #
    # results
    # ------------------------------------------------------------------ #
    def _preview(self, v):
        m = self.m
        reg = m.region_of(v) if v else None
        if not reg:
            return None
        d = {"region": reg}
        raw = m.try_read(v, 64)
        if raw:
            s = m.cstr(v, 120)
            if s and (len(s) >= 2 or raw[1:2] == b"\0") and sum(32 <= ord(c) < 127 for c in s) >= len(s) * 0.9:
                d["str"] = s
            else:
                w = m.cstr(v, 120, wide=True)
                if w and len(w) >= 2 and all(32 <= ord(c) < 127 for c in w):
                    d["wstr"] = w
                else:
                    d["hex"] = raw[:32].hex()
        if reg == "hv":
            idx = (v - self.hv.base) // 16
            if 0 <= idx < len(self.hv.stubs):
                d["stub"] = self.hv.stubs[idx].display
        return d

    def _ret_value(self):
        rk = ret_kind(self.proto, self.m.arch.bits)
        rtype = (((self.proto or {}).get("ret") or {}).get("type") or "")
        if rk == "int" and any(t in rtype for t in ("__m128", "float", "double")) and self.m.arch.bits == 64:
            raw = self.m.reg("xmm0")
            import struct as _st
            lo64, lo32 = raw & ((1 << 64) - 1), raw & 0xFFFFFFFF
            return {"value": _st.unpack("<d", lo64.to_bytes(8, "little"))[0], "kind": "xmm0",
                    "as_float": _st.unpack("<f", lo32.to_bytes(4, "little"))[0], "xmm0": "0x%032x" % (raw & ((1 << 128) - 1))}
        v = self.cc.get_return(self.m, rk)
        if isinstance(v, float) or v is None:
            return {"value": v, "kind": rk}
        size = ((self.proto or {}).get("ret") or {}).get("size") or self.m.arch.ptr
        if (self.proto or {}).get("ret") is None and self.proto and self.proto.get("source") in ("user", "hexrays"):
            return {"value": None, "kind": "void"}
        bits = min(size, 8) * 8
        u = v & ((1 << bits) - 1)
        s = u - (1 << bits) if u >> (bits - 1) else u
        d = {"value": s, "hex": "0x%x" % u, "bits": bits}
        if bits == 64 and u >> 32 == 0 and u >> 31:
            d["as_int32"] = u - (1 << 32)  # e.g. `mov eax, -1` behind a guessed __int64 prototype
        p = self._preview(v)
        if p:
            d["points_to"] = p
        return d

    def _outputs(self):
        out = []
        for a in self.builder.allocs:
            if a.initial is None:
                continue
            now = self.m.try_read(a.addr, a.size)
            if now is None or now == a.initial:
                continue
            ranges, i = [], 0
            while i < a.size:
                if now[i] != a.initial[i]:
                    j = i
                    while j < a.size and (now[j] != a.initial[j] or (j + 1 < a.size and now[j + 1] != a.initial[j + 1])):
                        j += 1
                    ranges.append((i, j))
                    i = j
                else:
                    i += 1
            d = {"label": a.label, "addr": a.addr, "kind": a.kind,
                 "changed": [{"off": r0, "len": r1 - r0, "new": now[r0:r1][:48].hex(), "old": a.initial[r0:r1][:48].hex()}
                             for r0, r1 in ranges[:8]]}
            if a.kind in ("str", "buf", "alloc", "bytes", "hex"):
                s = self.m.cstr(a.addr, 200)
                if s and sum(32 <= ord(c) < 127 for c in s) >= len(s) * 0.9:
                    d["as_str"] = s
            if a.kind == "wstr":
                d["as_wstr"] = self.m.cstr(a.addr, 200, wide=True)
            out.append(d)
        return out

    def result(self):
        m, tr, hv = self.m, self.tracer, self.hv
        st = self.stops[-1] if self.stops else None
        addrs = set()
        for e in hv.log:
            if e.get("caller"):
                addrs.add(e["caller"])
        for c, s in tr.callee_stats.items():
            addrs.add(c)
        for a in list(tr.mem)[:3000]:
            addrs.add(a)
        if st and st.pc:
            addrs.add(st.pc)
        for a in tr.ring:
            addrs.add(a)
        syms = self.db.symbolize([a for a in addrs if m.in_image(a)]) if addrs else {}
        res = {
            "session": self.id,
            "func": {"name": self.func["name"], "start": self.func["start"]} if self.func else None,
            "proto": (self.proto or {}).get("decl"),
            "cc": self.cc.name if self.cc else None,
            "args": [{"label": a.label, "value": a.value, "kind": a.kind,
                      "points_to": self._preview(a.value) if a.kind == "int" else None} for a in self.args],
            "stop": st.as_dict() if st else None,
            "insns": tr.icount,
            "unique_blocks": len(tr.hits),
            "time_ms": round(self.run_ms, 1),
            "syms": syms,
            "sentinel": hv.sentinel,
        }
        if st is not None:
            res["stop"]["sym"] = syms.get(st.pc)
            if st.reason not in ("returned",):
                code = m.try_read(st.pc, 16)
                ins = next(m.arch.cs_lite.disasm(code, st.pc), None) if code else None
                if ins:
                    res["stop"]["insn"] = ("%s %s" % (ins.mnemonic, ins.op_str)).strip()
                res["stop"]["regs"] = {k: "0x%x" % v for k, v in m.gprs().items()}
                res["stop"]["recent_blocks"] = list(tr.ring)[-12:]
                res["stop"]["call_stack"] = [{"callee": f.callee, "site": f.site} for f in tr.frames[-12:]]
        if self.returned:
            res["ret"] = self._ret_value()
        res["api"] = hv.log
        res["api_counts"] = dict(hv.counts)
        res["unmodeled"] = dict(hv.unmodeled)
        res["calls"] = [{"callee": c, "count": s["count"], "sites": sorted(s["sites"]), "rets": s["rets"],
                         "first_args": s["args"], "insns": s["insns"]} for c, s in tr.callee_stats.items()]
        res["branches"] = [{"addr": s.addr, "cond": s.setter_text, "jcc": s.jcc, "taken": s.taken,
                            "not_taken": s.not_taken, "samples": s.samples, "target": s.target}
                           for s in sorted(tr.sites.values(), key=lambda s: s.addr)]
        res["coverage"] = {"0x%x" % ea: tr.coverage(fl) for ea, fl in self.flows.items()}
        res["globals"] = [{"addr": a, "r": r[0], "w": r[1], "first": r[2], "last": r[3], "size": r[4], "pc": r[5],
                           "first_access": r[6]} for a, r in sorted(tr.mem.items())]
        res["globals_overflow"] = tr.mem_overflow
        res["outputs"] = self._outputs()
        res["field_access"] = self.field_access()
        extra = {f_["pc"] for blk in res["field_access"] for f_ in blk["fields"]} - set(syms)
        if extra:
            syms.update(self.db.symbolize([a for a in extra if m.in_image(a)]))
        res["indirect_jumps"] = {"0x%x" % k: {"0x%x" % t: n for t, n in v.items()} for k, v in tr.indirect.items()}
        if hv.output:
            blob = b"".join(hv.output)
            res["output"] = blob[:8192].decode("latin-1", "replace")
            res["output_bytes"] = len(blob)
        if hv.captures:
            res["captured_writes"] = [{"api": w["api"], "dst": w["dst"], "len": w["len"], "caller": w["caller"],
                                       "hex": w["bytes"][:512].hex(),
                                       "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in w["bytes"][:512])}
                                      for w in hv.captures[:32]]
        res["notes"] = list(dict.fromkeys(m.notes))
        if m.phantom:
            res["phantom"] = m.phantom[:50]
        if hv.state.get("threads"):
            res["threads"] = hv.state["threads"]
        hot = [(a, n) for a, n in tr.hits.most_common(8) if not (hv.base <= a < hv.base + hv.size)][:5]
        res["hot_blocks"] = [{"addr": a, "hits": n} for a, n in hot if n > 1]
        res["live_heap"] = len(m.heap.live)
        return res


# ---------------------------------------------------------------------- #
# probing: many variants of one call
# ---------------------------------------------------------------------- #

def expand_variants(base_args, variants=None, vary=None, limit=64):
    out = []
    for v in variants or []:
        out.append(v if isinstance(v, dict) and ("args" in v or "memory" in v or "hooks" in v or "regs" in v)
                   else {"args": v if isinstance(v, list) else [v]})
    if vary:
        keys = sorted(vary, key=lambda k: int(k) if str(k).isdigit() else 0)
        for combo in itertools.product(*[vary[k] for k in keys]):
            args = list(base_args or [])
            for k, val in zip(keys, combo):
                i = int(k)
                while len(args) <= i:
                    args.append(0)
                args[i] = val
            out.append({"args": args})
    if not out:
        out.append({"args": list(base_args or [])})
    if len(out) > limit:
        raise EmuError("%d variants (limit %d); narrow 'vary'" % (len(out), limit))
    return out


def probe(db, func, base_args=None, variants=None, vary=None, memory=None, hooks=None, regs=None, opts=None):
    rows = []
    vs = expand_variants(base_args, variants, vary)
    root = None
    for i, v in enumerate(vs):
        hk = dict(hooks or {})
        hk.update(v.get("hooks") or {})
        mem = list(memory or []) + list(v.get("memory") or [])
        s = Session(db, hk, opts)
        try:
            s.prepare(func, v.get("args", base_args), mem, dict(regs or {}, **(v.get("regs") or {})))
            st = s.run()
        except EmuError as e:
            rows.append({"variant": i, "args": v.get("args"), "error": str(e)})
            continue
        root = s.func["start"]
        scope = set(s.tracer.sites)
        sig = s.tracer.path_signature(scope)
        row = {"variant": i, "args": v.get("args"), "stop": st.reason, "insns": s.tracer.icount,
               "sig": sig, "apis": [e["api"] for e in s.hv.log][:12], "api_total": sum(s.hv.counts.values())}
        if st.reason != "returned":
            row["stop_detail"] = st.detail
            row["stop_pc"] = st.pc
        if s.returned:
            row["ret"] = s._ret_value()
        outs = s._outputs()
        if outs:
            row["outputs"] = [{"label": o["label"], **({"as_str": o["as_str"]} if o.get("as_str") else
                                                       {"changed": o["changed"][:2]})} for o in outs[:4]]
        row["sites"] = {s_.addr: (s_.setter_text + " ; " if s_.setter_text else "") + s_.jcc for s_ in s.tracer.sites.values()}
        rows.append(row)
    # group by path
    labels, groups = {}, {}
    for r in rows:
        if "sig" not in r:
            continue
        if r["sig"] not in labels:
            labels[r["sig"]] = chr(ord("A") + len(labels)) if len(labels) < 26 else "P%d" % len(labels)
        r["path"] = labels[r["sig"]]
        groups.setdefault(r["path"], []).append(r["variant"])
    sites_text = {}
    for r in rows:
        sites_text.update(r.pop("sites", {}) or {})
    diverge = []
    sigs = {lab: dict() for lab in groups}
    for sig, lab in labels.items():
        for a, t in sig:
            sigs[lab].setdefault(a, set()).add(t)
    labs = sorted(groups)
    for lab in labs[1:]:
        base = labs[0]
        diffs = []
        for a in sorted(set(sigs[base]) | set(sigs[lab])):
            x, y = sigs[base].get(a), sigs[lab].get(a)
            if x != y:
                diffs.append({"branch": a, "cond": sites_text.get(a), base: sorted(x) if x else None,
                              lab: sorted(y) if y else None})
        diverge.append({"paths": [base, lab], "branches": diffs[:8]})
    for r in rows:
        r.pop("sig", None)
    return {"func": func, "root": root, "rows": rows, "paths": groups, "divergence": diverge}


# ---------------------------------------------------------------------- #
# call-site sweep: run a function with the arguments its real callers pass
# ---------------------------------------------------------------------- #

def _prepare_at(s, start):
    """Put a fresh session at an arbitrary address inside a caller (zeroed regs, roomy stack)."""
    m = s.m
    sp = (m.stack_top - 0x8000) & ~0xF
    m.sp = sp
    m.uc.reg_write(m.arch.FP, sp + 0x800)
    m.write_ptr(sp, s.hv.sentinel)
    m.pc = start
    s.builder.finalize()


def _site_start(db, site, back_blocks):
    """Start of the block containing `site`, walking up single-predecessor chains."""
    flow = db.flowchart(site)
    blocks = {b["start"]: b for b in flow["blocks"]}
    cur = next((b for b in flow["blocks"] if b["start"] <= site < b["end"]), None)
    if cur is None:
        return site, flow
    for _ in range(back_blocks):
        preds = cur.get("preds") or []
        if len(preds) != 1 or preds[0] not in blocks or preds[0] == cur["start"]:
            break
        cur = blocks[preds[0]]
    return cur["start"], flow


def callsites(db, func, max_sites=24, back_blocks=2, hooks=None, opts=None, sites=None):
    f = db.func(func, decompile_proto=True)
    target = f["start"]
    proto = f.get("proto") or {}
    pargs = proto.get("args") or []
    nargs = len(pargs) if (pargs and proto.get("source") in ("user", "hexrays")) else max(len(pargs), 4)
    if sites:
        site_list = [db.resolve1(x) for x in sites]
    else:
        xr = db.call("xrefs", targets=[target], direction="to", limit=max_sites * 4)[0]["refs"]
        site_list = [x["ea"] for x in xr if x["type"] in ("call", "call_far")][:max_sites]
    rows = []
    for site in site_list:
        row = {"site": site}
        try:
            start, flow = _site_start(db, site, back_blocks)
            row["from"] = start
            s = Session(db, hooks, dict({"auto_map": True}, **(opts or {}), trace_mem=False))
            s.func, s.proto = f, proto
            s.cc = cc_for(s.m, proto)
            _prepare_at(s, start)
            st = s.run(until=site, max_insns=200000)
            if st.reason != "reached":
                row["error"] = "did not reach the call (%s %s at 0x%x)" % (st.reason, st.detail or "", st.pc or 0)
                rows.append(row)
                continue
            code = s.m.read(site, 16)
            ins = next(s.m.arch.cs_lite.disasm(code, site), None)
            ret_addr = site + (ins.size if ins else 5)
            st, _ = s.step(1)  # execute the call itself -> callee entry (or hypervisor stub)
            from .cc import arg_kinds

            kinds = arg_kinds(proto, n=nargs, bits=s.m.arch.bits)
            vals = s.cc.read_args(s.m, kinds)
            row["args"] = [s.hv.fmt_value(v, pargs[i] if i < len(pargs) else {}, None) for i, v in enumerate(vals[:nargs])]
            before = {}
            for i, v in enumerate(vals[:nargs]):
                if isinstance(v, int) and s.m.region_of(v):
                    before[i] = s.m.try_read(v, 64)
            s.returned = False
            log0 = len(s.hv.log)
            st = s.run(until=ret_addr)
            if st.reason not in ("reached", "returned"):
                row["error"] = "callee did not return (%s %s)" % (st.reason, st.detail or "")
            rk = ret_kind(proto, s.m.arch.bits)
            rv = s.cc.get_return(s.m, rk)
            row["ret"] = s.hv.fmt_value(rv, proto.get("ret") or {}, None) if isinstance(rv, int) else rv
            if isinstance(rv, int):
                pv = s._preview(rv)
                if pv:
                    row["ret_points_to"] = pv
            outs = []
            for i, old in before.items():
                v = vals[i]
                new = s.m.try_read(v, 64)
                if new is not None and new != old:
                    txt = s.m.cstr(v, 200)
                    wtxt = s.m.cstr(v, 200, wide=True)
                    if txt and len(txt) > 1 and sum(32 <= ord(c) < 127 for c in txt) >= len(txt) * 0.9:
                        outs.append({"arg": i, "str": txt})
                    elif wtxt and len(wtxt) > 1 and all(32 <= ord(c) < 127 for c in wtxt):
                        outs.append({"arg": i, "wstr": wtxt})
                    else:
                        outs.append({"arg": i, "hex": new[:32].hex()})
            if outs:
                row["outputs"] = outs
            row["insns"] = s.tracer.icount
            row["apis"] = [e["api"] for e in s.hv.log[log0:]][:8]
        except Exception as e:  # noqa: BLE001
            row["error"] = "%s: %s" % (type(e).__name__, e)
        rows.append(row)
    syms = db.symbolize([r["site"] for r in rows])
    for r in rows:
        r["where"] = syms.get(r["site"])
    return {"func": f["name"], "proto": proto.get("decl"), "rows": rows}
