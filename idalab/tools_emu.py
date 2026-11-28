"""Emulation tools: one-shot calls, input probing, interactive sessions."""

import threading
import time
from collections import OrderedDict
from typing import Annotated, Literal, Optional, Union

from .emu import apimodels, report
from .emu.machine import EmuError
from .emu.session import Session, callsites, probe
from .mcp import ToolError

Addr = Union[str, int]

ARGS_DOC = ("positional argument specs: 5 | '0x10' | 'g_name' | 1.5 | {'str':'..'} | {'wstr':'..'} | "
            "{'bytes':'hex','size':n} | {'alloc':n} | {'u32':v|[..]} | {'ptr':spec} | {'array':[..],'elem':'ptr'} | "
            "{'struct':'Type','fields':{..}} | {'object':{'size':n,'vtable':16,'fields':{'0x10':v}}} | "
            "{'stub':{'ret':1}} | {'int':v} {'float':v} {'double':v}. Dicts allocate memory and pass a pointer.")
MEM_DOC = ("writes applied before the call: [{'at':'g_mode','u32':3}, {'at':'[g_ptr]+0x10','u64':5}, "
           "{'at':'$arg0+8','ptr':{'str':'x'}}, {'at':'0x1400..','bytes':'90 90'}]")
HOOKS_DOC = ("{'kernel32!GetTickCount': {'ret': 1000}, 'IsDebuggerPresent': 1, 'sub_1400123': {'ret': 0} (skip internal "
             "func), 'sub_1400456': {'observe': true}, 'ReadFile': {'ret': 1, 'writes': [{'arg':1,'bytes':'7f454c46'}, "
             "{'arg':3,'u32':4}]}, 'CreateFileW': {'py': \"ret = 0x44 if 'cfg' in c.wstr(0) else -1\"}, "
             "'GetTickCount': {'rets': [0, 5000]}, 'syscall:0x18': {'ret': 0}, '*': {'ret': 1} (default for unmodeled), "
             "'X': {'stop': true}}")
OPTS_DOC = ("max_insns (2e6), timeout_ms (20000), auto_map (map zero pages on wild reads/writes instead of faulting; "
            "needed to emulate a whole C++ main), unknown_api ('zero'|'stop'), unknown_call ('return'|'stop' for calls "
            "into unmapped memory), stdin (bytes/str fed to the program's stdin: ReadFile/getline/scanf/cin>>), "
            "stdin_int_base (10 or 16 to force the base for cin>>int; default auto), init (true: run CRT/C++ global "
            "constructors before the call), branch_funcs (extra functions whose branches get operand capture), "
            "trace_mem (true), avx (true), decompile_proto (true), tick_step (16 ms per clock read)")


def register(srv, bridge):
    sessions = OrderedDict()
    lock = threading.Lock()

    def db():
        return bridge.db()

    def keep(s):
        with lock:
            sessions[s.id] = s
            while len(sessions) > 24:
                sessions.popitem(last=False)
        return s

    def get(sid):
        with lock:
            s = sessions.get(sid)
        if s is None:
            raise ToolError("no session '%s' (live: %s)" % (sid, ", ".join(sessions) or "none"))
        return s

    def wrap(fn):
        try:
            return fn()
        except EmuError as e:
            raise ToolError(str(e))

    # ------------------------------------------------------------------ #
    @srv.tool()
    def emu_call(func: Annotated[Addr, "function name or address"],
                 args: Annotated[Optional[list], ARGS_DOC] = None,
                 memory: Annotated[Optional[list], MEM_DOC] = None,
                 hooks: Annotated[Optional[dict], HOOKS_DOC] = None,
                 regs: Annotated[Optional[dict], "initial registers, e.g. {'r12': '0x10'}"] = None,
                 options: Annotated[Optional[dict], OPTS_DOC] = None,
                 detail: Literal["brief", "normal", "full"] = "normal",
                 keep_session: Annotated[bool, "keep the session for emu_inspect afterwards"] = False) -> str:
        """Emulate one call of a function (x86/x64, Unicorn + AVX2 fallback) and report what it did.

        Memory comes lazily from the IDB; imports go through a hypervisor layer (built-in models for ~300
        Win32/CRT APIs, see emu_models; anything else returns 0 and is flagged 'unmodeled'). The report has:
        return value (+ what it points to), stop reason, external/API call log with decoded args, internal call
        summary, every conditional branch of the function with taken/not-taken counts and the operand values
        that decided it, block coverage vs IDA's CFG (uncovered blocks + which branch must flip to reach them),
        globals read/written, changed argument buffers, and field offsets touched inside pointer args."""
        def run():
            s = Session(db(), hooks, options)
            s.prepare(func, args, memory, regs)
            s.run()
            res = s.result()
            if keep_session:
                keep(s)
            return report.format_call(res, detail)
        return wrap(run)

    @srv.tool()
    def emu_probe(func: Addr,
                  args: Annotated[Optional[list], "base args (same spec as emu_call)"] = None,
                  vary: Annotated[Optional[dict], "{arg_index: [values...]} -> cartesian product over base args, e.g. {'0': [-1, 0, 5, 101]}"] = None,
                  variants: Annotated[Optional[list], "explicit variants: list of arg lists, or {'args':[..],'memory':[..],'hooks':{..}}"] = None,
                  memory: Annotated[Optional[list], "writes for every variant (see emu_call)"] = None,
                  hooks: Annotated[Optional[dict], "hooks for every variant (see emu_call)"] = None,
                  regs: Optional[dict] = None,
                  options: Optional[dict] = None) -> str:
        """Run a function over many inputs (<=64) and compare: return value, stop reason, path taken.
        Variants that follow the same branch decisions share a path letter; the report shows exactly which
        branch (with its condition) separates each path from path A. Great for 'what input reaches X?'."""
        return wrap(lambda: report.format_probe(probe(db(), func, args, variants, vary, memory, hooks, regs, options)))

    @srv.tool()
    def emu_session(action: Literal["new", "list", "close", "result"],
                    session: Annotated[Optional[str], "session id (close/result)"] = None,
                    func: Annotated[Optional[Addr], "new: function to call"] = None,
                    args: Annotated[Optional[list], "new: " + ARGS_DOC] = None,
                    memory: Optional[list] = None,
                    hooks: Optional[dict] = None,
                    regs: Optional[dict] = None,
                    options: Optional[dict] = None,
                    breakpoints: Annotated[Optional[list[Addr]], "new: breakpoints to set"] = None,
                    detail: Literal["brief", "normal", "full"] = "normal") -> str:
        """Interactive emulation. 'new' prepares a call (stopped at the function entry; nothing runs yet), then
        use emu_run to run/step, emu_inspect to read/modify state, 'result' for the full report so far."""
        if action == "list":
            with lock:
                items = list(sessions.values())
            if not items:
                return "no sessions"
            return "\n".join("%s  %s  pc=0x%x  insns=%d  %s  age %ds" % (
                s.id, s.func["name"] if s.func else "?", s.m.pc, s.tracer.icount,
                "returned" if s.returned else (s.stops[-1].reason if s.stops else "not started"),
                time.time() - s.created) for s in items)
        if action == "close":
            with lock:
                sessions.pop(session or "", None)
            return "closed %s" % session
        if action == "result":
            s = get(session)
            with s.lock:
                return report.format_call(s.result(), detail)
        if func is None:
            raise ToolError("new needs func")

        def make():
            s = Session(db(), hooks, options)
            s.prepare(func, args, memory, regs)
            for b in breakpoints or []:
                s.m.add_breakpoint(s.builder.address(b))
            keep(s)
            return "session %s: %s at entry %s, sp=0x%x, %d args prepared%s" % (
                s.id, s.func["name"], hex(s.func["start"]), s.m.sp, len(s.args),
                "; breakpoints: " + ", ".join(str(b) for b in breakpoints) if breakpoints else "")
        return wrap(make)

    @srv.tool()
    def emu_run(session: str,
                until: Annotated[Optional[Addr], "stop when PC reaches this address (default: function return)"] = None,
                step: Annotated[Optional[int], "single-step N instructions and list them with register changes"] = None,
                breakpoints: Annotated[Optional[list[Addr]], "add breakpoints before running"] = None,
                clear_breakpoints: Annotated[Optional[list[Addr]], "remove breakpoints"] = None,
                max_insns: Optional[int] = None,
                timeout_ms: Optional[int] = None) -> str:
        """Continue a session: run to return / `until` / a breakpoint, or single-step `step` instructions."""
        s = get(session)

        def go():
            for b in clear_breakpoints or []:
                s.m.del_breakpoint(s.builder.address(b))
            if step:
                st, lines = s.step(min(int(step), 500))
                syms = s.db.symbolize([ln["ea"] for ln in lines if s.m.in_image(ln["ea"])])
                out = ["stepped %d -> %s at %s" % (len(lines), st.reason, hex(s.m.pc))]
                for ln in lines:
                    ch = " ".join("%s=%s" % (k, hex(v)) for k, v in ln["changes"].items())
                    out.append("  %-14s %-40s %s" % (syms.get(ln["ea"]) or hex(ln["ea"]), ln["insn"], ch))
                return "\n".join(out)
            st = s.run(until=until, max_insns=max_insns, timeout_ms=timeout_ms, breakpoints=breakpoints)
            res = s.result()
            if st.reason == "returned":
                return report.format_call(res, "normal")
            lines = ["stopped: %s" % report.stop_line(res),
                     "insns so far: %d" % s.tracer.icount,
                     "regs: " + " ".join("%s=0x%x" % kv for kv in s.m.gprs().items())]
            if s.tracer.frames:
                lines.append("call stack: " + " <- ".join(hex(f.callee) for f in reversed(s.tracer.frames[-10:])))
            new_api = res.get("api", [])[-8:]
            if new_api:
                lines.append("last external calls: " + "; ".join("%s(%s)" % (e["api"], ", ".join(e.get("args") or [])) for e in new_api))
            return "\n".join(lines)
        return wrap(go)

    @srv.tool()
    def emu_inspect(session: str,
                    read: Annotated[Optional[list], "[{'at': expr, 'size': 64, 'as': 'hex|str|wstr|u32|u64|ptr'}]; expr may use regs like 'rcx+0x10' or '[rsp+8]'"] = None,
                    write: Annotated[Optional[list], "memory writes, same format as emu_call memory"] = None,
                    set_regs: Annotated[Optional[dict], "{'rax': 1, 'xmm0': 1.5}"] = None,
                    stack: Annotated[int, "dump N stack slots"] = 8) -> str:
        """Read/modify a session's registers and memory (emulated view, includes heap/stack)."""
        s = get(session)

        def go():
            m = s.m
            b = s.builder
            regs = m.gprs()
            for k, v in regs.items():
                b.refs[k] = v
            out = []
            for k, v in (set_regs or {}).items():
                m.set_reg(k, v if isinstance(v, float) else b.scalar(v, "reg"))
            if write:
                done = b.memory(write)
                out.append("wrote: " + ", ".join("%s (%d bytes @0x%x)" % (e, n, a) for a, n, e in done))
            regs = m.gprs()
            out.append("pc=0x%x  " % m.pc + " ".join("%s=0x%x" % kv for kv in regs.items()))
            for k, v in regs.items():
                b.refs[k] = v
            for r in read or []:
                addr = b.address(_regexpr(r["at"], regs))
                size = int(r.get("size", 64))
                kind = r.get("as", "hex")
                raw = m.try_read(addr, size)
                if raw is None:
                    out.append("%s (0x%x): unmapped" % (r["at"], addr))
                    continue
                if kind == "str":
                    out.append('%s (0x%x): "%s"' % (r["at"], addr, m.cstr(addr, size)))
                elif kind == "wstr":
                    out.append('%s (0x%x): L"%s"' % (r["at"], addr, m.cstr(addr, size, wide=True)))
                elif kind in ("u32", "u64", "ptr"):
                    n = 4 if kind == "u32" else (8 if kind == "u64" else m.arch.ptr)
                    vals = [int.from_bytes(raw[i:i + n], "little") for i in range(0, len(raw) - n + 1, n)]
                    out.append("%s (0x%x): %s" % (r["at"], addr, " ".join(hex(v) for v in vals)))
                else:
                    for i in range(0, len(raw), 16):
                        row = raw[i:i + 16]
                        out.append("0x%x  %-48s %s" % (addr + i, row.hex(" "), "".join(chr(c) if 32 <= c < 127 else "." for c in row)))
            if stack:
                sp = m.sp
                vals = []
                for i in range(stack):
                    v = m.try_read(sp + i * m.arch.ptr, m.arch.ptr)
                    vals.append("[sp+0x%x]=%s" % (i * m.arch.ptr, hex(int.from_bytes(v, "little")) if v else "?"))
                out.append("stack: " + " ".join(vals))
            return "\n".join(out)
        return wrap(go)

    @srv.tool()
    def emu_callsites(func: Annotated[Addr, "function whose callers to replay"],
                      max_sites: int = 24,
                      sites: Annotated[Optional[list[Addr]], "only these call-site addresses"] = None,
                      back_blocks: Annotated[int, "also emulate up to N single-predecessor blocks before the call"] = 2,
                      hooks: Optional[dict] = None,
                      options: Optional[dict] = None) -> str:
        """Replay a function at each of its call sites with the arguments the binary really passes: emulates the
        caller's code leading to the call (from the containing basic block, walking back through
        single-predecessor blocks), then the call itself. Reports decoded args, return value and argument
        buffers the call changed -- e.g. decrypt every obfuscated string, resolve every hashed import, list every
        key a config getter is asked for. Wild accesses are auto-mapped (registers set further back are 0)."""
        return wrap(lambda: report.format_callsites(callsites(db(), func, max_sites, back_blocks, hooks, options, sites)))

    @srv.tool(read_only=True)
    def emu_models(filter: Annotated[Optional[str], "substring"] = None) -> str:
        """Names of the built-in API models used by the emulator's hypervisor layer."""
        names = sorted(n for n in apimodels.MODELS if not filter or filter.lower() in n)
        return "%d models: %s" % (len(names), ", ".join(names))


def _regexpr(expr, regs):
    """Allow register names inside address expressions ('rcx+0x10', '[rsp+8]')."""
    if not isinstance(expr, str):
        return expr
    import re

    def sub(mo):
        t = mo.group(0)
        return hex(regs[t]) if t in regs else t

    return re.sub(r"\b[a-z]{2,3}\d{0,2}\b", sub, expr)
