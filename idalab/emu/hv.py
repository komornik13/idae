"""Hypervisor layer: intercepts everything that leaves the emulated code.

* every import slot is pointed at a 16-byte stub in a private region; executing
  a stub traps here, the call is decoded with IDA's prototype, answered by a
  user hook / built-in model / default policy, logged, and returned from;
* internal functions can be hooked (skipped with a value) or observed;
* callback stubs and fake vtables can be handed to code as function pointers;
* syscalls and calls into unmapped memory are logged and answered too.
"""

import fnmatch
import re
import struct
from collections import Counter

from unicorn import UC_HOOK_CODE

from . import apimodels
from .cc import CDECL, STDCALL, arg_kinds, cc_for, cc_named, ret_kind
from .machine import EmuError

STUB = 16
_CRT = re.compile(r"^(msvcr|msvcp|ucrtbase|vcruntime|api-ms-win-crt|libc|msvcrt|libstdc|libgcc)", re.I)
_STATUS_NOT_IMPLEMENTED = 0xC0000002


class StopEmulation(Exception):
    def __init__(self, reason, detail=None):
        super().__init__(detail or reason)
        self.reason, self.detail = reason, detail


def _norm_mod(m):
    m = (m or "").lower().replace("\\", "/").split("/")[-1]
    return m[:-4] if m.endswith(".dll") else m


class Stub:
    __slots__ = ("idx", "addr", "module", "name", "proto", "kind", "spec", "model", "argc", "hits", "cc", "slot")

    def __init__(self, idx, addr, module, name, proto, kind):
        self.idx, self.addr, self.module, self.name, self.proto, self.kind = idx, addr, module, name, proto, kind
        self.spec = self.model = self.argc = self.cc = self.slot = None
        self.hits = 0

    @property
    def display(self):
        return "%s!%s" % (_norm_mod(self.module), self.name) if self.module else self.name


class CallCtx:
    """Argument / memory helper handed to models and `py` hooks (as `c`)."""

    def __init__(self, hv, stub, cc, kinds):
        self.hv, self.m, self.stub, self.cc = hv, hv.m, stub, cc
        self.kinds = list(kinds)
        self.sp = self.m.sp
        self.retaddr = self.m.read_ptr(self.sp)
        self.notes = []
        self._vals = None
        self.state = hv.state

    # ---- args ----
    def _ensure(self, n):
        if self._vals is None or len(self._vals) < n:
            kinds = self.kinds + ["int"] * max(0, n - len(self.kinds))
            self._vals = self.cc.read_args(self.m, kinds)

    def arg(self, i):
        self._ensure(i + 1)
        v = self._vals[i]
        return v if isinstance(v, float) else int(v) & self.m.arch.mask

    def u32(self, i):
        return self.arg(i) & 0xFFFFFFFF

    def i32(self, i):
        v = self.u32(i)
        return v - (1 << 32) if v >> 31 else v

    def sarg(self, i):
        return self.m.arch.signed(self.arg(i))

    def farg(self, i, double=True):
        if i < len(self.kinds) and self.kinds[i] in ("float", "double"):
            return self.arg(i)
        k = list(self.kinds) + ["int"] * max(0, i + 1 - len(self.kinds))
        k[i] = "double" if double else "float"
        return self.cc.read_args(self.m, k)[i]

    def str(self, i, limit=4096):
        return self.m.cstr(self.arg(i), limit)

    def wstr(self, i, limit=4096):
        return self.m.cstr(self.arg(i), limit, wide=True)

    # ---- memory ----
    def read(self, addr, n):
        return self.m.read(addr, n)

    def write(self, addr, data):
        self.m.write(addr, data)

    def rd(self, addr, size):
        return int.from_bytes(self.m.read(addr, size), "little")

    def wr(self, addr, size, v):
        self.m.write(addr, (int(v) & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))

    def ptr(self, addr):
        return self.m.read_ptr(addr)

    def wptr(self, addr, v):
        self.m.write_ptr(addr, v)

    def cstr(self, addr, wide=False, limit=4096):
        return self.m.cstr(addr, limit, wide=wide)

    def alloc(self, n, tag=None, align=16):
        return self.m.heap.alloc(n, tag=tag or self.stub.name, align=align)

    def alloc_str(self, s, wide=False, tag=None):
        data = s.encode("utf-16-le") + b"\0\0" if wide else s.encode("latin-1", "replace") + b"\0"
        p = self.alloc(len(data), tag=tag)
        self.m.write(p, data)
        return p

    def free(self, p):
        return self.m.heap.free(p)

    # ---- misc ----
    def set_last_error(self, v):
        self.m.write(self.m.teb_last_error, (int(v) & 0xFFFFFFFF).to_bytes(4, "little"))

    def last_error(self):
        return int.from_bytes(self.m.read(self.m.teb_last_error, 4), "little")

    def stop(self, reason, detail=None):
        raise StopEmulation(reason, detail)

    def note(self, s):
        self.notes.append(str(s))

    def emit(self, data):
        """Record program output (a decoded string or bytes)."""
        if isinstance(data, str):
            data = data.encode("latin-1", "replace")
        self.hv.output.append(bytes(data))

    def capture_write(self, dst, data, api=None):
        """Record a buffer the program wrote through an API, for the report (the 'hijack')."""
        self.hv.captures.append({"api": api or self.stub.display, "dst": int(dst), "len": len(data),
                                 "bytes": bytes(data), "caller": self.retaddr,
                                 "seq": self.hv.seq + 1})

    def tick(self, advance=True):
        if advance:
            self.state["tick"] = self.state.get("tick", 0x100000) + self.hv.tick_step
        return self.state.get("tick", 0x100000)

    @property
    def ptrsize(self):
        return self.m.arch.ptr

    @property
    def is64(self):
        return self.m.arch.bits == 64

    def describe_args(self, n=None):
        proto = self.stub.proto or {}
        pargs = proto.get("args") or []
        if n is None:
            n = len(pargs) if pargs else (self.stub.argc if self.stub.argc is not None else 4)
        out = []
        for i in range(min(n, 12)):
            meta = pargs[i] if i < len(pargs) else {}
            try:
                v = self.arg(i)
            except Exception:  # noqa: BLE001
                break
            out.append(self.hv.fmt_value(v, meta, name=meta.get("name")))
        return out


class Hypervisor:
    def __init__(self, m, db, hooks=None, opts=None, builder=None):
        self.m, self.db = m, db
        self.opts = opts or {}
        self.builder = builder
        self.base = m.hv_base
        self.size = 0x100000
        m.uc.mem_write(self.base, b"\xc3" * self.size)
        self.sentinel = self.base + self.size - STUB
        self.stubs = []
        self.by_key = {}
        self.log = []
        self.max_log = int(self.opts.get("max_api_log", 400))
        self.counts = Counter()
        self.unmodeled = Counter()
        self.state = {}
        self.modules = {}
        self.extern = {}
        self.internal = {}
        self.tick_step = int(self.opts.get("tick_step", 16))
        self.unknown_api = self.opts.get("unknown_api", "zero")  # zero | stop
        self.unknown_call = self.opts.get("unknown_call", "return")  # return | stop
        self.seq = 0
        self.installed = False
        self.tracer = None
        self._import_names = set()
        self.hooks = {}
        self.wild = []
        self.captures = []  # buffers seen by WriteProcessMemory / NtWriteVirtualMemory / hooks
        self.output = []    # bytes/text the program printed (printf/puts/WriteFile to std handles)
        self.streams = {}   # name -> fake stream object addr (data imports: cin/cout/...)
        self._fake_facet = None
        self._fake_vtable = None
        # syscall stubs (realistic ntdll bytes) live in the top slice of the region and are
        # allowed to execute; the generic dispatch hook below skips them.
        self.sc_lo = self.base + self.size - 0x20000
        self.sc_hi = self.base + self.size - STUB
        self.sentinel = self.sc_lo - STUB
        self._sc_cursor = self.sc_lo
        self._sc_stubs = {}  # name -> addr
        self.sc_by_addr = {}  # addr -> (name, ssn)
        self.hooks_lc = {}  # lowercased keys for case-insensitive API/glob/default matching
        for k, v in (hooks or {}).items():
            key = str(k).strip()
            spec = v if isinstance(v, dict) else {"ret": v}
            self.hooks[key] = spec            # original case, for symbol resolution (mangled names)
            self.hooks_lc[key.lower()] = spec
        m.uc.hook_add(UC_HOOK_CODE, self._on_stub, begin=self.base, end=self.base + self.size - 1)
        m.fault_handlers.append(self._on_fault)
        m.syscall_handler = self._on_syscall

    # ------------------------------------------------------------------ #
    # stubs
    # ------------------------------------------------------------------ #
    def _spec_for(self, module, name):
        if not self.hooks_lc or not name:
            return None
        mod = _norm_mod(module)
        keys = ["%s!%s" % (mod, name.lower()), name.lower()]
        for k in keys:
            if k in self.hooks_lc:
                return self.hooks_lc[k]
        for k, v in self.hooks_lc.items():
            if "*" in k or "?" in k:
                if fnmatch.fnmatch(keys[0], k) or fnmatch.fnmatch(keys[1], k):
                    return v
        return None

    def new_stub(self, module, name, proto=None, kind="import", spec=None, argc=None, cc=None):
        idx = len(self.stubs)
        addr = self.base + idx * STUB
        if addr >= self.sentinel:
            raise EmuError("hypervisor stub region full")
        st = Stub(idx, addr, module, name, proto, kind)
        st.spec = spec if spec is not None else self._spec_for(module, name)
        st.model, margc = apimodels.lookup(name)
        st.argc = argc if argc is not None else margc
        st.cc = cc
        self.stubs.append(st)
        return st

    def import_stub(self, module, name, proto=None):
        key = (_norm_mod(module), (name or "").lower())
        st = self.by_key.get(key)
        if st is None:
            if proto is None and name and not name.startswith("ord_") and self.installed:
                proto = self.db.named_proto(name)  # dynamic resolution: ask IDA's type libraries
            st = self.new_stub(module, name, proto, kind="import" if not self.installed else "dynamic")
            self.by_key[key] = st
        return st

    def callback_stub(self, name, spec=None, cc=None):
        return self.new_stub(None, name, None, kind="callback", spec=spec or {}, cc=cc).addr

    # libstdc++ stream globals are DATA imports (the objects live in libstdc++-6.dll); the exe
    # only has an IAT slot. Point it at a fake stream object so main's inline accesses (flags,
    # locale/ctype facet) don't fault; the actual I/O goes through the hooked getline/operator<<.
    DATA_IMPORTS = {"_zst3cin", "_zst4cout", "_zst4cerr", "_zst4clog",
                    "_zst4wcin", "_zst5wcout", "_zst5wcerr", "_zst5wclog"}

    def install_imports(self):
        for imp in self.db.imports:
            name = imp["name"] or "ord_%d" % imp["ord"]
            if imp["kind"] == "slot" and name.lower() in self.DATA_IMPORTS:
                self.m.write_ptr(imp["ea"], self._make_stream(name))
                self._import_names.add(name.lower())
                continue
            st = self.import_stub(imp["module"], name, imp.get("proto"))
            st.slot = imp["ea"]
            self._import_names.add(name.lower())
            if imp["kind"] == "slot":
                self.m.write_ptr(imp["ea"], st.addr)
            else:
                self.extern[imp["ea"]] = st
        self.installed = True
        if self.extern:
            lo, hi = min(self.extern), max(self.extern)
            self.m.uc.hook_add(UC_HOOK_CODE, self._on_extern, begin=lo, end=hi)
        if self.m.arch.bits == 32:
            # WoW64 syscall gate: call dword ptr fs:[0C0h]
            gate = self.new_stub(None, "wow64_syscall", None, kind="wow64", spec={})
            self.m.write_ptr(self.m.teb_base + 0xC0, gate.addr)

    def _make_stream(self, name):
        """Allocate a fake basic_istream/ostream object for a data-import stream symbol.

        Layout is best-effort for the libstdc++ (GCC Itanium) ABI: a zeroed block with the
        object placed past a zero guard (so ``*(obj - 3)`` virtual-base-offset reads give 0,
        i.e. the ios_base subobject is the object itself), and every word of the body pointed
        at a shared fake ``ctype<char>`` facet whose widen fast-path is pre-cached
        (``_M_widen_ok`` byte set, cached ``'\\n'``). That keeps getline's inline delimiter
        widen and the ``setf``/flag reads from faulting; real I/O is done by the hooked
        getline/operator>>/operator<< models."""
        m = self.m
        p = m.arch.ptr
        if self._fake_vtable is None:
            # a `ret` stub in the (executable) heap, and a vtable whose every slot points at it,
            # so any inline virtual call (stream vtable, ctype::do_widen, streambuf) just returns
            # instead of jumping through a null/garbage pointer. Real I/O is done by the hooks.
            ret_stub = m.heap.alloc(16, tag="ret_stub")
            m.uc.mem_write(ret_stub, b"\xc3" * 16)
            vt = m.heap.alloc(0x800, tag="fake_vtable")
            m.uc.mem_write(vt, m.arch.pack(ret_stub) * (0x800 // p))
            self._fake_vtable = vt
        # Self-referential object: word 0 is the ret-stub vtable; every other word points back at
        # the object itself. So however deep the code chases pointers (stream -> locale -> facet ->
        # ...) it stays on a mapped object, and any `call [[obj]+k]` lands on a ret stub. The guard
        # region before the object makes *(obj - n) virtual-base-offset reads come out 0.
        blk = m.heap.alloc(0x800, tag="stream:" + name)
        m.uc.mem_write(blk, bytes(0x800))
        obj = blk + 0x100
        m.write_ptr(obj, self._fake_vtable)
        for off in range(p, 0x600, p):
            m.write_ptr(obj + off, obj)
        self.streams[name.lower()] = obj
        self._fake_facet = obj
        return obj

    def install_hooks(self):
        """Resolve hook keys that are not imports / syscalls to internal functions."""
        unresolved = []
        for key, spec in self.hooks.items():
            if key == "*" or key.startswith("syscall:") or "*" in key or "?" in key:
                continue
            name = key.split("!")[-1]
            if name.lower() in self._import_names or (("!" in key) and not key.startswith("0x")):
                continue
            unresolved.append(key)
        if not unresolved:
            return
        res = self.db.call("resolve", exprs=unresolved)
        for key in unresolved:
            ea = res.get(key)
            if not isinstance(ea, int):
                if apimodels.lookup(key)[0] is not None:
                    continue  # names a model only reachable dynamically (GetProcAddress)
                # an optional hook for a symbol this binary doesn't have: note it, don't abort
                self.m.notes.append("hook target '%s' not found (neither an import nor a resolvable symbol); ignored" % key)
                continue
            self.hook_internal(ea, self.hooks[key], key)

    def hook_internal(self, ea, spec, name=None):
        proto = None
        try:
            proto = self.db.proto_for(ea, decompile=False)
        except Exception:  # noqa: BLE001
            pass
        st = Stub(-1, ea, None, name or ("sub_%x" % ea), proto, "internal")
        st.spec = spec
        st.model, st.argc = apimodels.lookup(spec.get("model")) if spec.get("model") else (None, None)
        self.internal[ea] = st
        self.m.uc.hook_add(UC_HOOK_CODE, self._on_internal, begin=ea, end=ea)

    # ------------------------------------------------------------------ #
    # modules
    # ------------------------------------------------------------------ #
    def module_handle(self, name):
        if not name:
            return self.m.imagebase
        n = _norm_mod(name)
        root = _norm_mod(self.m.meta.get("root") or "")
        if n == root or n == root.rsplit(".", 1)[0]:
            return self.m.imagebase
        h = self.modules.get(n)
        if h is None:
            h = self.m.mod_base + len(self.modules) * 0x10000
            self.modules[n] = h
            hdr = bytearray(0x200)
            hdr[0:2] = b"MZ"
            struct.pack_into("<I", hdr, 0x3C, 0x80)
            hdr[0x80:0x84] = b"PE\0\0"
            self.m.write(h, bytes(hdr))
        return h

    def module_name(self, handle):
        if handle == self.m.imagebase:
            return self.m.meta.get("root")
        for n, h in self.modules.items():
            if h == handle:
                return n
        return None

    def proc_address(self, handle, name):
        """GetProcAddress: real address for our own exports, otherwise a dynamic stub."""
        if isinstance(name, int):
            name = "ord_%d" % name
        if handle == self.m.imagebase:
            try:
                ea = self.db.resolve1(name)
                if ea:
                    return ea
            except Exception:  # noqa: BLE001
                pass
        if name and (name.startswith("Nt") or name.startswith("Zw")):
            sc = self.syscall_stub(name)
            if sc is not None:
                return sc
        mod = self.module_name(handle) or "unknown"
        return self.import_stub(mod, name).addr

    def syscall_stub(self, name):
        """Return a pointer to realistic ntdll stub bytes for an Nt*/Zw* export.

        Bytes are ``4C 8B D1 B8 <ssn> 00 00 0F 05 C3`` (mov r10,rcx; mov eax,ssn; syscall; ret)
        with the real syscall number, so a program that reads the stub to build an indirect
        syscall finds a valid number, and executing the stub traps to our syscall handler."""
        from . import winsyscalls

        ssn = winsyscalls.ssn_for(name)
        if ssn is None:
            return None
        if name in self._sc_stubs:
            return self._sc_stubs[name]
        if self._sc_cursor + 16 > self.sc_hi:
            return None
        addr = self._sc_cursor
        self._sc_cursor += 16
        code = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", ssn) + b"\x0f\x05\xc3"
        self.m.uc.mem_write(addr, code.ljust(16, b"\x90"))
        self._sc_stubs[name] = addr
        self.sc_by_addr[addr] = (name, ssn)
        return addr

    # ------------------------------------------------------------------ #
    # dispatch
    # ------------------------------------------------------------------ #
    def _cc_for_stub(self, st):
        if st.cc:
            return cc_named(st.cc) if isinstance(st.cc, str) else st.cc
        if st.spec and st.spec.get("cc"):
            return cc_named(st.spec["cc"])
        if self.m.arch.bits == 64:
            return cc_for(self.m)
        if st.proto:
            return cc_for(self.m, st.proto)
        if st.kind in ("callback", "vslot"):
            return CDECL if st.kind == "callback" else cc_named("thiscall")
        return CDECL if _CRT.match(st.module or "") or st.kind == "internal" else STDCALL

    def _on_stub(self, uc, addr, size, ud):
        if addr == self.sentinel or addr >= self.sc_lo:
            return  # root return address, or a syscall stub that is allowed to execute
        idx = (addr - self.base) // STUB
        if idx >= len(self.stubs) or self.stubs[idx].addr != addr:
            self.m.request_stop("fault", detail="jump into hypervisor region at 0x%x" % addr)
            return
        self.dispatch(self.stubs[idx])

    def _on_extern(self, uc, addr, size, ud):
        st = self.extern.get(addr)
        if st is not None:
            self.dispatch(st)

    def _on_internal(self, uc, addr, size, ud):
        st = self.internal.get(addr)
        if st is None:
            return
        if st.spec.get("observe"):
            cc = self._cc_for_stub(st)
            ctx = CallCtx(self, st, cc, arg_kinds(st.proto, bits=self.m.arch.bits))
            self._record(st, ctx, None, "observe")
            if self.tracer:
                self.tracer.mark_observe(ctx.retaddr, st.name)
            return
        self.dispatch(st)

    def _record(self, st, ctx, ret, how, extra=None):
        self.seq += 1
        st.hits += 1
        self.counts[st.display] += 1
        if how == "unmodeled":
            self.unmodeled[st.display] += 1
        if len(self.log) >= self.max_log:
            return None
        e = {"seq": self.seq, "api": st.display, "kind": st.kind, "how": how, "caller": ctx.retaddr,
             "args": ctx.describe_args()}
        if ret is not None:
            e["ret"] = ret
        if ctx.notes:
            e["notes"] = ctx.notes
        if extra:
            e.update(extra)
        if self.tracer:
            e["depth"] = self.tracer.depth
            e["insn"] = self.tracer.icount
        self.log.append(e)
        return e

    def _invoke(self, st, cc):
        """Resolve a call's return value + side effects and record it. Returns (ret, rkind) or
        None if a StopEmulation fired (the run is already being stopped)."""
        m = self.m
        kinds = arg_kinds(st.proto, n=st.argc, bits=m.arch.bits)
        ctx = CallCtx(self, st, cc, kinds)
        rkind = ret_kind(st.proto, m.arch.bits)
        how, ret = None, None
        spec = st.spec or {}
        try:
            if spec:
                ret, how = self._apply_spec(st, spec, ctx)
            if how is None and st.model is not None:
                ret, how = st.model(ctx), "model"
            if how is None:
                default = self.hooks_lc.get("*")
                if default:
                    ret, how = self._apply_spec(st, default, ctx)
                if how is None:
                    if self.unknown_api == "stop" and st.kind in ("import", "dynamic", "syscall"):
                        raise StopEmulation("unmodeled_api", "%s called (unknown_api=stop)" % st.display)
                    ret, how = 0, "unmodeled"
            if spec.get("writes"):
                self._apply_writes(spec["writes"], ctx)
            if isinstance(ret, float) and rkind == "int":
                rkind = "double"
        except StopEmulation as s:
            self._record(st, ctx, None, "stop", {"stop": s.reason})
            m.request_stop(s.reason, detail=s.detail or st.display)
            return None, None
        self._record(st, ctx, ret if not isinstance(ret, float) else round(ret, 9), how)
        return (ret if ret is not None else 0), rkind, kinds

    def dispatch(self, st):
        m = self.m
        cc = self._cc_for_stub(st)
        r = self._invoke(st, cc)
        if r[0] is None and r[1] is None:
            return
        ret, rkind, kinds = r
        cleanup = None
        if cc.callee_cleans:
            if st.proto is None and st.argc is None:
                if st.kind not in ("callback",):
                    m.notes.append("x86: arg count of %s unknown; assumed 0 stack bytes (set hook 'argc')" % st.display)
                cleanup = 0
        cc.do_return(m, ret, rkind, cleanup=cleanup, arg_kinds=kinds)

    def _value(self, v, label):
        if self.builder is not None:
            return self.builder.scalar(v, label=label)
        if isinstance(v, str):
            return int(v, 0)
        return v

    def _apply_spec(self, st, spec, ctx):
        if spec.get("stop"):
            raise StopEmulation("hook_stop", "%s called" % st.display)
        if spec.get("argc") is not None:
            st.argc = int(spec["argc"])
        if spec.get("note"):
            ctx.note(spec["note"])
        if "py" in spec:
            ns = {"c": ctx, "ret": None, "struct": struct, "stop": ctx.stop}
            exec(spec["py"], ns)  # noqa: S102 - local analyst-provided hook
            return ns.get("ret", 0), "py"
        if "rets" in spec:
            seq = spec["rets"]
            v = seq[min(st.hits, len(seq) - 1)] if seq else 0
            return self._value(v, st.name + ".ret"), "hook"
        if "ret" in spec:
            return self._value(spec["ret"], st.name + ".ret"), "hook"
        if spec.get("model"):
            fn, _ = apimodels.lookup(spec["model"])
            if fn is None:
                raise StopEmulation("bad_hook", "unknown model '%s'" % spec["model"])
            return fn(ctx), "model"
        if spec.get("skip") or st.kind in ("internal", "callback", "vslot"):
            return spec.get("ret", 0), "hook"
        return None, None

    def _apply_writes(self, writes, ctx):
        for w in writes:
            if "arg" in w:
                base = ctx.arg(int(w["arg"]))
                if w.get("deref"):
                    base = self.m.read_ptr(base)
                addr = base + int(w.get("off", 0))
            elif "at" in w:
                addr = self.builder.address(w["at"]) if self.builder else int(w["at"], 0)
            else:
                raise StopEmulation("bad_hook", "write needs 'arg' or 'at'")
            if self.builder is None:
                raise StopEmulation("bad_hook", "writes need a spec builder")
            self.builder.write_value(addr, w, label="%s.write" % ctx.stub.name)

    # ------------------------------------------------------------------ #
    # syscalls / wild calls
    # ------------------------------------------------------------------ #
    def _on_syscall(self):
        """A `syscall` executed (x64) — in our stub, a program's hand-built thunk, or inline.

        Map eax to an Nt* name, then run the same hook/model path a named import would, with
        the syscall convention (arg1 in r10). The number is answered in rax; the following
        `ret`/`sysret` returns to the caller, so we touch neither the stack nor PC."""
        from . import winsyscalls

        m = self.m
        num = m.uc.reg_read(m.arch.RET) & 0xFFFFFFFF
        name = winsyscalls.name_for(num)
        # explicit syscall:N hook wins over the name-based model
        spec = (self.hooks_lc.get("syscall:%d" % num) or self.hooks_lc.get("syscall:0x%x" % num)
                or self.hooks_lc.get("syscall:*"))
        if spec and spec.get("stop"):
            m.request_stop("syscall", detail="syscall 0x%x (%s)" % (num, name or "?"))
            return
        if m.arch.bits != 64:
            # 32-bit sysenter: just answer "not implemented" and log
            self._log_raw_syscall(num, name)
            m.uc.reg_write(m.arch.RET, _STATUS_NOT_IMPLEMENTED)
            return
        proto = None
        if name:
            try:
                proto = self.db.named_proto(name)
            except Exception:  # noqa: BLE001
                proto = None
        st = Stub(-1, m.pc, None, name or "syscall_0x%x" % num, proto, "syscall")
        st.spec = spec if spec else self._spec_for(None, name) if name else None
        if name:
            st.model, margc = apimodels.lookup(name)
            if st.model is None and name.startswith("Zw"):
                st.model, margc = apimodels.lookup("Nt" + name[2:])
            st.argc = margc
        r = self._invoke(st, cc_named("syscall"))
        if r[0] is None and r[1] is None:
            return  # stopped
        ret, rkind = r[0], r[1]
        from .cc import SYSCALL

        SYSCALL.set_return(m, ret, rkind if rkind != "void" else "int")

    def _log_raw_syscall(self, num, name):
        self.seq += 1
        self.counts["syscall 0x%x (%s)" % (num, name or "?")] += 1
        if len(self.log) < self.max_log:
            self.log.append({"seq": self.seq, "api": "syscall 0x%x %s" % (num, name or ""), "kind": "syscall",
                             "how": "default", "caller": self.m.pc, "args": [],
                             "depth": self.tracer.depth if self.tracer else None})

    def _looks_like_return(self, addr):
        if not addr or not self.m.in_image(addr):
            return False
        b = self.m.try_read(addr - 7, 7)
        if not b:
            return False
        for back in (2, 3, 5, 6, 7):
            for insn in self.m.arch.cs_lite.disasm(b[7 - back:], addr - back):
                if insn.address + insn.size == addr and insn.mnemonic == "call":
                    return True
                break
        return False

    def _on_fault(self, fault):
        m = self.m
        # A call/jump through a null or non-executable pointer (fetch of unmapped memory, or of the
        # read/write-only low guard) that returns to a real call site: treat it as a no-op call that
        # returns 0 (a virtual call on a partially-faked C++ object, an unresolved import, etc.).
        if fault.get("kind") not in ("fetch_unmapped", "fetch_prot") or self.unknown_call != "return":
            return False
        target = fault.get("pc")
        try:
            ret = m.read_ptr(m.sp)
        except Exception:  # noqa: BLE001
            return False
        if not self._looks_like_return(ret):
            return False
        st = Stub(-1, target, None, "<unmapped 0x%x>" % target, None, "wild")
        cc = cc_for(m)
        ctx = CallCtx(self, st, cc, ["int"] * 4)
        self._record(st, ctx, 0, "wild_call")
        self.wild.append({"target": target, "caller": ret})
        m.uc.reg_write(m.arch.RET, 0)
        m.sp = m.sp + m.arch.ptr
        m.pc = ret
        return True

    # ------------------------------------------------------------------ #
    # formatting
    # ------------------------------------------------------------------ #
    def fmt_value(self, v, meta=None, name=None):
        meta = meta or {}
        prefix = (name + "=") if name else ""
        if isinstance(v, float):
            return prefix + repr(round(v, 9))
        size = meta.get("size") or self.m.arch.ptr
        if not meta.get("ptr") and size and size < self.m.arch.ptr:
            v &= (1 << (size * 8)) - 1
        s = None
        kind = meta.get("str")
        if v and kind in ("a", "w"):
            txt = self.m.cstr(v, 160, wide=(kind == "w"))
            if txt is not None:
                s = '%s"%s"' % ("L" if kind == "w" else "", txt.replace("\n", "\\n")[:160])
        if s is None and v and (meta.get("ptr") or v > 0xFFFF):
            reg = self.m.region_of(v)
            if reg:
                s = "0x%x" % v
                if reg in ("heap", "stack", "hv"):
                    if reg == "hv":
                        idx = (v - self.base) // STUB
                        if 0 <= idx < len(self.stubs):
                            s += " <%s>" % self.stubs[idx].display
                    else:
                        txt = self.m.cstr(v, 48)
                        if txt and len(txt) >= 3 and all(32 <= ord(ch) < 127 for ch in txt):
                            s += ' "%s"' % txt
                elif reg == "image":
                    txt = self.m.cstr(v, 48)
                    if txt and len(txt) >= 2 and all(32 <= ord(ch) < 127 for ch in txt):
                        s += ' "%s"' % txt
                else:
                    s += " (%s)" % reg
        if s is None:
            sv = self.m.arch.signed(v, (size if size and not meta.get("ptr") else self.m.arch.ptr) * 8)
            s = str(sv) if -0x10000 < sv < 0x10000 else "0x%x" % v
        return prefix + s
