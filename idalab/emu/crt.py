"""Run a module's C/C++ global constructors inside an existing emulated machine.

Static initializers (e.g. the ones that build std::cin / std::cout) are normally run by the
CRT before main.  Three table formats are handled, all walked and called as ``void f()``:

* ``_initterm(first, last)`` / ``_initterm_e`` call sites.  The table bounds are recovered
  statically by a small register/stack dataflow over the instructions before the call.
* MSVC ``__xc_a`` .. ``__xc_z`` (or a ``.CRT`` section) range.
* MinGW ``__CTOR_LIST__``: ``[-1, fn, fn, ..., 0]``, run in reverse like libgcc does.

If none of those is found, the module entry is emulated with a code hook on the
``_initterm`` thunks to capture the table bounds at run time.
"""

import re

from unicorn import UC_HOOK_CODE

_REGS = {"rax", "eax", "rcx", "ecx", "rdx", "edx", "rbx", "ebx", "rsi", "esi", "rdi", "edi",
         "rbp", "ebp", "rsp", "esp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
_ENTRY_NAMES = ("start", "_start", "mainCRTStartup", "__tmainCRTStartup", "__mingw_CRTStartup")


def _key(reg):
    """Canonical register key so that rcx / ecx share one slot."""
    return reg[1:] if len(reg) == 3 and reg[0] in "re" else reg


def _resolve(db, name):
    try:
        return db.resolve1(name)
    except Exception:  # noqa: BLE001
        return None


def _seg_type(m, addr):
    seg = m.segment_of(addr)
    return seg[3] if seg else None


def _operand_value(db, m, text, lea=False):
    """Value of a non-register operand: a symbol's address, or the pointer stored at it."""
    t = text.strip()
    if not t:
        return None
    mem = bool(re.search(r"\b(cs|ds):|\bptr\b|\[", t)) and not lea
    name = re.sub(r"\b(qword|dword|word|byte|ptr|offset|cs|ds)\b:?", "", t).strip(" []")
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", name):
        ea = int(name, 16) if name.lower().startswith("0x") else int(name)
    elif re.fullmatch(r"[A-Za-z_.$?@][\w.$?@]*(\+0x[0-9a-fA-F]+)?", name):
        off = 0
        if "+" in name:
            name, o = name.split("+", 1)
            off = int(o, 16)
        base = _resolve(db, name)
        if base is None:
            return None
        ea = base + off
    else:
        return None
    if not mem:
        return ea
    try:
        return m.read_ptr(ea)
    except Exception:  # noqa: BLE001
        return None


def _initterm_bounds(session, site):
    """Recover (first, last) for the _initterm call at ``site`` by a backwards dataflow."""
    db, m = session.db, session.m
    ptr = m.arch.ptr
    for back in (0x80, 0x200):
        try:
            lines = db.call("disasm", target=site - back, end=site).get("lines", [])
        except Exception:  # noqa: BLE001
            continue
        regs, stack = {}, []
        for ln in lines:
            if ln["ea"] >= site:
                break
            text = ln["text"].split(";", 1)[0].strip()
            mnem, _, rest = text.partition(" ")
            mnem = mnem.lower()
            ops = [x.strip() for x in rest.split(",", 1)] if rest.strip() else []
            if mnem == "call":
                regs.clear()
                stack.clear()
                continue
            if mnem == "push" and len(ops) == 1:
                stack.append(_operand_value(db, m, ops[0]))
                continue
            if mnem in ("mov", "lea") and len(ops) == 2:
                dst, src = ops[0].lower(), ops[1].lower()
                if dst in _REGS:
                    if src in _REGS:
                        val = regs.get(_key(src))
                    else:
                        val = _operand_value(db, m, ops[1], lea=(mnem == "lea"))
                    if val is None:
                        regs.pop(_key(dst), None)
                    else:
                        regs[_key(dst)] = val
                continue
            if ops and ops[0].lower() in _REGS:
                regs.pop(_key(ops[0].lower()), None)
        if m.arch.bits == 64:
            first, last = regs.get("cx"), regs.get("dx")
        else:
            first = stack[-1] if len(stack) >= 2 else None
            last = stack[-2] if len(stack) >= 2 else None
        if first is not None and last is not None:
            return first, last
    return None, None


def _walk_table(m, first, last, max_n):
    """Non-null, code-pointing entries in [first, last) (pointer-sized slots)."""
    out = []
    if not first or last is None or last <= first:
        return out
    ptr = m.arch.ptr
    for i in range((last - first) // ptr):
        if len(out) >= max_n:
            break
        try:
            p = m.read_ptr(first + i * ptr)
        except Exception:  # noqa: BLE001
            break
        if p and _seg_type(m, p) == "code":
            out.append(p)
    return out


def _initterm_tables(session, rep, max_ctors):
    db, m = session.db, session.m
    sources = []
    for name in ("_initterm", "_initterm_e"):
        thunk = _resolve(db, name)
        if thunk is None:
            rep["notes"].append("%s not resolvable" % name)
            continue
        try:
            refs = db.call("xrefs", targets=[thunk], direction="to", limit=50)[0]["refs"]
        except Exception as e:  # noqa: BLE001
            rep["notes"].append("xrefs(%s) failed: %s" % (name, e))
            continue
        for r in refs:
            if r.get("type") not in ("call", "call_far", "flow"):
                continue
            site = r["ea"]
            first, last = _initterm_bounds(session, site)
            info = {"site": site, "via": name, "first": first, "last": last, "entries": 0}
            if first is None:
                rep["notes"].append("could not parse args of %s call at 0x%x" % (name, site))
                rep["initterm_sites"].append(info)
                continue
            fns = _walk_table(m, first, last, max_ctors)
            info["entries"] = len(fns)
            rep["initterm_sites"].append(info)
            sources.append(("initterm@0x%x" % site, fns, False))
    return sources


def _msvc_xc_tables(session, rep, max_ctors):
    db, m = session.db, session.m
    a, z = _resolve(db, "__xc_a"), _resolve(db, "__xc_z")
    out = []
    if a is not None and z is not None:
        out.append(("__xc_a..__xc_z", _walk_table(m, a, z, max_ctors), False))
    for seg in m.segs:
        if seg[2] == ".CRT":
            fns = []
            ptr = m.arch.ptr
            for ea in range(seg[0], seg[1] - ptr + 1, ptr):
                if len(fns) >= max_ctors:
                    break
                try:
                    p = m.read_ptr(ea)
                except Exception:  # noqa: BLE001
                    break
                if p and _seg_type(m, p) == "code":
                    fns.append(p)
            out.append((".CRT section", fns, False))
    return out


def _mingw_ctor_list(session, rep, max_ctors):
    """MinGW/libgcc __CTOR_LIST__: header word -1, pointers, zero terminator; called in reverse."""
    db, m = session.db, session.m
    ptr = m.arch.ptr
    mask = m.arch.mask
    header = _resolve(db, "__CTOR_LIST__")
    out = []
    if header is not None:
        fns = []
        ea = header + ptr
        while len(fns) < max_ctors:
            try:
                p = m.read_ptr(ea)
            except Exception:  # noqa: BLE001
                break
            if not p:
                break
            if _seg_type(m, p) == "code":
                fns.append(p)
            ea += ptr
        out.append(("__CTOR_LIST__", fns, True))
        return out
    for seg in m.segs:
        if seg[3] != "data":
            continue
        raw = m.try_read(seg[0], seg[1] - seg[0]) or b""
        vals = [int.from_bytes(raw[i:i + ptr], "little") for i in range(0, len(raw) - ptr + 1, ptr)]
        for i, v in enumerate(vals):
            if v != mask or i + 1 >= len(vals):
                continue
            fns = []
            j = i + 1
            while j < len(vals) and vals[j] and _seg_type(m, vals[j]) == "code" and len(fns) < max_ctors:
                fns.append(vals[j])
                j += 1
            if fns and j < len(vals) and vals[j] == 0:
                out.append(("ctor-list@0x%x" % (seg[0] + i * ptr), fns, True))
    return out


def _dynamic_tables(session, rep, timeout_ms, max_ctors):
    """Last resort: emulate the entry and capture the _initterm arguments in flight."""
    db, m, hv = session.db, session.m, session.hv
    thunks = {}
    for name in ("_initterm", "_initterm_e"):
        ea = _resolve(db, name)
        if ea is not None:
            thunks[ea] = name
    entry = next((e for e in (_resolve(db, n) for n in _ENTRY_NAMES) if e is not None), None)
    if not thunks or entry is None:
        rep["notes"].append("dynamic fallback unavailable (no thunks or entry)")
        return []
    ptr = m.arch.ptr
    caught = []

    def hook(uc, addr, size, ud):
        if ptr == 8:
            a, b = m.reg("rcx"), m.reg("rdx")
        else:
            sp = m.sp
            a, b = m.read_ptr(sp + ptr), m.read_ptr(sp + 2 * ptr)
        caught.append((addr, a, b))
        m.request_stop("initterm_hook")

    handles = [m.uc.hook_add(UC_HOOK_CODE, hook, begin=ea, end=ea) for ea in thunks]
    saved = (m.pc, m.sp)
    try:
        top = (m.stack_top - 0x2000) & ~0xF
        m.write_ptr(top - ptr, hv.sentinel)
        m.sp = top - ptr
        m.run(entry, hv.sentinel, timeout_ms)
    finally:
        for h in handles:
            m.uc.hook_del(h)
        m.pc, m.sp = saved
    out = []
    for addr, first, last in caught:
        info = {"site": None, "via": "dynamic:" + thunks[addr], "first": first, "last": last, "entries": 0}
        fns = _walk_table(m, first, last, max_ctors)
        info["entries"] = len(fns)
        rep["initterm_sites"].append(info)
        out.append(("dynamic %s" % thunks[addr], fns, False))
    if not caught:
        rep["notes"].append("dynamic fallback: _initterm never reached from the entry")
    return out


def _call_void(session, addr, timeout_ms):
    m, hv = session.m, session.hv
    ptr = m.arch.ptr
    top = (m.stack_top - 0x2000) & ~0xF
    m.write_ptr(top - ptr, hv.sentinel)
    m.sp = top - ptr
    m.pc = addr
    try:
        del hv.captures[:]
    except Exception:  # noqa: BLE001
        pass
    return m.run(addr, hv.sentinel, timeout_ms)


def run_static_init(session, report=None, max_ctors=512, per_ctor_timeout_ms=4000):
    """Construct the module's globals (cin/cout/locales...) by running its static initializers.

    Leaves the machine's PC/SP as they were on entry. Returns the report dict.
    """
    rep = report if report is not None else {}
    rep.update({"initterm_sites": [], "ctors_total": 0, "ctors_ran": 0, "ctors_faulted": [], "notes": []})
    m = session.m

    sources = []
    try:
        sources += _initterm_tables(session, rep, max_ctors)
    except Exception as e:  # noqa: BLE001
        rep["notes"].append("initterm scan failed: %s" % e)
    for fn in (_msvc_xc_tables, _mingw_ctor_list):
        try:
            sources += fn(session, rep, max_ctors)
        except Exception as e:  # noqa: BLE001
            rep["notes"].append("%s failed: %s" % (fn.__name__, e))
    if not any(fns for _, fns, _ in sources):
        try:
            sources += _dynamic_tables(session, rep, per_ctor_timeout_ms * 2, max_ctors)
        except Exception as e:  # noqa: BLE001
            rep["notes"].append("dynamic fallback failed: %s" % e)

    ordered = []
    seen = set()
    for label, fns, reverse in sources:
        rep["notes"].append("%s: %d entries%s" % (label, len(fns), " (reverse)" if reverse else ""))
        seq = list(reversed(fns)) if reverse else fns
        for fn in seq:
            if fn not in seen and len(ordered) < max_ctors:
                seen.add(fn)
                ordered.append(fn)
    rep["ctors_total"] = len(ordered)

    saved = (m.pc, m.sp)
    try:
        for addr in ordered:
            st = _call_void(session, addr, per_ctor_timeout_ms)
            if st.reason == "returned":
                rep["ctors_ran"] += 1
            else:
                where = "0x%x" % st.pc if st.pc is not None else "?"
                rep["ctors_faulted"].append((addr, "%s %s at %s" % (st.reason, st.detail or "", where)))
    finally:
        m.pc, m.sp = saved
    return rep
