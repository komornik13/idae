"""Render emulation results as compact text for agents."""


def h(v):
    return "0x%x" % v if isinstance(v, int) else str(v)


def _sym(res, a):
    s = (res.get("syms") or {}).get(a)
    return "%s (%s)" % (h(a), s) if s else h(a)


def _short_sym(res, a):
    if a is not None and a == res.get("sentinel"):
        return "<emulation root>"
    return (res.get("syms") or {}).get(a) or h(a)


def _sval(v, bits=64):
    if not isinstance(v, int):
        return str(v)
    v &= (1 << bits) - 1
    s = v - (1 << bits) if v >> (bits - 1) else v
    return str(s) if -4096 < s < 65536 else h(v)


def _vals(vals):
    if not vals:
        return ""
    parts, seen = [], set()
    for name, v, size in vals:
        if name != "imm" and name in seen:
            continue
        seen.add(name)
        if v is None:
            parts.append("%s=?" % name)
        elif name == "imm":
            parts.append(_sval(v, (size or 8) * 8))
        else:
            parts.append("%s=%s" % (name, _sval(v, (size or 8) * 8) if size and size <= 8 else h(v)))
    return "[" + ", ".join(parts) + "]"


def _preview(p):
    if not p:
        return ""
    if p.get("str") is not None:
        return ' -> "%s"' % p["str"][:100]
    if p.get("wstr") is not None:
        return ' -> L"%s"' % p["wstr"][:100]
    if p.get("stub"):
        return " -> <%s>" % p["stub"]
    if p.get("hex"):
        return " -> %s: %s" % (p.get("region"), p["hex"])
    return " (%s)" % p.get("region") if p.get("region") else ""


def stop_line(res):
    st = res.get("stop") or {}
    r = st.get("reason")
    if r == "returned":
        return "returned"
    s = r or "?"
    if st.get("detail"):
        s += " (%s)" % st["detail"]
    if st.get("pc") is not None:
        s += " at %s" % _sym(res, st["pc"])
    if st.get("insn"):
        s += ": %s" % st["insn"]
    f = st.get("fault")
    if f and f.get("addr") is not None:
        s += "  [%s of %s]" % (f.get("access", "access"), h(f["addr"]))
    return s


def format_call(res, detail="normal", limits=None):
    lim = {"api": 40, "branches": 40, "calls": 25, "globals": 30, "uncovered": 12}
    if detail == "brief":
        lim = {"api": 12, "branches": 12, "calls": 10, "globals": 10, "uncovered": 6}
    elif detail == "full":
        lim = {k: 10 ** 6 for k in lim}
    lim.update(limits or {})
    out = []
    fn = res.get("func") or {}
    args = ", ".join("%s%s" % (_sval(a["value"]) if a["kind"] == "int" else a["value"], _preview(a.get("points_to")))
                     for a in res.get("args", []))
    out.append("== %s(%s)  [session %s]" % (fn.get("name"), args, res.get("session")))
    if res.get("proto"):
        out.append("proto: %s   cc: %s" % (res["proto"], res.get("cc")))
    out.append("stop: %s" % stop_line(res))
    if "ret" in res:
        r = res["ret"]
        if r.get("kind") == "void":
            out.append("ret: void")
        elif r.get("hex"):
            out.append("ret: %s (%s)%s%s" % (r["value"], r["hex"], "  [as int32: %d]" % r["as_int32"] if "as_int32" in r else "",
                                             _preview(r.get("points_to"))))
        elif r.get("kind") == "xmm0":
            out.append("ret: xmm0 = %r as double / %r as float  (%s)" % (r["value"], r["as_float"], r["xmm0"]))
        else:
            out.append("ret: %r" % r.get("value"))
    out.append("insns: %d  unique blocks: %d  time: %s ms  api calls: %d" % (
        res.get("insns", 0), res.get("unique_blocks", 0), res.get("time_ms"), sum((res.get("api_counts") or {}).values())))

    st = res.get("stop") or {}
    if st.get("reason") not in (None, "returned"):
        if st.get("regs"):
            out.append("regs: " + " ".join("%s=%s" % (k, v) for k, v in st["regs"].items()))
        if st.get("call_stack"):
            out.append("call stack: " + " <- ".join(_short_sym(res, f["callee"]) for f in reversed(st["call_stack"])))
        if st.get("recent_blocks"):
            out.append("recent blocks: " + " ".join(_short_sym(res, b) for b in st["recent_blocks"]))

    api = res.get("api") or []
    if api:
        out.append("")
        out.append("-- external calls (%d logged%s)" % (len(api), ", unmodeled: " + ", ".join(
            "%s x%d" % kv for kv in res["unmodeled"].items()) if res.get("unmodeled") else ""))
        for e in api[:lim["api"]]:
            ret = "" if e.get("ret") is None else " = %s" % (_sval(e["ret"]) if isinstance(e["ret"], int) else e["ret"])
            how = "" if e.get("how") in ("model", "hook") else "  [%s]" % e.get("how")
            if e.get("how") == "hook":
                how = "  [hooked]"
            depth = "  " * min(int(e.get("depth") or 0), 6)
            line = "%s#%d %s(%s)%s%s  <- %s" % (depth, e["seq"], e["api"], ", ".join(e.get("args") or []), ret, how,
                                               _short_sym(res, e.get("caller")))
            out.append(line)
            for n in e.get("notes") or []:
                out.append("%s     note: %s" % (depth, n))
        if len(api) > lim["api"]:
            out.append("  ... %d more; counts: %s" % (len(api) - lim["api"], ", ".join(
                "%s x%d" % kv for kv in sorted(res["api_counts"].items(), key=lambda kv: -kv[1])[:15])))

    calls = [c for c in res.get("calls") or []]
    if calls:
        out.append("")
        out.append("-- internal calls (%d distinct callees)" % len(calls))
        calls.sort(key=lambda c: -c["count"])
        for c in calls[:lim["calls"]]:
            rets = ", ".join(_sval(r) for r in c["rets"][:4])
            a = ", ".join(h(x) for x in (c.get("first_args") or [])[:4])
            out.append("%s x%d  first args (%s)  rets {%s}  %d insns inside" % (
                _short_sym(res, c["callee"]), c["count"], a, rets, c["insns"]))

    br = res.get("branches") or []
    executed = [b for b in br if b["taken"] or b["not_taken"]]
    if br:
        out.append("")
        out.append("-- branches in studied functions (%d executed / %d total)" % (len(executed), len(br)))
        for b in executed[:lim["branches"]]:
            cond = (b["cond"] + " ; " if b.get("cond") else "") + b["jcc"]
            cnt = "taken %d / not %d" % (b["taken"], b["not_taken"])
            samples = ["%s%s" % ("T" if taken else "N", _vals(vals)) for taken, vals in b.get("samples") or []]
            if len(samples) > 3:
                samples = samples[:2] + ["...", samples[-1]]
            out.append("%s  %-38s %s   %s" % (h(b["addr"]), cond, cnt, "  ".join(samples)))
        never = [b for b in br if not (b["taken"] or b["not_taken"])]
        if never and detail != "brief":
            out.append("  not reached: " + ", ".join(h(b["addr"]) for b in never[:20]) + (" ..." if len(never) > 20 else ""))

    for fea, cov in (res.get("coverage") or {}).items():
        out.append("")
        out.append("-- coverage %s: %d/%d blocks" % (_short_sym(res, int(fea, 16)), cov["covered"], cov["blocks"]))
        for u in cov["uncovered"][:lim["uncovered"]]:
            via = "; ".join("%s %s needs %s" % (h(v["branch"]), v["cond"], v["needs"]) if "branch" in v else
                            "from %s" % h(v["from"]) for v in u["reachable_via"])
            out.append("  %s..%s%s" % (h(u["start"]), h(u["end"]), ("  <- " + via) if via else ""))
        if len(cov["uncovered"]) > lim["uncovered"]:
            out.append("  ... %d more uncovered" % (len(cov["uncovered"]) - lim["uncovered"]))

    g = res.get("globals") or []
    if g:
        out.append("")
        out.append("-- image memory accessed (%d sites%s)" % (len(g), ", overflow %d" % res["globals_overflow"]
                                                              if res.get("globals_overflow") else ""))
        grouped = {}
        for e in g:
            s = (res.get("syms") or {}).get(e["addr"]) or h(e["addr"])
            base = s.split("+")[0]
            grouped.setdefault(base, []).append(e)
        for base, items in list(grouped.items())[:lim["globals"]]:
            r = sum(i["r"] for i in items)
            w = sum(i["w"] for i in items)
            if len(items) == 1:
                i = items[0]
                vals = "first=%s last=%s" % (h(i["first"]), h(i["last"])) if i["first"] != i["last"] else "value=%s" % h(i["first"])
                out.append("  %s  r%d w%d  %s  (%dB)" % ((res.get("syms") or {}).get(i["addr"]) or h(i["addr"]), r, w, vals, i["size"]))
            else:
                lo, hi = min(i["addr"] for i in items), max(i["addr"] + i["size"] for i in items)
                out.append("  %s  [%s..%s) r%d w%d  (%d sites)" % (base, h(lo), h(hi), r, w, len(items)))
        if len(grouped) > lim["globals"]:
            out.append("  ... %d more" % (len(grouped) - lim["globals"]))

    outs = res.get("outputs") or []
    if outs:
        out.append("")
        out.append("-- argument/allocated buffers changed")
        for o in outs:
            if o.get("as_str") is not None:
                out.append('  %s (%s): "%s"' % (o["label"], h(o["addr"]), o["as_str"][:160]))
            elif o.get("as_wstr") is not None:
                out.append('  %s (%s): L"%s"' % (o["label"], h(o["addr"]), o["as_wstr"][:160]))
            else:
                ch = "; ".join("+%s: %s -> %s" % (h(c["off"]), c["old"], c["new"]) for c in o["changed"][:4])
                out.append("  %s (%s, %s): %s" % (o["label"], h(o["addr"]), o["kind"], ch))

    fa = res.get("field_access") or []
    if fa:
        out.append("")
        out.append("-- field accesses inside pointer args (struct recovery)")
        for blk in fa:
            out.append("  %s (%s):" % (blk["label"], blk["kind"]))
            for f in blk["fields"][:40]:
                out.append("    +%-6s %dB %s%s  vals %s  @%s" % (h(f["off"]), f["size"], "r" if f["r"] else "",
                                                                 "w" if f["w"] else "", ", ".join(h(v) for v in f["vals"][:3]),
                                                                 _short_sym(res, f["pc"])))

    if res.get("indirect_jumps"):
        out.append("")
        out.append("-- indirect jumps: " + "; ".join("%s -> %s" % (k, ", ".join(v)) for k, v in list(res["indirect_jumps"].items())[:8]))
    if res.get("threads"):
        out.append("threads requested (not run): " + ", ".join("start=%s param=%s" % (h(t["start"]), h(t["param"])) for t in res["threads"]))
    if res.get("hot_blocks") and detail != "brief":
        out.append("hot blocks: " + ", ".join("%s x%d" % (_short_sym(res, b["addr"]), b["hits"]) for b in res["hot_blocks"]))
    if res.get("phantom"):
        out.append("auto-mapped wild accesses: " + ", ".join("%s %s @%s" % (p["access"], h(p["addr"]), _short_sym(res, p["pc"]))
                                                             for p in res["phantom"][:8]))
    if res.get("captured_writes"):
        out.append("")
        out.append("-- captured writes (buffers passed to memory-write APIs)")
        for w in res["captured_writes"]:
            out.append("  %s -> %s  %d bytes  <- %s" % (w["api"], h(w["dst"]), w["len"], _short_sym(res, w["caller"])))
            out.append("    hex:   %s%s" % (w["hex"][:160], " ..." if len(w["hex"]) > 160 else ""))
            out.append("    ascii: %s" % w["ascii"][:80])
    if res.get("output") is not None:
        out.append("")
        out.append("-- program output (%d bytes)" % res.get("output_bytes", len(res["output"])))
        for ln in res["output"].rstrip("\n").split("\n")[:40]:
            out.append("  | " + ln)
    if res.get("notes"):
        out.append("")
        out.append("notes: " + " | ".join(res["notes"][:10]))
    return "\n".join(out)


def format_probe(res):
    out = ["== probe %s: %d variants, %d distinct paths" % (res["func"], len(res["rows"]), len(res["paths"]))]
    out.append("  #  path  ret                 stop       insns  args / outputs / apis")
    for r in res["rows"]:
        if "error" in r:
            out.append("%3d  ERROR %s   args=%s" % (r["variant"], r["error"], r.get("args")))
            continue
        ret = r.get("ret") or {}
        if ret.get("hex"):
            rv = "%s (%s)" % (ret["as_int32"] if "as_int32" in ret else ret.get("value"), ret.get("hex"))
        else:
            rv = str(ret.get("value", "-"))
        if ret.get("points_to"):
            rv += _preview(ret["points_to"])
        stop = r["stop"] if r["stop"] == "returned" else "%s:%s" % (r["stop"], r.get("stop_detail") or h(r.get("stop_pc")))
        extra = []
        if r.get("outputs"):
            for o in r["outputs"]:
                extra.append('%s="%s"' % (o["label"], o["as_str"][:40]) if "as_str" in o else "%s changed" % o["label"])
        if r.get("apis"):
            extra.append("apis: " + ",".join(r["apis"][:6]) + ("..." if r.get("api_total", 0) > 6 else ""))
        out.append("%3d  %-4s  %-18s  %-10s %6d  %s  %s" % (r["variant"], r.get("path", "?"), rv[:60], stop[:30], r["insns"],
                                                         _compact(r.get("args")), " | ".join(extra)))
    if res.get("divergence"):
        out.append("")
        out.append("-- where paths diverge")
        for d in res["divergence"]:
            a, b = d["paths"]
            for x in d["branches"]:
                fa = "/".join("T" if t else "N" for t in (x.get(a) or [])) or "-"
                fb = "/".join("T" if t else "N" for t in (x.get(b) or [])) or "-"
                out.append("  %s vs %s @ %s  %-40s %s:%s  %s:%s" % (a, b, h(x["branch"]), x.get("cond") or "", a, fa, b, fb))
    return "\n".join(out)


def _compact(v):
    import json

    s = json.dumps(v, separators=(",", ":"), default=str)
    return s if len(s) < 70 else s[:67] + "..."


def format_callsites(res):
    out = ["== %s at %d call sites   proto: %s" % (res["func"], len(res["rows"]), res.get("proto"))]
    for r in res["rows"]:
        head = "%s (%s)" % (r.get("where") or h(r["site"]), h(r["site"]))
        if r.get("error") and "args" not in r:
            out.append("%s  ERROR %s" % (head, r["error"]))
            continue
        line = "%s  (%s)" % (head, ", ".join(r.get("args") or []))
        if "ret" in r:
            line += " = %s%s" % (r["ret"], _preview(r.get("ret_points_to")))
        out.append(line)
        for o in r.get("outputs") or []:
            if "str" in o:
                out.append('     arg%d after: "%s"' % (o["arg"], o["str"][:160]))
            elif "wstr" in o:
                out.append('     arg%d after: L"%s"' % (o["arg"], o["wstr"][:160]))
            else:
                out.append("     arg%d after: %s" % (o["arg"], o["hex"]))
        if r.get("apis"):
            out.append("     apis: " + ", ".join(r["apis"]))
        if r.get("error"):
            out.append("     note: " + r["error"])
    return "\n".join(out)
