"""Static-analysis tools backed by the IDA bridge."""

import base64
import json
import struct
from typing import Annotated, Literal, Optional, Union

from .mcp import ToolError

Addr = Union[str, int]


def h(v):
    return "0x%x" % v if isinstance(v, int) else str(v)


def register(srv, bridge):
    def db():
        d = bridge.db()
        return d

    # ------------------------------------------------------------------ #
    @srv.tool(read_only=True)
    def ida_instances(select: Annotated[Optional[str], "pid, port or (part of) the file/IDB name to make current"] = None) -> str:
        """List IDA instances running the idalab bridge (GUI or headless) and optionally select one.
        All other tools act on the selected instance (auto-selected when only one is running)."""
        if select:
            inst = bridge.select(select)
            return "selected: " + inst.describe()
        insts = bridge.instances()
        if not insts:
            return "no IDA instances running the idalab bridge. Open a database in IDA (plugin auto-starts) or use ida_open(path)."
        cur = None
        try:
            cur = bridge.current().pid
        except ToolError:
            pass
        return "\n".join(("* " if i.pid == cur else "  ") + i.describe() for i in insts)

    @srv.tool()
    def ida_open(path: Annotated[str, "binary (.exe/.dll/.elf...) or existing .i64/.idb"],
                 fresh: Annotated[bool, "re-analyse from scratch instead of reusing the cached IDB"] = False,
                 timeout_s: Annotated[int, "max seconds to wait for auto-analysis"] = 900) -> str:
        """Open a file in a new *headless* IDA (idat64) with the bridge and select it.
        New databases are kept in %LOCALAPPDATA%/idalab/idbs (never next to the input). Reuses a running
        instance of the same file. Large binaries can take minutes to auto-analyse."""
        inst, started = bridge.open_headless(path, timeout=timeout_s, fresh=fresh)
        m = inst.call("meta")
        return "%s %s\n%s, %d-bit %s, imagebase %s, %d functions" % (
            "started" if started else "already open:", inst.describe(), m["filetype"], m["bits"], m["proc"],
            h(m["imagebase"]), m.get("func_count", 0))

    @srv.tool(destructive=True)
    def ida_close(save: Annotated[bool, "save the database first"] = True) -> str:
        """Close the selected *headless* instance (GUI instances are left alone)."""
        inst = bridge.current()
        if not inst.headless:
            raise ToolError("selected instance is a GUI IDA; close it from IDA itself")
        r = inst.call("shutdown", {"save": save})
        bridge.selected = None
        bridge._persist_selection(0)
        return "closed %s (saved=%s)" % (inst.root, r.get("saved"))

    @srv.tool(read_only=True)
    def ida_overview() -> str:
        """Database summary: file, arch, imagebase, segments, entry points, import modules, function count."""
        d = db()
        m = d.call("meta")
        segs = d.segments
        ents = d.call("entries")
        imps = d.imports
        mods = {}
        for i in imps:
            mods.setdefault(i["module"], 0)
            mods[i["module"]] += 1
        out = ["%s  (%s, %d-bit %s, imagebase %s, md5 %s)" % (m["root"], m["filetype"], m["bits"], m["proc"],
                                                             h(m["imagebase"]), m.get("md5")),
               "idb: %s   functions: %d   hexrays: %s" % (m["idb"], m.get("func_count", 0), m.get("hexrays")),
               "segments:"]
        for s in segs:
            perm = "".join(c if s["perm"] & b else "-" for c, b in (("r", 4), ("w", 2), ("x", 1)))
            out.append("  %-10s %s-%s %s %-6s %s" % (s["name"], h(s["start"]), h(s["end"]), perm, s["type"],
                                                    "%d KiB" % ((s["end"] - s["start"]) // 1024)))
        out.append("entry points (%d): %s" % (len(ents), ", ".join("%s@%s" % (e["name"], h(e["ea"])) for e in ents[:30])))
        out.append("imports (%d): %s" % (len(imps), ", ".join("%s(%d)" % kv for kv in sorted(mods.items()))))
        return "\n".join(out)

    @srv.tool(read_only=True)
    def list_funcs(regex: Annotated[Optional[str], "filter on (demangled) name"] = None,
                   offset: int = 0, limit: int = 100) -> str:
        """List functions (address, size, name), optionally filtered by regex."""
        r = db().call("funcs_list", regex=regex, offset=offset, limit=limit)
        lines = ["%s  %6d  %s" % (h(f["ea"]), f["size"], f["name"]) for f in r["items"]]
        return "%d matching (showing %d from %d)\n" % (r["total"], len(lines), offset) + "\n".join(lines)

    @srv.tool(read_only=True)
    def func_info(targets: Annotated[list[Addr], "function names / addresses"],
                  callers: bool = True, callees: bool = True,
                  decompile_proto: Annotated[bool, "ask Hex-Rays for a prototype when none is set (slower)"] = False) -> str:
        """Function facts: bounds, prototype & calling convention, frame size, callers, callees (incl. indirect)."""
        res = db().call("func", targets=targets, callers=callers, callees=callees, decompile_proto=decompile_proto)
        out = []
        for f in res:
            if "error" in f:
                out.append("%s: %s" % (f.get("target"), f["error"]))
                continue
            p = f.get("proto") or {}
            out.append("%s  %s..%s  size %d  frame %d%s" % (f["name"], h(f["start"]), h(f["end"]), f["size"], f.get("frame_size", 0),
                                                            ("  [" + ",".join(f["flags"]) + "]") if f.get("flags") else ""))
            if f.get("demangled"):
                out.append("  demangled: %s" % f["demangled"])
            if p:
                out.append("  proto (%s): %s   cc=%s" % (p.get("source"), p.get("decl"), p.get("cc")))
            if f.get("chunks"):
                out.append("  chunks: " + ", ".join("%s-%s" % (h(a), h(b)) for a, b in f["chunks"]))
            if callers and "callers" in f:
                out.append("  callers (%d): %s" % (f.get("caller_count", 0), ", ".join("%s%s" % (c["func"], "" if len(c["sites"]) == 1 else " x%d" % len(c["sites"])) for c in f["callers"][:30])))
            if callees and "callees" in f:
                cl = []
                for c in f["callees"]:
                    cl.append(c["name"] if "name" in c else c["target"])
                out.append("  callees (%d): %s" % (len(cl), ", ".join(cl[:60])))
        return "\n".join(out)

    @srv.tool(read_only=True)
    def decompile(target: Addr, addresses: Annotated[bool, "prefix lines with the address they map to"] = False,
                  max_lines: int = 600, nocache: bool = False) -> str:
        """Hex-Rays pseudocode of the function containing `target`."""
        r = db().call("decompile", target=target, addresses=addresses, nocache=nocache)
        lines = r["lines"]
        out = []
        for ln in lines[:max_lines]:
            if addresses:
                out.append("%-12s %s" % (h(ln["ea"]) if "ea" in ln else "", ln["text"]))
            else:
                out.append(ln["text"])
        if len(lines) > max_lines:
            out.append("// ... %d more lines" % (len(lines) - max_lines))
        return "\n".join(out)

    @srv.tool(read_only=True)
    def disasm(target: Addr, count: Annotated[Optional[int], "instructions (default: whole function, else 60)"] = None,
               end: Annotated[Optional[Addr], "stop before this address"] = None,
               bytes: bool = False) -> str:
        """Disassembly of a whole function (default) or `count` instructions / up to `end` from `target`."""
        p = {"target": target, "bytes": bytes}
        if count is not None or end is not None:
            p["count"] = count or 100000
            if end is not None:
                p["end"] = end
        r = db().call("disasm", **p)
        out = []
        for ln in r["lines"]:
            if ln.get("label"):
                out.append("%s:" % ln["label"])
            out.append("  %s  %s%s" % (h(ln["ea"]), (ln["bytes"] + "  ") if bytes else "", ln["text"]))
        if r.get("truncated"):
            out.append("  ... truncated")
        return "\n".join(out)

    @srv.tool(read_only=True)
    def xrefs(targets: Annotated[list[Addr], "addresses / names"], direction: Literal["to", "from"] = "to",
              limit: int = 60) -> str:
        """Cross references to (default) or from addresses, with the referencing instruction."""
        res = db().call("xrefs", targets=targets, direction=direction, limit=limit)
        out = []
        for r in res:
            out.append("%s %s (%d refs %s)" % (h(r["target"]), r.get("name") or "", r["total"], direction))
            for x in r["refs"]:
                out.append("  %s %-8s %s%s" % (h(x["ea"]), x["type"], x.get("where") or "",
                                               ("   " + x["insn"]) if x.get("insn") else ""))
        return "\n".join(out)

    @srv.tool(read_only=True)
    def find(kind: Literal["names", "strings", "bytes", "imm"],
             pattern: Annotated[str, "names/strings: regex; bytes: IDA pattern '48 8B ? ? 05'; imm: number"],
             limit: int = 50) -> str:
        """Search names (incl. demangled), strings (with referencing functions), byte patterns or immediates."""
        res = db().call("find", kind=kind, pattern=pattern, limit=limit)
        out = []
        for r in res:
            if kind == "strings":
                out.append('%s %s"%s"  <- %s' % (h(r["ea"]), "L" if r.get("wide") else "", r["str"][:200], ", ".join(r.get("refs") or [])))
            elif kind == "names":
                out.append("%s %s%s" % (h(r["ea"]), r["name"], ("  (%s)" % r["demangled"]) if r.get("demangled") else ""))
            else:
                out.append("%s %s%s" % (h(r["ea"]), r.get("where") or "", ("   " + r["insn"]) if r.get("insn") else ""))
        return "\n".join(out) or "no matches"

    @srv.tool(read_only=True)
    def read_memory(target: Addr, size: int = 64,
                    format: Annotated[str, "hex | u8 | u16 | u32 | u64 | ptr | f32 | f64 | str | wstr | type:<StructName>"] = "hex") -> str:
        """Read bytes from the database (static view) and render them."""
        d = db()
        ea = d.resolve1(target)
        if format.startswith("type:"):
            lay = d.layout(format[5:])
            if lay.get("error"):
                raise ToolError(lay["error"])
            size = lay["size"]
            raw = d.read(ea, size)
            out = ["%s %s (%d bytes)" % (h(ea), format[5:], size)]
            for mbr in lay.get("members") or []:
                off, sz = mbr["offset"], mbr.get("size") or 0
                chunk = raw[off:off + sz]
                v = int.from_bytes(chunk[:8], "little") if sz and sz <= 8 else None
                out.append("  +%-5s %-20s %-24s %s" % (h(off), mbr["name"], mbr["type"][:24], h(v) if v is not None else chunk[:16].hex()))
            return "\n".join(out)
        raw = d.read(ea, size)
        bits = d.meta["bits"]
        if format == "hex":
            out = []
            for i in range(0, len(raw), 16):
                row = raw[i:i + 16]
                out.append("%s  %-48s %s" % (h(ea + i), row.hex(" "), "".join(chr(c) if 32 <= c < 127 else "." for c in row)))
            return "\n".join(out)
        if format in ("str", "wstr"):
            if format == "wstr":
                s = raw.decode("utf-16-le", "replace").split("\0")[0]
            else:
                s = raw.split(b"\0")[0].decode("latin-1")
            return "%s %r" % (h(ea), s)
        fmt = {"u8": "B", "u16": "H", "u32": "I", "u64": "Q", "f32": "f", "f64": "d", "ptr": "Q" if bits == 64 else "I"}.get(format)
        if not fmt:
            raise ToolError("unknown format %s" % format)
        n = struct.calcsize(fmt)
        vals = struct.unpack("<%d%s" % (len(raw) // n, fmt), raw[: len(raw) // n * n])
        if format == "ptr":
            syms = d.symbolize([v for v in vals if v])
            return "\n".join("%s  %s  %s" % (h(ea + i * n), h(v), syms.get(v) or "") for i, v in enumerate(vals))
        return "%s  %s" % (h(ea), ", ".join(h(v) if isinstance(v, int) else repr(v) for v in vals))

    @srv.tool(read_only=True)
    def imports(filter: Annotated[Optional[str], "substring of module or function name"] = None,
                with_types: bool = False) -> str:
        """Imported functions: IAT slot / extern address, module, name (and IDA prototype)."""
        out = []
        for i in db().imports:
            if filter and filter.lower() not in (i["module"] + "!" + i["name"]).lower():
                continue
            line = "%s  %s!%s" % (h(i["ea"]), i["module"], i["name"] or "#%d" % i["ord"])
            if with_types and i.get("proto"):
                line += "   " + i["proto"]["decl"]
            out.append(line)
        return "\n".join(out) or "no imports match"

    @srv.tool(read_only=True)
    def type_info(names: Annotated[list[str], "struct/union/enum names from the local type library"]) -> str:
        """Layout of named types: member offsets, sizes, types."""
        out = []
        for n in names:
            lay = db().layout(n)
            if lay.get("error"):
                out.append("%s: %s" % (n, lay["error"]))
                continue
            out.append("%s  (%d bytes)" % (n, lay["size"]))
            for mbr in lay.get("members") or []:
                out.append("  +%-6s %-28s %s" % (h(mbr["offset"]), mbr["name"], mbr["type"]))
        return "\n".join(out)

    @srv.tool(destructive=False)
    def annotate(rename: Annotated[Optional[dict], "{addr: new_name}"] = None,
                 comment: Annotated[Optional[dict], "{addr: comment}"] = None,
                 func_comment: Annotated[Optional[dict], "{func: comment}"] = None,
                 type: Annotated[Optional[dict], "{addr: C declaration}, e.g. {'sub_1400': 'int __fastcall f(int a)'}"] = None,
                 lvars: Annotated[Optional[dict], "{func: {old_lvar: new_lvar}} (Hex-Rays)"] = None,
                 declare: Annotated[Optional[str], "C declarations to add to local types (structs/enums/typedefs)"] = None,
                 make_func: Annotated[Optional[list[Addr]], "addresses to define functions at"] = None) -> str:
        """Write results back into the IDB in one batch: renames, comments, prototypes, local-var names, new types."""
        d = db()
        out = []
        if declare:
            r = d.call("declare", decls=declare)
            out.append("declare: %d errors" % r["errors"])
        r = d.call("annotate", rename=rename, comment=comment, func_comment=func_comment, type=type, lvars=lvars, make_func=make_func)
        out.append("ok: %d" % len(r["ok"]))
        if r["failed"]:
            out.append("failed: " + "; ".join(r["failed"]))
        d.sync()
        return "\n".join(out)

    @srv.tool()
    def py_eval(code: Annotated[str, "IDAPython; an expression's value is returned, or set `result` in statements"]) -> str:
        """Run IDAPython inside IDA (main thread). Modules idaapi, idc, idautils, ida_* are pre-imported.
        State persists between calls. Use for anything the other tools don't cover."""
        r = db().call("py_eval", code=code)
        out = []
        if r.get("stdout"):
            out.append(r["stdout"].rstrip())
        if r.get("result") is not None:
            out.append("=> " + r["result"])
        if r.get("stderr"):
            out.append("stderr:\n" + r["stderr"].rstrip())
        db().sync()
        return "\n".join(out) or "(no output)"
