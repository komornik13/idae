"""IDB primitives exposed over the idalab bridge.

Every handler runs on IDA's main thread (the server guarantees that) and takes a
single ``params`` dict. Handlers return plain JSON-serialisable values; binary
data is base64. Keep these primitive: formatting / policy lives in the MCP server.

Address arguments accept ints, "0x..." / "...h" / bare hex strings, names,
and ``name+off`` / ``name-off`` (offsets are hex, IDA convention).
"""

import base64
import contextlib
import io
import re
import sys
import traceback

import idaapi
import idautils
import idc
import ida_auto
import ida_bytes
import ida_entry
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_kernwin
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_pro
import ida_search
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref

BADADDR = idaapi.BADADDR
METHODS = {}
STATE = {"rev": 0, "strings": None, "strings_rev": -1, "demangled": None, "demangled_rev": -1}

VERSION = "0.1.0"


class RpcError(Exception):
    pass


def rpc(fn):
    METHODS[fn.__name__] = fn
    return fn


def bump_rev():
    STATE["rev"] += 1


# --------------------------------------------------------------------------- #
# address helpers
# --------------------------------------------------------------------------- #

_HEX = re.compile(r"^(?:0x)?([0-9a-fA-F]+)h?$")
_OFF = re.compile(r"^(.+?)\s*([+-])\s*((?:0x)?[0-9a-fA-F]+)h?$")


def _demangled_map():
    if STATE["demangled"] is None or STATE["demangled_rev"] != STATE["rev"]:
        m = {}
        for ea, name in idautils.Names():
            dn = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
            if dn:
                short = dn.split("(")[0].strip()
                m.setdefault(short, ea)
                m.setdefault(dn, ea)
        STATE["demangled"] = m
        STATE["demangled_rev"] = STATE["rev"]
    return STATE["demangled"]


def ea_of(v, required=True):
    """Resolve an address expression to an ea."""
    if v is None:
        if required:
            raise RpcError("address required")
        return None
    if isinstance(v, bool):
        raise RpcError("bad address %r" % (v,))
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if not s:
        raise RpcError("empty address")
    ea = ida_name.get_name_ea(BADADDR, s)
    if ea != BADADDR:
        return ea
    m = _OFF.match(s)
    if m:
        base = ea_of(m.group(1), required=False)
        if base is not None:
            off = int(m.group(3), 16)
            return base + off if m.group(2) == "+" else base - off
    m = _HEX.match(s)
    if m:
        return int(m.group(1), 16)
    ea = _demangled_map().get(s)
    if ea is not None:
        return ea
    if required:
        raise RpcError("cannot resolve '%s'" % s)
    return None


def func_of(v):
    ea = ea_of(v)
    f = ida_funcs.get_func(ea)
    if not f:
        raise RpcError("no function at 0x%x" % ea)
    return f


def symbolize(ea):
    """Best human name for an address: name, func+off, item+off or None."""
    n = ida_name.get_name(ea)
    if n:
        return n
    f = ida_funcs.get_func(ea)
    if f:
        return "%s+0x%x" % (ida_funcs.get_func_name(f.start_ea), ea - f.start_ea)
    head = ida_bytes.get_item_head(ea)
    if head != BADADDR and head != ea:
        hn = ida_name.get_name(head)
        if hn:
            return "%s+0x%x" % (hn, ea - head)
    return None


# --------------------------------------------------------------------------- #
# database / meta
# --------------------------------------------------------------------------- #

_FILETYPES = {ida_ida.f_PE: "pe", ida_ida.f_ELF: "elf", ida_ida.f_MACHO: "macho", ida_ida.f_BIN: "bin"}


def meta_dict():
    bits = 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16)
    try:
        md5 = ida_nalt.retrieve_input_file_md5()
        md5 = md5.hex() if md5 else None
    except Exception:
        md5 = None
    return {
        "bridge_version": VERSION,
        "sdk": ida_pro.IDA_SDK_VERSION,
        "input_file": ida_nalt.get_input_file_path(),
        "idb": idc.get_idb_path(),
        "root": ida_nalt.get_root_filename(),
        "proc": ida_ida.inf_get_procname(),
        "bits": bits,
        "big_endian": bool(ida_ida.inf_is_be()),
        "filetype": _FILETYPES.get(ida_ida.inf_get_filetype(), str(ida_ida.inf_get_filetype())),
        "imagebase": ida_nalt.get_imagebase(),
        "min_ea": ida_ida.inf_get_min_ea(),
        "max_ea": ida_ida.inf_get_max_ea(),
        "md5": md5,
        "rev": STATE["rev"],
        "auto_done": bool(ida_auto.auto_is_ok()),
    }


@rpc
def meta(p):
    d = meta_dict()
    try:
        import ida_hexrays

        d["hexrays"] = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        d["hexrays"] = False
    d["func_count"] = ida_funcs.get_func_qty()
    return d


_SEGTYPES = {
    ida_segment.SEG_NORM: "norm", ida_segment.SEG_XTRN: "extern", ida_segment.SEG_CODE: "code",
    ida_segment.SEG_DATA: "data", ida_segment.SEG_IMP: "imp", ida_segment.SEG_BSS: "bss",
}


@rpc
def segments(p):
    out = []
    for s in idautils.Segments():
        seg = ida_segment.getseg(s)
        out.append({
            "start": seg.start_ea, "end": seg.end_ea,
            "name": ida_segment.get_segm_name(seg), "class": ida_segment.get_segm_class(seg),
            "perm": seg.perm, "bitness": [16, 32, 64][seg.bitness] if seg.bitness < 3 else 0,
            "type": _SEGTYPES.get(seg.type, str(seg.type)),
        })
    return out


@rpc
def entries(p):
    out = []
    for i in range(ida_entry.get_entry_qty()):
        o = ida_entry.get_entry_ordinal(i)
        out.append({"ea": ida_entry.get_entry(o), "ord": o, "name": ida_entry.get_entry_name(o)})
    return out


# --------------------------------------------------------------------------- #
# memory
# --------------------------------------------------------------------------- #

def _read_seg_part(ea, size):
    r = ida_bytes.get_bytes_and_mask(ea, size)
    if r is None:
        return bytes(size)
    data, mask = r
    data = bytes(data)
    if len(data) < size:
        data = data + bytes(size - len(data))
    if not mask:
        return data
    mask = bytes(mask)
    full = (size + 7) // 8
    if mask[:full] == b"\xff" * full:
        return data
    out = bytearray(data)
    for i in range(size):
        if not (mask[i >> 3] >> (i & 7)) & 1:
            out[i] = 0
    return bytes(out)


def read_bytes(ea, size):
    """Read [ea, ea+size). Bytes outside segments / uninitialised read as 0."""
    out = bytearray(size)
    end = ea + size
    seg = ida_segment.getseg(ea) or ida_segment.get_next_seg(ea)
    while seg and seg.start_ea < end:
        lo, hi = max(ea, seg.start_ea), min(end, seg.end_ea)
        if lo < hi:
            out[lo - ea:hi - ea] = _read_seg_part(lo, hi - lo)
        seg = ida_segment.get_next_seg(seg.start_ea)
    return bytes(out)


@rpc
def read(p):
    ea, size = ea_of(p["ea"]), int(p["size"])
    if size < 0 or size > 64 * 1024 * 1024:
        raise RpcError("bad size")
    return base64.b64encode(read_bytes(ea, size)).decode()


@rpc
def read_many(p):
    return [base64.b64encode(read_bytes(ea_of(ea), int(sz))).decode() for ea, sz in p["regions"]]


@rpc
def patch(p):
    ea = ea_of(p["ea"])
    data = base64.b64decode(p["data"]) if "data" in p else bytes.fromhex(p["hex"].replace(" ", ""))
    ida_bytes.patch_bytes(ea, data)
    bump_rev()
    return {"ea": ea, "size": len(data)}


# --------------------------------------------------------------------------- #
# types / prototypes
# --------------------------------------------------------------------------- #

_CC = {
    ida_typeinf.CM_CC_CDECL: "cdecl", ida_typeinf.CM_CC_STDCALL: "stdcall",
    ida_typeinf.CM_CC_PASCAL: "pascal", ida_typeinf.CM_CC_FASTCALL: "fastcall",
    ida_typeinf.CM_CC_THISCALL: "thiscall", ida_typeinf.CM_CC_ELLIPSIS: "cdecl_vararg",
    ida_typeinf.CM_CC_SPECIAL: "usercall", ida_typeinf.CM_CC_SPECIALE: "usercall_vararg",
    ida_typeinf.CM_CC_SPECIALP: "userpurge", ida_typeinf.CM_CC_VOIDARG: "voidarg",
    ida_typeinf.CM_CC_UNKNOWN: "unknown",
}
_STR_A = re.compile(r"^(const\s+)?(unsigned\s+)?(char|CHAR|_BYTE|TCHAR)\s*\*$|^(LP|P|LPC|PC|PZ|PCZ)STR$|^PCHAR$|^LPCH$")
_STR_W = re.compile(r"^(const\s+)?(wchar_t|WCHAR|__wchar_t|OLECHAR)\s*\*$|^(LP|P|LPC|PC|PZ|PCZ)WSTR$|^PWCHAR$|^BSTR$|^LPCOLESTR$|^LPOLESTR$|^PCWCH$|^LPCWCH$")


def _type_brief(t):
    s = t.dstr() if hasattr(t, "dstr") else str(t)
    d = {"type": s, "size": t.get_size() if t.get_size() != BADADDR else None}
    if t.is_floating():
        d["float"] = True
    if t.is_ptr():
        d["ptr"] = True
        if _STR_A.match(s.strip()):
            d["str"] = "a"
        elif _STR_W.match(s.strip()):
            d["str"] = "w"
        else:
            pt = t.get_pointed_object()
            try:
                if pt.is_char():
                    d["str"] = "a"
            except Exception:
                pass
    return d


def proto_of_tinfo(tif):
    if tif is None:
        return None
    if tif.is_ptr():
        pt = tif.get_pointed_object()
        if pt.is_func():
            tif = pt
    if not tif.is_func():
        return None
    fd = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(fd):
        return {"decl": tif.dstr(), "cc": "unknown", "args": [], "ret": None}
    args = []
    for i, a in enumerate(fd):
        d = _type_brief(a.type)
        d["name"] = a.name or "a%d" % (i + 1)
        args.append(d)
    cc = fd.cc & ida_typeinf.CM_CC_MASK
    ret = None if fd.rettype.is_void() else _type_brief(fd.rettype)
    return {"decl": tif.dstr(), "cc": _CC.get(cc, "cc_%x" % cc), "args": args, "ret": ret,
            "vararg": cc in (ida_typeinf.CM_CC_ELLIPSIS, ida_typeinf.CM_CC_SPECIALE)}


def tinfo_at(ea, guess=True):
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        return tif, "user"
    if guess:
        tif = ida_typeinf.tinfo_t()
        if ida_typeinf.guess_tinfo(tif, ea) == ida_typeinf.GUESS_FUNC_OK:
            return tif, "guess"
    return None, None


def proto_at(ea, decompile=False):
    tif, src = tinfo_at(ea)
    if decompile and src != "user":
        try:
            import ida_hexrays

            if ida_hexrays.init_hexrays_plugin():
                cf = ida_hexrays.decompile(ea)
                if cf:
                    t = ida_typeinf.tinfo_t()
                    if cf.get_func_type(t):
                        tif, src = t, "hexrays"
        except Exception:
            pass
    p = proto_of_tinfo(tif)
    if p:
        p["source"] = src
    return p


@rpc
def named_protos(p):
    """Prototypes of functions known to IDA's type libraries (e.g. MessageBoxA) by name."""
    out = {}
    til = ida_typeinf.get_idati()
    for name in p["names"]:
        found = None
        for cand in (name, "_" + name, name.lstrip("_")):
            # function prototypes live in type libraries as *symbols* (NTF_SYMM)
            r = ida_typeinf.get_named_type(til, cand, ida_typeinf.NTF_SYMM)
            if r:
                tif = ida_typeinf.tinfo_t()
                if tif.deserialize(til, r[1], r[2]) and tif.is_func():
                    found = tif
                    break
            tif = ida_typeinf.tinfo_t()
            if tif.get_named_type(til, cand) and tif.is_func():
                found = tif
                break
        out[name] = proto_of_tinfo(found) if found is not None else None
    return out


@rpc
def type_layout(p):
    """Layout of a named struct/union: members with offset/size/type."""
    out = []
    for name in p["names"]:
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, name):
            out.append({"name": name, "error": "type not found"})
            continue
        d = {"name": name, "size": tif.get_size(), "decl": tif._print(None, ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF) if hasattr(tif, "_print") else tif.dstr()}
        udt = ida_typeinf.udt_type_data_t()
        if tif.is_udt() and tif.get_udt_details(udt):
            d["members"] = []
            for m in udt:
                md = _type_brief(m.type)
                md.update({"name": m.name, "offset": m.offset // 8, "bits": m.size if m.size % 8 else None})
                d["members"].append(md)
        elif tif.is_enum():
            d["kind"] = "enum"
        out.append(d)
    return out


@rpc
def declare(p):
    """Parse C declarations into the local type library."""
    text = p["decls"]
    errs = ida_typeinf.parse_decls(None, text, None, ida_typeinf.HTI_DCL | ida_typeinf.HTI_PAKDEF)
    bump_rev()
    return {"errors": errs}


# --------------------------------------------------------------------------- #
# functions / imports / names
# --------------------------------------------------------------------------- #

def func_dict(f, proto=True, decompile_proto=False):
    name = ida_funcs.get_func_name(f.start_ea)
    d = {"start": f.start_ea, "end": f.end_ea, "name": name, "size": f.end_ea - f.start_ea}
    dn = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
    if dn:
        d["demangled"] = dn
    flags = []
    if f.flags & ida_funcs.FUNC_LIB:
        flags.append("lib")
    if f.flags & ida_funcs.FUNC_THUNK:
        flags.append("thunk")
    if f.flags & ida_funcs.FUNC_NORET:
        flags.append("noreturn")
    if flags:
        d["flags"] = flags
    chunks = [(a, b) for a, b in idautils.Chunks(f.start_ea)]
    if len(chunks) > 1:
        d["chunks"] = chunks
    if proto:
        d["proto"] = proto_at(f.start_ea, decompile=decompile_proto)
    d["frame_size"] = f.frsize
    return d


@rpc
def func(p):
    out = []
    for t in p["targets"]:
        try:
            f = func_of(t)
            d = func_dict(f, proto=p.get("proto", True), decompile_proto=p.get("decompile_proto", False))
            if p.get("callers"):
                callers = {}
                for x in idautils.XrefsTo(f.start_ea):
                    cf = ida_funcs.get_func(x.frm)
                    if cf and x.iscode:
                        callers.setdefault(cf.start_ea, []).append(x.frm)
                d["callers"] = [{"func": ida_funcs.get_func_name(k), "ea": k, "sites": v[:8]} for k, v in list(callers.items())[:64]]
                d["caller_count"] = len(callers)
            if p.get("callees"):
                d["callees"] = _callees(f)
            out.append(d)
        except Exception as e:
            out.append({"target": t, "error": str(e)})
    return out


def _callees(f):
    seen = {}
    for item in idautils.FuncItems(f.start_ea):
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, item):
            continue
        if not ida_idp.is_call_insn(insn):
            continue
        for x in idautils.XrefsFrom(item, ida_xref.XREF_FAR):
            if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                tgt = x.to
                seen.setdefault(tgt, []).append(item)
        if not any(True for x in idautils.XrefsFrom(item, ida_xref.XREF_FAR) if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF)):
            # indirect call: record operand text
            seen.setdefault("indirect:" + idc.print_operand(item, 0), []).append(item)
    out = []
    for tgt, sites in seen.items():
        if isinstance(tgt, str):
            out.append({"target": tgt, "sites": sites[:8]})
        else:
            out.append({"ea": tgt, "name": symbolize(tgt) or ("0x%x" % tgt), "sites": sites[:8]})
    return out


@rpc
def funcs_list(p):
    rx = re.compile(p["regex"], re.I) if p.get("regex") else None
    limit, offset = int(p.get("limit", 200)), int(p.get("offset", 0))
    out, n = [], 0
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea)
        if rx:
            dn = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM) or ""
            if not (rx.search(name) or (dn and rx.search(dn))):
                continue
        if n >= offset and len(out) < limit:
            f = ida_funcs.get_func(ea)
            out.append({"ea": ea, "name": name, "size": f.end_ea - f.start_ea})
        n += 1
    return {"total": n, "items": out}


@rpc
def imports(p):
    want_types = p.get("types", False)
    is_pe = ida_ida.inf_get_filetype() == ida_ida.f_PE
    res = []
    for i in range(ida_nalt.get_import_module_qty()):
        mod = ida_nalt.get_import_module_name(i) or ""

        def cb(ea, name, ordinal, mod=mod):
            seg = ida_segment.getseg(ea)
            # PE: ea is the IAT slot (a pointer the code loads). ELF/Mach-O: ea is a
            # symbol in IDA's synthetic extern segment that code jumps to.
            extern = (not is_pe) and seg is not None and seg.type == ida_segment.SEG_XTRN
            d = {"ea": ea, "module": mod, "name": name or "", "ord": ordinal, "kind": "extern" if extern else "slot"}
            if want_types:
                tif, _ = tinfo_at(ea, guess=False)
                pr = proto_of_tinfo(tif)
                if pr:
                    d["proto"] = pr
            res.append(d)
            return True

        ida_nalt.enum_import_names(i, cb)
    return res


@rpc
def names(p):
    """Symbolize a list of addresses -> {hex: name}."""
    out = {}
    for ea in p["addrs"]:
        ea = int(ea)
        s = symbolize(ea)
        if s:
            out["0x%x" % ea] = s
    return out


@rpc
def resolve(p):
    out = {}
    for e in p["exprs"]:
        try:
            out[str(e)] = ea_of(e)
        except Exception as ex:
            out[str(e)] = {"error": str(ex)}
    return out


@rpc
def protos(p):
    """Prototypes for a list of addresses (functions or import slots)."""
    out = {}
    for e in p["addrs"]:
        ea = ea_of(e)
        out["0x%x" % ea] = proto_at(ea, decompile=p.get("decompile", False))
    return out


@rpc
def flowchart(p):
    f = func_of(p["target"])
    fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
    blocks = []
    for b in fc:
        blocks.append({"start": b.start_ea, "end": b.end_ea, "succs": [s.start_ea for s in b.succs()],
                       "preds": [s.start_ea for s in b.preds()], "type": b.type})
    return {"func": f.start_ea, "name": ida_funcs.get_func_name(f.start_ea), "blocks": blocks}


# --------------------------------------------------------------------------- #
# listing / decompiler
# --------------------------------------------------------------------------- #

def _disasm_line(ea):
    return ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_REMOVE_TAGS) or ""


@rpc
def disasm(p):
    with_bytes = p.get("bytes", False)
    limit = int(p.get("count", 200))
    lines = []
    if p.get("func", False) or p.get("end") is None and p.get("count") is None:
        f = ida_funcs.get_func(ea_of(p["target"]))
        if f:
            eas = list(idautils.FuncItems(f.start_ea))
        else:
            eas = None
    else:
        eas = None
    if eas is None:
        ea = ea_of(p["target"])
        end = ea_of(p["end"]) if p.get("end") is not None else BADADDR
        eas = []
        while ea != BADADDR and ea < end and len(eas) < limit:
            eas.append(ea)
            ea = ida_bytes.next_head(ea, BADADDR)
    truncated = len(eas) > limit
    for ea in eas[:limit]:
        d = {"ea": ea, "text": _disasm_line(ea)}
        n = ida_name.get_name(ea)
        if n and not n.startswith("loc_"):
            d["label"] = n
        if with_bytes:
            d["bytes"] = ida_bytes.get_bytes(ea, ida_bytes.get_item_size(ea)).hex()
        lines.append(d)
    return {"lines": lines, "truncated": truncated}


@rpc
def decompile(p):
    import ida_hexrays

    if not ida_hexrays.init_hexrays_plugin():
        raise RpcError("Hex-Rays decompiler not available")
    f = func_of(p["target"])
    try:
        cf = ida_hexrays.decompile(f.start_ea, flags=ida_hexrays.DECOMP_NO_CACHE if p.get("nocache") else 0)
    except ida_hexrays.DecompilationFailure as e:
        raise RpcError("decompilation failed: %s" % e)
    if cf is None:
        raise RpcError("decompilation failed")
    sv = cf.get_pseudocode()
    want_ea = p.get("addresses", False)
    tag = ida_lines.SCOLOR_ON + ida_lines.SCOLOR_ADDR
    lines = []
    for sl in sv:
        raw = sl.line
        d = {"text": ida_lines.tag_remove(raw)}
        if want_ea:
            pos = raw.find(tag)
            while pos != -1:
                s = raw[pos + 2: pos + 2 + ida_lines.COLOR_ADDR_SIZE]
                try:
                    idx = int(s, 16)
                    if idx < cf.treeitems.size():
                        it = cf.treeitems[idx]
                        if it is not None and it.ea != BADADDR:
                            d["ea"] = it.ea
                            break
                except ValueError:
                    pass
                pos = raw.find(tag, pos + 1)
        lines.append(d)
    return {"func": f.start_ea, "name": ida_funcs.get_func_name(f.start_ea), "lines": lines}


# --------------------------------------------------------------------------- #
# xrefs / search
# --------------------------------------------------------------------------- #

_XT = {
    ida_xref.fl_CF: "call_far", ida_xref.fl_CN: "call", ida_xref.fl_JF: "jmp_far", ida_xref.fl_JN: "jmp",
    ida_xref.fl_F: "flow", ida_xref.dr_O: "offset", ida_xref.dr_W: "write", ida_xref.dr_R: "read",
    ida_xref.dr_T: "text", ida_xref.dr_I: "info",
}


@rpc
def xrefs(p):
    direction = p.get("direction", "to")
    limit = int(p.get("limit", 100))
    out = []
    for t in p["targets"]:
        ea = ea_of(t)
        it = idautils.XrefsTo(ea, ida_xref.XREF_FAR) if direction == "to" else idautils.XrefsFrom(ea, ida_xref.XREF_FAR)
        refs, total = [], 0
        for x in it:
            other = x.frm if direction == "to" else x.to
            total += 1
            if len(refs) < limit:
                d = {"ea": other, "type": _XT.get(x.type, str(x.type))}
                f = ida_funcs.get_func(other)
                d["where"] = symbolize(other)
                if direction == "to" and f:
                    d["insn"] = _disasm_line(other)
                refs.append(d)
        out.append({"target": ea, "name": symbolize(ea), "total": total, "refs": refs})
    return out


def _strings():
    if STATE["strings"] is None or STATE["strings_rev"] != STATE["rev"]:
        sc = idautils.Strings()
        sc.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=4)
        items = []
        for s in sc:
            try:
                items.append((s.ea, str(s), s.strtype))
            except Exception:
                pass
        STATE["strings"] = items
        STATE["strings_rev"] = STATE["rev"]
    return STATE["strings"]


@rpc
def find(p):
    kind, pat = p["kind"], p["pattern"]
    limit = int(p.get("limit", 50))
    out = []
    if kind == "names":
        rx = re.compile(pat, re.I)
        for ea, name in idautils.Names():
            dn = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
            if rx.search(name) or (dn and rx.search(dn)):
                out.append({"ea": ea, "name": name, "demangled": dn} if dn else {"ea": ea, "name": name})
                if len(out) >= limit:
                    break
    elif kind == "strings":
        rx = re.compile(pat, re.I) if p.get("regex", True) else None
        for ea, s, st in _strings():
            if (rx.search(s) if rx else pat.lower() in s.lower()):
                d = {"ea": ea, "str": s[:300], "wide": st != ida_nalt.STRTYPE_C}
                if p.get("xrefs", True):
                    d["refs"] = [symbolize(x.frm) or "0x%x" % x.frm for x in list(idautils.XrefsTo(ea))[:5]]
                out.append(d)
                if len(out) >= limit:
                    break
    elif kind == "bytes":
        pv = ida_bytes.compiled_binpat_vec_t()
        start = ida_ida.inf_get_min_ea()
        err = ida_bytes.parse_binpat_str(pv, start, pat.replace("??", "?"), 16)
        if err is not None and not isinstance(err, str) or (isinstance(err, str) and err):
            pass
        ea, end = start, ida_ida.inf_get_max_ea()
        flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOBREAK | ida_bytes.BIN_SEARCH_NOSHOW
        while len(out) < limit:
            r = ida_bytes.bin_search(ea, end, pv, flags)
            if isinstance(r, tuple):
                r = r[0]
            if r == BADADDR:
                break
            out.append({"ea": r, "where": symbolize(r)})
            ea = r + 1
    elif kind == "imm":
        val = int(pat, 0) if isinstance(pat, str) else int(pat)
        ea = ida_ida.inf_get_min_ea()
        while len(out) < limit:
            r = ida_search.find_imm(ea, ida_search.SEARCH_DOWN | ida_search.SEARCH_NEXT, val)
            if isinstance(r, tuple):
                r = r[0]
            if r == BADADDR or r is None:
                break
            out.append({"ea": r, "where": symbolize(r), "insn": _disasm_line(r)})
            ea = r
    else:
        raise RpcError("unknown find kind '%s' (names|strings|bytes|imm)" % kind)
    return out


# --------------------------------------------------------------------------- #
# modification
# --------------------------------------------------------------------------- #

@rpc
def annotate(p):
    res = {"ok": [], "failed": []}

    def note(ok, what):
        (res["ok"] if ok else res["failed"]).append(what)

    for k, v in (p.get("rename") or {}).items():
        ea = ea_of(k)
        note(bool(ida_name.set_name(ea, v, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE)), "rename %s -> %s" % (k, v))
    for k, v in (p.get("comment") or {}).items():
        ea = ea_of(k)
        note(bool(idc.set_cmt(ea, v, 0)), "comment %s" % k)
    for k, v in (p.get("func_comment") or {}).items():
        f = func_of(k)
        note(bool(ida_funcs.set_func_cmt(f, v, 1)), "func_comment %s" % k)
    for k, v in (p.get("type") or {}).items():
        ea = ea_of(k)
        decl = v.strip()
        if not decl.endswith(";"):
            decl += ";"
        note(bool(ida_typeinf.apply_cdecl(None, ea, decl, ida_typeinf.TINFO_DEFINITE)), "type %s" % k)
    for fn_name, ren in (p.get("lvars") or {}).items():
        import ida_hexrays

        f = func_of(fn_name)
        for old, new in ren.items():
            note(bool(ida_hexrays.rename_lvar(f.start_ea, old, new)), "lvar %s.%s -> %s" % (fn_name, old, new))
    if p.get("make_func"):
        for k in p["make_func"]:
            note(bool(ida_funcs.add_func(ea_of(k))), "make_func %s" % k)
    bump_rev()
    return res


# --------------------------------------------------------------------------- #
# escape hatch
# --------------------------------------------------------------------------- #

_PY_NS = None


@rpc
def py_eval(p):
    global _PY_NS
    if _PY_NS is None or p.get("fresh"):
        _PY_NS = {"__name__": "__idalab__"}
        exec("import idaapi, idc, idautils, ida_bytes, ida_funcs, ida_name, ida_nalt, ida_segment, ida_typeinf, ida_ua, ida_xref, ida_gdl, ida_lines, ida_kernwin, ida_auto, ida_ida", _PY_NS)
        try:
            exec("import ida_hexrays", _PY_NS)
        except Exception:
            pass
    code = p["code"]
    buf_out, buf_err = io.StringIO(), io.StringIO()
    result = None
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        try:
            try:
                compiled = compile(code, "<py_eval>", "eval")
                result = eval(compiled, _PY_NS)
            except SyntaxError:
                _PY_NS.pop("result", None)
                exec(compile(code, "<py_eval>", "exec"), _PY_NS)
                result = _PY_NS.get("result")
        except Exception:
            buf_err.write(traceback.format_exc())
    bump_rev()
    r = repr(result) if result is not None else None
    return {"result": r[:20000] if r else None, "stdout": buf_out.getvalue()[-20000:], "stderr": buf_err.getvalue()[-8000:]}


@rpc
def save(p):
    ok = ida_loader.save_database(idc.get_idb_path(), 0)
    return {"saved": bool(ok), "idb": idc.get_idb_path()}


@rpc
def ping(p):
    return {"pong": True, "rev": STATE["rev"]}


# --------------------------------------------------------------------------- #
# change tracking
# --------------------------------------------------------------------------- #

class RevHooks(ida_idp.IDB_Hooks):
    def byte_patched(self, *a):
        bump_rev()
        return 0

    def renamed(self, *a):
        bump_rev()
        return 0

    def ti_changed(self, *a):
        bump_rev()
        return 0

    def func_added(self, *a):
        bump_rev()
        return 0

    def deleting_func(self, *a):
        bump_rev()
        return 0


from . import analysis  # noqa: E402,F401  (registers profile/signature)
