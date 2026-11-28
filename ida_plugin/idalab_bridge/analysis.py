"""Higher-level static analysis handlers: function profiles and unique byte signatures."""

import idautils
import idc
import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_nalt
import ida_name
import ida_segment
import ida_ua
import ida_xref

from .handlers import BADADDR, RpcError, _disasm_line, ea_of, func_of, proto_at, rpc, symbolize

# Well-known constants that identify algorithms at a glance.
CONSTANTS = {
    0x67452301: "MD5/SHA1 init A", 0xEFCDAB89: "MD5/SHA1 init B", 0x98BADCFE: "MD5/SHA1 init C",
    0x10325476: "MD5/SHA1 init D", 0xC3D2E1F0: "SHA1 init E", 0xD76AA478: "MD5 T[1]", 0x5A827999: "SHA1 K0",
    0x6ED9EBA1: "SHA1 K1", 0x8F1BBCDC: "SHA1 K2", 0xCA62C1D6: "SHA1 K3", 0x6A09E667: "SHA256 H0",
    0xBB67AE85: "SHA256 H1", 0x428A2F98: "SHA256 K[0]", 0xEDB88320: "CRC32 (reflected poly)",
    0x04C11DB7: "CRC32 poly", 0x82F63B78: "CRC32C poly", 0x811C9DC5: "FNV-1a 32 offset", 0x01000193: "FNV 32 prime",
    0xCBF29CE484222325: "FNV-1a 64 offset", 0x100000001B3: "FNV 64 prime", 0x9E3779B9: "TEA/XTEA delta / golden ratio",
    0x61C88647: "TEA delta (negated)", 0xC6EF3720: "TEA sum (32 rounds)", 0xCC9E2D51: "Murmur3 c1",
    0x1B873593: "Murmur3 c2", 0x85EBCA6B: "Murmur3 fmix1", 0xC2B2AE35: "Murmur3 fmix2", 0x5BD1E995: "Murmur2 m",
    0x9E3779B185EBCA87: "xxHash64 P1", 0xC2B2AE3D27D4EB4F: "xxHash64 P2", 0x9E3779B1: "xxHash32 P1",
    0x85EBCA77: "xxHash32 P2", 0x27D4EB2F165667C5: "xxHash64 P5", 0x9E3779B97F4A7C15: "golden ratio 64 / splitmix",
    0xBF58476D1CE4E5B9: "splitmix64 m1", 0x94D049BB133111EB: "splitmix64 m2", 0x5DEECE66D: "java LCG",
    0x41C64E6D: "LCG (glibc rand)", 0x343FD: "LCG (MSVC rand)", 0x269EC3: "LCG inc (MSVC rand)",
    0x1505: "djb2 seed (5381)", 0x7FFE0000: "KUSER_SHARED_DATA", 0x7FFE0320: "KUSER TickCount",
    0x5F3759DF: "fast inverse sqrt", 0x3C6EF372: "SHA256 H2 / TEA", 0xA54FF53A: "SHA256 H3",
    0x736F6D6570736575: "SipHash 'somepseu'", 0x646F72616E646F6D: "SipHash 'dorandom'",
    0x61707865: "ChaCha/Salsa 'expa'", 0x3320646E: "ChaCha/Salsa 'nd 3'", 0x79622D32: "ChaCha/Salsa '2-by'",
    0x6B206574: "ChaCha/Salsa 'te k'", 0xB7E15163: "RC5/RC6 P32", 0x243F6A88: "Blowfish P[0] (pi)",
}


def _cyclomatic(fc):
    nodes = edges = 0
    back = []
    for b in fc:
        nodes += 1
        for s in b.succs():
            edges += 1
            if s.start_ea <= b.start_ea:
                back.append((b.start_ea, s.start_ea))
    return nodes, edges, back


@rpc
def profile(p):
    """One-shot triage of functions: shape, calls, strings, constants, globals."""
    out = []
    for t in p["targets"]:
        try:
            f = func_of(t)
        except RpcError as e:
            out.append({"target": t, "error": str(e)})
            continue
        fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
        nodes, edges, back = _cyclomatic(fc)
        d = {"name": ida_funcs.get_func_name(f.start_ea), "start": f.start_ea, "end": f.end_ea,
             "size": f.end_ea - f.start_ea, "blocks": nodes, "edges": edges,
             "cyclomatic": edges - nodes + 2, "loops": [{"from": a, "to": b} for a, b in back][:16],
             "frame_size": f.frsize, "proto": (proto_at(f.start_ea) or {}).get("decl")}
        calls, imports, indirect = {}, {}, []
        strings, consts, glob_r, glob_w, insns = {}, {}, {}, {}, 0
        mnems = {}
        for ea in idautils.FuncItems(f.start_ea):
            insns += 1
            insn = ida_ua.insn_t()
            if not ida_ua.decode_insn(insn, ea):
                continue
            mn = insn.get_canon_mnem()
            mnems[mn] = mnems.get(mn, 0) + 1
            is_call = mn in ("call",)
            for x in idautils.XrefsFrom(ea, ida_xref.XREF_FAR):
                if x.iscode:
                    if is_call and x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                        calls.setdefault(x.to, []).append(ea)
                    continue
                seg = ida_segment.getseg(x.to)
                flags = ida_bytes.get_flags(x.to)
                if ida_bytes.is_strlit(flags):
                    st = ida_nalt.get_str_type(x.to)
                    s = ida_bytes.get_strlit_contents(x.to, -1, st)
                    if s is not None:
                        strings[x.to] = s.decode("utf-8", "replace")[:200]
                    continue
                if seg is not None and seg.type == ida_segment.SEG_XTRN or (seg and ida_segment.get_segm_name(seg) == ".idata"):
                    imports.setdefault(ida_name.get_name(x.to) or ("0x%x" % x.to), []).append(ea)
                    continue
                if x.type == ida_xref.dr_W:
                    glob_w.setdefault(x.to, 0)
                    glob_w[x.to] += 1
                elif x.type in (ida_xref.dr_R, ida_xref.dr_O):
                    glob_r.setdefault(x.to, 0)
                    glob_r[x.to] += 1
            if is_call and not any(True for x in idautils.XrefsFrom(ea, ida_xref.XREF_FAR) if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF)):
                indirect.append({"ea": ea, "insn": _disasm_line(ea)})
            for op in insn.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type == ida_ua.o_imm:
                    v = op.value & ((1 << 64) - 1)
                    for cand in (v, v & 0xFFFFFFFF):
                        if cand in CONSTANTS:
                            consts.setdefault("0x%x" % cand, {"meaning": CONSTANTS[cand], "at": ea})
        d["insns"] = insns
        d["calls"] = [{"ea": k, "name": symbolize(k) or "0x%x" % k, "sites": len(v)} for k, v in calls.items()][:80]
        d["imports"] = [{"name": k, "sites": len(v)} for k, v in imports.items()][:80]
        d["indirect_calls"] = indirect[:30]
        d["strings"] = [{"ea": k, "str": v} for k, v in strings.items()][:60]
        d["constants"] = consts
        d["globals_read"] = [{"ea": k, "name": symbolize(k), "n": v} for k, v in glob_r.items()][:60]
        d["globals_written"] = [{"ea": k, "name": symbolize(k), "n": v} for k, v in glob_w.items()][:60]
        callers = {ida_funcs.get_func(x.frm).start_ea for x in idautils.XrefsTo(f.start_ea) if x.iscode and ida_funcs.get_func(x.frm)}
        d["caller_count"] = len(callers)
        d["xref_count"] = sum(1 for _ in idautils.XrefsTo(f.start_ea))
        sw = [ea for ea in idautils.FuncItems(f.start_ea) if idc.get_switch_info(ea) is not None] if hasattr(idc, "get_switch_info") else []
        if sw:
            d["switches"] = sw[:10]
        top = sorted(mnems.items(), key=lambda kv: -kv[1])[:8]
        d["top_mnemonics"] = top
        simd = sum(n for m_, n in mnems.items() if m_.startswith(("v", "p", "movdq", "movap", "movup", "xorp", "addp", "mulp")))
        d["simd_ratio"] = round(simd / max(insns, 1), 2)
        out.append(d)
    return out


def _op_size(op):
    try:
        return ida_ua.get_dtype_size(op.dtype)
    except Exception:  # noqa: BLE001
        return 4


def _wild_mask(ea, insn):
    """Per-byte wildcard mask: operands whose bytes change between builds become '?'."""
    size = insn.size
    wild = [False] * size
    lo, hi = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    for op in insn.ops:
        if op.type == ida_ua.o_void:
            break
        offb = op.offb
        if offb == 0:
            continue
        n = 0
        if op.type in (ida_ua.o_near, ida_ua.o_far):
            n = size - offb  # rel8/rel32 to the end of the insn
        elif op.type == ida_ua.o_mem:
            n = 4  # rip-relative disp32 (x64) or absolute address (x86): both move between builds
        elif op.type == ida_ua.o_imm and lo <= (op.value & ((1 << 64) - 1)) < hi:
            n = _op_size(op)
        elif op.type == ida_ua.o_displ and ida_ida.inf_is_64bit() is False and lo <= (op.addr & 0xFFFFFFFF) < hi:
            n = 4
        for i in range(offb, min(offb + max(n, 0), size)):
            wild[i] = True
    return wild


def _count(pattern, limit=2):
    pv = ida_bytes.compiled_binpat_vec_t()
    ida_bytes.parse_binpat_str(pv, ida_ida.inf_get_min_ea(), pattern, 16)
    ea, end = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    hits = []
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOBREAK | ida_bytes.BIN_SEARCH_NOSHOW
    while len(hits) < limit:
        r = ida_bytes.bin_search(ea, end, pv, flags)
        if isinstance(r, tuple):
            r = r[0]
        if r == BADADDR:
            break
        hits.append(r)
        ea = r + 1
    return hits


@rpc
def signature(p):
    """Shortest unique wildcarded byte pattern starting at an address (default: function start)."""
    ea = ea_of(p["target"])
    f = ida_funcs.get_func(ea)
    if p.get("func_start", True) and f and ea != f.start_ea and not p.get("exact"):
        ea = f.start_ea
    max_insns = int(p.get("max_insns", 64))
    toks = []
    cur = ea
    end = f.end_ea if f else ida_ida.inf_get_max_ea()
    for i in range(max_insns):
        if cur >= end:
            break
        insn = ida_ua.insn_t()
        n = ida_ua.decode_insn(insn, cur)
        if n <= 0:
            break
        raw = ida_bytes.get_bytes(cur, n)
        wild = _wild_mask(cur, insn)
        toks += ["?" if w else "%02X" % b for b, w in zip(raw, wild)]
        cur += n
        cand = list(toks)
        while cand and cand[-1] == "?":
            cand.pop()  # trim trailing wildcards from the candidate only (never from toks)
        if len([t for t in cand if t != "?"]) < int(p.get("min_bytes", 5)):
            continue
        pat = " ".join(cand)
        hits = _count(pat)
        if hits == [ea]:
            mask = "".join("?" if t == "?" else "x" for t in cand)
            code = "".join("\\x00" if t == "?" else "\\x" + t for t in cand)
            return {"ea": ea, "name": symbolize(ea), "ida": pat, "code": code, "mask": mask, "length": len(cand),
                    "insns": i + 1, "unique": True}
    pat = " ".join(toks)
    return {"ea": ea, "name": symbolize(ea), "ida": pat, "unique": False, "length": len(toks),
            "note": "no unique pattern within %d instructions (matches: %s)" % (max_insns, [hex(x) for x in _count(pat, 5)])}
