"""Higher-level static tools: function triage profiles and unique byte signatures."""

from typing import Annotated, Union

Addr = Union[str, int]


def h(v):
    return "0x%x" % v if isinstance(v, int) else str(v)


def register(srv, bridge):
    def db():
        return bridge.db()

    @srv.tool(read_only=True)
    def func_profile(targets: Annotated[list[Addr], "functions to triage"]) -> str:
        """Fast triage of functions without reading code: size, blocks, cyclomatic complexity, loops, callees,
        imports used, referenced strings, known algorithm constants (CRC/FNV/TEA/SHA/MD5/Murmur/xxHash/ChaCha...),
        globals read/written, indirect calls, SIMD ratio, caller count. Good for deciding what to look at first."""
        out = []
        for d in db().call("profile", targets=targets):
            if "error" in d:
                out.append("%s: %s" % (d.get("target"), d["error"]))
                continue
            simd = ", simd %.0f%%" % (d["simd_ratio"] * 100) if d["simd_ratio"] else ""
            out.append("%s  %s..%s  %d bytes, %d insns, %d blocks, cyclomatic %d, %d loop(s), %d callers, frame %d%s" % (
                d["name"], h(d["start"]), h(d["end"]), d["size"], d["insns"], d["blocks"], d["cyclomatic"],
                len(d["loops"]), d["caller_count"], d["frame_size"], simd))
            if d.get("proto"):
                out.append("  proto: %s" % d["proto"])
            if d["constants"]:
                out.append("  constants: " + "; ".join("%s=%s @%s" % (k, v["meaning"], h(v["at"]))
                                                      for k, v in d["constants"].items()))
            imp_names = {i["name"] for i in d["imports"]}
            if d["imports"]:
                out.append("  imports: " + ", ".join(i["name"] + (" x%d" % i["sites"] if i["sites"] > 1 else "")
                                                    for i in d["imports"]))
            calls = [c for c in d["calls"] if c["name"] not in imp_names]
            if calls:
                out.append("  calls: " + ", ".join(c["name"] + (" x%d" % c["sites"] if c["sites"] > 1 else "")
                                                  for c in calls[:40]))
            if d["indirect_calls"]:
                out.append("  indirect calls: " + "; ".join("%s %s" % (h(c["ea"]), c["insn"]) for c in d["indirect_calls"][:10]))
            if d["strings"]:
                out.append("  strings: " + " | ".join(repr(s_["str"])[:80] for s_ in d["strings"][:20]))
            if d["globals_read"]:
                out.append("  globals read: " + ", ".join(g["name"] or h(g["ea"]) for g in d["globals_read"][:20]))
            if d["globals_written"]:
                out.append("  globals written: " + ", ".join(g["name"] or h(g["ea"]) for g in d["globals_written"][:20]))
            if d.get("switches"):
                out.append("  switch tables at: " + ", ".join(h(x) for x in d["switches"]))
        return "\n".join(out)

    @srv.tool(read_only=True)
    def make_signature(target: Addr,
                       exact: Annotated[bool, "start exactly at target instead of its function start"] = False,
                       max_insns: int = 64) -> str:
        """Shortest unique byte signature (IDA style + code/mask style) for a function or address. Bytes of
        relative branches, RIP-relative displacements and absolute addresses are wildcarded so the pattern
        survives rebuilds; uniqueness is verified against the whole database."""
        r = db().call("signature", target=target, exact=exact, func_start=not exact, max_insns=max_insns)
        if not r.get("unique"):
            return "%s @ %s: %s\n  longest tried: %s" % (r.get("name"), h(r["ea"]), r.get("note"), r["ida"])
        return "%s @ %s  (%d bytes, %d insns, unique)\n  ida : %s\n  code: %s\n  mask: %s" % (
            r.get("name"), h(r["ea"]), r["length"], r["insns"], r["ida"], r["code"], r["mask"])
