"""Probe specs -> emulator memory.

Argument specs (positional, one per argument)
    5, -1, "0x10"                 integer (strings: decimal or 0x-hex)
    "g_config", "sub_1400"        address of an IDA name / expression
    1.5                           float/double (width from the prototype)
    {"int": 5} {"float": 1.5} {"double": 2.0}   explicit scalars
    everything else allocates memory and passes a POINTER:
    {"str": "text"} {"wstr": "text"}            NUL-terminated string (+ "size": capacity)
    {"bytes": "de ad be ef", "size": 64}        raw buffer (hex), zero padded
    {"alloc": 256, "fill": 0}                   zeroed / filled buffer
    {"u32": 7} {"u64": [1, 2, 3]} {"f32": 1.0}  typed cell / array (u8..u64, i8..i64, f32, f64)
    {"ptr": <spec>}                             pointer-sized cell holding <spec>'s value
    {"array": [<spec>, ...], "elem": "ptr"}     array of values (elem: ptr|u8..u64)
    {"struct": "TypeName", "fields": {"a": 1, "name": {"str": "x"}}}   IDA type layout
    {"object": {"size": 256, "vtable": 16, "fields": {"0x10": 5}}}     fake C++ object, vtable of
                                                logging stubs (or list of names / stub specs)
    {"stub": {"ret": 1}}                        function pointer to a logging callback stub
    {"func": "name"} {"addr": "expr"}           plain address

Address expressions (memory writes, hooks, "addr"):  name, 0x..., decimal,
    $arg0 (pointer passed as arg 0), $label, [expr] (dereference), + and -.

Memory writes: {"at": expr, <one value key>} with value keys u8..u64, i8..i64,
    f32, f64, bytes/hex, str, wstr, ptr (allocates <spec>, writes pointer),
    value (pointer-sized scalar), fill ({"size": n, "byte": 0}).
"""

import re
import struct

from .cc import ArgVal
from .machine import EmuError

_DEC = re.compile(r"^[+-]?\d+$")
_HEX = re.compile(r"^[+-]?0x[0-9a-fA-F]+$")
INT_KEYS = {"u8": (1, False), "i8": (1, True), "u16": (2, False), "i16": (2, True), "u32": (4, False),
            "i32": (4, True), "u64": (8, False), "i64": (8, True)}
FLOAT_KEYS = {"f32": "<f", "f64": "<d"}
META_KEYS = {"at", "arg", "off", "deref", "label", "size", "note"}


class Alloc:
    __slots__ = ("label", "addr", "size", "initial", "kind")

    def __init__(self, label, addr, size, kind):
        self.label, self.addr, self.size, self.kind = label, addr, size, kind
        self.initial = None


def _num(s):
    s = s.strip()
    if _HEX.match(s):
        return int(s, 16)
    if _DEC.match(s):
        return int(s, 10)
    return None


class SpecBuilder:
    def __init__(self, m, db, hv=None):
        self.m, self.db, self.hv = m, db, hv
        self.allocs = []
        self.refs = {}  # "$arg0" / "$label" -> address
        self._names = {}

    # ------------------------------------------------------------------ #
    def _alloc(self, data, label, kind, size=None, align=16):
        size = max(int(size or 0), len(data), 1)
        addr = self.m.heap.alloc(size, tag=label, align=align)
        if data:
            self.m.write(addr, data)
        self.allocs.append(Alloc(label, addr, size, kind))
        self.refs.setdefault("$" + label, addr)
        return addr

    def finalize(self):
        """Snapshot initial contents of everything we allocated (call after all setup writes)."""
        for a in self.allocs:
            a.initial = self.m.read(a.addr, a.size)

    # ------------------------------------------------------------------ #
    # addresses
    # ------------------------------------------------------------------ #
    def _resolve_name(self, name):
        if name in self._names:
            return self._names[name]
        v = self.db.resolve1(name)
        self._names[name] = v
        return v

    def address(self, expr):
        if isinstance(expr, int):
            return expr
        s = str(expr).strip()
        toks = re.findall(r"\[|\]|\+|-|[^\[\]+\-\s][^\[\]+\-]*", s)
        toks = [t.strip() for t in toks if t.strip()]
        pos = [0]

        def term():
            if pos[0] >= len(toks):
                raise EmuError("bad address expression '%s'" % s)
            t = toks[pos[0]]
            pos[0] += 1
            if t == "[":
                v = expr_()
                if pos[0] >= len(toks) or toks[pos[0]] != "]":
                    raise EmuError("missing ] in '%s'" % s)
                pos[0] += 1
                return self.m.read_ptr(v)
            if t == "-":
                return -term()
            n = _num(t)
            if n is not None:
                return n
            if t.startswith("$"):
                if t not in self.refs:
                    raise EmuError("unknown reference %s (known: %s)" % (t, ", ".join(sorted(self.refs)) or "none"))
                return self.refs[t]
            return self._resolve_name(t)

        def expr_():
            v = term()
            while pos[0] < len(toks) and toks[pos[0]] in "+-":
                op = toks[pos[0]]
                pos[0] += 1
                r = term()
                v = v + r if op == "+" else v - r
            return v

        v = expr_()
        if pos[0] != len(toks):
            raise EmuError("trailing tokens in '%s'" % s)
        return v & self.m.arch.mask

    # ------------------------------------------------------------------ #
    # values
    # ------------------------------------------------------------------ #
    def scalar(self, v, label="value"):
        """Pointer-sized integer value of a spec (allocating if the spec is an object)."""
        if v is None:
            return 0
        if isinstance(v, bool):
            return int(v)
        if isinstance(v, int):
            return v & self.m.arch.mask
        if isinstance(v, float):
            return struct.unpack("<Q", struct.pack("<d", v))[0]
        if isinstance(v, str):
            n = _num(v)
            return (n & self.m.arch.mask) if n is not None else self.address(v)
        if isinstance(v, list):
            return self.obj({"array": v}, label)
        if isinstance(v, dict):
            if "int" in v:
                return self.scalar(v["int"], label)
            return self.obj(v, label)
        raise EmuError("unsupported value %r" % (v,))

    def obj(self, spec, label):
        """Allocate whatever `spec` describes; return its address."""
        p = self.m.arch.ptr
        lab = spec.get("label", label)
        if "func" in spec:
            return self.address(spec["func"])
        if "addr" in spec or "global" in spec:
            return self.address(spec.get("addr", spec.get("global")))
        if "stub" in spec:
            st = spec["stub"] if isinstance(spec["stub"], dict) else {}
            if self.hv is None:
                raise EmuError("stubs need the hypervisor")
            return self.hv.callback_stub(lab, st)
        if "object" in spec:
            return self._object(spec["object"], lab)
        if "struct" in spec:
            data = self.struct_bytes(spec["struct"], spec.get("fields") or {}, lab, size=spec.get("size"))
            return self._alloc(data, lab, "struct:%s" % spec["struct"], size=spec.get("size"))
        if "ptr" in spec:
            return self._alloc(self.m.arch.pack(self.scalar(spec["ptr"], lab + ".ptr")), lab, "ptr")
        if "array" in spec:
            elem = spec.get("elem", "ptr")
            data = b"".join(self._elem(e, elem, "%s[%d]" % (lab, i)) for i, e in enumerate(spec["array"]))
            return self._alloc(data, lab, "array", size=spec.get("size"))
        data = self.encode(spec, lab)
        kind = next((k for k in spec if k not in META_KEYS), "buf")
        return self._alloc(data, lab, kind, size=spec.get("size"))

    def _elem(self, e, elem, label):
        if elem == "ptr":
            return self.m.arch.pack(self.scalar(e, label))
        if elem in INT_KEYS:
            size, _ = INT_KEYS[elem]
            return (self.scalar(e, label) & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        if elem in FLOAT_KEYS:
            return struct.pack(FLOAT_KEYS[elem], float(e))
        raise EmuError("bad array elem type %s" % elem)

    def encode(self, spec, label):
        """Bytes for an in-place value (memory writes, buffers, struct fields)."""
        for k, (size, signed) in INT_KEYS.items():
            if k in spec:
                vals = spec[k] if isinstance(spec[k], list) else [spec[k]]
                return b"".join((self.scalar(v, label) & ((1 << (size * 8)) - 1)).to_bytes(size, "little") for v in vals)
        for k, fmtc in FLOAT_KEYS.items():
            if k in spec:
                vals = spec[k] if isinstance(spec[k], list) else [spec[k]]
                return b"".join(struct.pack(fmtc, float(v)) for v in vals)
        if "str" in spec:
            return str(spec["str"]).encode(spec.get("enc", "utf-8")) + b"\0"
        if "wstr" in spec:
            return str(spec["wstr"]).encode("utf-16-le") + b"\0\0"
        if "bytes" in spec or "hex" in spec:
            h = spec.get("bytes", spec.get("hex"))
            return bytes.fromhex(re.sub(r"[\s,]|0x", "", h)) if isinstance(h, str) else bytes(h)
        if "alloc" in spec or "buf" in spec:
            n = int(spec.get("alloc", spec.get("buf")))
            return bytes([int(spec.get("fill", 0)) & 0xFF]) * n
        if "fill" in spec and isinstance(spec["fill"], dict):
            return bytes([int(spec["fill"].get("byte", 0)) & 0xFF]) * int(spec["fill"]["size"])
        if "value" in spec:
            return self.m.arch.pack(self.scalar(spec["value"], label))
        if "ptr" in spec:
            return self.m.arch.pack(self.scalar(spec["ptr"], label + ".ptr"))
        if "struct" in spec:
            return self.struct_bytes(spec["struct"], spec.get("fields") or {}, label)
        raise EmuError("don't know how to encode %r" % (spec,))

    def write_value(self, addr, entry, label="write"):
        spec = {k: v for k, v in entry.items() if k not in META_KEYS or k == "size"}
        if set(spec) == {"size"}:
            raise EmuError("write entry has no value: %r" % (entry,))
        data = self.encode(spec, label)
        self.m.write(addr, data)
        return len(data)

    def memory(self, entries):
        """Apply a list of {"at": expr, <value>} writes. Returns [(addr, size, expr)]."""
        done = []
        for i, e in enumerate(entries or []):
            if "at" not in e:
                raise EmuError("memory entry %d has no 'at'" % i)
            addr = self.address(e["at"])
            n = self.write_value(addr, e, label=e.get("label", "mem%d" % i))
            done.append((addr, n, e["at"]))
        return done

    # ------------------------------------------------------------------ #
    # structs / objects
    # ------------------------------------------------------------------ #
    def struct_bytes(self, tname, fields, label, size=None):
        lay = self.db.layout(tname)
        if lay.get("error"):
            raise EmuError("type '%s': %s" % (tname, lay["error"]))
        buf = bytearray(max(int(lay.get("size") or 0), int(size or 0)))
        members = {m["name"]: m for m in lay.get("members") or []}
        for k, v in fields.items():
            n = _num(str(k))
            if n is not None:
                off, msize, meta = n, None, {}
            else:
                if k not in members:
                    raise EmuError("type %s has no member '%s' (members: %s)" % (tname, k, ", ".join(members)))
                meta = members[k]
                off, msize = meta["offset"], meta.get("size")
            data = self._field(v, meta, msize, "%s.%s" % (label, k))
            if off + len(data) > len(buf):
                buf.extend(bytes(off + len(data) - len(buf)))
            buf[off:off + len(data)] = data
        return bytes(buf)

    def _field(self, v, meta, msize, label):
        p = self.m.arch.ptr
        if isinstance(v, float):
            return struct.pack("<f" if msize == 4 else "<d", v)
        if isinstance(v, dict):
            inline = bool(set(v) & (set(INT_KEYS) | set(FLOAT_KEYS) | {"bytes", "hex", "value", "fill"}))
            if meta.get("ptr"):
                return self.m.arch.pack(self.scalar(v, label))  # allocate, store pointer
            if not meta:  # raw offset: inline scalars/bytes, anything else is allocated + pointer
                return self.encode(v, label) if inline else self.m.arch.pack(self.scalar(v, label))
            if inline or set(v) & {"str", "wstr", "alloc", "buf"}:
                return self.encode(v, label)  # e.g. char name[16] = {"str": "abc"}
            tname = (meta.get("type") or "").replace("struct ", "").replace("const ", "").strip()
            return self.struct_bytes(tname, v, label)  # nested struct by value
        val = self.scalar(v, label)
        size = msize or p
        return (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little")

    def _object(self, o, label):
        p = self.m.arch.ptr
        size = int(o.get("size", 0x100))
        vt = o.get("vtable", 16)
        entries = list(range(vt)) if isinstance(vt, int) else list(vt)
        vt_words = []
        for i, e in enumerate(entries):
            name = "%s.vt[%d]" % (label, i)
            if isinstance(e, int) and isinstance(vt, int) or e is None:
                vt_words.append(self.hv.new_stub(None, name, None, kind="vslot", spec={}).addr)
            elif isinstance(e, dict) and ("stub" in e or "ret" in e or "rets" in e or "py" in e):
                vt_words.append(self.hv.new_stub(None, name, None, kind="vslot", spec=e.get("stub", e)).addr)
            else:
                vt_words.append(self.scalar(e, name))
        vtable = self._alloc(b"".join(self.m.arch.pack(w) for w in vt_words), label + ".vtable", "vtable") if vt_words else None
        if o.get("type"):
            body = bytearray(self.struct_bytes(o["type"], o.get("fields") or {}, label, size=size))
        else:
            body = bytearray(size)
            for k, v in (o.get("fields") or {}).items():
                off = _num(str(k))
                if off is None:
                    raise EmuError("object field keys must be offsets without a 'type' (got %s)" % k)
                data = self._field(v, {}, None, "%s+%s" % (label, k))
                if off + len(data) > len(body):
                    body.extend(bytes(off + len(data) - len(body)))
                body[off:off + len(data)] = data
        if vtable is not None:
            body[0:p] = self.m.arch.pack(vtable)
        return self._alloc(bytes(body), label, "object")

    # ------------------------------------------------------------------ #
    # arguments
    # ------------------------------------------------------------------ #
    def arg(self, spec, index, proto_arg=None):
        label = "arg%d" % index
        meta = proto_arg or {}
        is32 = self.m.arch.bits == 32
        kind = "int64" if (is32 and meta.get("size") == 8 and not meta.get("float")) else "int"
        if isinstance(spec, float) or (meta.get("float") and isinstance(spec, (int, float)) and not isinstance(spec, bool)):
            return ArgVal(float(spec), "float" if meta.get("size") == 4 else "double", label)
        if isinstance(spec, dict):
            if "float" in spec:
                return ArgVal(float(spec["float"]), "float", label)
            if "double" in spec:
                return ArgVal(float(spec["double"]), "double", label)
            if "int" in spec:
                return ArgVal(self.scalar(spec["int"], label), kind, label)
            addr = self.obj(spec, spec.get("label", label))
            self.refs["$" + label] = addr
            return ArgVal(addr, "int", label)
        if isinstance(spec, list):
            addr = self.obj({"array": spec}, label)
            self.refs["$" + label] = addr
            return ArgVal(addr, "int", label)
        if kind == "int64" and isinstance(spec, (int, str)) and not isinstance(spec, bool):
            n = spec if isinstance(spec, int) else _num(spec)
            if n is not None:
                return ArgVal(n & ((1 << 64) - 1), kind, label)
        v = self.scalar(spec, label)
        if isinstance(spec, str) and _num(spec) is None:
            self.refs["$" + label] = v
        return ArgVal(v, kind, label)
