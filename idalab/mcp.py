"""Minimal MCP server over stdio (JSON-RPC 2.0, newline-delimited). No dependencies.

Tools are plain functions registered with ``@server.tool``; the input schema is
derived from type hints (use ``Annotated[T, "description"]`` for docs) and the
description from the docstring. Calls run on a thread pool so parallel agents
are not serialised behind a slow emulation.
"""

import inspect
import json
import sys
import threading
import traceback
import types
import typing
from concurrent.futures import ThreadPoolExecutor

PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]


class ToolError(Exception):
    """A user-facing tool failure (reported without a traceback)."""


def _schema(tp):
    if tp is inspect.Parameter.empty or tp is typing.Any:
        return {}
    origin, args = typing.get_origin(tp), typing.get_args(tp)
    if origin is typing.Annotated:
        s = dict(_schema(args[0]))
        if len(args) > 1 and isinstance(args[1], str):
            s["description"] = args[1]
        return s
    if origin in (typing.Union, types.UnionType):
        opts = [a for a in args if a is not type(None)]
        if len(opts) == 1:
            return _schema(opts[0])
        simple = [_schema(a) for a in opts]
        if all(set(s) == {"type"} and isinstance(s["type"], str) for s in simple):
            return {"type": [s["type"] for s in simple]}
        return {"anyOf": simple}
    if origin is typing.Literal:
        return {"type": "string", "enum": list(args)} if all(isinstance(a, str) for a in args) else {"enum": list(args)}
    if origin in (list, typing.List, tuple):
        return {"type": "array", "items": _schema(args[0])} if args else {"type": "array"}
    if origin in (dict, typing.Dict):
        return {"type": "object"}
    return {str: {"type": "string"}, int: {"type": "integer"}, float: {"type": "number"},
            bool: {"type": "boolean"}, dict: {"type": "object"}, list: {"type": "array"}}.get(tp, {})


class Tool:
    def __init__(self, fn, name=None, annotations=None):
        self.fn = fn
        self.name = name or fn.__name__
        doc = inspect.getdoc(fn) or ""
        self.description = doc.strip()
        hints = typing.get_type_hints(fn, include_extras=True)
        props, required = {}, []
        for pname, p in inspect.signature(fn).parameters.items():
            s = _schema(hints.get(pname, p.annotation))
            if p.default is inspect.Parameter.empty:
                required.append(pname)
            elif p.default is not None:
                s = dict(s)
                s["default"] = p.default
            props[pname] = s
        self.schema = {"type": "object", "properties": props}
        if required:
            self.schema["required"] = required
        self.annotations = annotations

    def spec(self):
        d = {"name": self.name, "description": self.description, "inputSchema": self.schema}
        if self.annotations:
            d["annotations"] = self.annotations
        return d


class Server:
    def __init__(self, name, version, instructions=""):
        self.name, self.version, self.instructions = name, version, instructions
        self.tools = {}
        self._out = None
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="tool")

    def tool(self, fn=None, *, name=None, read_only=None, destructive=None):
        def deco(f):
            ann = {}
            if read_only is not None:
                ann["readOnlyHint"] = read_only
            if destructive is not None:
                ann["destructiveHint"] = destructive
            t = Tool(f, name=name, annotations=ann or None)
            self.tools[t.name] = t
            return f

        return deco(fn) if fn else deco

    # ------------------------------------------------------------------ #
    def _send(self, obj):
        data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            self._out.write(data)
            self._out.flush()

    def _reply(self, mid, result=None, error=None):
        msg = {"jsonrpc": "2.0", "id": mid}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        self._send(msg)

    def _call_tool(self, mid, params):
        name = params.get("name")
        args = params.get("arguments") or {}
        tool = self.tools.get(name)
        if tool is None:
            return self._reply(mid, error={"code": -32602, "message": "unknown tool %s" % name})
        try:
            res = tool.fn(**args)
            if isinstance(res, str):
                text = res
            else:
                text = json.dumps(res, ensure_ascii=False, indent=1, default=str)
            self._reply(mid, {"content": [{"type": "text", "text": text}], "isError": False})
        except ToolError as e:
            self._reply(mid, {"content": [{"type": "text", "text": "error: %s" % e}], "isError": True})
        except TypeError as e:
            if "argument" in str(e):
                self._reply(mid, {"content": [{"type": "text", "text": "error: bad arguments: %s" % e}], "isError": True})
            else:
                self._reply(mid, {"content": [{"type": "text", "text": "error: %s\n%s" % (e, traceback.format_exc()[-3000:])}], "isError": True})
        except Exception as e:  # noqa: BLE001
            tb = traceback.format_exc()
            self._reply(mid, {"content": [{"type": "text", "text": "error: %s: %s\n%s" % (type(e).__name__, e, tb[-3000:])}], "isError": True})

    def _handle(self, msg):
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") or {}
        if mid is None:
            return  # notification (initialized, cancelled, ...)
        if method == "initialize":
            want = params.get("protocolVersion")
            res = {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": self.name, "version": self.version}}
            if self.instructions:
                res["instructions"] = self.instructions
            return self._reply(mid, res)
        if method == "ping":
            return self._reply(mid, {})
        if method == "tools/list":
            return self._reply(mid, {"tools": [t.spec() for t in self.tools.values()]})
        if method == "tools/call":
            self._pool.submit(self._call_tool, mid, params)
            return
        if method in ("resources/list", "prompts/list"):
            return self._reply(mid, {method.split("/")[0]: []})
        return self._reply(mid, error={"code": -32601, "message": "method not found: %s" % method})

    def run_stdio(self):
        self._out = sys.stdout.buffer
        sys.stdout = sys.stderr  # stray prints must never corrupt the protocol stream
        inp = sys.stdin.buffer
        while True:
            line = inp.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                continue
            for m in msg if isinstance(msg, list) else [msg]:
                try:
                    self._handle(m)
                except Exception as e:  # noqa: BLE001
                    if m.get("id") is not None:
                        self._reply(m["id"], error={"code": -32603, "message": str(e)})
        self._pool.shutdown(wait=False, cancel_futures=True)
