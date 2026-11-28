"""Client side of the idalab bridge: instance discovery, RPC, per-database caches."""

import base64
import ctypes
import glob
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from .mcp import ToolError


def registry_dir():
    root = os.environ.get("APPDATA") or os.path.expanduser("~")
    return os.path.join(root, "idalab", "instances")


def pid_alive(pid):
    if sys.platform == "win32":
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
        k32.CloseHandle(h)
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class IdaError(ToolError):
    pass


class Instance:
    def __init__(self, rec, path):
        self.rec, self.path = rec, path
        self.pid, self.port, self.token = rec["pid"], rec["port"], rec["token"]
        self.host = rec.get("host", "127.0.0.1")
        self.idb, self.input_file, self.root = rec.get("idb"), rec.get("input_file"), rec.get("root")
        self.bits, self.headless = rec.get("bits"), rec.get("headless", False)

    @property
    def key(self):
        return "%d:%s" % (self.pid, self.idb)

    def call(self, method, params=None, timeout=300):
        body = json.dumps({"id": 1, "method": method, "params": params or {}}).encode()
        req = urllib.request.Request("http://%s:%d/rpc" % (self.host, self.port), data=body,
                                     headers={"Content-Type": "application/json", "X-Idalab-Token": self.token})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                resp = json.loads(r.read())
        except urllib.error.URLError as e:
            raise IdaError("IDA instance %s (pid %d, port %d) unreachable: %s" % (self.root, self.pid, self.port, e))
        if "error" in resp:
            err = resp["error"]
            raise IdaError("%s: %s" % (err.get("type", "error"), err.get("message")))
        return resp["result"]

    def describe(self):
        return "%s  [pid %d, port %d%s]  %s" % (self.root, self.pid, self.port, ", headless" if self.headless else "", self.idb)


class Db:
    """Per-database cache (metadata, segments, imports, pages, prototypes, names)."""

    CHUNK = 0x10000

    def __init__(self, inst):
        self.inst = inst
        self.lock = threading.RLock()
        self._meta = None
        self._segments = None
        self._imports = None
        self.pages = {}
        self.protos = {}
        self.names = {}
        self.layouts = {}
        self.flowcharts = {}
        self.funcs = {}
        self.rev = None

    def call(self, method, **params):
        return self.inst.call(method, params)

    def sync(self):
        """Drop caches if the database changed since we last looked."""
        rev = self.inst.call("ping")["rev"]
        with self.lock:
            if self.rev is not None and rev != self.rev:
                self.pages.clear()
                self.protos.clear()
                self.names.clear()
                self.layouts.clear()
                self.flowcharts.clear()
                self.funcs.clear()
                self._imports = None
                self._meta = None
            self.rev = rev

    @property
    def meta(self):
        if self._meta is None:
            self._meta = self.call("meta")
        return self._meta

    @property
    def segments(self):
        if self._segments is None:
            self._segments = self.call("segments")
        return self._segments

    @property
    def imports(self):
        if self._imports is None:
            self._imports = self.call("imports", types=True)
        return self._imports

    def read(self, ea, size):
        return base64.b64decode(self.call("read", ea=ea, size=size))

    def chunk(self, base):
        """Cached CHUNK-aligned block of database bytes."""
        with self.lock:
            data = self.pages.get(base)
        if data is None:
            data = self.read(base, self.CHUNK)
            with self.lock:
                self.pages[base] = data
        return data

    def resolve(self, exprs):
        res = self.call("resolve", exprs=list(exprs))
        out = {}
        for k, v in res.items():
            if isinstance(v, dict):
                raise ToolError("cannot resolve '%s': %s" % (k, v.get("error")))
            out[k] = v
        return out

    def resolve1(self, expr):
        if isinstance(expr, int):
            return expr
        return self.resolve([expr])[str(expr)]

    def func(self, target, decompile_proto=True):
        key = (target, decompile_proto)
        if key not in self.funcs:
            r = self.call("func", targets=[target], decompile_proto=decompile_proto)[0]
            if "error" in r:
                raise ToolError(r["error"])
            self.funcs[key] = r
        return self.funcs[key]

    def symbolize(self, addrs):
        want = [a for a in set(addrs) if a not in self.names]
        if want:
            res = self.call("names", addrs=want)
            for a in want:
                self.names[a] = res.get("0x%x" % a)
        return {a: self.names.get(a) for a in addrs}

    def proto_for(self, ea, decompile=False):
        key = (ea, decompile)
        if key not in self.protos:
            self.protos[key] = self.call("protos", addrs=[ea], decompile=decompile).get("0x%x" % ea)
        return self.protos[key]

    def named_proto(self, name):
        key = ("named", name)
        if key not in self.protos:
            try:
                self.protos[key] = self.call("named_protos", names=[name]).get(name)
            except Exception:  # noqa: BLE001 - older bridge
                self.protos[key] = None
        return self.protos[key]

    def layout(self, name):
        if name not in self.layouts:
            self.layouts[name] = self.call("type_layout", names=[name])[0]
        return self.layouts[name]

    def flowchart(self, ea):
        if ea not in self.flowcharts:
            self.flowcharts[ea] = self.call("flowchart", target=ea)
        return self.flowcharts[ea]


class Bridge:
    def __init__(self):
        self.lock = threading.Lock()
        self.selected = None  # pid
        self.dbs = {}

    def instances(self):
        out = []
        for path in glob.glob(os.path.join(registry_dir(), "*.json")):
            try:
                with open(path, encoding="utf-8") as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                continue
            if not pid_alive(rec.get("pid", -1)):
                try:
                    os.remove(path)
                except OSError:
                    pass
                continue
            out.append(Instance(rec, path))
        out.sort(key=lambda i: i.rec.get("started", 0))
        return out

    def select(self, needle):
        insts = self.instances()
        needle = str(needle).lower()
        hits = [i for i in insts if needle in (str(i.pid), str(i.port)) or needle in (i.root or "").lower() or needle in (i.idb or "").lower()]
        if not hits:
            raise ToolError("no IDA instance matches '%s'. Running: %s" % (needle, "; ".join(i.describe() for i in insts) or "none"))
        if len(hits) > 1:
            exact = [i for i in hits if (i.root or "").lower() == needle]
            if len(exact) == 1:
                hits = exact
            else:
                raise ToolError("ambiguous: " + "; ".join(i.describe() for i in hits))
        self.selected = hits[0].pid
        self._persist_selection(hits[0].pid)
        return hits[0]

    @staticmethod
    def _sel_path():
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.cache")
        return os.path.join(root, "idalab", "selected")

    def _persist_selection(self, pid):
        # so a selection survives across separate CLI processes (each starts a fresh Bridge)
        try:
            os.makedirs(os.path.dirname(self._sel_path()), exist_ok=True)
            with open(self._sel_path(), "w", encoding="utf-8") as f:
                f.write(str(pid))
        except OSError:
            pass

    def _load_selection(self):
        try:
            with open(self._sel_path(), encoding="utf-8") as f:
                return int(f.read().strip())
        except (OSError, ValueError):
            return None

    def current(self):
        insts = self.instances()
        sel = self.selected if self.selected is not None else self._load_selection()
        if sel is not None:
            for i in insts:
                if i.pid == sel:
                    self.selected = sel
                    return i
            if self.selected is not None:
                self.selected = None
        if len(insts) == 1:
            return insts[0]
        if not insts:
            raise ToolError("no IDA instance with the idalab bridge is running. Open a database in IDA (plugin auto-starts) "
                            "or call ida_open(path) to start a headless one.")
        raise ToolError("several IDA instances are running; pick one with ida_instances(select=...): " +
                        "; ".join(i.describe() for i in insts))

    def db(self):
        inst = self.current()
        with self.lock:
            d = self.dbs.get(inst.key)
            if d is None:
                d = self.dbs[inst.key] = Db(inst)
        return d

    # ------------------------------------------------------------------ #
    # headless instances
    # ------------------------------------------------------------------ #
    @staticmethod
    def idat_path():
        p = os.environ.get("IDALAB_IDAT")
        if p and os.path.exists(p):
            return p
        cands = []
        if sys.platform == "win32":
            home = os.path.expanduser("~")
            cands += glob.glob(os.path.join(home, "Documents", "IDA*", "idat64.exe"))
            cands += glob.glob(r"C:\Program Files\IDA*\idat64.exe") + glob.glob(r"C:\Program Files\IDA*\idat.exe")
        else:
            cands += glob.glob("/opt/ida*/idat64") + glob.glob(os.path.expanduser("~/ida*/idat64"))
        for c in cands:
            if os.path.exists(c):
                return c
        raise ToolError("cannot find idat64; set IDALAB_IDAT to its full path")

    def open_headless(self, path, timeout=600, fresh=False):
        path = os.path.abspath(path)
        if not os.path.exists(path):
            raise ToolError("no such file: %s" % path)
        for i in self.instances():
            if i.input_file and os.path.normcase(i.input_file) == os.path.normcase(path) or \
               i.idb and os.path.normcase(os.path.splitext(i.idb)[0]) == os.path.normcase(os.path.splitext(path)[0]):
                self.selected = i.pid
                self._persist_selection(i.pid)
                return i, False
        ida_plugin = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ida_plugin", "idalab_headless.py")
        cache = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.cache"), "idalab", "idbs")
        ext = os.path.splitext(path)[1].lower()
        os.makedirs(cache, exist_ok=True)
        log = os.path.join(cache, "last_headless.log")
        out_idb = None
        if ext in (".i64", ".idb"):
            target = path
        else:
            import hashlib

            # never drop .i64 files next to the input (could be a game/Steam dir)
            h = hashlib.sha1(os.path.normcase(path).encode()).hexdigest()[:10]
            d = os.path.join(cache, "%s_%s" % (os.path.basename(path), h))
            os.makedirs(d, exist_ok=True)
            idb = os.path.join(d, os.path.basename(path) + ".i64")
            if os.path.exists(idb) and not fresh:
                target = idb
            else:
                out_idb, target = idb, path
        # IDA parses its own switches; quote values inside the switch (-S"...").
        parts = ['"%s"' % self.idat_path(), "-A", '-S"%s"' % ida_plugin, '-L"%s"' % log]
        if out_idb:
            parts.append('-o"%s"' % out_idb)
        parts.append('"%s"' % target)
        env = dict(os.environ, TVHEADLESS="1")
        before = {i.pid for i in self.instances()}
        if sys.platform == "win32":
            proc = subprocess.Popen(" ".join(parts), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=0x08000000)  # CREATE_NO_WINDOW
        else:
            proc = subprocess.Popen([p.replace('"', "") for p in parts], env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < timeout:
            if proc.poll() is not None:
                tail = ""
                try:
                    with open(log, encoding="utf-8", errors="replace") as f:
                        tail = f.read()[-1500:]
                except OSError:
                    pass
                raise ToolError("idat exited with code %s before the bridge came up. log tail:\n%s" % (proc.returncode, tail))
            for i in self.instances():
                if i.pid == proc.pid or (i.pid not in before and i.headless):
                    self.selected = i.pid
                    self._persist_selection(i.pid)
                    return i, True
            time.sleep(0.5)
        raise ToolError("timed out waiting for headless IDA (still analysing?). It keeps running; call ida_instances later.")
