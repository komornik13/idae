"""idalab bridge: a small authenticated JSON-RPC-over-HTTP server living inside IDA.

GUI mode   : HTTP server on a daemon thread, every call marshalled to IDA's main
             thread with execute_sync().
Headless   : (idat64 -A -S idalab_headless.py) the server runs *on* the main
             thread and calls handlers directly; returns when shut down.

Discovery  : each instance writes %APPDATA%/idalab/instances/<pid>.json with its
             port and a random token; clients must send the token in the
             X-Idalab-Token header (blocks drive-by requests from browsers).
"""

import json
import os
import secrets
import socket
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

import ida_kernwin

from . import handlers

BASE_PORT = int(os.environ.get("IDALAB_PORT", "13400"))
PORT_SPAN = 100


def registry_dir():
    root = os.environ.get("APPDATA") or os.path.expanduser("~")
    d = os.path.join(root, "idalab", "instances")
    os.makedirs(d, exist_ok=True)
    return d


class _ExclusiveServer(HTTPServer):
    # HTTPServer sets SO_REUSEADDR, which on Windows lets a second instance bind the
    # *same* port and steal requests. Bind exclusively instead.
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        HTTPServer.server_bind(self)


class _ThreadingServer(ThreadingMixIn, _ExclusiveServer):
    daemon_threads = True


class Bridge:
    def __init__(self, headless=False, host="127.0.0.1", port=None):
        self.headless = headless
        self.host = host
        self.port = port
        self.token = secrets.token_hex(16)
        self.httpd = None
        self.thread = None
        self.reg_path = None
        self.stop_requested = False
        self.hooks = None
        self.started = time.time()

    # ------------------------------------------------------------------ #
    def _call_main(self, fn):
        if self.headless:
            return fn()
        box = {}

        def work():
            try:
                box["r"] = fn()
            except BaseException as e:  # noqa: BLE001 - relay everything
                box["e"] = e
                box["tb"] = traceback.format_exc()
            return 1

        ida_kernwin.execute_sync(work, ida_kernwin.MFF_WRITE)
        if "e" in box:
            e = box["e"]
            e._idalab_tb = box["tb"]
            raise e
        return box["r"]

    def dispatch(self, req):
        method = req.get("method")
        params = req.get("params") or {}
        if method == "batch":
            calls = params.get("calls") or []

            def run_all():
                out = []
                for c in calls:
                    fn = handlers.METHODS.get(c.get("method"))
                    if fn is None:
                        out.append({"error": {"message": "unknown method %r" % c.get("method")}})
                        continue
                    try:
                        out.append({"result": fn(c.get("params") or {})})
                    except Exception as e:  # noqa: BLE001
                        out.append({"error": {"message": str(e), "type": type(e).__name__}})
                return out

            return self._call_main(run_all)
        if method == "shutdown":
            self.stop_requested = True
            save = params.get("save", True)
            if save:
                self._call_main(lambda: handlers.METHODS["save"]({}))
            if self.headless:
                threading.Thread(target=self.httpd.shutdown, daemon=True).start()
            return {"shutting_down": True, "saved": bool(save)}
        if method == "info":
            return self.info()
        fn = handlers.METHODS.get(method)
        if fn is None:
            raise handlers.RpcError("unknown method %r" % method)
        return self._call_main(lambda: fn(params))

    def info(self):
        d = {"pid": os.getpid(), "host": self.host, "port": self.port, "headless": self.headless,
             "started": self.started, "methods": sorted(handlers.METHODS)}
        return d

    # ------------------------------------------------------------------ #
    def _make_handler(self):
        bridge = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj, separators=(",", ":")).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorized(self):
                if self.headers.get("Origin"):
                    return False  # never serve browsers
                return secrets.compare_digest(self.headers.get("X-Idalab-Token", ""), bridge.token)

            def do_GET(self):
                if self.path.rstrip("/") == "/health" and self._authorized():
                    return self._send(200, {"ok": True, "pid": os.getpid()})
                return self._send(403 if not self._authorized() else 404, {"error": "forbidden"})

            def do_POST(self):
                if not self._authorized():
                    return self._send(403, {"error": {"message": "forbidden"}})
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    req = json.loads(self.rfile.read(n) or b"{}")
                except Exception:
                    return self._send(400, {"error": {"message": "bad json"}})
                rid = req.get("id")
                try:
                    res = bridge.dispatch(req)
                    return self._send(200, {"id": rid, "result": res})
                except Exception as e:  # noqa: BLE001
                    tb = getattr(e, "_idalab_tb", None) or traceback.format_exc()
                    return self._send(200, {"id": rid, "error": {"message": str(e) or type(e).__name__, "type": type(e).__name__,
                                                                 "traceback": tb[-4000:]}})

        return H

    def _bind(self):
        ports = [self.port] if self.port else range(BASE_PORT, BASE_PORT + PORT_SPAN)
        last = None
        for port in ports:
            try:
                srv_cls = _ExclusiveServer if self.headless else _ThreadingServer
                httpd = srv_cls((self.host, port), self._make_handler())
                self.port = port
                return httpd
            except OSError as e:
                last = e
        raise RuntimeError("idalab: no free port in %s: %s" % (list(ports)[:3], last))

    def _write_registry(self):
        meta = self._call_main(handlers.meta_dict)
        rec = {"pid": os.getpid(), "host": self.host, "port": self.port, "token": self.token,
               "headless": self.headless, "started": self.started, "idb": meta["idb"],
               "input_file": meta["input_file"], "root": meta["root"], "bits": meta["bits"],
               "proc": meta["proc"], "bridge_version": handlers.VERSION}
        self.reg_path = os.path.join(registry_dir(), "%d.json" % os.getpid())
        tmp = self.reg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=1)
        os.replace(tmp, self.reg_path)

    def _remove_registry(self):
        if self.reg_path and os.path.exists(self.reg_path):
            try:
                os.remove(self.reg_path)
            except OSError:
                pass

    def _install_hooks(self):
        try:
            self.hooks = handlers.RevHooks()
            self.hooks.hook()
        except Exception:
            self.hooks = None

    # ------------------------------------------------------------------ #
    def start(self):
        """GUI mode: serve on a background thread."""
        self.httpd = self._bind()
        self._install_hooks()
        self._write_registry()
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="idalab-bridge", daemon=True)
        self.thread.start()
        return self.port

    def serve_blocking(self):
        """Headless mode: serve on the calling (main) thread until shutdown."""
        self.httpd = self._bind()
        self._install_hooks()
        self._write_registry()
        try:
            self.httpd.serve_forever(poll_interval=0.2)
        finally:
            self.stop()

    def stop(self):
        self._remove_registry()
        if self.hooks:
            try:
                self.hooks.unhook()
            except Exception:
                pass
            self.hooks = None
        if self.httpd:
            if not self.headless:
                try:
                    self.httpd.shutdown()
                except Exception:
                    pass
            try:
                self.httpd.server_close()
            except Exception:
                pass
            self.httpd = None
