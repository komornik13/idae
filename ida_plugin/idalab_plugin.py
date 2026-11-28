"""idalab IDA plugin: starts the idalab bridge when a database is opened (GUI only).

Install: run `python scripts/install.py` from the repo; it drops a tiny loader stub
into %APPDATA%/Hex-Rays/IDA Pro/plugins that imports this file from the repo, so
edits here take effect on the next IDA start without re-copying.

Edit > Plugins > "idalab bridge" restarts the bridge and prints its port.
Set IDALAB_NO_AUTOSTART=1 to disable the automatic start.
"""

import os
import sys

import idaapi
import ida_kernwin

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from idalab_bridge.server import Bridge  # noqa: E402


class IdalabPlugin(idaapi.plugin_t):
    flags = 0
    comment = "idalab bridge for the idalab MCP server"
    help = "Starts an authenticated local JSON-RPC bridge used by the idalab MCP server"
    wanted_name = "idalab bridge"
    wanted_hotkey = ""

    def init(self):
        self.bridge = None
        if not ida_kernwin.is_idaq():
            return idaapi.PLUGIN_KEEP  # headless: idalab_headless.py drives the bridge
        if os.environ.get("IDALAB_NO_AUTOSTART") != "1":
            self._start()
        return idaapi.PLUGIN_KEEP

    def _start(self):
        try:
            self.bridge = Bridge(headless=False)
            port = self.bridge.start()
            print("[idalab] bridge listening on 127.0.0.1:%d" % port)
        except Exception as e:
            self.bridge = None
            print("[idalab] failed to start bridge: %s" % e)

    def run(self, arg):
        if self.bridge:
            self.bridge.stop()
            self.bridge = None
        self._start()

    def term(self):
        if self.bridge:
            self.bridge.stop()
            self.bridge = None


def PLUGIN_ENTRY():
    return IdalabPlugin()
