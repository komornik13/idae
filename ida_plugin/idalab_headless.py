"""Headless idalab bridge for idat64.

    set TVHEADLESS=1
    idat64 -A -S"path\to\idalab_headless.py [port]" -Llog.txt target.exe

Waits for auto-analysis, then serves the bridge on IDA's main thread until a
`shutdown` RPC arrives (the database is saved unless shutdown(save=false)).
"""

import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ida_auto  # noqa: E402
import ida_pro  # noqa: E402
import idc  # noqa: E402

from idalab_bridge.server import Bridge  # noqa: E402


def main():
    ida_auto.auto_wait()
    port = None
    if len(idc.ARGV) > 1 and idc.ARGV[1].isdigit():
        port = int(idc.ARGV[1])
    b = Bridge(headless=True, port=port)
    print("[idalab] headless bridge starting")
    try:
        b.serve_blocking()
    finally:
        ida_pro.qexit(0)


main()
