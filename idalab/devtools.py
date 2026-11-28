"""Developer helpers (not exposed as MCP tools)."""

RELOAD = '''
import importlib
import idalab_bridge.handlers as H
import idalab_bridge.server as S
st = dict(H.STATE)
importlib.reload(H)
import idalab_bridge.analysis as A
importlib.reload(A)
H.STATE.update(st)
S.handlers = H
result = len(H.METHODS)
'''


def reload_bridge(db):
    """Hot-reload idalab_bridge.handlers inside a running IDA (keeps the server up)."""
    return db.call("py_eval", code=RELOAD)
