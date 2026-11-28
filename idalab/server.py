"""idalab MCP server entry point (stdio)."""

from . import __version__, tools_emu, tools_ida, tools_static
from .bridge import Bridge
from .mcp import Server

INSTRUCTIONS = """idalab drives IDA Pro (static analysis) and an x86/x64 emulator built on the IDB.
Addresses: names (sub_140001000, dword_14001A000, demangled C++ names), 0x-hex, name+0x10. Several IDA instances -> ida_instances(select=...); no IDA open -> ida_open(path) starts a headless one.
Static: ida_overview, list_funcs, func_info, func_profile (fast triage incl. crypto/hash constants), decompile, disasm, xrefs, find, read_memory, imports, type_info, make_signature, annotate (write back), py_eval (escape hatch).
Dynamic: emu_call runs a function with chosen args and reports return value, API calls (decoded), branch decisions with operand values, coverage + which branch to flip for unreached blocks, globals touched, output buffers, struct field accesses. emu_probe runs many inputs and groups them by path. emu_callsites replays a function at every call site with the real arguments (batch string decryption etc.). emu_session/emu_run/emu_inspect give breakpoints, stepping and state edits.
Emulation tips: pass pointers as dict specs ({'str':..}, {'struct':'T','fields':{..}}, {'object':{'vtable':16}}); force globals with memory=[{'at':'g_x','u32':1}]; steer imports/internal calls with hooks ({'IsDebuggerPresent':1, 'sub_X':{'ret':0}}); 'unmodeled' APIs return 0 unless hooked."""


def build():
    srv = Server("idalab", __version__, INSTRUCTIONS)
    bridge = Bridge()
    tools_ida.register(srv, bridge)
    tools_static.register(srv, bridge)
    tools_emu.register(srv, bridge)
    return srv, bridge


def main():
    srv, _ = build()
    srv.run_stdio()


if __name__ == "__main__":
    main()
