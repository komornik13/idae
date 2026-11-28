"""Command-line access to the idalab tools, for when the MCP server isn't registered.

    python -m idalab tools                      # list tools
    python -m idalab call <tool> '<json>'       # run a tool, print its text result
    python -m idalab call emu_call '{"func":"decrypt_str","args":[0,{"alloc":64,"label":"out"}]}'
    echo '{"func":"main"}' | python -m idalab call emu_call -

Same tools, same arguments as the MCP interface; results are the same compact text.
"""

import json
import sys

from .server import build


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    srv, _ = build()
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        print("tools:", ", ".join(sorted(srv.tools)))
        return 0
    cmd = argv[0]
    if cmd == "tools":
        verbose = "-v" in argv or "--verbose" in argv
        for name in sorted(srv.tools):
            t = srv.tools[name]
            if verbose:
                print("== %s\n%s\n  args: %s\n" % (name, t.description, json.dumps(t.schema.get("properties", {}))))
            else:
                print("%-16s %s" % (name, (t.description or "").split("\n")[0]))
        return 0
    if cmd == "schema":
        if len(argv) < 2 or argv[1] not in srv.tools:
            print("usage: idalab schema <tool>", file=sys.stderr)
            return 2
        print(json.dumps(srv.tools[argv[1]].spec(), indent=2))
        return 0
    if cmd == "call":
        if len(argv) < 2:
            print("usage: idalab call <tool> '<json-args>'", file=sys.stderr)
            return 2
        name = argv[1]
        if name not in srv.tools:
            print("unknown tool %r; try: idalab tools" % name, file=sys.stderr)
            return 2
        raw = argv[2] if len(argv) > 2 else "{}"
        if raw == "-":
            raw = sys.stdin.read() or "{}"
        try:
            args = json.loads(raw)
        except ValueError as e:
            print("bad JSON arguments: %s" % e, file=sys.stderr)
            return 2
        if not isinstance(args, dict):
            print("arguments must be a JSON object", file=sys.stderr)
            return 2
        try:
            out = srv.tools[name].fn(**args)
        except TypeError as e:
            print("error: %s" % e, file=sys.stderr)
            return 1
        except Exception as e:  # noqa: BLE001 - surface tool errors to the CLI
            print("error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
            return 1
        print(out if isinstance(out, str) else json.dumps(out, indent=1, default=str))
        return 0
    print("unknown command %r (tools | call | schema | help)" % cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
