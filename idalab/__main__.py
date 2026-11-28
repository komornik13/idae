"""`python -m idalab`: run the MCP server (default) or the CLI.

    python -m idalab                 # stdio MCP server (what Claude Code launches)
    python -m idalab serve           # same, explicit
    python -m idalab tools           # CLI: list tools
    python -m idalab call <tool> ... # CLI: run one tool
"""

import sys

if len(sys.argv) > 1 and sys.argv[1] in ("tools", "call", "schema", "help", "-h", "--help"):
    from .cli import main
    sys.exit(main())
else:
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        del sys.argv[1]
    from .server import main
    main()
