# idalab

MCP server for IDA Pro 8.x (no idalib needed) with an x86/x64 **emulator built on the IDB**:
run any function with chosen inputs, intercept everything it calls (imports, internal
functions, callbacks, vtables, syscalls), and get back what happened: return value, decoded
API calls, every branch decision with the operand values behind it, coverage, globals touched,
output buffers and the field offsets it used inside struct arguments.

```
Claude Code ──stdio MCP──> idalab server (.venv, Unicorn + Capstone) ──HTTP JSON-RPC + token──> idalab bridge (inside IDA)
                               │  emulator, hypervisor, tracer, probes          │  IDB primitives on IDA's main thread
                               └──────── lazy 64 KiB page fetches ─────────────┘
```

* **Out-of-process server.** Tools are registered when Claude Code starts, even if IDA isn't
  open yet. The server can restart without touching IDA, and an emulator crash can't take IDA down.
* **Several IDAs at once.** Each instance registers in `%APPDATA%\idalab\instances`. Pick one
  with `ida_instances(select=...)`.
* **Headless IDA on demand.** `ida_open(path)` starts `idat64` with the bridge (`TVHEADLESS=1`).
  Databases go to `%LOCALAPPDATA%\idalab\idbs`, never next to the input.
* **Authenticated bridge.** It binds 127.0.0.1 exclusively, needs a per-instance random token,
  and rejects requests that carry an `Origin` header, so a web page can't drive `py_eval`.
  It coexists with ida-pro-mcp: ports 13400+ versus 13337.

## Install

```powershell
git clone https://github.com/3komornik/idalab.git; cd idalab
uv venv --python 3.11 .venv; uv pip install --python .venv\Scripts\python.exe -e .
.venv\Scripts\python scripts\install.py            # IDA plugin loader + `claude mcp add --scope user idalab`
.venv\Scripts\python scripts\install.py --uninstall
```

The IDA side is a small loader in `%APPDATA%\Hex-Rays\IDA Pro\plugins\idalab_loader.py` that
imports `ida_plugin\` from this repo, so edits apply on the next IDA start. Once a database is
open, the bridge starts by itself; `Edit > Plugins > idalab bridge` restarts it. Set
`IDALAB_NO_AUTOSTART=1` to disable autostart. Set `IDALAB_IDAT` if `idat64.exe` isn't found
automatically.

## Tools

| static | |
|---|---|
| `ida_instances`, `ida_open`, `ida_close` | list/select instances; start/stop headless IDA |
| `ida_overview`, `list_funcs`, `imports` | segments, entry points, import modules, function list |
| `func_info` | bounds, prototype + calling convention, frame, callers, callees (incl. indirect) |
| `func_profile` | triage: size/blocks/cyclomatic/loops, strings, imports, **known crypto/hash constants**, globals r/w, SIMD ratio |
| `decompile`, `disasm`, `xrefs`, `find` | Hex-Rays (optional per-line addresses), listing, xrefs, search names/strings/bytes/immediates |
| `read_memory`, `type_info` | typed reads (`type:StructName`), struct layouts |
| `make_signature` | shortest **unique** wildcarded byte pattern (IDA + code/mask), verified against the DB |
| `annotate`, `py_eval` | batch renames/comments/prototypes/lvars/new types; IDAPython escape hatch |

| dynamic | |
|---|---|
| `emu_call` | emulate one call, full report |
| `emu_probe` | run up to 64 input variants and group them by path, showing **which branch separates each path** |
| `emu_callsites` | replay a function at every call site with the arguments the binary really passes (batch string decryption, hashed-import resolution, config-key discovery) |
| `emu_session`, `emu_run`, `emu_inspect` | interactive mode: breakpoints, single-step with register diffs, read/write state |
| `emu_models` | list the built-in API models |

### Argument / memory / hook specs (emu_*)

```jsonc
"args": [5, "0x10", "g_table", 1.5,
         {"str": "secret"}, {"wstr": "C:/x"}, {"bytes": "de ad be ef", "size": 64}, {"alloc": 256},
         {"u32": [1, 2, 3]}, {"ptr": {"str": "x"}},                      // pointer to pointer
         {"struct": "item_t", "fields": {"a": 2, "name": {"str": "Xy"}}},  // IDA type layout
         {"object": {"size": 256, "vtable": 16, "fields": {"0x10": 5}}},   // fake C++ object; vtable slots log + return 0
         {"stub": {"ret": 42}}]                                            // function pointer to a logging callback
"memory": [{"at": "dword_14001A000", "u32": 3}, {"at": "[g_ptr]+0x10", "u64": 5}, {"at": "$arg0+8", "ptr": {"str": "x"}}]
"hooks": {"IsDebuggerPresent": 1, "kernel32!GetTickCount": {"rets": [0, 5000]},
          "sub_140001234": {"ret": 0},          // skip an internal function
          "sub_140005678": {"observe": true},   // log args/ret, keep executing
          "ReadFile": {"ret": 1, "writes": [{"arg": 1, "bytes": "7f454c46"}, {"arg": 3, "u32": 4}]},
          "CreateFileW": {"py": "ret = 0x44 if 'cfg' in c.wstr(0) else -1"},
          "syscall:0x18": {"ret": 0}, "*": {"ret": 1}}
"options": {"max_insns": 2000000, "timeout_ms": 20000, "auto_map": false, "unknown_api": "zero|stop",
            "unknown_call": "return|stop", "branch_funcs": ["sub_..."], "tick_step": 16}
```

In memory addresses, plain numbers are decimal and `0x…` is hex. You can use IDA names,
`$argN` / `$label` references and `[expr]` dereferences.

## Emulator internals

* **Memory.** Image bytes come lazily from the IDB in 64 KiB chunks, cached per database and
  dropped when the IDB changes. The PE header comes from the input file. Stack and heap are
  allocated by the emulator.
* **OS scaffolding.** x64 gets TEB/PEB through GS. x86 gets a flat GDT plus FS→TEB. Also set
  up: TLS slots, KUSER_SHARED_DATA, a process heap, and a fake module table for
  LoadLibrary/GetModuleHandle.
* **Hypervisor layer.** Every IAT slot points at a 16-byte stub. When a stub runs, the call is
  decoded with IDA's prototype: arguments, and strings for `LPCSTR`/`LPCWSTR`/`char*`. It's then
  answered by a user hook, one of ~300 built-in models, or 0 flagged as `unmodeled`.
  * Built-in models cover heap, CRT strings and memory, a printf family, TLS/FLS, sync, clocks,
    modules, anti-debug queries, files and registry (both deterministic "not found"),
    exit/exceptions, threads (logged, not run), and cross-process memory APIs
    (`WriteProcessMemory`/`NtWriteVirtualMemory`/…) whose buffers are captured and reported.
  * `GetProcAddress` returns dynamic stubs whose prototypes come from IDA's type libraries.
    For `Nt*`/`Zw*` names it returns realistic syscall-stub bytes
    (`mov r10,rcx; mov eax,<ssn>; syscall; ret`) with the real syscall number, read from a table
    parsed out of the host's `ntdll.dll`, so indirect-syscall code finds a valid number.
  * A `syscall` (from our stub, a program-built thunk, or inline) is mapped by number back to the
    `Nt*` name and dispatched to the same model/hook a named import would hit, so direct syscalls
    and imported calls behave identically. The WoW64 gate is handled too.
  * Program output (printf / puts / WriteFile to std handles) is captured and reported.
  * Calls into unmapped memory are logged and return 0 when the stack shows a real return
    address.
* **Tracer.** One block hook (each block decoded once) plus a code hook on the flag-setting
  instruction of every conditional branch in the studied functions. Operands are captured
  *before* they execute. Memory hooks on the image range record globals. Coverage is computed
  against IDA's flowchart, and each uncovered block names the branch that has to flip to
  reach it.
* **AVX/AVX2/FMA/F16C.** Unicorn 2 (QEMU 5) has no AVX, and it is worse than missing: it
  *silently executes VEX.128 instructions as legacy SSE*, ignoring the second source
  (`vpaddd xmm2, xmm1, xmm1` computes `xmm2 += xmm1`).
  * idalab sends every VEX instruction that touches an XMM or YMM register to a Python shim
    with ~380 handlers. On first sight the block is hooked, its translation is flushed and the
    block restarts. VEX-encoded BMI1/BMI2 run natively, where Unicorn is correct.
  * `tests/fuzz_avx.py` checks the shim against the real CPU. All 316 instruction forms match
    bit for bit on random inputs (FMA is evaluated with a single fused rounding, like hardware).
* **C++ / CRT.** A whole `main()` can be emulated, including programs that read `std::cin` and
  write `std::cout`.
  * `emu_call(..., options={"stdin": "...", "init": true})` feeds the program's standard input
    (`ReadFile`/`fgets`/`scanf`/`std::getline`/`std::cin >>`) and runs the CRT/C++ global
    constructors first. Output (`printf`/`puts`/`WriteFile`/`std::cout`/`std::print`) is captured.
  * libstdc++ stream globals (`std::cin`/`std::cout`) are DLL **data** imports; the hypervisor
    backs each with a self-referential fake object so the inline flag/locale/facet accesses in
    `main` don't fault, while the real I/O is done by models of `getline`/`operator>>`/
    `operator<<`. A read/write-only low guard page turns a virtual call through a half-faked
    object into a caught no-op instead of a crash.
  * `init` runs the static initializers (MSVC `.CRT$XC*` / `_initterm`, MinGW `__CTOR_LIST__`),
    tolerating individual ctor failures.

## Tests

```powershell
tests\testbin\build.bat                         # MSVC: target64.exe, target32.exe, avx64.exe
tests\challenges\build.bat                      # xorstr, ntcalls, memwrite, cpp_login (+ 3 generic RE demos)
.venv\Scripts\python tests\test_e2e.py          # headless IDA + bridge + emulator, 33 checks
.venv\Scripts\python tests\test_challenges.py   # string recovery, ntdll fidelity, buffer capture, 10 checks
.venv\Scripts\python tests\test_cpp.py          # C++ std::cin/getline/std::cout main(), end to end
.venv\Scripts\python tests\fuzz_avx.py -n 40    # AVX shim vs native CPU (needs keystone-engine)
```

### Command-line access (no MCP registration)

```powershell
$env:PYTHONPATH="."
.venv\Scripts\python -m idalab tools                       # list tools
.venv\Scripts\python -m idalab call ida_instances '{}'
.venv\Scripts\python -m idalab call emu_call '{\"func\":\"decrypt_str\",\"args\":[0,{\"alloc\":64,\"label\":\"out\"}]}'
```

## Limitations

* No PEB loader-list walk: shellcode-style manual import resolution needs hooks. No SEH/C++
  exception unwinding; `RaiseException` and `_CxxThrowException` stop the run. No AVX-512.
  x87 float returns are not modelled.
* The C++ fake-object approach is best-effort for the common libstdc++ (GCC Itanium ABI) layout;
  MSVC iostream is not modelled. The `>> std::hex` manipulator and `cin.ignore()` are not tracked
  (set `stdin_int_base` for hex input). Mangled names vary by compiler version — a stream op the
  binary uses but the models don't name yet runs as an unmodeled no-op.
* Instruction counts are approximate around shimmed AVX instructions.
* Python hooks cost roughly 1–3 µs per block. Budget about 1M instructions a second with full
  tracing.
