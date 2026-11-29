import React from "react";
import { C, MONO, Figure, Card, Group, Wire, Chip, Code, hwire } from "./kit";

const W = 1080, H = 794;
export const hypervisor = { name: "hypervisor", w: W, h: H, el: Hv };

// Five columns across the 1000px content width. Columns 0-3 feed the resolver;
// column 4 (wild calls) bypasses it and drops straight to the return.
const X0 = 40, CW = 184, G = 20;
const col = (i: number) => X0 + i * (CW + G);
const mid = (i: number) => col(i) + CW / 2;
const span = (a: number, b: number) => col(b) + CW - col(a);

const ENTRY_Y = 146, ENTRY_H = 118;
const DEC_Y = 312, DEC_H = 66;
const RES_Y = 424, RES_H = 204;
const OUT_Y = 674, OUT_H = 84;

const vwire = (x: number, y1: number, y2: number) => `M ${x} ${y1} V ${y2}`;

const ENTRIES: { t: string; sub: React.ReactNode; lines: React.ReactNode[]; accent?: boolean }[] = [
  { t: "import call", sub: <Code>call [IAT slot]</Code>,
    lines: ["every slot points at a", "16-byte stub"] },
  { t: "dynamic stub", sub: "made by GetProcAddress",
    lines: ["prototype from IDA's", "type libraries"] },
  { t: "syscall", sub: "our stub · thunk · inline",
    lines: [<>eax → <Code>Nt*</Code> name via the</>, "host ntdll SSN table"] },
  { t: "hooked function", sub: "internal · callback · vtable",
    lines: ["skipped with a value,", "or only observed"] },
  { t: "wild call", sub: "fetch of unmapped memory",
    lines: ["only when the stack holds", "a real return address"] },
];

const STEPS: { t: React.ReactNode; lines: React.ReactNode[]; muted?: boolean }[] = [
  { t: "user hook", lines: ["matched by name, glob", <>or <Code>syscall:N</Code></>, <Code>ret rets py model</Code>, <Code>writes stop</Code>] },
  { t: "built-in model", lines: ["~300: heap, CRT strings,", "printf, TLS, sync, clocks,", "modules, files, registry,", "anti-debug, exceptions…"] },
  { t: <>default hook <tspan fontFamily={MONO} fontWeight="400">"*"</tspan></>, lines: ["one catch-all spec", "for everything else"] },
  { t: "unmodeled", lines: ["returns 0, flagged", <><Code>unknown_api=stop</Code></>, "halts the run instead"], muted: true },
];

function Hv() {
  const resStepY = RES_Y + 62, stepH = RES_H - 62 - 18;
  const repW = span(0, 1), retX = col(2), retW = span(2, 4);
  return (
    <Figure w={W} h={H} title="hypervisor layer"
            subtitle="everything that leaves the emulated code is trapped, decoded, answered, logged and returned from"
            legend={[{ kind: "accent", label: "trap point" }, { kind: "solid", label: "call path" }, { kind: "dashed", label: "bypass" }]}>

      {/* ---- 1. how a call leaves the code ---- */}
      <text x={X0} y={ENTRY_Y - 16} fontSize="10.5" fontWeight="600" letterSpacing="1.2" fill={C.muted}>
        ENTRY POINTS · UNICORN CODE / INSN / FETCH HOOKS
      </text>
      {ENTRIES.map((e, i) => (
        <Card key={i} x={col(i)} y={ENTRY_Y} w={CW} h={ENTRY_H} title={e.t} sub={e.sub} accent>
          {e.lines.map((ln, k) => (
            <text key={k} x={col(i) + 18} y={ENTRY_Y + 90 + k * 18} fontSize="12.5" fill={C.body}>{ln}</text>
          ))}
        </Card>
      ))}
      {[0, 1, 2, 3].map((i) => <Wire key={i} d={vwire(mid(i), ENTRY_Y + ENTRY_H, DEC_Y)} />)}

      {/* ---- 2. decode ---- */}
      <Card x={X0} y={DEC_Y} w={span(0, 3)} h={DEC_H} title="decode the call with IDA's prototype" divider={false}>
        <text x={X0 + 18} y={DEC_Y + 52} fontSize="12.5" fill={C.body}>
          calling convention <tspan fill={C.muted}>(</tspan><Code>cdecl stdcall thiscall win64 syscall</Code><tspan fill={C.muted}>)</tspan>
          <tspan fill={C.muted}>{"  ·  "}</tspan>arguments<tspan fill={C.muted}>{"  ·  "}</tspan>strings for <Code>LPCSTR LPCWSTR char*</Code>
        </text>
      </Card>
      <Wire d={vwire(mid(1) + 60, DEC_Y + DEC_H, RES_Y)} />

      {/* ---- 3. resolve: first answer wins ---- */}
      <Group x={X0} y={RES_Y} w={span(0, 3)} h={RES_H} title="resolve" sub="tried in order; the first one that answers wins" />
      {STEPS.map((s, i) => {
        const x = col(i) + (i === 0 ? 12 : 0), w = CW - (i === 0 ? 12 : 0) - (i === 3 ? 12 : 0);
        return (
          <g key={i}>
            <rect x={x} y={resStepY} width={w} height={stepH} rx="7" fill={C.card} filter="url(#lift)" />
            <rect x={x} y={resStepY} width={w} height={stepH} rx="7" fill="none" stroke={C.border}
                  strokeDasharray={s.muted ? "4 3" : undefined} />
            <circle cx={x + 24} cy={resStepY + 24} r="10" fill={s.muted ? C.muted : C.accent} />
            <text x={x + 24} y={resStepY + 28} textAnchor="middle" fontSize="11" fontWeight="600" fill="#fff">{i + 1}</text>
            <text x={x + 42} y={resStepY + 29} fontSize="14" fontWeight="600" fill={C.ink}>{s.t}</text>
            {s.lines.map((ln, k) => (
              <text key={k} x={x + 14} y={resStepY + 56 + k * 18} fontSize="12" fill={C.body}>{ln}</text>
            ))}
            {i < 3 && <Wire d={hwire(col(i) + CW, col(i + 1), resStepY + 24)} />}
          </g>
        );
      })}

      {/* ---- 4. outcome ---- */}
      <Wire d={vwire(mid(0) + 60, RES_Y + RES_H, OUT_Y)} />
      <Chip x={mid(0) + 60} y={(RES_Y + RES_H + OUT_Y) / 2} text="log entry" />
      <Wire d={vwire(mid(2) + 60, RES_Y + RES_H, OUT_Y)} />
      <Chip x={mid(2) + 60} y={(RES_Y + RES_H + OUT_Y) / 2} text="value" />

      <Card x={X0} y={OUT_Y} w={repW} h={OUT_H} title="report" divider={false}>
        <text x={X0 + 18} y={OUT_Y + 54} fontSize="12.5" fill={C.body}>API log: seq, caller, args, ret, how</text>
        <text x={X0 + 18} y={OUT_Y + 72} fontSize="12.5" fill={C.body}>captured buffers · program output</text>
      </Card>
      <Card x={retX} y={OUT_Y} w={retW} h={OUT_H} title="return to the caller" divider={false}>
        <text x={retX + 18} y={OUT_Y + 54} fontSize="12.5" fill={C.body}>
          value in <Code>rax</Code> / <Code>eax</Code> <tspan fill={C.muted}>(</tspan><Code>xmm0</Code> for floats<tspan fill={C.muted}>)</tspan>
          <tspan fill={C.muted}>{"  ·  "}</tspan>stack cleaned per convention
        </text>
        <text x={retX + 18} y={OUT_Y + 72} fontSize="12.5" fill={C.body}>
          execution resumes at the return address
        </text>
      </Card>

      {/* wild calls skip decode + resolve entirely */}
      <Wire d={vwire(mid(4), ENTRY_Y + ENTRY_H, OUT_Y)} dashed />
      <Chip x={mid(4)} y={(DEC_Y + RES_Y + RES_H) / 2} text="return 0" />
      <rect x={mid(4) - 62} y={(DEC_Y + RES_Y + RES_H) / 2 + 17} width="124" height="18" fill={C.canvas} />
      <text x={mid(4)} y={(DEC_Y + RES_Y + RES_H) / 2 + 30} textAnchor="middle" fontSize="11.5" fill={C.muted}>
        logged as <tspan fontFamily={MONO}>wild_call</tspan>
      </text>
    </Figure>
  );
}
