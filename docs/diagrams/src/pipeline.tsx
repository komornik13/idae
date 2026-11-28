import React from "react";
import { C, Figure, Card, Bullets, Wire, Chip, hwire, orth } from "./kit";

const W = 1080, H = 420;
export const pipeline = { name: "pipeline", w: W, h: H, el: Pipe };

const STEPS = [
  { t: "prepare", items: ["args", "structs", "fake objects"] },
  { t: "Machine", items: ["Unicorn CPU", "lazy IDB pages", "stack / heap", "TEB / PEB"] },
  { t: "Hypervisor", items: ["~300 API models", "syscalls", "hooks", "buffer capture"] },
  { t: "Tracer", items: ["branch operands", "coverage vs CFG", "globals"] },
  { t: "Report", items: ["return value", "API log", "branches", "coverage", "outputs"] },
];

// Five equal stages across the 1000px content width.
const X0 = 40, CW = 172, GAP = 35, Y = 166, CH = 184;
const HEAD = 30;     // y of the badge/title row, relative to card top: forward arrows run here
const LOOP = 30;     // how far the feedback routes stand off the cards
const xs = STEPS.map((_, i) => X0 + i * (CW + GAP));
// A feedback loop between stage i and i+1: legs stand symmetrically about the gap,
// far enough apart that the label chip has room on its horizontal run.
const SPAN = 140;
const gapMid = (i: number) => xs[i] + CW + GAP / 2;

function Pipe() {
  const top = Y - LOOP, bot = Y + CH + LOOP;
  return (
    <Figure w={W} h={H} title="emulation pipeline"
            subtitle="emu_call / emu_probe / emu_session — a function from the IDB, run and explained"
            legend={[{ kind: "solid", label: "stage order" }, { kind: "dashed", label: "on demand" }]}>
      {STEPS.map((st, i) => (
        <g key={i}>
          <Card x={xs[i]} y={Y} w={CW} h={CH} divider={false}>
            <circle cx={xs[i] + 29} cy={Y + HEAD} r="11" fill={C.accent} />
            <text x={xs[i] + 29} y={Y + HEAD + 4} textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#fff">{i + 1}</text>
            <text x={xs[i] + 49} y={Y + HEAD + 5.5} fontSize="16" fontWeight="600" fill={C.ink}>{st.t}</text>
            <line x1={xs[i] + 18} y1={Y + 56} x2={xs[i] + CW - 18} y2={Y + 56} stroke={C.rule} />
            <Bullets x={xs[i] + 18} y={Y + 81} items={st.items} />
          </Card>
          {i < STEPS.length - 1 && <Wire d={hwire(xs[i] + CW, xs[i + 1], Y + HEAD)} />}
        </g>
      ))}

      {/* Hypervisor -> Machine, above the row */}
      <Wire d={orth([[gapMid(1) + SPAN, Y], [gapMid(1) + SPAN, top], [gapMid(1) - SPAN, top], [gapMid(1) - SPAN, Y]])} dashed />
      <Chip x={gapMid(1)} y={top} text="trap imports / syscalls" />

      {/* Machine -> prepare, below the row */}
      <Wire d={orth([[gapMid(0) + SPAN, Y + CH], [gapMid(0) + SPAN, bot], [gapMid(0) - SPAN, bot], [gapMid(0) - SPAN, Y + CH]])} dashed />
      <Chip x={gapMid(0)} y={bot} text="lazy pages" />
    </Figure>
  );
}
