import React from "react";
import { C, Panel, Node, Link, Curve } from "./kit";

export const pipeline = { name: "pipeline", w: 1080, h: 300, el: Pipe };

const STEPS = [
  { t: "prepare", lines: ["args, structs,", "fake objects"] },
  { t: "Machine", lines: ["Unicorn CPU,", "lazy IDB pages"] },
  { t: "Hypervisor", lines: ["API models,", "syscalls, capture"] },
  { t: "Tracer", lines: ["branches,", "coverage, globals"] },
  { t: "Report", lines: ["return value,", "API log, coverage"] },
];

function Pipe() {
  const y = 128, h = 120, w = 176, gap = 25, x0 = 30;
  const xs = STEPS.map((_, i) => x0 + i * (w + gap));
  return (
    <Panel w={1080} h={300} title="emulation pipeline"
           subtitle="emu_call / emu_probe / emu_session — a function from the IDB, run and explained">
      {STEPS.map((st, i) => (
        <g key={i}>
          <Node x={xs[i]} y={y} w={w} h={h} title={st.t} lines={st.lines} />
          {i < STEPS.length - 1 && <Link x1={xs[i] + w} x2={xs[i + 1]} y={y + h / 2} />}
        </g>
      ))}
      <Curve x1={xs[2] + w / 2} x2={xs[1] + w / 2} y={y} dip={-34} label="trap imports / syscalls" />
      <Curve x1={xs[1] + w / 2} x2={xs[0] + w / 2} y={y + h} dip={38} label="lazy pages" />
    </Panel>
  );
}
