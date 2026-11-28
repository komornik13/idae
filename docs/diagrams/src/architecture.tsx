import React from "react";
import { Figure, Card, Pill, Bullets, Wire, Chip, hwire, cardMetrics } from "./kit";

const W = 1080, H = 346;
export const architecture = { name: "architecture", w: W, h: H, el: Arch };

// Three tiers, left -> right. Gaps are sized for the connector labels they carry.
const Y = 128;
const client = { x: 40, w: 196 };   // gap 124
const server = { x: 360, w: 264 };  // gap 216
const ida = { x: 840, w: 200 };

// Two shared rows run through all three cards: the request row and the return row.
const m = cardMetrics({ eyebrow: true, sub: true });
const PILL_H = 28;
const row1 = Y + m.divY + 26;        // centre of the first pill row
const row2 = row1 + PILL_H + 8;      // centre of the second pill row
const CH = row2 + PILL_H / 2 + 20 - Y;

function Arch() {
  const pill = (r: number) => r - PILL_H / 2;
  const sIn = server.w - 36, sCol = (sIn - 10) / 2;
  const iIn = ida.w - 36;
  const gap2 = (server.x + server.w + ida.x) / 2;
  return (
    <Figure w={W} h={H} title="idalab architecture"
            subtitle="an out-of-process MCP server driving an authenticated bridge inside IDA Pro"
            legend={[{ kind: "accent", label: "idalab" }, { kind: "solid", label: "request" }, { kind: "dashed", label: "page data" }]}>

      <Card x={client.x} y={Y} w={client.w} h={CH} eyebrow="MCP CLIENT" title="Claude Code" sub="CLI · editor · Chrome">
        <Bullets x={client.x + 18} y={row1 + 4.5} step={row2 - row1} items={["calls tools", "reads text results"]} />
      </Card>

      <Card x={server.x} y={Y} w={server.w} h={CH} eyebrow="MCP SERVER" title="idalab server"
            sub=".venv · Unicorn + Capstone" accent>
        <Pill x={server.x + 18} y={pill(row1)} w={sCol} text="emulator" />
        <Pill x={server.x + 28 + sCol} y={pill(row1)} w={sCol} text="hypervisor" />
        <Pill x={server.x + 18} y={pill(row2)} w={sCol} text="tracer" />
        <Pill x={server.x + 28 + sCol} y={pill(row2)} w={sCol} text="probes" />
      </Card>

      <Card x={ida.x} y={Y} w={ida.w} h={CH} eyebrow="HOST" title="IDA Pro" sub="GUI or headless (idat64)">
        <Pill x={ida.x + 18} y={pill(row1)} w={iIn} text="idalab bridge" accent />
        <Pill x={ida.x + 18} y={pill(row2)} w={iIn} text="IDB (.i64)" />
      </Card>

      {/* Claude Code -> server */}
      <Wire d={hwire(client.x + client.w, server.x, row1)} />
      <Chip x={(client.x + client.w + server.x) / 2} y={row1} text="stdio MCP" />

      {/* server -> bridge (enters IDA Pro and lands on the bridge itself) */}
      <Wire d={hwire(server.x + server.w, ida.x + 18, row1)} />
      <Chip x={gap2} y={row1} text="HTTP + token" caption="127.0.0.1 only · per-instance token" captionAbove />

      {/* IDB pages back to the server, fetched lazily */}
      <Wire d={hwire(ida.x + 18, server.x + server.w, row2)} dashed />
      <Chip x={gap2} y={row2} text="lazy 64 KiB pages" />
    </Figure>
  );
}
