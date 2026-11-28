import React from "react";
import { C, Panel, Node, Link, Curve } from "./kit";

export const architecture = { name: "architecture", w: 1080, h: 320, el: Arch };

function Arch() {
  return (
    <Panel w={1080} h={320} title="idalab architecture"
           subtitle="an out-of-process MCP server driving an authenticated bridge inside IDA Pro">
      <Node x={30} y={120} w={240} h={150} title="Claude Code" sub="MCP client"
            lines={["CLI, editor, Chrome", "calls tools,", "reads text results"]} />

      <Node x={420} y={120} w={240} h={150} title="idalab server" sub=".venv — Unicorn + Capstone"
            lines={["emulator, hypervisor,", "tracer, probes"]} />

      <Node x={810} y={120} w={240} h={150} title="IDA Pro" sub="GUI or headless (idat64)"
            lines={["idalab bridge", "IDB (.i64)"]} />

      <Link x1={270} x2={420} y={180} label="stdio MCP" />
      <Link x1={660} x2={810} y={168} label="HTTP + token" />
      <Curve x1={810} x2={660} y={224} dip={46} label="lazy 64 KiB pages" />
    </Panel>
  );
}
