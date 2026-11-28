/** Diagrams as Graphviz DOT. Graphviz does the layout; render.tsx rasterizes to PNG.
 *  Classic black-on-white: rounded boxes, thin gray borders, plain edges, chip edge-labels. */

const INK = "#202124", SUB = "#5f6368", BORDER = "#9aa0a6", LINE = "#5f6368", CHIP = "#e9edf1";
const FONT = "Helvetica,Arial,sans-serif";

/** A box label: bold title + muted sub-lines, left-aligned. */
function box(title: string, lines: string[] = []) {
  const rows = [`<tr><td align="left"><b>${esc(title)}</b></td></tr>`];
  for (const l of lines)
    rows.push(`<tr><td align="left"><font color="${SUB}" point-size="10">${esc(l)}</font></td></tr>`);
  return `<<table border="0" cellborder="0" cellspacing="0" cellpadding="1">${rows.join("")}</table>>`;
}

/** An edge label rendered as a filled chip. */
function chip(text: string) {
  return `<<table border="1" cellborder="0" cellspacing="0" cellpadding="4" bgcolor="${CHIP}" `
    + `color="#c7cdd4" style="rounded"><tr><td><font point-size="10">${esc(text)}</font></td></tr></table>>`;
}

function esc(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function header(title: string, subtitle: string) {
  return `label=<<table border="0" cellborder="0" cellspacing="0"><tr><td align="left">`
    + `<font point-size="20"><b>${esc(title)}</b></font></td></tr><tr><td align="left">`
    + `<font color="${SUB}" point-size="12">${esc(subtitle)}</font></td></tr>`
    + `<tr><td height="8"></td></tr></table>>;\n  labelloc="t"; labeljust="l";`;
}

const PRE = (rankdir: string) => `digraph {
  ${rankdir ? `rankdir="${rankdir}";` : ""}
  bgcolor="white"; pad="0.3"; nodesep="0.45"; ranksep="0.95"; fontname="${FONT}";
  node [shape=box, style="rounded,filled", fillcolor="white", color="${BORDER}", penwidth="1.1",
        fontname="${FONT}", fontsize="11", fontcolor="${INK}", margin="0.22,0.14"];
  edge [fontname="${FONT}", fontsize="10", color="${LINE}", arrowsize="0.8", penwidth="1.1"];`;

export const DIAGRAMS: { name: string; dot: string }[] = [
  {
    name: "architecture",
    dot: `${PRE("LR")}
  ${header("idalab architecture", "an out-of-process MCP server driving an authenticated bridge inside IDA Pro")}
  claude  [label=${box("Claude Code", ["MCP client", "CLI, editor, Chrome", "calls tools, reads results"])}];
  server  [label=${box("idalab server", [".venv — Unicorn + Capstone", "emulator, hypervisor,", "tracer, probes"])}];
  ida     [label=${box("IDA Pro", ["GUI or headless (idat64)", "idalab bridge", "IDB (.i64)"])}];

  claude -> server [label=${chip("stdio MCP")}];
  server -> ida    [label=${chip("HTTP + token")}];
  ida -> server    [label=${chip("lazy 64 KiB pages")}, style=dashed, constraint=false];
}`,
  },
  {
    name: "pipeline",
    dot: `${PRE("LR")}
  ${header("emulation pipeline", "emu_call / emu_probe / emu_session — a function from the IDB, run and explained")}
  prepare    [label=${box("prepare", ["args, structs,", "fake objects"])}];
  machine    [label=${box("Machine", ["Unicorn CPU,", "lazy IDB pages"])}];
  hypervisor [label=${box("Hypervisor", ["API models,", "syscalls, capture"])}];
  tracer     [label=${box("Tracer", ["branches,", "coverage, globals"])}];
  report     [label=${box("Report", ["return value,", "API log, coverage"])}];

  prepare -> machine;
  machine -> hypervisor;
  hypervisor -> tracer;
  tracer -> report;
  hypervisor -> machine [label=${chip("trap imports / syscalls")}, style=dashed, constraint=false];
  machine -> prepare     [label=${chip("lazy pages")}, style=dashed, constraint=false];
}`,
  },
];
