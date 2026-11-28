/** Render every diagram component to a PNG under docs/.
 *  SVG via react-dom/server, SVG -> PNG via @resvg/resvg-js (no browser). `npm run gen`. */
import { writeFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Resvg } from "@resvg/resvg-js";
import { architecture } from "./architecture";
import { pipeline } from "./pipeline";

const OUT = new URL("../../", import.meta.url); // -> idalab/docs/
const SCALE = 2;

for (const d of [architecture, pipeline]) {
  const svg = renderToStaticMarkup(React.createElement(d.el));
  const resvg = new Resvg(svg, {
    fitTo: { mode: "width", value: d.w * SCALE },
    font: { loadSystemFonts: true },
    background: "transparent",
  });
  const png = resvg.render().asPng();
  const path = new URL(`${d.name}.png`, OUT);
  writeFileSync(path, png);
  console.log(`wrote docs/${d.name}.png  (${d.w}x${d.h} @${SCALE}x, ${(png.length / 1024).toFixed(1)} KiB)`);
}
