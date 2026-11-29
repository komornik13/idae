/** Render every diagram component to a PNG under docs/.
 *  SVG via react-dom/server, SVG -> PNG via @resvg/resvg-js (no browser). `npm run gen`. */
import { writeFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Resvg } from "@resvg/resvg-js";
import { architecture } from "./architecture";
import { pipeline } from "./pipeline";
import { hypervisor } from "./hypervisor";

const OUT = new URL("../../", import.meta.url); // -> idalab/docs/
const SCALE = 2;

for (const d of [architecture, pipeline, hypervisor]) {
  const svg = renderToStaticMarkup(React.createElement(d.el));
  const img = new Resvg(svg, {
    fitTo: { mode: "width", value: d.w * SCALE },
    font: { loadSystemFonts: true },
    background: "transparent",
  }).render();
  // A rotated (portrait) PNG once got committed; refuse to write anything but the expected size.
  if (img.width !== d.w * SCALE || img.height !== d.h * SCALE) {
    throw new Error(`${d.name}: rendered ${img.width}x${img.height}, expected ${d.w * SCALE}x${d.h * SCALE}`);
  }
  const png = img.asPng();
  writeFileSync(new URL(`${d.name}.png`, OUT), png);
  console.log(`wrote docs/${d.name}.png  (${img.width}x${img.height}, ${(png.length / 1024).toFixed(1)} KiB)`);
}
