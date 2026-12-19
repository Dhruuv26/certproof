// Result stamps and the root fingerprint. Meaning never rests on colour: each verdict has its own shape AND a word next to it.
import { sha256 } from "@noble/hashes/sha2.js";
import { hexToBytes } from "@noble/hashes/utils.js";

const NS = "http://www.w3.org/2000/svg";
function el(tag: string, attrs: Record<string, string | number>, ...kids: SVGElement[]): SVGElement {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  for (const k of kids) e.append(k);
  return e;
}

export type StampKind = "VALID" | "INVALID" | "REVOKED";

export function stamp(kind: StampKind, size = 56): SVGElement {
  const label = { VALID: "Seal: valid", INVALID: "Stamp: invalid", REVOKED: "Seal struck through: revoked" }[kind];
  const svg = el("svg", { viewBox: "0 0 56 56", width: size, height: size, role: "img", "aria-label": label, class: `stamp stamp-${kind.toLowerCase()}` });
  const line = { fill: "none", stroke: "currentColor" };
  if (kind === "VALID") {
    svg.append(el("circle", { cx: 28, cy: 28, r: 26, ...line, "stroke-width": 2 }), el("circle", { cx: 28, cy: 28, r: 21, fill: "currentColor" }),
      el("path", { d: "M18 29 L25 36 L38 21", fill: "none", stroke: "var(--paper)", "stroke-width": 4.5, "stroke-linecap": "square" }));
  } else if (kind === "INVALID") {
    svg.append(el("rect", { x: 2, y: 2, width: 52, height: 52, ...line, "stroke-width": 2 }), el("rect", { x: 7, y: 7, width: 42, height: 42, ...line, "stroke-width": 1 }),
      el("path", { d: "M19 19 L37 37 M37 19 L19 37", ...line, "stroke-width": 4.5, "stroke-linecap": "square" }));
  } else {
    svg.append(el("circle", { cx: 28, cy: 28, r: 26, ...line, "stroke-width": 2 }), el("circle", { cx: 28, cy: 28, r: 21, ...line, "stroke-width": 1 }),
      el("rect", { x: 0, y: 22, width: 56, height: 12, fill: "currentColor", stroke: "var(--paper)", "stroke-width": 2 }));
  }
  return svg;
}

/** 8x8 pattern from the first 64 bits of SHA-256(root). Two different roots look visibly different. */
export function fingerprintCells(rootHex: string): boolean[] {
  const d = sha256(hexToBytes(rootHex));
  const cells: boolean[] = [];
  for (let i = 0; i < 64; i++) cells.push(((d[i >> 3]! >> (7 - (i & 7))) & 1) === 1);
  return cells;
}

export function fingerprint(rootHex: string, size = 72): SVGElement {
  const svg = el("svg", { viewBox: "0 0 72 72", width: size, height: size, "aria-hidden": "true", class: "fp" });
  svg.append(el("rect", { x: 0.5, y: 0.5, width: 71, height: 71, fill: "none", stroke: "var(--rule)" }));
  fingerprintCells(rootHex).forEach((on, i) => {
    if (on) svg.append(el("rect", { x: 4 + (i % 8) * 8, y: 4 + Math.floor(i / 8) * 8, width: 7, height: 7, fill: "currentColor" }));
  });
  return svg;
}
