// WCAG 2.x contrast for every foreground/background pair the stylesheet actually uses, read from tokens.css.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("../src/tokens.css", import.meta.url), "utf-8");
const tok = (n: string): string => { const m = css.match(new RegExp(`--${n}:\\s*(#[0-9A-Fa-f]{6})`)); if (!m) throw new Error(`token ${n}`); return m[1]!; };
const lum = (hex: string) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
};
export const ratio = (a: string, b: string) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x! + 0.05) / (y! + 0.05); };

// [foreground, background, minimum ratio, where it is used]
const PAIRS: [string, string, number, string][] = [
  ["ink", "paper", 4.5, "body text"],
  ["ink-soft", "paper", 4.5, "secondary text, labels"],
  ["ink", "paper-sunk", 4.5, "text typed into the paste box"],
  ["ink-soft", "paper-sunk", 4.5, "placeholder, disabled button"],
  ["seal", "paper", 4.5, "VALID word, links, seal"],
  ["oxblood", "paper", 4.5, "INVALID / REVOKED word, warnings, stamps"],
  ["paper", "seal", 4.5, "primary button text"],
  ["paper", "ink", 4.5, "camera screen bars and buttons"],
  ["ink-soft", "paper", 3, "paste box border (UI component, needs 3:1)"],
  ["seal", "paper", 3, "keyboard focus ring"],
  ["paper", "ink", 3, "focus ring and corner brackets on the camera screen"],
];

describe("colour contrast", () => {
  for (const [fg, bg, min, use] of PAIRS)
    it(`${fg} on ${bg} >= ${min}:1 (${use})`, () => { expect(ratio(tok(fg), tok(bg))).toBeGreaterThanOrEqual(min); });
  it("prints the table", () => {
    console.log(PAIRS.map(([f, b, m, u]) => `${f.padEnd(9)} on ${b.padEnd(11)} ${ratio(tok(f), tok(b)).toFixed(2).padStart(5)}:1  (need ${m})  ${u}`).join("\n"));
  });
  it("rules are decorative only: the lightest text-bearing border pair is documented", () => {
    expect(ratio(tok("rule"), tok("paper"))).toBeLessThan(3);    // --rule is for dividers, never for anything that must be seen to operate the UI
  });
});
