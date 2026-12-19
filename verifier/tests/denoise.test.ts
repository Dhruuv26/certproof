import { readFileSync } from "node:fs";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { describe, expect, it } from "vitest";
import { denoise } from "../src/app/denoise";

const fx = (n: string) => new URL(`./fixtures/${n}`, import.meta.url);
const img = (w: number, h: number, gray: (i: number) => number) => { const data = new Uint8ClampedArray(w * h * 4); for (let i = 0; i < w * h; i++) { data[i * 4] = data[i * 4 + 1] = data[i * 4 + 2] = gray(i); data[i * 4 + 3] = 255; } return { data, width: w, height: h } as unknown as ImageData; };
const grayOf = (im: ImageData) => Array.from({ length: im.width * im.height }, (_, i) => im.data[i * 4]!);

describe("denoise (the blur the scanner applies before decoding)", () => {
  it("matches OpenCV's sepFilter2D with the same kernel and replicated edges (the filter the simulation used), within rounding", () => {
    const g = JSON.parse(readFileSync(fx("denoise-golden.json"), "utf-8"));
    const im = img(g.w, g.h, (i) => g.input[i]); denoise(im);
    const out = grayOf(im);
    expect(Math.max(...out.map((v, i) => Math.abs(v - g.expected[i])))).toBeLessThanOrEqual(1);
    expect(out.filter((v, i) => v !== g.expected[i]).length).toBeLessThan(out.length * 0.1);
  });
  it("leaves a flat image flat, keeps alpha, and spreads a single bright pixel symmetrically", () => {
    const flat = img(20, 20, () => 90); denoise(flat); expect(new Set(grayOf(flat))).toEqual(new Set([90])); expect(flat.data[3]).toBe(255);
    const dot = img(11, 11, (i) => (i === 60 ? 255 : 0)); denoise(dot);
    const o = grayOf(dot); expect(o[60]).toBe(Math.round(255 * 36 / 256));                         // centre weight 6x6/256
    expect(o[59]).toBe(o[61]); expect(o[49]).toBe(o[71]); expect(o[59]).toBe(o[49]);                 // separable and symmetric
  });
  it("cuts random sensor noise to about a quarter", () => {
    let s = 12345; const rnd = () => { s = (s * 1103515245 + 12345) & 0x7fffffff; return s / 0x7fffffff; };
    const gauss = () => Math.sqrt(-2 * Math.log(rnd() + 1e-12)) * Math.cos(2 * Math.PI * rnd());
    const im = img(80, 80, () => Math.max(0, Math.min(255, 128 + 10 * gauss())));
    const sd = (a: number[]) => { const m = a.reduce((x, y) => x + y, 0) / a.length; return Math.sqrt(a.reduce((x, y) => x + (y - m) ** 2, 0) / a.length); };
    const before = sd(grayOf(im)); denoise(im); expect(sd(grayOf(im))).toBeLessThan(before * 0.35);
  });
  it("a frame jsQR cannot read raw (sensor noise sigma 10) is read after denoising", () => {
    const meta = JSON.parse(readFileSync(fx("noisy-qr.json"), "utf-8")); const png = PNG.sync.read(readFileSync(fx("noisy-qr.png")));
    const read = (d: Uint8ClampedArray) => { const c = jsQR(d, png.width, png.height, { inversionAttempts: "dontInvert" }); return c ? Buffer.from(c.binaryData).toString("hex") : null; };
    expect(read(new Uint8ClampedArray(png.data))).not.toBe(meta.payload_hex);
    const im = { data: new Uint8ClampedArray(png.data), width: png.width, height: png.height } as unknown as ImageData; denoise(im);
    expect(read(im.data)).toBe(meta.payload_hex);
  });
});
