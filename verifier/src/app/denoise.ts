// Light denoise before QR decoding: separable binomial blur [1 4 6 4 1] / 16 (sigma = 1 px) on luminance, written back to R = G = B.
// Chosen from bench/scan_sim.py: jsQR reads nothing at sensor-noise sigma 10, and about 100% after this blur; but the blur smears very small modules,
// so the scanner alternates raw and denoised decodes (see scanner.ts). Edges are replicated, exactly like the simulation (OpenCV BORDER_REPLICATE).
let gray = new Float32Array(0), tmp = new Float32Array(0);

export function denoise(img: ImageData): void {
  const { data, width: w, height: h } = img, n = w * h;
  if (gray.length < n) { gray = new Float32Array(n); tmp = new Float32Array(n); }
  for (let i = 0, j = 0; i < n; i++, j += 4) gray[i] = (data[j]! * 299 + data[j + 1]! * 587 + data[j + 2]! * 114) / 1000;
  for (let y = 0; y < h; y++) {                              // horizontal pass
    const o = y * w;
    for (let x = 0; x < w; x++) {
      const a = gray[o + (x < 2 ? 0 : x - 2)]!, b = gray[o + (x < 1 ? 0 : x - 1)]!, c = gray[o + x]!, d = gray[o + (x + 1 >= w ? w - 1 : x + 1)]!, e = gray[o + (x + 2 >= w ? w - 1 : x + 2)]!;
      tmp[o + x] = (a + 4 * b + 6 * c + 4 * d + e) / 16;
    }
  }
  for (let y = 0; y < h; y++) {                              // vertical pass, straight into the pixel data
    const y0 = (y < 2 ? 0 : y - 2) * w, y1 = (y < 1 ? 0 : y - 1) * w, y2 = y * w, y3 = (y + 1 >= h ? h - 1 : y + 1) * w, y4 = (y + 2 >= h ? h - 1 : y + 2) * w;
    for (let x = 0; x < w; x++) {
      const v = Math.round((tmp[y0 + x]! + 4 * tmp[y1 + x]! + 6 * tmp[y2 + x]! + 4 * tmp[y3 + x]! + tmp[y4 + x]!) / 16), j = (y2 + x) * 4;
      data[j] = data[j + 1] = data[j + 2] = v;
    }
  }
}
