// Camera scanning with jsQR. BarcodeDetector is deliberately not used: it returns the QR contents as a
// string, which corrupts binary payloads.
import jsQR from "jsqr";
import { denoise } from "./denoise";
import type { ErrorCode } from "./copy";

export class ScanError extends Error { constructor(readonly code: ErrorCode, msg?: string) { super(msg ?? code); } }

// Decoding strategy, chosen from bench/scan_sim.py (simulated print-and-photograph, jsQR):
//  - the central square, where the on-screen frame tells people to put the code, is decoded at NATIVE resolution (the earlier approach shrank the whole
//    frame to 960 px first and read a mid-size code 67% of the time instead of 92%);
//  - alternate ticks decode a denoised copy (sensor noise of sigma 10 makes jsQR read nothing; denoised, about 100%) while the raw copy keeps small codes sharp;
//  - every fifth tick looks at the whole picture, in case the code is larger than the frame or off-centre.
// One decode per tick, so CPU use does not grow. Each half-second of video therefore gets both kinds of try.
const ROI = 0.8, ROI_MAX = 720, FULL_MAX = 960, INTERVAL_MS = 80;

export async function startScanner(video: HTMLVideoElement, onBytes: (b: Uint8Array) => void, opts: { once?: boolean } = {}): Promise<() => void> {
  const once = opts.once !== false;
  if (!window.isSecureContext) throw new ScanError("INSECURE_CONTEXT");
  if (!navigator.mediaDevices?.getUserMedia) throw new ScanError("NO_CAMERA_API");
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false });
  } catch (e) {
    const n = (e as DOMException).name;
    if (n === "NotAllowedError" || n === "SecurityError") throw new ScanError("CAMERA_DENIED", n);
    throw new ScanError("NO_CAMERA", n);
  }
  video.srcObject = stream; video.muted = true; video.setAttribute("playsinline", "");
  await video.play().catch(() => { /* autoplay quirks: frames still arrive once visible */ });
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
  const grab = (sx: number, sy: number, sw: number, sh: number, maxSide: number, clean: boolean) => {
    const k = Math.min(1, maxSide / Math.max(sw, sh));
    canvas.width = Math.round(sw * k); canvas.height = Math.round(sh * k);
    ctx.drawImage(video, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    if (clean) denoise(img);
    return jsQR(img.data, img.width, img.height, { inversionAttempts: "dontInvert" });
  };
  let frames = 0, stopped = false, last = 0, lastHit = -1e9;
  const stop = () => { stopped = true; stream.getTracks().forEach((t) => t.stop()); video.srcObject = null; };
  const tick = (ts: number) => {
    if (stopped) return;
    if (ts - last >= INTERVAL_MS && video.videoWidth > 0) {
      last = ts;
      const vw = video.videoWidth, vh = video.videoHeight, side = Math.floor(Math.min(vw, vh) * ROI), phase = frames++ % 5;
      const code = phase === 4 ? grab(0, 0, vw, vh, FULL_MAX, false) : grab((vw - side) / 2, (vh - side) / 2, side, side, ROI_MAX, phase % 2 === 1);
      if (code && code.binaryData.length > 0) {
        if (once) { stop(); onBytes(Uint8Array.from(code.binaryData)); return; }
        if (ts - lastHit > 1500) { lastHit = ts; onBytes(Uint8Array.from(code.binaryData)); }   // continuous mode: keep the camera open between certificates
      }
    }
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  return stop;
}
