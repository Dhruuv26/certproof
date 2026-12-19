// Canonical certificate bytes. Mirror of issuer/certproof/canon.py; see spec/FORMAT.md.
export const VER = 1;
export class CanonError extends Error {}

export interface Cert {
  keyId: number; batchId: number; name: string; roll: string;
  degree: number; dept: number; year: number;
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const NAME_RE = /^[\p{L}\p{M} .'-]+$/u;
const ROLL_RE = /^[A-Z0-9]{4,16}$/;

export function uvarint(n: number): Uint8Array {
  const out: number[] = [];
  for (;;) {
    const b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n) out.push(b | 0x80); else { out.push(b); return Uint8Array.from(out); }
  }
}

export function readUvarint(buf: Uint8Array, pos: number): [number, number] {
  let n = 0, shift = 0;
  for (;;) {
    if (pos >= buf.length || shift > 28) throw new CanonError("bad varint");
    const b = buf[pos++]!;
    n += (b & 0x7f) * 2 ** shift;
    if (!(b & 0x80)) return [n, pos];
    shift += 7;
  }
}

function checkName(name: string): void {
  const bytes = enc.encode(name).length;
  if (!name || bytes > 120) throw new CanonError("bad name length");
  if (name.normalize("NFC") !== name) throw new CanonError("name not NFC");
  if (!NAME_RE.test(name)) throw new CanonError("character not allowed in name");
  if (name.startsWith(" ") || name.endsWith(" ") || name.includes("  ")) throw new CanonError("name whitespace");
}

export function encodeCanonical(c: Cert): Uint8Array {
  const ok = (v: number, bits: number) => Number.isInteger(v) && v >= 0 && v < 2 ** bits;
  if (!ok(c.keyId, 32) || !ok(c.batchId, 16) || !ok(c.degree, 8) || !ok(c.dept, 8)) throw new CanonError("range");
  if (!Number.isInteger(c.year) || c.year < 2000 || c.year > 2100) throw new CanonError("year");
  checkName(c.name);
  if (!ROLL_RE.test(c.roll)) throw new CanonError("bad roll");
  const name = enc.encode(c.name), roll = enc.encode(c.roll);
  const parts = [
    Uint8Array.of(VER, c.keyId >>> 24, (c.keyId >>> 16) & 255, (c.keyId >>> 8) & 255, c.keyId & 255,
      c.batchId >> 8, c.batchId & 255),
    uvarint(name.length), name, uvarint(roll.length), roll,
    Uint8Array.of(c.degree, c.dept, c.year >> 8, c.year & 255),
  ];
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function decodeCanonical(buf: Uint8Array): Cert {
  if (buf.length < 7 || buf[0] !== VER) throw new CanonError("bad version or truncated");
  const keyId = ((buf[1]! << 24) >>> 0) + (buf[2]! << 16) + (buf[3]! << 8) + buf[4]!;
  const batchId = (buf[5]! << 8) + buf[6]!;
  let pos = 7, n: number;
  [n, pos] = readUvarint(buf, pos);
  if (pos + n > buf.length) throw new CanonError("truncated name");
  let name: string;
  try { name = dec.decode(buf.subarray(pos, pos + n)); } catch { throw new CanonError("bad utf-8"); }
  pos += n;
  [n, pos] = readUvarint(buf, pos);
  if (pos + n > buf.length) throw new CanonError("truncated roll");
  const rollBytes = buf.subarray(pos, pos + n);
  if (rollBytes.some((b) => b > 127)) throw new CanonError("roll not ascii");
  const roll = String.fromCharCode(...rollBytes);
  pos += n;
  if (buf.length !== pos + 4) throw new CanonError("bad length");
  const cert: Cert = { keyId, batchId, name, roll, degree: buf[pos]!, dept: buf[pos + 1]!,
    year: (buf[pos + 2]! << 8) + buf[pos + 3]! };
  const again = encodeCanonical(cert);
  if (again.length !== buf.length || again.some((b, i) => b !== buf[i])) throw new CanonError("not canonical");
  return cert;
}
