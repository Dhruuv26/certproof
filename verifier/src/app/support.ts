// Features the verifier cannot work without. Checked before the app code loads, so an old browser gets a clear screen.
const REQUIRED: [string, string][] = [
  ["BigInt", "BigInt"], ["TextDecoder", "TextDecoder"], ["TextEncoder", "TextEncoder"], ["fetch", "fetch"],
  ["Uint8Array", "Uint8Array"], ["Promise", "Promise"], ["Map", "Map"], ["Set", "Set"],
];
export function missingFeatures(g: Record<string, unknown>): string[] {
  return REQUIRED.filter(([key]) => typeof g[key] === "undefined").map(([, label]) => label);
}
