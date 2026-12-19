export const fmtDate = (ms: number) =>
  new Date(ms).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
export function agoText(days: number): string {
  const d = Math.floor(days);
  return d < 1 ? "today" : d === 1 ? "1 day ago" : `${d} days ago`;
}
export const daysOld = (days: number) => { const d = Math.floor(days); return d < 1 ? "issued today" : d === 1 ? "1 day old" : `${d} days old`; };
export const groups4 = (hex: string) => hex.replace(/(.{4})(?=.)/g, "$1 ");
