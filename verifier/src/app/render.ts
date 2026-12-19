import type { CertDetails, Controller, Status, View } from "./controller";
import { ERROR_COPY, ERROR_TITLE, INVALID_ADVICE, REASON_COPY, REVOKED_COPY, VALID_COPY, type ErrorCode } from "./copy";
import { h } from "./dom";
import { agoText, daysOld, fmtDate, groups4 } from "./format";
import { fingerprint, stamp } from "./icons";
import { ScanError, startScanner } from "./scanner";

const CAMERA_ERRORS: ErrorCode[] = ["CAMERA_DENIED", "NO_CAMERA", "NO_CAMERA_API", "INSECURE_CONTEXT"];

function statusItems(s: Status): { text: string; warn?: boolean }[] {
  const out: { text: string; warn?: boolean }[] = [];
  if (s.college) out.push({ text: s.college });
  if (!s.hasData) out.push({ text: s.updating ? "Downloading verification data…" : "No verification data on this phone yet. Connect to the internet once.", warn: !s.updating });
  else {
    out.push({ text: s.checkedAt ? `Data checked ${agoText(s.ageDays ?? 0)}.` : "Data not yet confirmed with the college." });
    out.push({ text: s.revocationsAsOf ? `Revocations as of ${fmtDate(s.revocationsAsOf * 1000)}.` : "No revocation list published." });
    out.push({ text: `${s.batchCount} certificate ${s.batchCount === 1 ? "batch" : "batches"} on this phone.` });
    if (s.stale) out.push({ text: s.ageDays === null ? "Out of date. Connect to the internet to confirm the data." : `Out of date. Last checked ${agoText(s.ageDays)}. Connect to the internet to update.`, warn: true });
  }
  if (s.offlineReady === true) out.push({ text: "Ready for offline use." });
  else if (s.offlineReady === false) out.push({ text: "Not ready for offline use yet. Reload this page once while online.", warn: true });
  if (!s.durable) out.push({ text: "Storage unavailable: data will be lost when this page closes.", warn: true });
  if (s.report?.detail.length) out.push({ text: "Update problem: " + s.report.detail.join("; "), warn: true });
  return out;
}

export function mount(root: HTMLElement, c: Controller): void {
  const app = h("div", { class: "app" });
  root.replaceChildren(app);
  let stopCam: (() => void) | null = null;
  let lastView: View | null = null;
  let draft = "";

  const conn = () => {
    const on = c.status().online;
    return h("p", { id: "conn", class: "conn" }, h("span", { class: on ? "dot on" : "dot", "aria-hidden": "true" }), on ? "Online" : "Offline");
  };
  const header = () => h("header", { class: "bar" }, h("span", { class: "brand" }, "KVIT Verify"), conn());

  function statusPanel(): HTMLElement {
    const s = c.status();
    const list = h("ul", {});
    for (const i of statusItems(s)) list.append(h("li", i.warn ? { class: "warn" } : {}, i.text));
    const panel = h("section", { id: "status", class: "panel", "aria-label": "Verification data" }, h("h2", { class: "eyebrow" }, "Verification data"), list);
    if (s.online && !s.updating) panel.append(h("button", { id: "refresh", type: "button", class: "btn secondary" }, "Check for updates"));
    if (s.updating && s.hasData) panel.append(h("p", { class: "small" }, "Checking for updates…"));
    return panel;
  }
  const buildLine = () => h("p", { id: "build", class: "build" }, `Build ${__BUILD_ID__}`);

  function home(): HTMLElement {
    const s = c.status();
    const scan = h("button", { id: "scan", type: "button", class: "btn primary" }, "Scan certificate");
    const m = h("main", { class: "screen" },
      h("h1", { tabindex: "-1", "data-focus": "" }, s.hasData ? "No certificate scanned yet." : "Nothing to check against yet."),
      h("p", { class: "lede" }, "Point the camera at the QR code on a KVIT degree certificate. This works without an internet connection."), scan);
    if (!s.hasData) { scan.setAttribute("disabled", ""); m.append(h("p", { class: "small", id: "scan-help" }, "Scanning needs the college's published data. Connect to the internet once to download it.")); }
    m.append(h("button", { id: "open-paste", type: "button", class: "btn link" }, "Paste code instead"), statusPanel(), buildLine());
    return m;
  }

  function paste(): HTMLElement {
    const ta = h("textarea", { id: "paste", rows: "6", placeholder: "CVP1:…", spellcheck: "false", autocapitalize: "off", autocomplete: "off", autocorrect: "off" });
    ta.value = draft;
    ta.addEventListener("input", () => { draft = ta.value; });
    return h("main", { class: "screen" },
      h("h1", { tabindex: "-1", "data-focus": "" }, "Paste a certificate code"),
      h("p", { class: "lede" }, "Paste the text that starts with CVP1:, as sent by the college or printed under the QR code."),
      h("label", { for: "paste", class: "eyebrow" }, "Certificate code"), ta,
      h("button", { id: "verify-paste", type: "button", class: "btn primary" }, "Verify code"),
      h("button", { id: "back", type: "button", class: "btn link" }, "Back"));
  }

  function scanning(): HTMLElement {
    const video = h("video", { id: "cam", playsinline: "", muted: "", "aria-label": "Camera view" });
    return h("section", { class: "scan" }, video,
      h("div", { class: "scan-top" }, h("p", { id: "scan-hint", role: "status" }, "Hold the QR code inside the frame.")),
      h("div", { class: "frame", "aria-hidden": "true" }, h("i", { class: "c tl" }), h("i", { class: "c tr" }), h("i", { class: "c bl" }), h("i", { class: "c br" })),
      h("div", { class: "scan-bottom" }, h("button", { id: "open-paste", type: "button", class: "btn ghost" }, "Paste code instead"), h("button", { id: "cancel", type: "button", class: "btn ghost" }, "Cancel")));
  }

  function rows(pairs: [string, string, boolean?][]): HTMLElement {
    const dl = h("dl", { class: "facts" });
    for (const [k, v, mono] of pairs) dl.append(h("div", { class: "row" }, h("dt", {}, k), h("dd", mono ? { class: "mono" } : {}, v)));
    return dl;
  }

  function result(v: Extract<View, { kind: "result" }>): HTMLElement {
    const r = v.verdict, s = c.status(), word = r.verdict;
    const bad = word !== "VALID";
    const why = r.verdict === "INVALID" ? REASON_COPY[r.reason] : r.verdict === "REVOKED" ? REVOKED_COPY : VALID_COPY;
    const sec = h("section", { id: "result", "data-verdict": word, ...(r.verdict === "INVALID" ? { "data-reason": r.reason } : {}) },
      h("div", { class: "verdict" + (bad ? " bad" : "") }, stamp(word), h("h1", { id: "verdict-word", tabindex: "-1", "data-focus": "" }, word)),
      h("p", { id: "why", class: "lede" }, why));
    if (r.verdict === "INVALID") {
      sec.append(h("p", {}, INVALID_ADVICE), h("p", { class: "small" }, "Reason code ", h("span", { class: "mono" }, r.reason)));
    } else {
      const d = v.details as CertDetails;
      sec.append(h("div", { class: "person" },
        h("p", { class: "eyebrow" }, "Read from the signed QR code"),
        h("p", { id: "r-name", class: "name" }, d.name),
        h("p", { id: "r-roll", class: "roll mono" }, d.roll),
        h("p", { class: "degree" }, `${d.degree} in ${d.dept}, ${d.year}`)));
      if (s.stale) sec.append(h("p", { class: "notice", role: "note" }, h("strong", {}, "Out of date. "),
        s.ageDays === null ? "This phone has not confirmed its data with the college, so a recent revocation would not show." : `This phone last checked ${agoText(s.ageDays)}, so a revocation made since then would not show.`));
      const asOf = r.revocationsAsOf;
      sec.append(rows([
        ["Signed by", `key ${d.keyId}`, true],
        ["Certificate no.", `B${d.batchId}-${String(r.leafIndex + 1).padStart(4, "0")}`, true],
        ["Revocations", asOf ? `as of ${fmtDate(asOf * 1000)}${s.revAgeDays !== null ? ` (${daysOld(s.revAgeDays)})` : ""}` : "no list on this phone"],
        ["Data checked", s.checkedAt ? agoText(s.ageDays ?? 0) : "never"],
        ["Verified in", `${v.ms.toFixed(0)} ms`, true],
      ]));
      sec.lastElementChild!.setAttribute("id", "facts");
      sec.append(h("section", { class: "fp-block" }, h("p", { class: "eyebrow" }, "Batch root"),
        h("div", { class: "fp-row" }, fingerprint(r.rootHex),
          h("p", { id: "root", class: "mono" }, h("span", {}, groups4(r.rootHex.slice(0, 16))), h("span", {}, groups4(r.rootHex.slice(16))))),
        h("p", { class: "small" }, "Compare with the root published on the college website or printed on the certificate.")));
    }
    sec.append(h("p", { id: "ms", class: "sr-only" }, `Checked in ${v.ms.toFixed(0)} ms`));
    return h("main", { class: "screen" }, sec, h("div", { class: "actions" }, h("button", { id: "again", type: "button", class: "btn primary" }, "Scan another")));
  }

  function error(v: Extract<View, { kind: "error" }>): HTMLElement {
    const camera = CAMERA_ERRORS.includes(v.code);
    const sec = h("section", { id: "error", "data-code": v.code, role: "alert" },
      h("h1", { tabindex: "-1", "data-focus": "" }, ERROR_TITLE[v.code]), h("p", { class: "lede" }, ERROR_COPY[v.code]));
    if (v.detail && camera) sec.append(h("p", { class: "small" }, "Technical detail: ", h("span", { class: "mono" }, v.detail)));
    const m = h("main", { class: "screen" }, sec);
    if (camera) m.append(h("button", { id: "open-paste", type: "button", class: "btn primary" }, "Paste code instead"));
    if (v.code === "NOT_CVP") m.append(h("button", { id: "open-paste", type: "button", class: "btn primary" }, "Try again"));
    m.append(h("button", { id: "back", type: "button", class: camera || v.code === "NOT_CVP" ? "btn link" : "btn primary" }, "Back"));
    return m;
  }

  function refreshStatic() {
    const cn = app.querySelector("#conn");
    if (cn) cn.replaceWith(conn());
    const p = app.querySelector("#status");
    if (p) p.replaceWith(statusPanel());
    const sc = app.querySelector<HTMLButtonElement>("#scan");
    if (sc && c.status().hasData && sc.disabled) { lastView = null; render(); }   // data arrived: rebuild home so Scan is enabled
  }

  function render() {
    const v = c.view;
    if (v === lastView) { refreshStatic(); return; }       // status changed, screen did not: never touch the camera or a half-typed code
    lastView = v;
    stopCam?.(); stopCam = null;
    app.className = "app" + (v.kind === "scanning" ? " is-scanning" : "");
    const body = v.kind === "home" ? home() : v.kind === "paste" ? paste() : v.kind === "scanning" ? scanning() : v.kind === "result" ? result(v) : error(v);
    app.replaceChildren(...(v.kind === "scanning" ? [body] : [header(), body]));
    if (v.kind === "scanning") {
      startScanner(app.querySelector("video")!, (b) => c.submitBytes(b))
        .then((stop) => { stopCam = stop; if (c.view !== v) stop(); })
        .catch((e) => c.fail(e instanceof ScanError ? e.code : "NO_CAMERA", (e as Error).message));
    } else app.querySelector<HTMLElement>("[data-focus]")?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  app.addEventListener("click", (e) => {
    const t = (e.target as HTMLElement).closest("button");
    if (!t) return;
    switch (t.id) {
      case "scan": case "again": c.startScan(); break;
      case "cancel": case "back": c.home(); break;
      case "open-paste": c.openPaste(); break;
      case "refresh": void c.refresh(); break;
      case "verify-paste": c.submitText(app.querySelector<HTMLTextAreaElement>("#paste")?.value ?? draft); break;
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && ["scanning", "paste", "error"].includes(c.view.kind)) c.home();
  });
  c.subscribe(render);
  render();
}
