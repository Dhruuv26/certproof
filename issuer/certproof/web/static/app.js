"use strict";
// Issuer UI. All text from the server (names from a CSV!) is inserted with textContent, never as HTML.
const h = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v); }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k);
  return e;
};
// append that skips null/false/undefined: appending them directly would print the words "null" / "false"
const put = (parent, ...kids) => { for (const k of kids.flat()) if (k != null && k !== false) parent.append(k); return parent; };
const fmtDate = (s) => new Date(s * 1000).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
const group = (hex, n = 4) => hex.replace(new RegExp(`(.{${n}})(?=.)`, "g"), "$1 ");
const kb = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

let token = "", S = null, view = "batches", csvFile = null, preview = null, lastIssue = null, busy = false, flash = null;
const main = document.getElementById("main");

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-CertProof-Token": token, ...(opts.headers || {}) } });
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : null;
  if (!r.ok) throw new Error((data && data.error) || `HTTP ${r.status}`);
  return data;
}
const post = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const say = (kind, title, text) => { flash = { kind, title, text }; };
const notice = () => flash && h("div", { class: "notice" + (flash.kind === "error" ? " error" : ""), role: flash.kind === "error" ? "alert" : "status" }, h("strong", {}, flash.title), flash.text);

async function refresh() { S = await api("/api/state"); document.getElementById("college").textContent = S.college; render(); }

function render() {
  document.querySelectorAll(".rail button").forEach((b) => { if (b.dataset.view === view) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
  const pending = document.activeElement && document.activeElement.id;
  main.replaceChildren(view === "batches" ? batchesView() : view === "keys" ? keysView() : revocationsView());
  if (pending) { const e = document.getElementById(pending); if (e) e.focus(); }
}

// ---------- batches ----------
function batchesView() {
  const wrap = h("div", {});
  put(wrap, h("h1", { tabindex: "-1", id: "title" }, `Batch B-${S.next_batch_id}`),
    h("p", { class: "lede" }, "One CSV in, signed certificates out. Nothing is public until you upload the published files in step 4."), notice());

  const file = h("input", { type: "file", id: "csv", accept: ".csv,text/csv", "aria-describedby": "csv-help" });
  file.addEventListener("change", async () => {
    csvFile = file.files[0] || null; preview = null; flash = null;
    if (csvFile) {
      const fd = new FormData(); fd.append("file", csvFile);
      try { preview = await api("/api/csv/preview", { method: "POST", body: fd }); } catch (e) { say("error", "Could not read the file", e.message); }
    }
    render();
  });
  const step1 = [h("h2", {}, "Upload CSV"), h("p", { class: "small", id: "csv-help" }, "Columns, in this order: roll, name, degree, dept, year. Certificates are numbered in file order."), file,
    csvFile && h("p", { class: "small" }, `Selected: ${csvFile.name} (${kb(csvFile.size)})`)];

  const step2 = [h("h2", {}, "Review")];
  if (!preview) step2.push(h("p", { class: "small", id: "review-status" }, "Waiting for a CSV file."));
  else if (!preview.ok) {
    step2.push(h("p", { id: "review-status" }, h("span", { class: "tag bad" }, "Errors"), ` ${preview.error_count} problem${preview.error_count === 1 ? "" : "s"}. Nothing can be issued until the file is fixed.`),
      h("ul", { class: "errors", "aria-label": "Problems found" }, preview.errors.map((e) => h("li", {}, e))),
      preview.error_count > preview.errors.length && h("p", { class: "small" }, `Showing the first ${preview.errors.length}.`));
  } else {
    step2.push(h("p", { id: "review-status" }, h("span", { class: "tag ok" }, "Ready"), ` ${preview.total.toLocaleString("en-IN")} rows, 0 errors.`),
      h("div", { class: "tablewrap", tabindex: "0", role: "region", "aria-label": "Rows to be issued" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Row", "Roll", "Name", "Dept", "Year", "Status"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, preview.rows.map((r, i) => h("tr", {}, h("td", { class: "mono" }, String(i + 2)), h("td", { class: "mono" }, r.roll), h("td", {}, r.name), h("td", {}, r.dept), h("td", {}, String(r.year)), h("td", {}, h("span", { class: "tag ok" }, "Ready"))))))),
      preview.total > preview.rows.length && h("p", { class: "small" }, `Showing the first ${preview.rows.length} of ${preview.total.toLocaleString("en-IN")} rows.`));
  }

  const pass = h("input", { type: "password", id: "sign-pass", autocomplete: "off", required: true });
  const go = h("button", { type: "submit", class: "btn", id: "generate", disabled: !(preview && preview.ok) || busy }, busy ? "Generating…" : "Generate certificates");
  const form3 = h("form", { id: "issue-form" }, h("label", { for: "sign-pass" }, "Signing key passphrase"), pass, go);
  form3.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!csvFile || !preview || !preview.ok || busy) return;
    busy = true; flash = null; render();
    const fd = new FormData(); fd.append("file", csvFile); fd.append("sign_pass", pass.value);
    try {
      lastIssue = await api("/api/issue", { method: "POST", body: fd });
      csvFile = null; preview = null;
      say("ok", `Batch B-${lastIssue.batch_id} created`, `${lastIssue.count.toLocaleString("en-IN")} certificates signed.`);
    } catch (err) { say("error", "Nothing was issued", err.message); }
    busy = false; await refresh();
  });
  const step3 = [h("h2", {}, "Sign and build"), h("p", { class: "small" }, "Signs every certificate, builds the batch tree and writes one PDF per student. The passphrase is used once and not stored."), form3];

  const step4 = [h("h2", {}, "Publish")];
  if (!lastIssue) step4.push(h("p", { class: "small" }, "Available after step 3."));
  else {
    step4.push(h("p", { id: "issued-summary" }, `Batch B-${lastIssue.batch_id}: ${lastIssue.count.toLocaleString("en-IN")} certificates, QR code version ${lastIssue.qr_version}.`),
      h("p", {}, "Batch root ", h("span", { class: "mono", id: "issued-root" }, group(lastIssue.root))),
      h("p", {}, h("a", { href: `/api/batches/${lastIssue.batch_id}/certificates.zip`, download: true, id: "dl-certs" }, "Download certificate PDFs (zip)"), " and ",
        h("a", { href: `/api/batches/${lastIssue.batch_id}/roster.csv`, download: true }, "roster.csv"), " for the registrar."),
      h("p", {}, "Upload these files to the website folder the verifier reads (its ", h("span", { class: "mono" }, "bundle/"), " folder), replacing the old ones:"),
      h("ul", { class: "files", id: "publish-files" }, S.published.map((f) => h("li", {}, h("a", { href: `/api/publish/${f.name}`, download: true }, f.name), h("span", { class: "size" }, kb(f.size))))),
      h("p", { class: "small" }, "Then check that roots.txt on the website shows the same root as the one printed on the certificates."));
  }
  wrap.append(h("ol", { class: "steps" }, [step1, step2, step3, step4].map((c, i) => h("li", {}, h("span", { class: "n", "aria-hidden": "true" }, String(i + 1)), h("div", { class: "body" }, c)))));

  wrap.append(h("h2", {}, "Issued batches"),
    S.batches.length === 0 ? h("p", { class: "small" }, "No batches yet.") :
    h("div", { class: "tablewrap" }, h("table", { id: "batch-table" }, h("thead", {}, h("tr", {}, ["Batch", "Certificates", "Key", "Issued", "Root"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, [...S.batches].reverse().map((b) => h("tr", {}, h("td", { class: "mono" }, `B-${b.batch_id}`), h("td", {}, b.leaf_count.toLocaleString("en-IN")), h("td", { class: "mono" }, String(b.key_id)), h("td", {}, fmtDate(b.issued_at)), h("td", { class: "mono" }, group(b.root))))))));
  return wrap;
}

// ---------- keys ----------
function keysView() {
  const wrap = h("div", {}, h("h1", { tabindex: "-1", id: "title" }, "Signing keys"),
    h("p", { class: "lede" }, "The root key signs the list of signing keys; signing keys sign certificates. Keep the root key file offline and only bring it here to rotate or withdraw a key."), notice());
  wrap.append(h("p", { class: "eyebrow" }, "Root public key (give this to whoever builds the verifier as VITE_ROOT_PUB)"), h("p", { class: "mono", id: "root-pub" }, group(S.root_pub, 8)));
  wrap.append(h("p", { class: "small" }, `Key list number ${S.keys_seq}. Active signing key: ${S.active_key_id}.`),
    h("div", { class: "tablewrap" }, h("table", { id: "key-table" }, h("thead", {}, h("tr", {}, ["Key", "Status", "Valid from", "Valid until", "Public key", "Pinned batches"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, S.keys.map((k) => h("tr", {}, h("td", { class: "mono" }, String(k.key_id)),
        h("td", {}, h("span", { class: "tag " + (k.status === "active" ? "ok" : k.status === "compromised" ? "bad" : "") }, k.status)),
        h("td", {}, fmtDate(k.valid_from)), h("td", {}, fmtDate(k.valid_until)), h("td", { class: "mono" }, k.pub.slice(0, 16) + "…"), h("td", {}, k.status === "compromised" ? String(k.pinned) : "–")))))));

  const rp = h("input", { type: "password", id: "rot-root", autocomplete: "off", required: true }), np = h("input", { type: "password", id: "rot-new", autocomplete: "off", required: true });
  const f1 = h("form", { id: "rotate-form" }, h("h2", {}, "Rotate the signing key"), h("p", { class: "small" }, "Retires the current key as of now and starts a new one. Certificates already issued stay valid."),
    h("label", { for: "rot-root" }, "Root key passphrase"), rp, h("label", { for: "rot-new" }, "Passphrase for the new signing key"), np, h("button", { class: "btn", type: "submit" }, "Rotate signing key"));
  f1.addEventListener("submit", async (e) => { e.preventDefault();
    try { const r = await post("/api/rotate", { root_pass: rp.value, new_sign_pass: np.value }); say("ok", "Signing key rotated", `Key ${r.key_id} is now active. Upload keys.json to the website.`); }
    catch (err) { say("error", "Not rotated", err.message); } await refresh(); });

  const sel = h("select", { id: "comp-key" }, S.keys.filter((k) => k.status !== "compromised").map((k) => h("option", { value: String(k.key_id) }, `Key ${k.key_id} (${k.status})`)));
  const cr = h("input", { type: "password", id: "comp-root", autocomplete: "off", required: true }), cn = h("input", { type: "password", id: "comp-new", autocomplete: "off" });
  const ex = h("input", { type: "text", id: "comp-exclude", placeholder: "e.g. 3, 4", autocomplete: "off" }), ok = h("input", { type: "checkbox", id: "comp-confirm" });
  const f2 = h("form", { id: "compromise-form" }, h("h2", {}, "Withdraw a compromised key"),
    h("p", { class: "small" }, "Use this if a signing key may have been stolen. Its existing batches stay trusted unless you list them below; anything else it signs, however old it claims to be, is refused."),
    h("label", { for: "comp-key" }, "Key"), sel, h("label", { for: "comp-root" }, "Root key passphrase"), cr,
    h("label", { for: "comp-new" }, "Passphrase for the replacement key (needed if this is the active key)"), cn,
    h("label", { for: "comp-exclude" }, "Batches to stop trusting (optional)"), ex,
    h("label", { class: "check", for: "comp-confirm" }, ok, "I confirm this key must no longer be trusted for new batches."), h("button", { class: "btn danger", type: "submit" }, "Withdraw key"));
  f2.addEventListener("submit", async (e) => { e.preventDefault();
    if (!ok.checked) { say("error", "Confirmation needed", "Tick the box to confirm."); render(); return; }
    if (Number(sel.value) === S.active_key_id && !cn.value) { say("error", "Passphrase needed", "This is the active key, so a replacement key is created. Enter a passphrase for it."); render(); return; }
    try { const ids = ex.value.split(/[,\s]+/).filter(Boolean).map(Number);
      const r = await post("/api/compromise", { key_id: Number(sel.value), root_pass: cr.value, new_sign_pass: cn.value || "not-used", exclude_batches: ids });
      say("ok", "Key withdrawn", `Active signing key is now ${r.active_key_id}. Upload keys.json to the website.`); }
    catch (err) { say("error", "Not withdrawn", err.message); } await refresh(); });
  wrap.append(f1, f2);
  return wrap;
}

// ---------- revocations ----------
function revocationsView() {
  const wrap = h("div", {}, h("h1", { tabindex: "-1", id: "title" }, "Revocations"),
    h("p", { class: "lede" }, `List number ${S.rev_seq}. ${S.revoked.length} certificate${S.revoked.length === 1 ? "" : "s"} revoked. Verifiers see a new list only after you upload revoked.bin.`), notice());
  wrap.append(S.revoked.length === 0 ? h("p", { class: "small" }, "Nothing revoked yet.") :
    h("div", { class: "tablewrap" }, h("table", { id: "revoked-table" }, h("thead", {}, h("tr", {}, ["Roll", "Name", "Batch", "Certificate no."].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, S.revoked.map((r) => h("tr", {}, h("td", { class: "mono" }, r.roll), h("td", {}, r.name), h("td", { class: "mono" }, `B-${r.batch_id}`), h("td", { class: "mono" }, `B${r.batch_id}-${String(r.leaf_index + 1).padStart(4, "0")}`)))))));
  const rolls = h("textarea", { id: "rev-rolls", rows: "5", spellcheck: "false", "aria-describedby": "rev-help", required: true });
  const batch = h("input", { type: "number", id: "rev-batch", min: "1", placeholder: "only if a roll is in several batches" }), pass = h("input", { type: "password", id: "rev-pass", autocomplete: "off", required: true });
  const f = h("form", { id: "revoke-form" }, h("h2", {}, "Revoke certificates"), h("p", { class: "small", id: "rev-help" }, "One roll number per line. Each revoked certificate shows REVOKED on verifiers that have the new list."),
    h("label", { for: "rev-rolls" }, "Roll numbers"), rolls, h("label", { for: "rev-batch" }, "Batch (optional)"), batch,
    h("label", { for: "rev-pass" }, "Signing key passphrase"), pass, h("button", { class: "btn danger", type: "submit" }, "Revoke and create new list"));
  f.addEventListener("submit", async (e) => { e.preventDefault();
    try { const r = await post("/api/revoke", { rolls: rolls.value.split(/[\n,]+/), batch: batch.value ? Number(batch.value) : null, sign_pass: pass.value });
      say("ok", `Revocation list number ${r.seq} created`, "Upload revoked.bin to the website folder the verifier reads."); }
    catch (err) { say("error", "Nothing was revoked", err.message); } await refresh(); });
  put(wrap, f, S.published.some((p) => p.name === "revoked.bin") && h("p", {}, h("a", { href: "/api/publish/revoked.bin", download: true, id: "dl-revoked" }, "Download revoked.bin")));
  return wrap;
}

document.querySelectorAll(".rail button").forEach((b) => b.addEventListener("click", () => { view = b.dataset.view; flash = null; render(); document.getElementById("title")?.focus(); }));

(async function start() {
  const m = location.hash.match(/token=([\w-]+)/);
  token = m ? m[1] : "";
  history.replaceState(null, "", location.pathname);        // the token must not stay in the address bar or history
  if (!token) { main.replaceChildren(h("h1", {}, "Open from the terminal link"), h("p", { class: "lede" }, "This tool only works from the link printed when you start it with: certproof serve")); return; }
  try { await api("/api/session", { method: "POST" }); await refresh(); document.getElementById("title")?.focus(); }
  catch (e) { main.replaceChildren(h("h1", {}, "Could not connect"), h("p", { class: "lede", role: "alert" }, e.message)); }
})();
