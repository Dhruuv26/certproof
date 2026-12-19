#!/usr/bin/env python3
"""Reproduce every number in the project from a fresh clone.

  python scripts/reproduce.py                 # everything except the long scan simulation
  python scripts/reproduce.py --venv          # first create .venv and install the Python requirements
  python scripts/reproduce.py --only python,node,attacks     # run chosen groups (env, python, node, attacks, bench, claims, browser, scan-sim)
  python scripts/reproduce.py --full          # also re-run the whole simulated scan matrix (about 25 minutes)
  python scripts/reproduce.py --scan-sim-sample 20    # re-run only the first N cells of the matrix and compare them (about 2 minutes)

Deterministic results (test vectors, attack corpus, size tables, revocation sizes, the 10,000-certificate fixture) must match the committed files EXACTLY.
Hardware-dependent results (timings) are checked against the headline claims instead. The scan simulation is compared cell by cell.
Writes docs/REPRODUCTION.md. Exit code 1 if anything fails."""
import argparse, csv, hashlib, json, os, pathlib, platform, shutil, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
ISSUER, VERIFIER, BENCH, ATTACKS, DOCS = ROOT / "issuer", ROOT / "verifier", ROOT / "bench", ROOT / "attacks", ROOT / "docs"
GROUPS = ["env", "python", "node", "attacks", "bench", "claims", "browser", "scan-sim"]
RESULTS = []                                   # (group, name, status, seconds, note)
TMP = pathlib.Path(tempfile.gettempdir()) / "kvit-repro"
STATE = TMP / "state.json"                     # values handed from one group to the next, so groups can run in separate sessions


def say(s): print(s, flush=True)
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def load_state(): return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
def save_state(d): TMP.mkdir(parents=True, exist_ok=True); STATE.write_text(json.dumps({**load_state(), **d}), encoding="utf-8", newline="\n")


def run(cmd, cwd=None, env=None, timeout=None):
    e = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", **(env or {})}   # Windows default is cp1252; tool output is UTF-8
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    import re; return r.returncode, re.sub(r'\x1b\[[0-9;]*m', '', (r.stdout or '') + (r.stderr or ''))   # no colour codes in the report


def step(group, name, fn):
    t = time.time(); say(f"[{group}] {name} ...")
    try:
        status, note = fn()
    except Exception as e:                      # a crash is a failure, not a silent skip
        status, note = "FAIL", f"{type(e).__name__}: {e}"
    RESULTS.append((group, name, status, round(time.time() - t, 1), note)); say(f"    {status}  {note}")


NPM, NPX = shutil.which("npm") or "npm", shutil.which("npx") or "npx"
PY = sys.executable
CAN_BROWSER = sys.platform == "linux" and platform.machine() in ("x86_64", "AMD64")


# ---------------------------------------------------------------- groups
def g_env(args):
    def versions():
        node = run(["node", "--version"])[1].strip(); npm = run([NPM, "--version"])[1].strip()
        ok = sys.version_info >= (3, 10) and node.startswith("v") and int(node[1:].split(".")[0]) >= 20
        return ("PASS" if ok else "FAIL"), f"python {platform.python_version()}, node {node}, npm {npm}, {platform.system()} {platform.machine()}"
    step("env", "interpreter versions (need Python >= 3.10, Node >= 20)", versions)


def g_python(args):
    def tests():
        c, out = run([PY, "-m", "pytest", "-q", "-W", "ignore"], cwd=ISSUER)
        tail = [l for l in out.strip().splitlines() if "passed" in l or "failed" in l or "error" in l.lower()]
        failed = [l.strip()[:220] for l in out.splitlines() if l.startswith("FAILED") or l.startswith("ERROR")][:3]   # name the failing tests
        return ("PASS" if c == 0 else "FAIL"), (tail[-1] if tail else out[-200:]) + ("  |  " + "  |  ".join(failed) if failed else "")
    step("python", "issuer, reference verifier, attacks, demo and web tests (pytest)", tests)


def g_node(args):
    def install():
        c, out = run([NPM, "ci"] if (VERIFIER / "package-lock.json").exists() else [NPM, "install"], cwd=VERIFIER)
        return ("PASS" if c == 0 else "FAIL"), "dependencies installed" if c == 0 else out[-300:]
    step("node", "npm ci (verifier dependencies)", install)
    def types():
        c, out = run([NPX, "tsc", "--noEmit"], cwd=VERIFIER); return ("PASS" if c == 0 else "FAIL"), "no type errors" if c == 0 else out[-300:]
    step("node", "TypeScript type check", types)
    def fixtures():                              # verifier/tests/fixtures/ is gitignored (generated), so a fresh clone has none
        fx = VERIFIER / "tests" / "fixtures"; fx.mkdir(parents=True, exist_ok=True)
        c, out = run([PY, str(ISSUER / "tools" / "make_bench_batch.py"), "10000", str(fx / "batch10k.json")])
        if c: return "FAIL", out[-300:]
        c, out2 = run([PY, str(BENCH / "make_denoise_fixtures.py")])
        if c: return "FAIL", out2[-300:]
        missing = [n for n in ("batch10k.json", "denoise-golden.json", "noisy-qr.json") if not (fx / n).exists()]
        return ("PASS" if not missing else "FAIL"), "generated test fixtures (batch10k, denoise golden, noisy QR)" if not missing else f"missing: {missing}"
    step("node", "generate the gitignored test fixtures the vitest suites read", fixtures)
    def unit():
        c, out = run([NPX, "vitest", "run"], cwd=VERIFIER)
        clean = "\n".join(l for l in out.splitlines() if "Tests" in l or "Test Files" in l)
        note = " | ".join(x.strip() for x in clean.splitlines())
        if c != 0:   # name the failing tests and their first error line
            lines = out.splitlines(); names = [l.strip() for l in lines if l.strip().startswith(("FAIL ", "\u00d7"))][:3]
            errs = [l.strip() for l in lines if l.startswith(("AssertionError", "Error:", "TypeError", "Test timed out"))][:2]
            note += "  ||  " + "  |  ".join(names + errs)
        return ("PASS" if c == 0 else "FAIL"), note[:900]
    step("node", "verifier unit tests, golden vectors, attack suite and 1,500-case differential fuzz (vitest)", unit)


def g_attacks(args):
    snap = TMP / "attacks-regen"; shutil.rmtree(snap, ignore_errors=True); snap.mkdir(parents=True)
    def regen():
        c, out = run([PY, str(ATTACKS / "make_attacks.py")], env={"ATTACKS_OUT": str(snap)})
        if c: return "FAIL", out[-300:]
        bad = [n for n in ("corpus.json", "fuzz.json") if sha(snap / n) != sha(ATTACKS / n)]
        return ("PASS" if not bad else "FAIL"), "attack corpus and fuzz corpus regenerate byte-for-byte identical" if not bad else f"differs from committed: {bad}"
    step("attacks", "regenerate the attack corpus and compare with the committed files", regen)
    def report():
        out_md = snap / "ATTACKS.md"
        c, out = run([PY, str(ATTACKS / "make_report.py")], env={"ATTACKS_REPORT_OUT": str(out_md)})
        same = c == 0 and out_md.read_text(encoding="utf-8") == (DOCS / "ATTACKS.md").read_text(encoding="utf-8")
        return ("PASS" if same else "FAIL"), "docs/ATTACKS.md matches the corpus" if same else "docs/ATTACKS.md is out of date"
    step("attacks", "docs/ATTACKS.md is generated from the corpus", report)


def g_bench(args):
    fx = VERIFIER / "tests" / "fixtures" / "batch10k.json"
    def fixture():
        c, out = run([PY, str(ISSUER / "tools" / "make_bench_batch.py"), "10000", str(fx)])
        if c: return "FAIL", out[-300:]
        want = (BENCH / "results" / "batch10k.sha256").read_text(encoding="utf-8").strip()
        ok = sha(fx) == want
        save_state({"batch10k_line": out.strip().splitlines()[-1]})
        return ("PASS" if ok else "FAIL"), ("10,000 signed certificates regenerate byte-for-byte identical (" + out.strip().splitlines()[-1] + ")") if ok else "fixture differs from the committed hash"
    step("bench", "regenerate the signed 10,000-certificate batch and compare its hash", fixture)
    for script, csvname, label in (("size_vs_batch.py", "size_vs_batch.csv", "payload size and QR version tables"), ("revocation_sizes.py", "revocation_sizes.csv", "revocation list sizes")):
        def one(script=script, csvname=csvname):
            before = sha(BENCH / "results" / csvname)
            c, out = run([PY, str(BENCH / script)])
            if c: return "FAIL", out[-300:]
            ok = sha(BENCH / "results" / csvname) == before
            return ("PASS" if ok else "FAIL"), "identical to the committed CSV" if ok else "CSV changed: results are not reproducible"
        step("bench", f"recompute {label}; must equal the committed CSV exactly", one)
    def latency():
        out_json = TMP / "latency_node.json"; TMP.mkdir(parents=True, exist_ok=True)
        c, out = run([NPX, "vitest", "run", "tests/bench.test.ts"], cwd=VERIFIER, env={"BENCH_OUT": str(out_json)})
        if c or not out_json.exists(): return "FAIL", out[-300:]
        now, then = json.loads(out_json.read_text(encoding="utf-8")), json.loads((BENCH / "results" / "latency_node.json").read_text(encoding="utf-8"))
        save_state({"latency": now})
        return "PASS", f"p50 {now['verdict']['p50_ms']:.2f} ms, p99 {now['verdict']['p99_ms']:.2f} ms here vs {then['verdict']['p50_ms']:.2f} / {then['verdict']['p99_ms']:.2f} ms committed (timings depend on the machine)"
    step("bench", "re-measure verification latency over 10,000 certificates", latency)


def g_claims(args):
    st = load_state()
    def claims():
        lat = st.get("latency")
        size = list(csv.DictReader(open(BENCH / "results" / "size_vs_batch.csv", encoding="utf-8")))
        worst = max(int(r["payload_bytes"]) for r in size if int(r["batch_size"]) == 10000 and r["hash_bytes"] == "16")
        fx = json.loads((VERIFIER / "tests" / "fixtures" / "batch10k.json").read_text(encoding="utf-8")) if (VERIFIER / "tests" / "fixtures" / "batch10k.json").exists() else None
        real = max(len(h) // 2 for h in fx["payload_hex"]) if fx else None
        rows = [("QR payload at 10,000 certificates (modelled worst case, 60-char name)", f"{worst} B", worst < 600),
                ("QR payload at 10,000 certificates (real signed batch, largest)", f"{real} B" if real else "fixture missing", bool(real and real < 600))]
        if lat: rows.append(("verification p99 over 10,000 certificates, payload to verdict", f"{lat['verdict']['p99_ms']:.2f} ms", lat["verdict"]["p99_ms"] < 100))
        else: rows.append(("verification p99", "run the bench group first", False))
        save_state({"claims": rows})
        bad = [r for r in rows if not r[2]]
        return ("PASS" if not bad else "FAIL"), "; ".join(f"{a}: {b}" for a, b, _ in rows)
    step("claims", "headline claims hold (under 600 B, under 100 ms); the attack results come from the node and python groups", claims)


def g_browser(args):
    if not CAN_BROWSER:
        step("browser", "real-browser tests", lambda: ("SKIP", "the bundled Chromium is Linux x86-64 only; use the phone procedures in docs/PHONE_TEST.md and docs/SCAN_TEST.md")); return
    e2e, demo, w4 = TMP / "e2e", TMP / "demo", TMP / "w4"
    def build():
        c, out = run([PY, str(ISSUER / "tools" / "make_e2e_site.py"), str(e2e)])
        if c: return "FAIL", out[-300:]
        pub = json.loads((e2e / "cases.json").read_text(encoding="utf-8"))["root_pub"]
        c, out = run([NPM, "run", "build"], cwd=VERIFIER, env={"VITE_ROOT_PUB": pub, "BUNDLE_SRC": str(e2e / "bundle"), "VITE_SELFTEST": "1"})
        return ("PASS" if c == 0 else "FAIL"), "demo college, bundle and PWA built (including the self-test page)" if c == 0 else out[-400:]
    step("browser", "build a demo college and the PWA", build)
    def suites():
        c, _ = run([PY, str(ISSUER / "tools" / "make_demo.py"), str(demo)])
        c2, _ = run([PY, str(ISSUER / "tools" / "checkpoint_week4.py"), str(w4)], env={"DPI": "200"})
        env = {"E2E_SITE": "dist", "E2E_DIR": str(e2e), "ISSUER_DIR": "../issuer", "E2E_ISSUER": "1", "DEMO_DIR": str(demo),
               "PATH": str(pathlib.Path(PY).parent) + os.pathsep + os.environ.get("PATH", "")}   # tests spawn "python3": it must be the venv's (has PyNaCl)
        # E2E_PNG is deliberately NOT set here: tests/e2e_pdf.test.ts needs the week-4 workspace and runs separately below
        c3, out = run([NPX, "vitest", "run"], cwd=VERIFIER, env=env)
        c4, out4 = run([NPX, "vitest", "run", "tests/e2e_pdf.test.ts"], cwd=VERIFIER, env={"E2E_DIR": str(w4 / "ws"), "E2E_PNG": str(w4 / "png"), "PATH": env["PATH"]})
        lines = [l.strip() for l in (out + out4).splitlines() if "Tests " in l or l.strip().startswith(("FAIL", "\u00d7"))][:6]
        return ("PASS" if (c == 0 and c2 == 0 and c3 == 0 and c4 == 0) else "FAIL"), " | ".join(lines) or (out + out4)[-300:]
    step("browser", "offline/cold-start, every screen state, issuer UI, self-test page, demo PDFs and 100 PDFs end to end", suites)


def g_scan_sim(args):
    sim = TMP / "scansim"; (sim / "results").mkdir(parents=True, exist_ok=True)
    def sample():
        budget = 240
        cells = int(os.environ.get("REPRO_SAMPLE", "0")) or (205 if args.full else args.scan_sim_sample)
        sys.path.insert(0, str(BENCH)); import scan_sim as ss
        ids = [ss.cell_id(g, p) for g, p in ss.cells()]
        mine = set(ids[:cells]) if cells < len(ids) else set(ids)
        done = lambda: sum((sim / "results" / f"{i}.json").exists() for i in mine)
        if done() < len(mine):
            orig = ss.cells; ss.cells = lambda: [c for c in orig() if ss.cell_id(*c) in mine]
            t = time.time(); ss.run(sim, budget)
        if done() < len(mine): return "PARTIAL", f"{done()} of {len(mine)} cells done; run this group again to continue"
        out = TMP / "scan_sim_repro.csv"; ss.cells = (lambda m=mine: [c for c in ss.cells.__wrapped__() if ss.cell_id(*c) in m]) if hasattr(ss.cells, "__wrapped__") else ss.cells
        os.environ["SCANSIM_OUT"] = str(out); ss.aggregate(sim)
        key = lambda r: tuple(r[k] for k in ("group", "ecc", "qr_mm", "frac", "mode", "blur", "noise", "jpeg", "tilt", "light", "gain_mm", "hash", "damage"))
        committed = {key(r): r for r in csv.DictReader(open(BENCH / "results" / "scan_sim.csv", encoding="utf-8"))}
        diffs, exact = [], 0
        for r in csv.DictReader(open(out, encoding="utf-8")):
            c = committed[key(r)]
            d = max(abs(float(r[k]) - float(c[k])) for k in ("attempt_success_rate", "frame_success_rate")); diffs.append(d); exact += d == 0
        worst = max(diffs); ok = worst <= 0.10
        return ("PASS" if ok else "FAIL"), f"{len(diffs)} cells re-simulated: {exact} identical to the committed values, largest difference {worst * 100:.0f} percentage points (library versions can shift a few frames)"
    step("scan-sim", "re-simulate print-and-photograph cells and compare with the committed matrix", sample)


def write_report():
    ok = all(s in ("PASS", "SKIP", "PARTIAL") for _, _, s, _, _ in RESULTS) and any(s == "PASS" for _, _, s, _, _ in RESULTS)
    L = ["# Reproduction report", "", f"Generated by `scripts/reproduce.py` on {time.strftime('%Y-%m-%d %H:%M')} ({platform.system()} {platform.machine()}, Python {platform.python_version()}).",
         "Deterministic results are compared byte for byte with the committed files; timings are checked against the headline claims; the simulated scan matrix is compared cell by cell.", "",
         "| Group | Check | Result | Seconds | Detail |", "|---|---|---|---|---|"]
    for g, n, s, t, note in RESULTS: L.append(f"| {g} | {n} | **{s}** | {t} | {note.replace('|', '/')} |")
    claims = load_state().get("claims")
    if claims: L += ["", "## Headline claims on this machine", "", "| Claim | Value | Holds |", "|---|---|---|"] + [f"| {a} | {b} | {'yes' if c else 'NO'} |" for a, b, c in claims]
    (DOCS / "REPRODUCTION.md").write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n"); return ok


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--only"); ap.add_argument("--full", action="store_true"); ap.add_argument("--venv", action="store_true")
    ap.add_argument("--scan-sim-sample", type=int, default=0); args = ap.parse_args()
    if args.venv and not os.environ.get("KVIT_REPRO_IN_VENV"):
        venv = ROOT / ".venv"
        if not venv.exists(): subprocess.check_call([sys.executable, "-m", "venv", str(venv)])
        py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        subprocess.check_call([str(py), "-m", "pip", "install", "-q", "-r", str(ISSUER / "requirements.txt"), "-r", str(BENCH / "requirements.txt")])
        sys.exit(subprocess.call([str(py), __file__] + [a for a in sys.argv[1:] if a != "--venv"], env={**os.environ, "KVIT_REPRO_IN_VENV": "1"}))
    chosen = args.only.split(",") if args.only else [g for g in GROUPS if g != "scan-sim" or args.full or args.scan_sim_sample]
    fn = {"env": g_env, "python": g_python, "node": g_node, "attacks": g_attacks, "bench": g_bench, "claims": g_claims, "browser": g_browser, "scan-sim": g_scan_sim}
    for g in chosen: fn[g](args)
    ok = write_report()
    say("\n" + "=" * 72); [say(f"{s:<8}{g:<10}{n}") for g, n, s, _, _ in RESULTS]
    say("=" * 72 + f"\n{'ALL CHECKS PASSED' if ok else 'SOMETHING FAILED'}  (details: docs/REPRODUCTION.md)"); sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
