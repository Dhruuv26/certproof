import csv, json, os, pathlib
import pymupdf
import pytest
from certproof import canon, keys, manifest as mf, merkle, payload, pipeline as pl, revocation as rv, sign
from certproof import cli

T0 = 1_780_000_000  # mid 2026
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash"]

@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setattr(keys, "KDF_N", 2 ** 10)

def write_csv(path, n, start=0, dept="CSE", header=None):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(header or pl.CSV_COLUMNS)
        for i in range(start, start + n):
            w.writerow([f"kv22cs{i:04d}", f"  {NAMES[i % 5]} ", "B.Tech", dept, 2026])
    return path

@pytest.fixture
def ws(tmp_path):
    w = pl.Workspace(tmp_path / "ws")
    pl.init(w, "rootpw", "signpw", T0)
    return w

def root_pub(w): return bytes.fromhex(w.state()["root_pub"])

def test_init_publishes_signed_key_manifest(ws):
    env = json.loads((ws.publish / "keys.json").read_text(encoding="utf-8"))
    obj = mf.open_envelope(root_pub(ws), sign.D_KEYS, env)
    assert obj["seq"] == 1 and [k["status"] for k in obj["keys"]] == ["active"]
    assert obj["depts"]["1"] == "Computer Science and Engineering"
    if os.name != "nt":  # Windows has no POSIX permission bits
        assert oct((ws.keydir / "root.key").stat().st_mode & 0o777) == "0o600"

def test_issue_produces_verifiable_batch(ws, tmp_path):
    r = pl.issue(ws, write_csv(tmp_path / "s.csv", 20), "signpw", T0 + 10)
    assert r.count == 20 and len(list((r.out_dir / "pdf").glob("*.pdf"))) == 20
    keyman = mf.open_envelope(root_pub(ws), sign.D_KEYS, json.loads((ws.publish / "keys.json").read_text(encoding="utf-8")))
    pub = bytes.fromhex(keyman["keys"][0]["pub"])
    env = json.loads((ws.publish / "batches.json").read_text(encoding="utf-8"))["batches"][0]
    b = mf.open_envelope(pub, sign.D_BATCH, env)
    assert (b["batch_id"], b["leaf_count"], b["root"]) == (1, 20, r.root_hex)
    for raw in r.payloads:
        p = payload.decode(raw)
        assert canon.decode(p.canonical).key_id == 1
        assert sign.verify_cert(pub, p.canonical, p.signature)
        root = merkle.root_from_proof(merkle.leaf_hash(p.canonical), p.leaf_index, 20, p.proof)
        assert root.hex() == b["root"]
    assert "B-1" in (ws.publish / "roots.txt").read_text(encoding="utf-8")

def test_second_batch_increments_and_keeps_first(ws, tmp_path):
    pl.issue(ws, write_csv(tmp_path / "a.csv", 3), "signpw", T0 + 1, make_pdfs=False)
    r2 = pl.issue(ws, write_csv(tmp_path / "b.csv", 3, start=100), "signpw", T0 + 2, make_pdfs=False)
    assert r2.batch_id == 2
    assert len(json.loads((ws.publish / "batches.json").read_text(encoding="utf-8"))["batches"]) == 2

def test_pdf_has_one_page_embedded_fonts_and_roll(ws, tmp_path):
    r = pl.issue(ws, write_csv(tmp_path / "s.csv", 2), "signpw", T0 + 1)
    d = pymupdf.open(r.out_dir / "pdf" / "KV22CS0001.pdf")
    assert len(d) == 1
    text = d[0].get_text()
    assert "KV22CS0001" in text and "Mohammed Irfan S" in text and "Bachelor of Technology" in text
    names = " ".join(f[3] for f in d.get_page_fonts(0))
    for fam in ("Newsreader", "IBMPlexSans", "IBMPlexMono"):
        assert fam in names or fam.lower() in names.lower(), (fam, names)

@pytest.mark.parametrize("mutate,msg", [
    (lambda rows: rows.append(rows[1]), "duplicate roll"),
    (lambda rows: rows[1].__setitem__(3, "AEROSPACE"), "unknown department"),
    (lambda rows: rows[1].__setitem__(4, "20x6"), "bad year"),
    (lambda rows: rows[1].__setitem__(1, "அருண் குமார்"), "cannot draw"),
    (lambda rows: rows[1].__setitem__(1, "Asha\u200bK"), "not allowed"),
    (lambda rows: rows[1].__setitem__(0, "KV 22"), "roll"),
])
def test_bad_csv_reports_rows_and_changes_nothing(ws, tmp_path, mutate, msg):
    p = write_csv(tmp_path / "s.csv", 3)
    rows = list(csv.reader(open(p, encoding="utf-8"))); mutate(rows)
    csv.writer(open(p, "w", newline="", encoding="utf-8")).writerows(rows)
    before = ws.state()
    with pytest.raises(pl.IssueError, match=msg) as e:
        pl.issue(ws, p, "signpw", T0 + 1)
    assert "row" in str(e.value)
    assert ws.state() == before and not ws.out.exists()
    assert not (ws.publish / "batches.json").exists()

def test_wrong_header_and_wrong_passphrase(ws, tmp_path):
    with pytest.raises(pl.IssueError, match="header"):
        pl.issue(ws, write_csv(tmp_path / "s.csv", 2, header=["name", "roll", "degree", "dept", "year"]), "signpw", T0)
    with pytest.raises(keys.KeyFileError):
        pl.issue(ws, write_csv(tmp_path / "t.csv", 2), "nope", T0)
    assert ws.state()["next_batch_id"] == 1

def test_outside_key_window_refused(ws, tmp_path):
    with pytest.raises(pl.IssueError, match="validity window"):
        pl.issue(ws, write_csv(tmp_path / "s.csv", 2), "signpw", T0 + 6 * pl.YEAR)

def test_revoke_by_roll(ws, tmp_path):
    pl.issue(ws, write_csv(tmp_path / "s.csv", 10), "signpw", T0 + 1, make_pdfs=False)
    assert pl.revoke(ws, ["KV22CS0003", "kv22cs0007"], "signpw", T0 + 50) == 1
    assert pl.revoke(ws, ["KV22CS0001"], "signpw", T0 + 60) == 2
    pub = bytes.fromhex(ws.state()["key_entries"][0]["pub"])
    rl = rv.open_revlist(pub, (ws.publish / "revoked.bin").read_bytes())
    assert rl.seq == 2 and rl.issued_at == T0 + 60 and rl.by_batch == {1: [1, 3, 7]}
    with pytest.raises(pl.IssueError, match="not found"): pl.revoke(ws, ["KV22CS9999"], "signpw", T0 + 70)

def test_rotation_then_issue_uses_new_key(ws, tmp_path):
    pl.issue(ws, write_csv(tmp_path / "a.csv", 3), "signpw", T0 + 1, make_pdfs=False)
    kid = pl.rotate(ws, "rootpw", "newpw", T0 + 1000)
    assert kid == 2
    obj = mf.open_envelope(root_pub(ws), sign.D_KEYS, json.loads((ws.publish / "keys.json").read_text(encoding="utf-8")))
    assert obj["seq"] == 2
    assert [(k["key_id"], k["status"]) for k in obj["keys"]] == [(1, "retired"), (2, "active")]
    assert obj["keys"][0]["valid_until"] == T0 + 1000
    with pytest.raises(keys.KeyFileError):
        pl.issue(ws, write_csv(tmp_path / "b.csv", 3, start=50), "signpw", T0 + 1001, make_pdfs=False)
    r = pl.issue(ws, write_csv(tmp_path / "b.csv", 3, start=50), "newpw", T0 + 1001, make_pdfs=False)
    assert canon.decode(payload.decode(r.payloads[0]).canonical).key_id == 2
    with pytest.raises(keys.KeyFileError): pl.rotate(ws, "wrong", "x", T0 + 2000)

def test_compromise_pins_existing_batches(ws, tmp_path):
    r1 = pl.issue(ws, write_csv(tmp_path / "a.csv", 3), "signpw", T0 + 1, make_pdfs=False)
    r2 = pl.issue(ws, write_csv(tmp_path / "b.csv", 3, start=50), "signpw", T0 + 2, make_pdfs=False)
    new = pl.compromise(ws, "rootpw", 1, "newpw", T0 + 100, exclude_batches=[2])
    assert new == 2
    obj = mf.open_envelope(root_pub(ws), sign.D_KEYS, json.loads((ws.publish / "keys.json").read_text(encoding="utf-8")))
    k1 = obj["keys"][0]
    assert k1["status"] == "compromised" and k1["pinned_roots"] == [{"batch_id": 1, "root": r1.root_hex}]
    assert obj["keys"][1]["status"] == "active" and obj["seq"] == 2

def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CERTPROOF_ROOT_PASS", "r"); monkeypatch.setenv("CERTPROOF_SIGN_PASS", "s")
    base = ["-w", str(tmp_path / "w"), "--now", str(T0)]
    assert cli.main(base + ["init"]) == 0
    assert cli.main(base + ["issue", str(write_csv(tmp_path / "s.csv", 4))]) == 0
    assert cli.main(base + ["revoke", "KV22CS0002"]) == 0
    out = capsys.readouterr().out
    assert "batch 1: 4 certificates" in out and "revocation list seq 1" in out
    assert cli.main(base + ["issue", str(tmp_path / "missing.csv")]) == 1
    assert "error:" in capsys.readouterr().err


def test_issue_never_renames_a_directory(ws, tmp_path, monkeypatch):
    """Windows refuses to rename a folder while files in it are open or being virus-scanned (WinError 5)."""
    real = os.replace
    def strict(src, dst, *a, **k):
        if os.path.isdir(src):
            raise PermissionError(5, "Access is denied", str(src))
        return real(src, dst, *a, **k)
    monkeypatch.setattr(os, "replace", strict)
    r = pl.issue(ws, write_csv(tmp_path / "s.csv", 3), "signpw", T0 + 1)
    assert len(list((r.out_dir / "pdf").glob("*.pdf"))) == 3 and (r.out_dir / "roster.csv").exists()

def test_interrupted_run_leaves_no_state_and_can_be_retried(ws, tmp_path, monkeypatch):
    from certproof import pdf
    calls = {"n": 0}
    real = pdf.render
    def flaky(path, sheet):
        calls["n"] += 1
        if calls["n"] == 3:
            raise OSError("disk full")
        return real(path, sheet)
    monkeypatch.setattr(pdf, "render", flaky)
    before = ws.state()
    with pytest.raises(OSError): pl.issue(ws, write_csv(tmp_path / "s.csv", 5), "signpw", T0 + 1)
    assert ws.state() == before and not (ws.out / "B001").exists()
    assert not (ws.publish / "batches.json").exists()
    monkeypatch.setattr(pdf, "render", real)
    assert pl.issue(ws, write_csv(tmp_path / "s.csv", 5), "signpw", T0 + 2).batch_id == 1

def test_orphan_folder_from_a_crash_is_cleaned_up(ws, tmp_path):
    (ws.out / "B001" / "pdf").mkdir(parents=True)
    (ws.out / "B001" / "pdf" / "stale.pdf").write_bytes(b"x")
    r = pl.issue(ws, write_csv(tmp_path / "s.csv", 2), "signpw", T0 + 1, make_pdfs=False)
    assert not (r.out_dir / "pdf" / "stale.pdf").exists()

def test_published_batch_folder_is_never_overwritten(ws, tmp_path):
    pl.issue(ws, write_csv(tmp_path / "a.csv", 2), "signpw", T0 + 1, make_pdfs=False)
    st = ws.state(); st["next_batch_id"] = 1; ws.save_state(st)    # simulate a corrupted counter
    with pytest.raises(pl.IssueError, match="already exists"):
        pl.issue(ws, write_csv(tmp_path / "b.csv", 2, start=9), "signpw", T0 + 2, make_pdfs=False)
