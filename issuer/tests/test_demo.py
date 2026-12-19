import json, pathlib, subprocess, sys
TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "make_demo.py"

def test_demo_generator_builds_every_situation(tmp_path):
    r = subprocess.run([sys.executable, str(TOOL), str(tmp_path / "demo"), "--no-png"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert r.returncode == 0, r.stderr                                   # the tool asserts every expectation against the Python verifier
    d = tmp_path / "demo"; cases = json.loads((d / "cases.json").read_text(encoding="utf-8"))["cases"]
    assert sorted(cases) == ["1-valid-old-key.pdf", "2-valid-new-key.pdf", "3-revoked.pdf", "4-revoked-later.pdf", "5-not-downloaded-yet.pdf", "6-tampered.pdf", "7-forged.pdf", "8-swapped-qr.pdf"]
    assert all((d / "pdfs" / f).stat().st_size > 10_000 for f in cases)
    for bundle in ("bundle-v1", "bundle-v2"): assert {p.name for p in (d / bundle).iterdir()} >= {"keys.json", "batches.json", "revoked.bin", "roots.txt"}
    assert len(json.loads((d / "bundle-v2" / "batches.json").read_text(encoding="utf-8"))["batches"]) == len(json.loads((d / "bundle-v1" / "batches.json").read_text(encoding="utf-8"))["batches"]) + 1

def test_backup_paste_codes_are_written_and_decode(tmp_path):
    from certproof import payload
    subprocess.run([sys.executable, str(TOOL), str(tmp_path / "d"), "--no-png"], check=True, capture_output=True)
    cases = json.loads((tmp_path / "d" / "cases.json").read_text(encoding="utf-8"))["cases"]
    text = (tmp_path / "d" / "demo-codes.txt").read_text(encoding="utf-8")
    for f, c in cases.items():
        assert c["code"] in text and payload.from_text(c["code"]).hex() == c["payload_hex"]
