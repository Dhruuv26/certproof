import csv, io, json, pathlib, zipfile
import pytest
from fastapi.testclient import TestClient
from certproof import keys, pipeline as pl
from certproof.web import app as webapp

TOKEN = "t0ken-for-tests"
PORT = 8765
H = {"X-CertProof-Token": TOKEN}
T0 = 1_780_000_000
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash"]
VERIFIER_TOKENS = pathlib.Path(__file__).resolve().parents[2] / "verifier" / "src" / "tokens.css"

@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setattr(keys, "KDF_N", 2 ** 10)

@pytest.fixture
def ws(tmp_path):
    w = pl.Workspace(tmp_path / "ws")
    pl.init(w, "rootpw", "signpw", T0 - 10)
    return w

@pytest.fixture
def client(ws):
    return TestClient(webapp.create_app(ws.root, TOKEN, PORT, clock=lambda: T0), base_url=f"http://127.0.0.1:{PORT}")

def csv_bytes(n=5, start=0, mutate=None):
    rows = [list(pl.CSV_COLUMNS)] + [[f"KV22CS{i:04d}", NAMES[i % 5], "B.Tech", "CSE", "2026"] for i in range(start, start + n)]
    if mutate: mutate(rows)
    b = io.StringIO(); csv.writer(b).writerows(rows)
    return b.getvalue().encode()

def up(data): return {"file": ("students.csv", data, "text/csv")}

# ---- guard ----
def test_static_page_and_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and "KVIT Issuer" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"
    assert client.get("/app.js").status_code == 200 and client.get("/fonts/newsreader-latin-500-normal.woff2").status_code == 200

def test_api_needs_the_token(client):
    assert client.get("/api/state").status_code == 401
    assert client.get("/api/state", headers={"X-CertProof-Token": "wrong"}).status_code == 401
    assert client.get("/api/state", headers=H).status_code == 200

def test_wrong_host_header_is_refused_even_with_token(client):
    assert client.get("/api/state", headers={**H, "Host": "evil.example"}).status_code == 403
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/api/state", headers={**H, "Host": f"localhost:{PORT}"}).status_code == 200

def test_no_cors_and_preflight_gets_nothing(client):
    r = client.options("/api/revoke", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in r.headers
    assert client.post("/api/revoke", json={"rolls": ["KV22CS0001"], "sign_pass": "signpw"}).status_code == 401

def test_cookie_allows_downloads_but_never_writes(client, ws, tmp_path):
    assert client.post("/api/session", headers=H).status_code == 200
    c2 = TestClient(webapp.create_app(ws.root, TOKEN, PORT, clock=lambda: T0), base_url=f"http://127.0.0.1:{PORT}")
    c2.cookies.set("cp_session", TOKEN)
    assert c2.get("/api/state").status_code == 200
    assert c2.post("/api/rotate", json={"root_pass": "rootpw", "new_sign_pass": "x"}).status_code == 401

def test_static_path_traversal_is_not_possible(client):
    for p in ["/..%2f..%2fstate.json", "/%2e%2e/state.json", "/static/../../state.json", "/..%2f..%2f..%2fkeys%2froot.key"]:
        r = client.get(p)
        assert r.status_code != 200 and "root_pub" not in r.text and "salt" not in r.text, p

def test_issuer_and_verifier_share_identical_tokens():
    mine = (pathlib.Path(webapp.STATIC) / "tokens.css").read_bytes()
    assert mine == VERIFIER_TOKENS.read_bytes(), "design tokens drifted: copy verifier/src/tokens.css into issuer/certproof/web/static/"

# ---- workflow ----
def test_state_after_init(client):
    s = client.get("/api/state", headers=H).json()
    assert s["college"].startswith("Kaveri") and s["next_batch_id"] == 1 and s["batches"] == [] and s["revoked"] == []
    assert [k["status"] for k in s["keys"]] == ["active"] and len(s["root_pub"]) == 64 and s["depts"]["CSE"]

def test_preview_good_csv(client):
    r = client.post("/api/csv/preview", files=up(csv_bytes(7)), headers=H).json()
    assert r["ok"] and r["total"] == 7 and r["error_count"] == 0
    assert r["rows"][1] == {"roll": "KV22CS0001", "name": "Mohammed Irfan S", "dept": "CSE", "year": 2026}

def test_preview_reports_every_problem_with_row_numbers(client, ws):
    def bad(rows):
        rows[2][3] = "AERO"; rows[3][4] = "20x6"; rows[4].__setitem__(1, "Asha<script>alert(1)</script>"); rows.append(list(rows[1]))
    r = client.post("/api/csv/preview", files=up(csv_bytes(4, mutate=bad)), headers=H).json()
    text = "\n".join(r["errors"])
    assert not r["ok"] and r["error_count"] == 4
    for needle in ["row 3: unknown department", "row 4: bad year", "row 5: character not allowed", "duplicate roll"]:
        assert needle in text
    assert ws.state()["next_batch_id"] == 1                      # a preview never changes anything

def test_oversized_upload_is_refused(client, monkeypatch):
    monkeypatch.setattr(webapp, "MAX_CSV_BYTES", 200)
    r = client.post("/api/csv/preview", files=up(csv_bytes(50)), headers=H)
    assert r.status_code == 400 and "larger than" in r.json()["error"]

def test_issue_end_to_end_and_downloads(client, ws):
    r = client.post("/api/issue", files=up(csv_bytes(6)), data={"sign_pass": "signpw"}, headers=H)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["batch_id"] == 1 and out["count"] == 6 and len(out["root"]) == 32 and out["qr_version"] >= 1
    s = client.get("/api/state", headers=H).json()
    assert s["next_batch_id"] == 2 and s["batches"][0]["pdfs"] and {f["name"] for f in s["published"]} >= {"keys.json", "batches.json", "roots.txt"}
    z = client.get("/api/batches/1/certificates.zip", headers=H)
    assert z.status_code == 200
    names = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
    assert len(names) == 6 and all(n.endswith(".pdf") for n in names) and "KV22CS0003.pdf" in names
    assert client.get("/api/batches/1/certificates.zip", headers=H).status_code == 200     # second call reuses the zip
    assert client.get("/api/batches/1/roster.csv", headers=H).text.startswith("roll,name,leaf_index")
    assert json.loads(client.get("/api/publish/keys.json", headers=H).text)["sig"]
    assert client.get("/api/publish/state.json", headers=H).status_code == 404            # only the published files are downloadable
    assert client.get("/api/batches/9/certificates.zip", headers=H).status_code == 404

def test_wrong_passphrase_changes_nothing(client, ws):
    r = client.post("/api/issue", files=up(csv_bytes(3)), data={"sign_pass": "nope"}, headers=H)
    assert r.status_code == 400 and "passphrase" in r.json()["error"]
    assert ws.state()["next_batch_id"] == 1 and not (ws.publish / "batches.json").exists()

def test_bad_csv_cannot_be_issued(client, ws):
    r = client.post("/api/issue", files=up(csv_bytes(3, mutate=lambda rows: rows[1].__setitem__(3, "XX"))), data={"sign_pass": "signpw"}, headers=H)
    assert r.status_code == 400 and "row 2" in r.json()["error"] and ws.state()["next_batch_id"] == 1

def test_revoke_flow_names_and_errors(client):
    client.post("/api/issue", files=up(csv_bytes(5)), data={"sign_pass": "signpw"}, headers=H)
    r = client.post("/api/revoke", json={"rolls": ["kv22cs0002", " KV22CS0004 ", ""], "sign_pass": "signpw"}, headers=H)
    assert r.status_code == 200 and r.json()["seq"] == 1
    s = client.get("/api/state", headers=H).json()
    assert [(x["roll"], x["name"], x["leaf_index"]) for x in s["revoked"]] == [("KV22CS0002", "Karthik Subramanian", 2), ("KV22CS0004", "Surya Prakash", 4)]
    assert s["rev_seq"] == 1 and any(f["name"] == "revoked.bin" for f in s["published"])
    assert client.post("/api/revoke", json={"rolls": ["KV22CS9999"], "sign_pass": "signpw"}, headers=H).status_code == 400
    assert client.post("/api/revoke", json={"rolls": ["KV22CS0001"], "sign_pass": "bad"}, headers=H).status_code == 400

def test_rotate_then_compromise(client):
    client.post("/api/issue", files=up(csv_bytes(3)), data={"sign_pass": "signpw"}, headers=H)
    assert client.post("/api/rotate", json={"root_pass": "bad", "new_sign_pass": "n2"}, headers=H).status_code == 400
    assert client.post("/api/rotate", json={"root_pass": "rootpw", "new_sign_pass": "n2"}, headers=H).json() == {"key_id": 2}
    s = client.get("/api/state", headers=H).json()
    assert [(k["key_id"], k["status"]) for k in s["keys"]] == [(1, "retired"), (2, "active")] and s["keys_seq"] == 2
    r = client.post("/api/compromise", json={"key_id": 2, "root_pass": "rootpw", "new_sign_pass": "n3"}, headers=H).json()
    assert r == {"active_key_id": 3}
    s = client.get("/api/state", headers=H).json()
    assert [k["status"] for k in s["keys"]] == ["retired", "compromised", "active"] and s["keys_seq"] == 3
    assert client.post("/api/compromise", json={"key_id": 2, "root_pass": "rootpw", "new_sign_pass": "n4"}, headers=H).status_code == 400   # already withdrawn
