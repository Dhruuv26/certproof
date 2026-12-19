"""Issuer workspace: init, issue a batch from CSV, revoke, rotate keys, mark a key compromised.

workspace/
  college.json  state.json  keys/root.key  keys/sign-<id>.key
  publish/  keys.json  batches.json  revoked.bin  roots.txt     <- upload these to the website
  out/B<id>/pdf/<ROLL>.pdf  out/B<id>/roster.csv                 <- hand to the registrar
Nothing in state.json or publish/ changes until a batch has been fully generated.
"""
import csv, json, os, pathlib, shutil, time
from dataclasses import dataclass

from . import canon, keys, manifest as mf, merkle, payload, pdf, revocation as rv, sign

YEAR = 365 * 24 * 3600
DEFAULT_COLLEGE = {
    "name": "Kaveri Valley Institute of Technology",
    "degrees": {"1": {"short": "B.Tech", "name": "Bachelor of Technology"}},
    "depts": {"1": {"code": "CSE", "name": "Computer Science and Engineering"},
              "2": {"code": "ECE", "name": "Electronics and Communication Engineering"},
              "3": {"code": "EEE", "name": "Electrical and Electronics Engineering"},
              "4": {"code": "MECH", "name": "Mechanical Engineering"},
              "5": {"code": "CIVIL", "name": "Civil Engineering"}},
}
CSV_COLUMNS = ["roll", "name", "degree", "dept", "year"]


class IssueError(ValueError):
    pass


def _replace(src, dst, tries: int = 6):
    """os.replace with a short retry: on Windows, antivirus or the indexer can hold a file for a moment."""
    for n in range(tries):
        try:
            return os.replace(src, dst)
        except PermissionError:
            if n == tries - 1:
                raise
            time.sleep(0.1 * (n + 1))


def _atomic_write(path: pathlib.Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data if isinstance(data, bytes) else data.encode())
    _replace(tmp, path)


class Workspace:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.state_path, self.college_path = self.root / "state.json", self.root / "college.json"
        self.publish, self.out, self.keydir = self.root / "publish", self.root / "out", self.root / "keys"

    def state(self) -> dict:
        if not self.state_path.exists():
            raise IssueError(f"{self.root} is not initialised (run init first)")
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def save_state(self, st):
        _atomic_write(self.state_path, json.dumps(st, indent=1))

    def college(self) -> dict:
        return json.loads(self.college_path.read_text(encoding="utf-8"))

    def signer(self, st, passphrase):
        seed = keys.load_seed(self.keydir / f"sign-{st['active_key_id']}.key", passphrase)
        return sign.keypair_from_seed(seed)[0]

    def write_key_manifest(self, st, root_sk, now):
        c = self.college()
        env = mf.key_manifest(root_sk, seq=st["keys_seq"], issued_at=now, college=c["name"],
                              degrees={k: v["name"] for k, v in c["degrees"].items()},
                              depts={k: v["name"] for k, v in c["depts"].items()}, keys=st["key_entries"])
        _atomic_write(self.publish / "keys.json", json.dumps(env, indent=1))


def _fmt_root(root_hex):
    return " ".join(root_hex[i:i + 4] for i in range(0, len(root_hex), 4))


def init(ws: Workspace, root_pass, sign_pass, now, valid_years=4, college=None) -> None:
    if ws.state_path.exists():
        raise IssueError("workspace already initialised")
    ws.root.mkdir(parents=True, exist_ok=True)
    _atomic_write(ws.college_path, json.dumps(college or DEFAULT_COLLEGE, indent=1, ensure_ascii=False))
    root_seed, sign_seed = os.urandom(32), os.urandom(32)
    keys.save_seed(ws.keydir / "root.key", root_seed, root_pass)
    keys.save_seed(ws.keydir / "sign-1.key", sign_seed, sign_pass)
    root_sk, root_pub = sign.keypair_from_seed(root_seed)
    _, pub = sign.keypair_from_seed(sign_seed)
    st = {"next_batch_id": 1, "next_key_id": 2, "active_key_id": 1, "keys_seq": 1, "rev_seq": 0,
          "root_pub": root_pub.hex(), "batches": {}, "revoked": {},
          "key_entries": [mf.key_entry(1, pub, now, now + valid_years * YEAR, "active")]}
    ws.write_key_manifest(st, root_sk, now)
    ws.save_state(st)


def check_csv(ws: Workspace, csv_path, year_min=2000, year_max=2100):
    """Validate a CSV without raising. Returns (certs, errors): every problem is reported with its row number."""
    col = ws.college()
    degrees = {v["short"].lower(): int(k) for k, v in col["degrees"].items()}
    depts = {v["code"].lower(): int(k) for k, v in col["depts"].items()}
    errors, rows, seen = [], [], {}
    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        rd = csv.DictReader(f)
        if rd.fieldnames is None or [h.strip().lower() for h in rd.fieldnames] != CSV_COLUMNS:
            return [], ["CSV header must be exactly: " + ",".join(CSV_COLUMNS)]
        rd.fieldnames = CSV_COLUMNS
        for n, r in enumerate(rd, start=2):
            try:
                if None in r or any(v is None for v in r.values()):
                    raise ValueError("wrong number of columns")
                d = degrees.get(r["degree"].strip().lower())
                p = depts.get(r["dept"].strip().lower())
                if d is None: raise ValueError(f"unknown degree {r['degree']!r}")
                if p is None: raise ValueError(f"unknown department {r['dept']!r}")
                if not r["year"].strip().isdigit(): raise ValueError(f"bad year {r['year']!r}")
                c = canon.make_cert(0, 0, r["name"], r["roll"], d, p, int(r["year"]))
                if not year_min <= c.year <= year_max: raise ValueError("year out of range")
                pdf.check_drawable(c.name, "Display")
                if c.roll in seen: raise ValueError(f"duplicate roll {c.roll} (first on row {seen[c.roll]})")
                seen[c.roll] = n
                rows.append(c)
            except (ValueError, canon.CanonError, pdf.PdfError) as e:
                errors.append(f"row {n}: {e}")
    if not errors and not rows:
        errors.append("CSV has no data rows")
    return rows, errors


def parse_csv(ws: Workspace, csv_path, year_min=2000, year_max=2100):
    rows, errors = check_csv(ws, csv_path, year_min, year_max)
    if errors:
        raise IssueError("\n".join(errors[:50]) + (f"\n... and {len(errors) - 50} more" if len(errors) > 50 else ""))
    return rows


def read_roster(ws: Workspace, batch_id: int) -> list:
    with open(ws.out / f"B{batch_id:03d}" / "roster.csv", newline="", encoding="utf-8") as f:
        return [{"roll": r["roll"], "name": r["name"], "leaf_index": int(r["leaf_index"])} for r in csv.DictReader(f)]


def revoked_entries(ws: Workspace, st: dict) -> list:
    out = []
    for b, idxs in sorted(st["revoked"].items(), key=lambda kv: int(kv[0])):
        who = {r["leaf_index"]: r for r in read_roster(ws, int(b))}
        for i in idxs:
            out.append({"batch_id": int(b), "leaf_index": i, "roll": who[i]["roll"], "name": who[i]["name"]})
    return out


@dataclass
class IssueResult:
    batch_id: int
    count: int
    root_hex: str
    payloads: list
    qr_version: int
    out_dir: pathlib.Path


def issue(ws: Workspace, csv_path, sign_pass, now, ecc="M", make_pdfs=True) -> IssueResult:
    st = ws.state()
    rows = parse_csv(ws, csv_path)
    if len(rows) > 65536:
        raise IssueError("a batch holds at most 65,536 certificates")
    batch_id, key_id = st["next_batch_id"], st["active_key_id"]
    if batch_id > 65535:
        raise IssueError("batch ids exhausted")
    entry = next(e for e in st["key_entries"] if e["key_id"] == key_id)
    if not entry["valid_from"] <= now <= entry["valid_until"]:
        raise IssueError(f"signing key {key_id} is outside its validity window; rotate keys")
    sk = ws.signer(st, sign_pass)
    col = ws.college()

    certs = [canon.Cert(key_id, batch_id, c.name, c.roll, c.degree, c.dept, c.year) for c in rows]
    canons = [canon.encode(c) for c in certs]
    sigs = [sign.sign_cert(sk, b) for b in canons]
    levels = merkle.build([merkle.leaf_hash(b) for b in canons])
    root = merkle.root(levels)
    payloads = [payload.encode(canons[i], sigs[i], i, merkle.prove(levels, i)) for i in range(len(certs))]
    env = mf.batch_manifest(sk, batch_id=batch_id, leaf_count=len(certs), root=root, issued_at=now, key_id=key_id)

    label, final = f"B-{batch_id}", ws.out / f"B{batch_id:03d}"
    if final.exists():
        if str(batch_id) in st["batches"]:
            raise IssueError(f"{final} already exists")
        shutil.rmtree(final)  # leftover of an interrupted run; never published, state never recorded it
    # Written in place, never renamed: renaming a folder fails on Windows while any file in it is open or being scanned.
    # Safety comes from ordering instead: state.json and publish/ change only after everything below succeeded.
    (final / "pdf").mkdir(parents=True)
    qr_version = 0
    try:
        for i, c in enumerate(certs):
            if make_pdfs:
                qr_version = pdf.render(final / "pdf" / f"{c.roll}.pdf", pdf.CertSheet(
                    college=col["name"], name=c.name, roll=c.roll, degree_name=col["degrees"][str(c.degree)]["name"],
                    dept_name=col["depts"][str(c.dept)]["name"], year=c.year, serial=f"B{batch_id}-{i + 1:04d}",
                    batch_label=label, root_hex=root.hex(), payload=payloads[i], ecc=ecc))
        with open(final / "roster.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["roll", "name", "leaf_index"])
            for i, c in enumerate(certs): w.writerow([c.roll, c.name, i])
    except BaseException:
        shutil.rmtree(final, ignore_errors=True)
        raise

    # publish and state last: a crash above leaves nothing half-published
    bpath = ws.publish / "batches.json"
    envs = json.loads(bpath.read_text(encoding="utf-8"))["batches"] if bpath.exists() else []
    envs.append(env)
    _atomic_write(bpath, json.dumps({"batches": envs}, indent=1))
    roots = ws.publish / "roots.txt"
    line = f"{label}  {len(certs):>6} certificates  root {_fmt_root(root.hex())}\n"
    _atomic_write(roots, (roots.read_text(encoding="utf-8") if roots.exists() else "") + line)
    st["batches"][str(batch_id)] = {"key_id": key_id, "leaf_count": len(certs), "root": root.hex(), "issued_at": now}
    st["next_batch_id"] = batch_id + 1
    ws.save_state(st)
    return IssueResult(batch_id, len(certs), root.hex(), payloads, qr_version, final)


def _find(ws: Workspace, roll: str, batch=None):
    roll, hits = canon.normalize_roll(roll), []
    for d in sorted(ws.out.glob("B[0-9]*")):
        b = int(d.name[1:])
        if batch is not None and b != batch:
            continue
        with open(d / "roster.csv", newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r["roll"] == roll:
                    hits.append((b, int(r["leaf_index"])))
    if not hits:
        raise IssueError(f"roll {roll} not found" + (f" in batch {batch}" if batch else ""))
    if len(hits) > 1:
        raise IssueError(f"roll {roll} appears in batches {[h[0] for h in hits]}; pass --batch")
    return hits[0]


def revoke(ws: Workspace, rolls, sign_pass, now, batch=None) -> int:
    st = ws.state()
    targets = [_find(ws, r, batch) for r in rolls]
    entry = next(e for e in st["key_entries"] if e["key_id"] == st["active_key_id"])
    if not entry["valid_from"] <= now <= entry["valid_until"]:
        raise IssueError("signing key is outside its validity window; rotate keys")
    sk = ws.signer(st, sign_pass)
    rev = {int(b): set(i) for b, i in st["revoked"].items()}
    for b, i in targets:
        rev.setdefault(b, set()).add(i)
    st["rev_seq"] += 1
    blob = rv.sign_revlist(sk, rv.RevList(st["active_key_id"], st["rev_seq"], now, {b: sorted(i) for b, i in rev.items()}))
    _atomic_write(ws.publish / "revoked.bin", blob)
    st["revoked"] = {str(b): sorted(i) for b, i in rev.items()}
    ws.save_state(st)
    return st["rev_seq"]


def rotate(ws: Workspace, root_pass, new_sign_pass, now, valid_years=4) -> int:
    st = ws.state()
    root_sk = sign.keypair_from_seed(keys.load_seed(ws.keydir / "root.key", root_pass))[0]
    kid, seed = st["next_key_id"], os.urandom(32)
    for e in st["key_entries"]:
        if e["status"] == "active":
            e["status"], e["valid_until"] = "retired", min(e["valid_until"], now)
    keys.save_seed(ws.keydir / f"sign-{kid}.key", seed, new_sign_pass)
    st["key_entries"].append(mf.key_entry(kid, sign.keypair_from_seed(seed)[1], now, now + valid_years * YEAR, "active"))
    st.update(next_key_id=kid + 1, active_key_id=kid, keys_seq=st["keys_seq"] + 1)
    ws.write_key_manifest(st, root_sk, now)
    ws.save_state(st)
    return kid


def compromise(ws: Workspace, root_pass, key_id: int, new_sign_pass, now, exclude_batches=(), valid_years=4) -> int:
    """Mark a signing key compromised. Its existing batches stay trusted (pinned) except those excluded."""
    st = ws.state()
    root_sk = sign.keypair_from_seed(keys.load_seed(ws.keydir / "root.key", root_pass))[0]
    entry = next((e for e in st["key_entries"] if e["key_id"] == key_id), None)
    if entry is None or entry["status"] == "compromised":
        raise IssueError("no such key, or already marked compromised")
    pins = [(int(b), bytes.fromhex(m["root"])) for b, m in st["batches"].items()
            if m["key_id"] == key_id and int(b) not in set(exclude_batches)]
    idx = st["key_entries"].index(entry)
    st["key_entries"][idx] = mf.key_entry(key_id, bytes.fromhex(entry["pub"]), entry["valid_from"], entry["valid_until"],
                                          "compromised", pins)
    new_id = None
    if st["active_key_id"] == key_id:
        new_id, seed = st["next_key_id"], os.urandom(32)
        keys.save_seed(ws.keydir / f"sign-{new_id}.key", seed, new_sign_pass)
        st["key_entries"].append(mf.key_entry(new_id, sign.keypair_from_seed(seed)[1], now, now + valid_years * YEAR, "active"))
        st.update(next_key_id=new_id + 1, active_key_id=new_id)
    st["keys_seq"] += 1
    ws.write_key_manifest(st, root_sk, now)
    ws.save_state(st)
    return new_id or st["active_key_id"]
