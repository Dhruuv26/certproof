"""Local issuer web UI. Binds to 127.0.0.1 only and defends itself against other websites in the same browser:
- every /api/ call needs a random per-run token (header, or an HttpOnly SameSite=Strict cookie for plain GET downloads);
- the Host header must be exactly 127.0.0.1:<port> or localhost:<port> (blocks DNS rebinding);
- no CORS headers at all, a strict Content-Security-Policy, nothing cacheable.
Passphrases arrive in request bodies, are used once, and are never stored or logged."""
import hmac, pathlib, tempfile, threading, time, zipfile
from typing import Optional

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import keys as keymod
from .. import pipeline as pl

STATIC = pathlib.Path(__file__).parent / "static"
PUBLISH_FILES = ["keys.json", "batches.json", "revoked.bin", "roots.txt"]
MAX_CSV_BYTES = 20 * 1024 * 1024
PREVIEW_ROWS = 200
CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


class RevokeBody(BaseModel):
    rolls: list[str]
    batch: Optional[int] = None
    sign_pass: str


class RotateBody(BaseModel):
    root_pass: str
    new_sign_pass: str


class CompromiseBody(BaseModel):
    key_id: int
    root_pass: str
    new_sign_pass: str
    exclude_batches: list[int] = []


def create_app(workspace, token: str, port: int, clock=time.time) -> FastAPI:
    ws = pl.Workspace(workspace)
    lock = threading.Lock()                       # one signing operation at a time
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host", "") not in hosts:
            return JSONResponse({"error": "unexpected Host header"}, status_code=403)
        if request.url.path.startswith("/api/"):
            sent = request.headers.get("x-certproof-token", "")
            cookie_ok = request.method == "GET" and hmac.compare_digest(request.cookies.get("cp_session", ""), token)
            if not (hmac.compare_digest(sent, token) or cookie_ok):
                return JSONResponse({"error": "missing or wrong token"}, status_code=401)
        resp = await call_next(request)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = CSP
        return resp

    @app.exception_handler(ValueError)
    async def bad_input(_: Request, e: ValueError):       # IssueError, KeyFileError, CanonError... are all ValueErrors
        return JSONResponse({"error": str(e)}, status_code=400)

    def now() -> int:
        return int(clock())

    def save_upload(up: UploadFile) -> pathlib.Path:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".csv")
        size = 0; too_big = False
        with tmp:
            while chunk := up.file.read(1 << 20):
                size += len(chunk)
                if size > MAX_CSV_BYTES:
                    too_big = True; break
                tmp.write(chunk)
        if too_big:                      # delete only after the file is closed: Windows refuses to delete an open file
            pathlib.Path(tmp.name).unlink(missing_ok=True)
            raise pl.IssueError("CSV is larger than 20 MB")
        return pathlib.Path(tmp.name)

    @app.post("/api/session")
    def session():
        r = JSONResponse({"ok": True})
        r.set_cookie("cp_session", token, httponly=True, samesite="strict", path="/")
        return r

    @app.get("/api/state")
    def state():
        st, col = ws.state(), ws.college()
        files = [{"name": n, "size": (ws.publish / n).stat().st_size} for n in PUBLISH_FILES if (ws.publish / n).exists()]
        return {
            "college": col["name"], "now": now(), "root_pub": st["root_pub"],
            "depts": {v["code"]: v["name"] for v in col["depts"].values()},
            "next_batch_id": st["next_batch_id"], "keys_seq": st["keys_seq"], "rev_seq": st["rev_seq"],
            "active_key_id": st["active_key_id"],
            "keys": [{"key_id": e["key_id"], "status": e["status"], "valid_from": e["valid_from"], "valid_until": e["valid_until"],
                      "pub": e["pub"], "pinned": len(e.get("pinned_roots", []))} for e in st["key_entries"]],
            "batches": [{"batch_id": int(b), **m, "pdfs": (ws.out / f"B{int(b):03d}" / "pdf").exists()}
                        for b, m in sorted(st["batches"].items(), key=lambda kv: int(kv[0]))],
            "revoked": pl.revoked_entries(ws, st), "published": files,
        }

    @app.post("/api/csv/preview")
    def preview(file: UploadFile = File(...)):
        path = save_upload(file)
        try:
            rows, errors = pl.check_csv(ws, path)
        finally:
            path.unlink(missing_ok=True)
        col = ws.college()
        return {"ok": not errors, "total": len(rows), "error_count": len(errors), "errors": errors[:PREVIEW_ROWS],
                "rows": [{"roll": c.roll, "name": c.name, "dept": col["depts"][str(c.dept)]["code"], "year": c.year}
                         for c in rows[:PREVIEW_ROWS]]}

    @app.post("/api/issue")
    def issue(file: UploadFile = File(...), sign_pass: str = Form(...)):
        path = save_upload(file)
        try:
            with lock:
                r = pl.issue(ws, path, sign_pass, now())
        finally:
            path.unlink(missing_ok=True)
        return {"batch_id": r.batch_id, "count": r.count, "root": r.root_hex, "qr_version": r.qr_version}

    @app.post("/api/revoke")
    def revoke(b: RevokeBody):
        with lock:
            seq = pl.revoke(ws, [r.strip() for r in b.rolls if r.strip()], b.sign_pass, now(), b.batch)
        return {"seq": seq}

    @app.post("/api/rotate")
    def rotate(b: RotateBody):
        with lock:
            return {"key_id": pl.rotate(ws, b.root_pass, b.new_sign_pass, now())}

    @app.post("/api/compromise")
    def compromise(b: CompromiseBody):
        with lock:
            return {"active_key_id": pl.compromise(ws, b.root_pass, b.key_id, b.new_sign_pass, now(), b.exclude_batches)}

    @app.get("/api/publish/{name}")
    def publish_file(name: str):
        if name not in PUBLISH_FILES or not (ws.publish / name).exists():
            return JSONResponse({"error": "no such file"}, status_code=404)
        return FileResponse(ws.publish / name, filename=name)

    @app.get("/api/batches/{batch_id}/roster.csv")
    def roster(batch_id: int):
        p = ws.out / f"B{batch_id:03d}" / "roster.csv"
        return FileResponse(p, filename=f"roster-B{batch_id}.csv") if p.exists() else JSONResponse({"error": "no such batch"}, status_code=404)

    @app.get("/api/batches/{batch_id}/certificates.zip")
    def certificates(batch_id: int):
        d = ws.out / f"B{batch_id:03d}" / "pdf"
        if not d.exists():
            return JSONResponse({"error": "no such batch"}, status_code=404)
        z = ws.out / f"B{batch_id:03d}" / "certificates.zip"
        if not z.exists():
            tmp = z.with_suffix(".zip.tmp")
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zf:      # PDFs are already compressed
                for f in sorted(d.glob("*.pdf")):
                    zf.write(f, f.name)
            pl._replace(tmp, z)
        return FileResponse(z, filename=f"certificates-B{batch_id}.zip")

    app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
    return app
