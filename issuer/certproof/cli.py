"""certproof CLI.  Passphrases come from CERTPROOF_ROOT_PASS / CERTPROOF_SIGN_PASS or a prompt."""
import argparse, getpass, os, sys, time

from . import pipeline as pl


def _pw(env, prompt):
    return os.environ.get(env) or getpass.getpass(prompt)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="certproof")
    ap.add_argument("-w", "--workspace", default="workspace")
    ap.add_argument("--now", type=int, default=None, help="unix time override (testing)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p = sub.add_parser("issue"); p.add_argument("csv"); p.add_argument("--ecc", default="M", choices=list("LMQH"))
    p = sub.add_parser("revoke"); p.add_argument("rolls", nargs="+"); p.add_argument("--batch", type=int)
    sub.add_parser("rotate")
    p = sub.add_parser("serve"); p.add_argument("--port", type=int, default=8765); p.add_argument("--no-browser", action="store_true")
    p = sub.add_parser("compromise"); p.add_argument("key_id", type=int); p.add_argument("--exclude-batch", type=int, action="append", default=[])
    a = ap.parse_args(argv)
    ws, now = pl.Workspace(a.workspace), a.now or int(time.time())
    try:
        if a.cmd == "init":
            pl.init(ws, _pw("CERTPROOF_ROOT_PASS", "Root key passphrase: "), _pw("CERTPROOF_SIGN_PASS", "Signing key passphrase: "), now)
            print(f"initialised {ws.root}. Move keys/root.key to offline storage now.")
        elif a.cmd == "issue":
            r = pl.issue(ws, a.csv, _pw("CERTPROOF_SIGN_PASS", "Signing key passphrase: "), now, a.ecc)
            print(f"batch {r.batch_id}: {r.count} certificates, QR version {r.qr_version}, root {r.root_hex}\n  PDFs: {r.out_dir}/pdf\n  upload: {ws.publish}")
        elif a.cmd == "revoke":
            print("revocation list seq", pl.revoke(ws, a.rolls, _pw("CERTPROOF_SIGN_PASS", "Signing key passphrase: "), now, a.batch))
        elif a.cmd == "rotate":
            print("new signing key", pl.rotate(ws, _pw("CERTPROOF_ROOT_PASS", "Root key passphrase: "), _pw("CERTPROOF_SIGN_PASS", "New signing key passphrase: "), now))
        elif a.cmd == "serve":
            import secrets, webbrowser
            import uvicorn
            from .web.app import create_app
            token = secrets.token_urlsafe(24)
            url = f"http://127.0.0.1:{a.port}/#token={token}"
            print("Issuer tool (keep this window open, press Ctrl+C to stop):", url, flush=True)
            if not a.no_browser:
                webbrowser.open(url)
            uvicorn.run(create_app(ws.root, token, a.port), host="127.0.0.1", port=a.port, log_level="warning")
        elif a.cmd == "compromise":
            print("active signing key now", pl.compromise(ws, _pw("CERTPROOF_ROOT_PASS", "Root key passphrase: "), a.key_id, _pw("CERTPROOF_SIGN_PASS", "New signing key passphrase: "), now, a.exclude_batch))
    except (pl.IssueError, ValueError, OSError) as e:
        print("error:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
