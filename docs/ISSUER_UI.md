# Issuer web UI

Runs only on your own machine (127.0.0.1) and is protected by a random token that is new on every start.

```
cd issuer
.venv\Scripts\Activate.ps1                          # Windows; macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m certproof.cli -w C:\kvit-issuer init      # once: creates the root key, signing key and workspace
python -m certproof.cli -w C:\kvit-issuer serve     # prints a link like http://127.0.0.1:8765/#token=...
```
Open the printed link (it opens automatically unless you pass `--no-browser`). Keep the terminal open; Ctrl+C stops it.
If the page says "Open from the terminal link", you opened the address without the `#token=...` part.

Pages: **Batches** (upload CSV, review, sign, publish), **Keys** (root public key for the verifier build, rotate, withdraw a key),
**Revocations** (revoke by roll number).
Move `keys/root.key` off the laptop after `init`; the tool only needs it when you rotate or withdraw a key.
