"""Fixture for the phone self-test page: 300 certificates sampled across a real signed 10,000-certificate batch
(proof depth 13-14, the worst case), its signed key list and batch record, and the certificate whose QR the screen test shows."""
import json, pathlib, sys
src = pathlib.Path(__file__).resolve().parents[2] / "verifier" / "tests" / "fixtures" / "batch10k.json"
out = pathlib.Path(__file__).resolve().parents[2] / "verifier" / "selftest" / "fixture.json"
fx = json.loads(src.read_text(encoding="utf-8")); n = fx["leaf_count"]
idx = [int(i * (n - 1) / 299) for i in range(300)]
SCAN_INDEX = 4242
doc = {"issuer_root_pub": fx["issuer_root_pub"], "keys_env": fx["keys_env"], "batch_env": fx["batch_env"], "leaf_count": n,
       "payload_hex": [fx["payload_hex"][i] for i in idx], "scan_payload_hex": fx["payload_hex"][SCAN_INDEX], "scan_index": SCAN_INDEX}
out.write_text(json.dumps(doc), encoding="utf-8", newline="\n"); print("wrote", out, out.stat().st_size, "bytes;", "scan payload", len(doc["scan_payload_hex"]) // 2, "B")
