"""Key manifest (root-signed) and batch manifests (signing-key-signed).

An envelope is {"body": <JSON text>, "sig": <hex>}. The signature covers the exact UTF-8 bytes of
`body`; verifiers check the signature first and parse afterwards, so no JSON canonicalization is needed.
"""
import json

from . import sign


class ManifestError(ValueError):
    pass


def _body(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def envelope(sk, domain: bytes, obj: dict) -> dict:
    body = _body(obj)
    return {"body": body, "sig": sign.sign_body(sk, domain, body.encode()).hex()}


def open_envelope(pub: bytes, domain: bytes, env: dict) -> dict:
    if not sign.verify_body(pub, domain, env["body"].encode(), bytes.fromhex(env["sig"])):
        raise ManifestError("bad signature")
    return json.loads(env["body"])


def key_entry(key_id, pub: bytes, valid_from, valid_until, status, pinned_roots=None) -> dict:
    assert status in ("active", "retired", "compromised")
    e = {"key_id": key_id, "pub": pub.hex(), "valid_from": valid_from, "valid_until": valid_until,
         "status": status}
    if status == "compromised":
        # Only these batches stay trusted; anything else signed by this key is rejected,
        # whatever issued_at it claims (an attacker can backdate).
        e["pinned_roots"] = [{"batch_id": b, "root": r.hex()} for b, r in (pinned_roots or [])]
    return e


def key_manifest(root_sk, *, seq, issued_at, college, degrees, depts, keys) -> dict:
    return envelope(root_sk, sign.D_KEYS, {
        "v": 1, "seq": seq, "issued_at": issued_at, "college": college,
        "degrees": {str(k): v for k, v in degrees.items()},
        "depts": {str(k): v for k, v in depts.items()}, "keys": keys})


def batch_manifest(sk, *, batch_id, leaf_count, root: bytes, issued_at, key_id) -> dict:
    return envelope(sk, sign.D_BATCH, {
        "v": 1, "batch_id": batch_id, "leaf_count": leaf_count, "root": root.hex(),
        "issued_at": issued_at, "key_id": key_id})
