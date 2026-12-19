"""Independent Python reference of the verifier's trust rules (the TypeScript verifier is the product; this exists so the
attack suite and a differential fuzzer can check two implementations against each other). Mirrors verifier/src/core/store.ts
and verdict.ts. Keep behaviour identical: reasons and verdicts are compared string for string."""
import json

from . import canon, merkle, payload, revocation as rv, sign


def _is_int(v): return isinstance(v, int) and not isinstance(v, bool) and v >= 0
def _is_hex(v, n): return isinstance(v, str) and len(v) == n * 2 and all(c in "0123456789abcdef" for c in v)
def _is_rec(v): return isinstance(v, dict)


class RefStore:
    def __init__(self, root_pub: bytes):
        self.root_pub = root_pub
        self.keys = None            # {"seq", "college", "degrees", "depts", "keys": {id: entry}}
        self._keys_body = ""
        self.batches = {}
        self.revocations = None
        self._rev_blob = b""

    # ---- parsing (same schema checks as the TS parsers) ----
    @staticmethod
    def _parse_keys(body):
        o = json.loads(body)
        if not (_is_rec(o) and o.get("v") == 1 and _is_int(o.get("seq")) and _is_int(o.get("issued_at")) and isinstance(o.get("college"), str)
                and _is_rec(o.get("degrees")) and _is_rec(o.get("depts")) and isinstance(o.get("keys"), list)):
            raise ValueError("schema")
        keys = {}
        for k in o["keys"]:
            if not (_is_rec(k) and _is_int(k.get("key_id")) and _is_hex(k.get("pub"), 32) and _is_int(k.get("valid_from"))
                    and _is_int(k.get("valid_until")) and k.get("status") in ("active", "retired", "compromised") and k["key_id"] not in keys):
                raise ValueError("schema")
            pinned = {}
            if k["status"] == "compromised":
                if not isinstance(k.get("pinned_roots"), list):
                    raise ValueError("schema")
                for p in k["pinned_roots"]:
                    if not (_is_rec(p) and _is_int(p.get("batch_id")) and _is_hex(p.get("root"), 16)):
                        raise ValueError("schema")
                    pinned[p["batch_id"]] = p["root"]
            keys[k["key_id"]] = {"pub": bytes.fromhex(k["pub"]), "from": k["valid_from"], "until": k["valid_until"], "status": k["status"], "pinned": pinned}
        return {"seq": o["seq"], "college": o["college"], "degrees": o["degrees"], "depts": o["depts"], "keys": keys}

    @staticmethod
    def _parse_batch(body):
        o = json.loads(body)
        if not (_is_rec(o) and o.get("v") == 1 and _is_int(o.get("batch_id")) and o["batch_id"] <= 65535 and _is_int(o.get("leaf_count"))
                and 1 <= o["leaf_count"] <= 65536 and _is_hex(o.get("root"), 16) and _is_int(o.get("issued_at")) and _is_int(o.get("key_id"))):
            raise ValueError("schema")
        return {"batch_id": o["batch_id"], "leaf_count": o["leaf_count"], "root": o["root"], "issued_at": o["issued_at"], "key_id": o["key_id"]}

    @staticmethod
    def _env(env):
        if not (_is_rec(env) and isinstance(env.get("body"), str) and isinstance(env.get("sig"), str)):
            raise ValueError("shape")
        return env["body"], bytes.fromhex(env["sig"])

    # ---- accept rules ----
    def accept_key_manifest(self, env):
        try:
            body, sig = self._env(env)
            if not sign.verify_body(self.root_pub, sign.D_KEYS, body.encode(), sig):
                return "BAD_SIGNATURE"
            km = self._parse_keys(body)
        except (ValueError, TypeError, KeyError):
            return "MALFORMED"
        if self.keys:
            if km["seq"] < self.keys["seq"]: return "ROLLBACK"
            if km["seq"] == self.keys["seq"] and body != self._keys_body: return "CONFLICT"
        self.keys, self._keys_body = km, body
        return "ok"

    def key_trusted(self, key_id, issued_at, batch=None):
        k = self.keys["keys"].get(key_id) if self.keys else None
        if not k: return False
        if k["status"] == "compromised":
            return batch is not None and k["pinned"].get(batch[0]) == batch[1]
        return k["from"] <= issued_at <= k["until"]

    def accept_batch(self, env):
        if not self.keys: return "UNKNOWN_KEY"
        try:
            body, sig = self._env(env)
            b = self._parse_batch(body)
        except (ValueError, TypeError, KeyError):
            return "MALFORMED"
        key = self.keys["keys"].get(b["key_id"])
        if not key: return "UNKNOWN_KEY"
        if not sign.verify_body(key["pub"], sign.D_BATCH, body.encode(), sig): return "BAD_SIGNATURE"
        if not self.key_trusted(b["key_id"], b["issued_at"], (b["batch_id"], b["root"])): return "KEY_NOT_TRUSTED"
        old = self.batches.get(b["batch_id"])
        if old and old["root"] != b["root"]: return "CONFLICT"
        self.batches[b["batch_id"]] = b
        return "ok"

    def accept_revocations(self, blob: bytes):
        if not self.keys: return "UNKNOWN_KEY"
        if len(blob) < 78: return "MALFORMED"
        body, sig = blob[:-64], blob[-64:]
        k = self.keys["keys"].get(int.from_bytes(body[1:5], "big"))
        pub = k["pub"] if k and k["status"] != "compromised" else None
        if pub is None or not sign.verify_body(pub, sign.D_REVLIST, body, sig): return "BAD_SIGNATURE"
        try:
            rl = rv.decode_body(body)
        except ValueError:
            return "MALFORMED"
        if not self.key_trusted(rl.key_id, rl.issued_at): return "KEY_NOT_TRUSTED"
        if self.revocations:
            if rl.seq < self.revocations.seq: return "ROLLBACK"
            if rl.seq == self.revocations.seq and blob != self._rev_blob: return "CONFLICT"
        self.revocations, self._rev_blob = rl, blob
        return "ok"

    # ---- verdict ----
    def verify(self, raw: bytes):
        """Returns (verdict, reason_or_None, info). info has roll/name/batch/leaf for VALID and REVOKED."""
        try:
            p = payload.decode(raw)
            cert = canon.decode(p.canonical)
        except (payload.PayloadError, canon.CanonError):
            return "INVALID", "MALFORMED", None
        if not self.keys: return "INVALID", "NO_KEYS", None
        key = self.keys["keys"].get(cert.key_id)
        if not key: return "INVALID", "UNKNOWN_KEY", None
        batch = self.batches.get(cert.batch_id)
        if not batch: return "INVALID", "UNKNOWN_BATCH", None
        if batch["key_id"] != cert.key_id: return "INVALID", "KEY_MISMATCH", None
        if not self.key_trusted(batch["key_id"], batch["issued_at"], (batch["batch_id"], batch["root"])): return "INVALID", "KEY_NOT_TRUSTED", None
        if not sign.verify_cert(key["pub"], p.canonical, p.signature): return "INVALID", "BAD_SIGNATURE", None
        try:
            root = merkle.root_from_proof(merkle.leaf_hash(p.canonical), p.leaf_index, batch["leaf_count"], p.proof)
        except ValueError:
            return "INVALID", "BAD_PROOF", None
        if root.hex() != batch["root"]: return "INVALID", "ROOT_MISMATCH", None
        info = {"roll": cert.roll, "name": cert.name, "batch_id": cert.batch_id, "leaf_index": p.leaf_index}
        if self.revocations and p.leaf_index in self.revocations.by_batch.get(cert.batch_id, []):
            return "REVOKED", None, info
        return "VALID", None, info
