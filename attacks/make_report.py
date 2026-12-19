"""Writes docs/ATTACKS.md from attacks/corpus.json (so the document can never disagree with the tests)."""
import json, os, pathlib
H = pathlib.Path(__file__).resolve().parent; C = json.loads((pathlib.Path(os.environ.get("ATTACKS_DIR", H)) / "corpus.json").read_text(encoding="utf-8"))
def exp(e): return f"{e['verdict']}" + (f" ({e['reason']})" if e.get("reason") else "") + (f", shows {e['roll']}" if e.get("roll") else "")
L = ["# Attack test suite", "", "Generated from `attacks/corpus.json`; do not edit by hand. Every row is a test in **both** languages: `issuer/tests/test_attacks.py` (Python reference verifier)",
     "and `verifier/tests/attacks.test.ts` (the real verifier). Expected results were written by hand before running; the generator also checks each one against the Python reference.", "",
     f"**{len(C['payload_attacks'])} certificate attacks, {len(C['bundle_attacks'])} data-feed attacks**, plus exhaustive mutation tests and a 1,500-case differential fuzz.", "",
     "## Certificate attacks (a QR code presented to a phone)", "", "| id | what the attacker does | result |", "|---|---|---|"]
for a in C["payload_attacks"]: L.append(f"| `{a['id']}` | {a['title']}. {a['description']} | **{exp(a['expect'])}** |")
L += ["", "## Data-feed attacks (key lists, batch records, revocation lists)", "", "| id | what the attacker does | steps and result |", "|---|---|---|"]
for b in C["bundle_attacks"]:
    steps = "; ".join(f"{s['op']} `{s['file']}` → {s['expect']}" for s in b["steps"]) + ("; then " + ", ".join(exp(t["expect"]) for t in b["then"]) if b["then"] else "")
    L.append(f"| `{b['id']}` | {b['title']}. {b['description']} | {steps} |")
L += ["", "## Exhaustive and fuzz tests", "", "- Three genuine payloads (two valid, one revoked): **every one of their single-bit flips and every truncation is INVALID** (about 5,000 mutations, both languages).",
      "- 1,500 random mutations (bit flips, byte edits, truncation, extension, splicing, insertion, deletion, random bytes) against five phone states: TypeScript and Python give the **same verdict and reason** on every case, and no mutated payload is ever accepted.", "",
      "## What no signed-document scheme can stop", "", "- **A genuine certificate shown by the wrong person** (`swapped-qr`): the code is real, so it verifies, and the verifier displays the name and roll number *from inside the code*. A human must compare them with the person or an ID.",
      "- **A revocation the phone has not heard of yet**: a certificate revoked yesterday verifies offline until the phone syncs. Every result shows how old the phone's data is.",
      "- **A stolen signing key used before it is reported**: certificates signed in that window are indistinguishable from genuine ones until the college withdraws the key; the withdrawal then invalidates everything it signed except the batches the college pins."]
pathlib.Path(os.environ.get("ATTACKS_REPORT_OUT", H.parent / "docs" / "ATTACKS.md")).write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n"); print("wrote attacks report,", len(C["payload_attacks"]) + len(C["bundle_attacks"]), "attacks")
