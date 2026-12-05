"""Check a company log with implementations independent of the office's Go code.

    python tools/crosscheck.py entries.jsonl

- Canonical JSON: Trail of Bits' `rfc8785` package. Every stored line must be byte for byte
  what rfc8785 produces from it, and every hash is recomputed with it.
- SLH-DSA-SHA2-128s: PQClean, via the `pqcrypto` package (the office uses Cloudflare's circl).
- Ed25519 SSH signatures: OpenSSH's `ssh-keygen -Y verify` (the office writes them by hand).

Each signature check also runs on an altered message and must fail there, so a verifier that
accepts everything cannot pass. Needs: pip install rfc8785 pqcrypto; ssh-keygen on PATH.
Exit status 1 on any problem.
"""
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import rfc8785
from pqcrypto.sign import slh_dsa_sha2_128s

NAMESPACE = "coeternal-company"
UNHASHED = ("entry_sha256", "signatures")


def h(obj) -> str:
    return hashlib.sha256(rfc8785.dumps(obj)).hexdigest()


def ssh_ok(pub: str, sig: str, message: str) -> bool:
    with tempfile.TemporaryDirectory() as d:
        allowed, f = Path(d) / "allowed", Path(d) / "sig"
        allowed.write_text(f'company namespaces="{NAMESPACE}" {pub}\n')
        f.write_text(sig)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "company", "-n", NAMESPACE,
                            "-s", str(f)], input=message.encode(), capture_output=True)
        return r.returncode == 0


def slh_ok(pub: str, sig: str, message: str) -> bool:
    try:
        r = slh_dsa_sha2_128s.verify(base64.b64decode(pub), message.encode(), base64.b64decode(sig),
                                     context=NAMESPACE.encode())
    except Exception:
        return False
    return r is None or r is True


CHECKS = {"ssh-ed25519": ssh_ok, "slh-dsa-sha2-128s": slh_ok}
ANCHOR_ACTION, ANCHOR_PREFIX = "anchor log heads", b"coeternal-anchor/v1:"


def main(path: str) -> int:
    lines = [l for l in Path(path).read_bytes().splitlines() if l.strip()]
    # RFC 8785 reads every number as an IEEE 754 double, so parse integers as floats too
    # (rfc8785 refuses Python ints beyond 2**53, which JSON numbers are not).
    log = [json.loads(l, parse_int=float) for l in lines]
    problems, prev, anchors = [], None, 0
    keys = {(k["alg"], k["public_key"]) for e in log if e["kind"] == "attestation"
            for k in (e.get("evidence") or {}).get("signing_keys") or []}
    if not keys:
        problems.append("no attested signing keys")
    for i, (line, e) in enumerate(zip(lines, log)):
        seq = e.get("seq")
        if rfc8785.dumps(e) != line:
            problems.append(f"seq {seq}: stored line is not RFC 8785 canonical")
        if h({k: v for k, v in e.items() if k not in UNHASHED}) != e["entry_sha256"]:
            problems.append(f"seq {seq}: entry_sha256 mismatch")
        if seq != i or e["prev_entry_sha256"] != prev:
            problems.append(f"seq {seq}: broken chain")
        mc = e.get("model_call") or {}
        if mc.get("request_body") is not None and h(mc["request_body"]) != mc.get("request_sha256"):
            problems.append(f"seq {seq}: request_sha256 mismatch")
        if e["kind"] == "intent" and h(e["input"]) != e["reference"]:
            problems.append(f"seq {seq}: intent reference is not the hash of its input")
        ev = e.get("evidence") or {}
        bound = ({"accounts": ev["accounts"], "signing_keys": ev["signing_keys"]}
                 if ev.get("accounts") is not None else ev.get("signing_keys"))
        if ev.get("quote_report_data") and hashlib.sha256(rfc8785.dumps(bound)).hexdigest() != ev["quote_report_data"]:
            problems.append(f"seq {seq}: quote report data does not bind the signing keys and accounts")
        if e["kind"] == "result" and e["action"] == ANCHOR_ACTION and e["outcome"] != "failure":
            target = log[int(e["refers_to"]["seq"])]
            if (e.get("output") or {}).get("data") != "0x" + ANCHOR_PREFIX.hex() + target["reference"]:
                problems.append(f"seq {seq}: anchor transaction data does not carry its record hash")
            anchors += 1
        good = set()
        for s in e.get("signatures") or []:
            check = CHECKS.get(s["alg"])
            if (s["alg"], s["public_key"]) not in keys or check is None:
                problems.append(f"seq {seq}: {s['alg']} key not attested or unknown")
            elif not check(s["public_key"], s["sig"], e["entry_sha256"]):
                problems.append(f"seq {seq}: {s['alg']} signature invalid")
            elif check(s["public_key"], s["sig"], e["entry_sha256"][::-1]):
                problems.append(f"seq {seq}: {s['alg']} check accepted an altered message")
            else:
                good.add(s["alg"])
        for alg in CHECKS:
            if alg not in good:
                problems.append(f"seq {seq}: no valid {alg} signature")
        prev = e["entry_sha256"]
    print("\n".join(problems) or f"crosscheck ok: {len(log)} entries, canonical JSON, both signature algorithms, {anchors} anchor(s)"
          "\n(consistency only: the hardware quotes are not verified, so this does not show the keys are Coeternal's office)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
