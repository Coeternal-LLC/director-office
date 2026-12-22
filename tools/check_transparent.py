#!/usr/bin/env python3
"""Checks a transparent statement (docs/transparency.md) with code that shares nothing with internal/scitt.

    pip install cbor2 cryptography
    check_transparent.py RECORD_DIR WRITER_KEY_HEX LOG_KEY_HEX FILE.cose...

Keys are raw Ed25519 public keys in hex. The entry is read from RECORD_DIR at the path the statement names.
"""
import hashlib
import pathlib
import sys

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha(b):
    return hashlib.sha256(b).digest()


def signed(protected, payload):
    return cbor2.dumps(["Signature1", protected, b"", payload])


def check(record, writer, log, blob):
    tag = cbor2.loads(blob)
    assert tag.tag == 18
    protected, unprotected, payload, signature = tag.value
    writer.verify(signature, signed(protected, payload))
    h = cbor2.loads(protected)
    assert h[1] == -19 and h[258] == -16, "algorithms"
    root = record.resolve()
    entry = (root / h[260]).resolve()
    assert root in entry.parents, "path leaves the record"
    assert sha(entry.read_bytes()) == payload, "not the entry the statement was made about"

    node = sha(b"\0" + cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature])))
    rp, ru, none, rs = cbor2.loads(unprotected[394][0]).value
    rh = cbor2.loads(rp)
    size, index, path = cbor2.loads(ru[396][-1][0])
    assert none is None and rh[395] == 1 and rh[15][2] == f"head/{size}" and index < size
    fn, sn = index, size - 1
    for p in path:
        if fn & 1 or fn == sn:
            node = sha(b"\1" + p + node)
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            node = sha(b"\1" + node + p)
        fn, sn = fn >> 1, sn >> 1
    assert sn == 0, "path too short"
    log.verify(rs, signed(rp, node))
    return h[15][2], index, size


if __name__ == "__main__":
    record, writer, log = pathlib.Path(sys.argv[1]), *(Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for k in sys.argv[2:4])
    for f in sys.argv[4:]:
        name, index, size = check(record, writer, log, pathlib.Path(f).read_bytes())
        print(f"{name}: statement {index} of {size}")
    print(f"ok: {len(sys.argv) - 4}")
