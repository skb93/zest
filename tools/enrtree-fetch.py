#!/usr/bin/env python3
"""Fetch an EIP-1459 DNS node list (`enrtree://<key>@<domain>`) and print its ENRs, one per line.

    python3 -I tools/enrtree-fetch.py enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.hoodi.ethdisco.net > enrs.txt

DNS TXT lookups go through `dig` (the system resolver). Checked here: the root record's signature
(secp256k1 over keccak256 of the root text, against the key in the URL) and every subtree
entry's hash (base32 of the first 16 bytes of keccak256 of its text, as named by its parent).
Only the ENR subtree (`e=`) is walked; links (`l=`) are not followed. The ENRs themselves are
signed by each node's key and verified again by zest (`enr.decodeText`) when loaded with
`zest-p2p-sync --enrs`.
"""
import base64, concurrent.futures, importlib.util, os, subprocess, sys

sys.dont_write_bytecode = True  # do not leave __pycache__ next to the tools
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rlpx_testpeer", os.path.join(_here, "rlpx-testpeer.py"))
_tp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tp)
keccak = _tp.keccak  # independent Keccak-256 (plain Python)


def b32dec(s):
    return base64.b32decode(s + "=" * (-len(s) % 8))


def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def txt(name):
    out = subprocess.run(["dig", "+short", "+tries=2", "+time=3", "TXT", name], capture_output=True, text=True, timeout=30).stdout
    recs = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('"'):
            continue
        # A record may come as several quoted strings: concatenate them.
        parts = [p for p in line.split('"') if p.strip() != ""]
        recs.append("".join(parts))
    return recs


def subhash(text):
    return base64.b32encode(keccak(text.encode())[:16]).decode().rstrip("=")


def main():
    if len(sys.argv) != 2 or not sys.argv[1].startswith("enrtree://"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    key_s, domain = sys.argv[1][len("enrtree://"):].split("@", 1)
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), b32dec(key_s))
    roots = [r for r in txt(domain) if r.startswith("enrtree-root:v1 ")]
    if len(roots) != 1:
        sys.exit(f"{domain}: expected one enrtree-root record, got {len(roots)}")
    root = roots[0]
    body, sig_s = root.rsplit(" sig=", 1)
    fields = dict(f.split("=", 1) for f in body.split()[1:])
    sig = b64url(sig_s)
    if len(sig) != 65:
        sys.exit("bad root signature length")
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"))
    pub.verify(der, keccak(body.encode()), ec.ECDSA(utils.Prehashed(hashes.SHA256())))  # raises if invalid
    print(f"# {domain}: root seq {fields['seq']} signature OK, enr root {fields['e']}", file=sys.stderr)

    enrs, bad, seen = [], 0, set()
    todo = [fields["e"]]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        while todo:
            batch, todo = todo, []
            for h, recs in zip(batch, pool.map(lambda h: txt(f"{h}.{domain}"), batch)):
                good = [r for r in recs if subhash(r) == h]
                if not good:
                    bad += 1
                    continue
                r = good[0]
                if r.startswith("enrtree-branch:"):
                    for c in r[len("enrtree-branch:"):].split(","):
                        if c and c not in seen:
                            seen.add(c)
                            todo.append(c)
                elif r.startswith("enr:"):
                    enrs.append(r)
    for e in enrs:
        print(e)
    print(f"# {len(enrs)} ENRs, {len(seen)} entries, {bad} missing or hash-mismatched", file=sys.stderr)


if __name__ == "__main__":
    main()
