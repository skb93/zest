#!/usr/bin/env python3
"""Negative tests for zest-import's proof-checked witness reads, on a real witness.

    python3 -I tools/witness-negative.py <zest-import> <dir>/<block>.json <scratch-dir>

Writes mutated copies of one witness file (plus its config.json) under
<scratch-dir> and requires zest-import to:
  * accept the unmodified copy (control),
  * FAIL with "unprovable read of account <coinbase>" when the last trie node on
    the fee recipient's account proof is dropped,
  * FAIL with "unprovable read of slot <k> of <beacon roots>" when the last node
    on the proof of the EIP-4788 timestamp slot the block start writes is dropped,
  * FAIL with "bytecode of <beacon roots> needed but not in the witness" when the
    EIP-4788 contract's bytecode is dropped from `codes`.
Exit status 0 iff every case behaves as required.
"""
import json
import os
import shutil
import subprocess
import sys

# --- Keccak-256 (pure Python; the original padding, not SHA3) ---------------
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak(data):
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        a = _f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# --- RLP / trie ---------------------------------------------------------------
def rlp_item(b, i=0):
    """(kind, payload, end) of the item at b[i]."""
    p = b[i]
    if p < 0x80:
        return "b", b[i:i + 1], i + 1
    if p < 0xb8:
        return "b", b[i + 1:i + 1 + p - 0x80], i + 1 + p - 0x80
    if p < 0xc0:
        ll = p - 0xb7
        n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
        return "b", b[i + 1 + ll:i + 1 + ll + n], i + 1 + ll + n
    if p < 0xf8:
        return "l", b[i + 1:i + 1 + p - 0xc0], i + 1 + p - 0xc0
    ll = p - 0xf7
    n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
    return "l", b[i + 1 + ll:i + 1 + ll + n], i + 1 + ll + n


def rlp_list(payload):
    out, i = [], 0
    while i < len(payload):
        k, pl, j = rlp_item(payload, i)
        out.append((k, pl, payload[i:j]))
        i = j
    return out


def nibbles(key):
    return [x for byte in key for x in (byte >> 4, byte & 15)]


def proof_path(nodes, root, key):
    """Hashes of the hashed nodes on the proof of `key`, root first."""
    path, ref, pos, want = [], root, 0, nibbles(key)
    while True:
        if isinstance(ref, bytes) and len(ref) == 32:
            path.append(ref)
            node = nodes[ref]
            _, pl, _ = rlp_item(node)
        else:  # embedded node (raw list payload)
            pl = ref
        items = rlp_list(pl)
        if len(items) == 17:
            k, child, raw = items[want[pos]]
            pos += 1
            if k == "b" and len(child) == 0:
                return path  # proven absent at an empty child
            ref = child if k == "b" else rlp_item(raw)[1]
            continue
        hp = items[0][1]
        seg = nibbles(hp)[1 if hp[0] & 0x10 else 2:]
        if want[pos:pos + len(seg)] != seg or hp[0] >> 4 >= 2:
            return path  # leaf (present or a different key) or diverging ext
        pos += len(seg)
        k, child, raw = items[1]
        ref = child if k == "b" else rlp_item(raw)[1]


def account_leaf(nodes, root, addr):
    """[nonce, balance, storage_root, code_hash] of a present account."""
    last = nodes[proof_path(nodes, root, keccak(addr))[-1]]
    items = rlp_list(rlp_item(last)[1])
    _, value, _ = items[1]
    return [x[1] for x in rlp_list(rlp_item(value)[1])]


BEACON_ROOTS = bytes.fromhex("000F3df6D732807Ef1319fB7B8bB8522d0Beac02")


def unhex(s):
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def main():
    zimport, src, scratch = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(src) as f:
        doc = json.load(f)
    w = doc["witness"]
    nodes = {keccak(unhex(n)): unhex(n) for n in w["state"]}
    block = unhex(doc["block"])
    header = rlp_list(rlp_item(block)[1])[0]
    hf = rlp_list(header[1])
    parent_hash, coinbase, timestamp = hf[0][1], hf[2][1], int.from_bytes(hf[11][1], "big")
    parent = next(unhex(h) for h in w["headers"] if keccak(unhex(h)) == parent_hash)
    pre_root = rlp_list(rlp_item(parent)[1])[3][1]

    acct_drop = proof_path(nodes, pre_root, keccak(coinbase))[-1]
    br = account_leaf(nodes, pre_root, BEACON_ROOTS)
    slot = timestamp % 8191
    slot_drop = proof_path(nodes, br[2], keccak(slot.to_bytes(32, "big")))[-1]
    code_hash = br[3]

    cases = [
        ("control", None, None, None),
        ("account", lambda n: keccak(unhex(n)) != acct_drop, None, "unprovable read of account " + coinbase.hex()),
        ("slot", lambda n: keccak(unhex(n)) != slot_drop, None, "unprovable read of slot %x of %s" % (slot, BEACON_ROOTS.hex())),
        ("code", None, lambda c: keccak(unhex(c)) != code_hash, "bytecode of %s needed but not in the witness" % BEACON_ROOTS.hex()),
    ]
    ok = True
    for name, keep_node, keep_code, want in cases:
        d = os.path.join(scratch, "neg-" + name)
        os.makedirs(d, exist_ok=True)
        shutil.copy(os.path.join(os.path.dirname(src), "config.json"), d)
        m = dict(doc)
        m["witness"] = dict(w)
        if keep_node:
            m["witness"]["state"] = [n for n in w["state"] if keep_node(n)]
        if keep_code:
            m["witness"]["codes"] = [c for c in w["codes"] if keep_code(c)]
        out = os.path.join(d, os.path.basename(src))
        with open(out, "w") as f:
            json.dump(m, f)
        p = subprocess.run([zimport, out], capture_output=True, text=True)
        text = p.stdout + p.stderr
        dropped = (len(w["state"]) - len(m["witness"]["state"]), len(w["codes"]) - len(m["witness"]["codes"]))
        if want is None:
            good = p.returncode == 0 and "ok 1  fail 0" in text
        else:
            good = p.returncode != 0 and " FAIL " in text and want in text
        ok &= good
        line = next((l for l in text.splitlines() if " FAIL " in l or " ok " in l), text.strip())
        print("%-8s %s  (dropped %d nodes, %d codes)  %s" % (name, "PASS" if good else "WRONG", dropped[0], dropped[1], line.strip()))
        if not good and want:
            print("         wanted: " + want)
        shutil.rmtree(d)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
