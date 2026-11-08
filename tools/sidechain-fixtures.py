#!/usr/bin/env python3
"""Build EEST-shaped side-chain fixtures from real EEST fixtures.

  python3 -I tools/sidechain-fixtures.py blockchain_tests|blockchain_tests_engine <fixtures-dir> <out-dir> [--network N]...

EEST v5.4.0 has no side branches for Prague/Osaka, but many tests share a
genesis (same network, config and genesis hash: the same pre-state) and
differ only in their blocks. Two such tests A and B make a forked chain:
A's blocks, then B's (B's first block is a child of genesis or of a block
the two share, so it starts a side chain; the runner must move the state
there), and `lastblockhash` is chosen to force a final reorg:

  blockchain_tests:  import A's blocks, then B's; `lastblockhash` = A's tip
                     (`__head_A`: the final checkout reorgs back) or B's
  engine:            every VALID payload becomes the head, so A then B
                     (`__head_B`) and B then A (`__head_A`)

The blocks are sealed by the fixture's own generator, not by zest; every
verdict (`expectException`, engine `validationError` / `errorCode`) still
applies, since each block is judged on top of its own parent. Engine cases
keep `postState` of the chosen tip's test. Only tests with at least one
valid block on each side, whose first blocks differ, are paired; each test
is used in at most one pair.
"""
import json
import os
import sys


def blocks_of(kind, t):
    return t["blocks"] if kind == "blockchain_tests" else t["engineNewPayloads"]


def first_hash(kind, b):
    if kind == "blockchain_tests":
        return b.get("blockHeader", {}).get("hash") or b["rlp"][:200]
    return b["params"][0]["blockHash"]


def valid(kind, b):
    if kind == "blockchain_tests":
        return "expectException" not in b
    return "validationError" not in b and "errorCode" not in b


def genesis_key(kind, t):
    g = t["genesisRLP"] if kind == "blockchain_tests" else t["genesisBlockHeader"]["hash"]
    return (t["network"], json.dumps(t.get("config"), sort_keys=True), g)


def main():
    kind, src, out = sys.argv[1], sys.argv[2], sys.argv[3]
    networks = set()
    a = sys.argv[4:]
    while a:
        if a[0] == "--network":
            networks.add(a[1])
            a = a[2:]
        else:
            sys.exit("unknown argument " + a[0])
    os.makedirs(out, exist_ok=True)
    groups = {}
    for root, _, files in os.walk(src):
        for f in sorted(files):
            if not f.endswith(".json"):
                continue
            with open(os.path.join(root, f)) as fh:
                d = json.load(fh)
            for name, t in d.items():
                if not isinstance(t, dict) or "network" not in t:
                    continue
                if networks and t["network"] not in networks:
                    continue
                bs = blocks_of(kind, t)
                if not any(valid(kind, b) for b in bs):
                    continue
                groups.setdefault(genesis_key(kind, t), []).append((os.path.join(root, f), name, t))
    n_pairs = 0
    n_files = 0
    for key in sorted(groups):
        tests = groups[key]
        if len(tests) < 2:
            continue
        cases = {}
        used = set()
        for i in range(len(tests)):
            if i in used:
                continue
            for j in range(i + 1, len(tests)):
                if j in used:
                    continue
                ta, tb = tests[i][2], tests[j][2]
                ba, bb = blocks_of(kind, ta), blocks_of(kind, tb)
                if first_hash(kind, ba[0]) == first_hash(kind, bb[0]):
                    continue
                used.update((i, j))
                if kind == "blockchain_tests":
                    # Import A then B; the head ends on A's tip (reorg back) or B's.
                    variants = (("A", ta, ba + bb), ("B", tb, ba + bb))
                else:
                    # Every VALID payload becomes the head (implicit forkchoiceUpdated):
                    # the second chain's tip is the head, so both orders.
                    variants = (("B", tb, ba + bb), ("A", ta, bb + ba))
                for head, tip, chain in variants:
                    c = dict(ta)
                    c["blocks" if kind == "blockchain_tests" else "engineNewPayloads"] = chain
                    c["lastblockhash"] = tip["lastblockhash"]
                    if "postState" in tip:
                        c["postState"] = tip["postState"]
                    c.pop("postStateHash", None)
                    nm = "%s__then__%s__head_%s" % (tests[i][1][-80:], tests[j][1][-80:], head)
                    cases[nm] = c
                n_pairs += 1
                break
        if cases:
            n_files += 1
            fn = os.path.join(out, "sidechain-%04d.json" % n_files)
            with open(fn, "w") as fh:
                json.dump(cases, fh)
    print("%d pairs (%d cases) in %d files" % (n_pairs, 2 * n_pairs, n_files))


main()
