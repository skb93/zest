#!/usr/bin/env python3
"""Reduce one block's `zest-import --sim-glamsterdam` JSONL to a small digest (one JSON line).

usage: python3 -I digest.py <block.jsonl> > digest.json

Keeps every row that matters for the breakage table (classes other than the bulk
"fixable by raising the tx gas limit", "invalid under the new floor" and "only log data differs",
which are reduced to counters by `to` and by mechanism) so a 24 h run stays small; the full
per-tx output (with call-frame traces) is kept separately in the daily sim-*.jsonl.gz.
"""
import collections, importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


BULK = ("ok_to_fail_fixable_gaslimit", "same_status_log_data_differ")


def digest(path):
    s = load("analyze").analyze([path])
    fix_entry, fix_mech, inv_to = collections.Counter(), collections.Counter(), collections.Counter()
    rows = []
    for r in s["rows"]:
        c = r["cls"]
        cul = r["cul"] or {}
        if c == "ok_to_fail_fixable_gaslimit":
            fix_entry[r["to"]] += 1
            fix_mech["top-level OOG" if cul.get("top_level") else ("inner OOG at " + (cul.get("err_op") or "?"))] += 1
        elif c.startswith("invalid_"):
            inv_to[r["to"]] += 1
        elif c not in BULK:
            rows.append(r)
    return {"txs": s["txs"], "blocks": s["blocks"], "classes": s["classes"], "gas_base": s["gas_base"],
            "gas_sim": s["gas_sim"], "state_gas_total": s["state_gas_total"], "per_block": s["per_block"],
            "ratio_hist": s["ratio_hist"], "fix_entry": dict(fix_entry), "fix_mech": dict(fix_mech),
            "inv_to": dict(inv_to), "rows": rows}


if __name__ == "__main__":
    json.dump(digest(sys.argv[1]), sys.stdout, separators=(",", ":"))
