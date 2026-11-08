#!/usr/bin/env python3
"""Aggregate analyze.py output: per-contract table + mechanism counts. usage: report.py sum.json"""
import json, sys, collections

s = json.load(open(sys.argv[1]))
print("txs", s["txs"], "blocks", s["blocks"])
for k, v in sorted(s["classes"].items(), key=lambda x: -x[1]):
    print("  %-40s %7d  %.2f%%" % (k, v, 100.0 * v / s["txs"]))
print("gas ratio quantiles (sim/base gas used):", s["gas_ratio_quantiles"])
print("gas base %.1f M, sim %.1f M (+%.1f%%), state gas %.1f M" % (s["gas_base"] / 1e6, s["gas_sim"] / 1e6, 100.0 * (s["gas_sim"] / s["gas_base"] - 1), s["state_gas_total"] / 1e6))

INTEREST = ("ok_to_fail_broken_even_10x", "ok_to_fail_needs_gas_above_2^24", "inner_differ_persists_10x", "inner_differ_no_halt_or_no_rescue", "ok_to_fail_unknown_witness_gap", "fail_to_ok", "same_status_log_topics_differ")
caps = collections.Counter()
reasons = collections.Counter()
for r in s["rows"]:
    cul = r["cul"] or {}
    if r["cls"] in INTEREST:
        if cul.get("cap"):
            cp = cul["cap"]
            caps[(r["cls"], cp["caller_code"], cp["code"], cp["selector"], cp["gas_req"] if cp["gas_req"] < 10**7 else "big", cp["stipend"])] += 1
        if cul.get("reason"):
            reasons[(r["cls"], r["to"], cul["reason"][:60])] += 1
print("\ncapping frames (class, caller code, callee code, selector, gas arg, stipend):")
for k, v in caps.most_common(40): print("  ", v, k)
print("\nrevert reasons (class, tx.to, reason):")
for k, v in reasons.most_common(30): print("  ", v, k)
by_entry = collections.defaultdict(lambda: collections.Counter())
by_cul = collections.defaultdict(lambda: {"n": collections.Counter(), "ops": collections.Counter(), "callers": collections.Counter(), "sels": collections.Counter(), "capped": 0, "stipend": 0, "tx": []})
mech = collections.Counter()
fix_entry = collections.Counter()
fix_mech = collections.Counter()
for r in s["rows"]:
    c = r["cls"]
    cul = r["cul"] or {}
    if c == "ok_to_fail_fixable_gaslimit":
        fix_entry[r["to"]] += 1
        fix_mech["top-level OOG" if cul.get("top_level") else ("inner OOG at " + (cul.get("err_op") or "?"))] += 1
        continue
    if c not in INTEREST:
        continue
    by_entry[r["to"]][c] += 1
    key = cul.get("code") or ("(no frame) " + str(r["to"]))
    e = by_cul[key]
    e["n"][c] += 1
    e["ops"][(cul.get("err") or cul.get("status") or "") + ":" + (cul.get("err_op") or "")] += 1
    if cul.get("caller_code"): e["callers"][cul["caller_code"]] += 1
    if cul.get("selector"): e["sels"][cul["selector"]] += 1
    e["capped"] += bool(cul.get("capped_by_caller"))
    e["stipend"] += bool(cul.get("stipend"))
    if len(e["tx"]) < 3: e["tx"].append(r["h"])
    m = "stipend-2300" if cul.get("stipend") else ("caller-capped gas" if cul.get("capped_by_caller") else ("top-level" if cul.get("top_level") else "63/64-forwarded"))
    mech[(c, m, cul.get("err_op") or cul.get("status") or "")] += 1

print("\nfixable-by-gas-limit: by mechanism", fix_mech.most_common(8))
print("fixable-by-gas-limit: top entry contracts", fix_entry.most_common(15))
print("\nmechanisms (class, gas origin, failing op):")
for k, v in mech.most_common(40): print("  ", v, k)
print("\nby entry contract (tx.to):")
for k, v in sorted(by_entry.items(), key=lambda x: -sum(x[1].values()))[:40]: print("  ", k, dict(v))
print("\nby culprit contract (deepest failing frame's code):")
for k, e in sorted(by_cul.items(), key=lambda x: -sum(x[1]["n"].values()))[:60]:
    print("  ", k, dict(e["n"]), "ops", dict(e["ops"].most_common(3)), "callers", [c for c, _ in e["callers"].most_common(2)], "sels", [c for c, _ in e["sels"].most_common(3)], "capped", e["capped"], "stipend", e["stipend"], e["tx"][:2])
