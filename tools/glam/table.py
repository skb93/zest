#!/usr/bin/env python3
"""Per-responsible-contract table. usage: table.py sum.json names.json > table.json
Responsible contract = the caller that set a capped gas argument (nearest capped ancestor of the
failing frame) if there is one, else the transaction's `to` (the gas came from the tx gas limit)."""
import json, sys, collections

REAL = ("ok_to_fail_broken_even_10x", "ok_to_fail_needs_gas_above_2^24", "inner_differ_persists_10x")


names = {}


def nm(a):
    if not a: return ""
    n = names.get(a.lower()) or {}
    x = n.get("name") or ""
    if n.get("impl"):
        x += " -> " + ",".join((i[0] or "?") for i in n["impl"])
    if n.get("token"):
        x += " [%s]" % n["token"][0]
    return x


def table(s, names_):
  global names
  names = names_
  g = collections.defaultdict(lambda: {"cls": collections.Counter(), "callee": collections.Counter(), "ops": collections.Counter(), "req": [], "reasons": collections.Counter(), "tx": [], "to": collections.Counter(), "culprit": collections.Counter()})
  for r in s["rows"]:
      if r["cls"] not in REAL: continue
      c = r["cul"] or {}
      cap = c.get("cap")
      key = cap["caller_code"] if cap and cap.get("caller_code") else r["to"]
      e = g[key]
      e["cls"][r["cls"]] += 1
      e["to"][r["to"]] += 1
      if cap:
          e["callee"][(cap["code"], cap["selector"])] += 1
          e["req"].append(cap["gas_req"])
      e["culprit"][c.get("code")] += 1
      e["ops"][(c.get("err") or c.get("status") or "") + (":" + c["err_op"] if c.get("err_op") else "")] += 1
      if c.get("reason"): e["reasons"][c["reason"]] += 1
      if len(e["tx"]) < 3: e["tx"].append(r["h"])
  out = []
  for k, e in sorted(g.items(), key=lambda x: -sum(x[1]["cls"].values())):
      req = sorted(e["req"])
      out.append({"contract": k, "name": nm(k), "n": sum(e["cls"].values()), "classes": dict(e["cls"]),
                  "entry": [(a, nm(a), n) for a, n in e["to"].most_common(2)],
                  "capped_callee": [(a, nm(a), sel, n) for (a, sel), n in e["callee"].most_common(3)],
                  "gas_arg_range": [req[0], req[-1]] if req else None,
                  "failing": [(a, nm(a), n) for a, n in e["culprit"].most_common(2)],
                  "ops": e["ops"].most_common(3), "reasons": e["reasons"].most_common(3), "tx": e["tx"]})
  return out


if __name__ == "__main__":
    json.dump(table(json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))), sys.stdout, indent=0)
