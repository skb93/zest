#!/usr/bin/env python3
"""Classify zest-import --sim-glamsterdam JSONL output.

usage: python3 -I analyze.py out.jsonl[.gz] [more ...] > summary.json   (or import: analyze(paths) -> dict)
Frame tuple: [depth, kind, is_create, code_addr, target, selector, gas, gas_req, avail,
              status, gas_left, err, err_pc, err_op, value_nonzero]
"""
import json, sys, collections, gzip

D, K, CR, CODE, TGT, SEL, GAS, REQ, AVAIL, ST, GL, ERR, PC, OP, VAL, REV = range(16)


def reason(h):
    """Decode Error(string) / FailedOp(uint256,string) / FailedOpWithRevert revert data (best effort)."""
    if not h or len(h) < 10: return ""
    b = bytes.fromhex(h[2:])
    sel = b[:4].hex()
    try:
        if sel == "08c379a0":
            n = int.from_bytes(b[36:68], "big"); return b[68:68 + n].decode("utf-8", "replace")
        if sel in ("220266b6", "65c8fd4d"):
            n = int.from_bytes(b[68:100], "big"); return ("FailedOp: " if sel == "220266b6" else "FailedOpWithRevert: ") + b[100:100 + n].decode("utf-8", "replace")
    except Exception:
        pass
    return "0x" + sel
OPN = {0x55: "SSTORE", 0xf1: "CALL", 0xf2: "CALLCODE", 0xf4: "DELEGATECALL", 0xfa: "STATICCALL", 0xf0: "CREATE",
       0xf5: "CREATE2", 0xff: "SELFDESTRUCT", 0x54: "SLOAD", 0x31: "BALANCE", 0x3b: "EXTCODESIZE", 0x3c: "EXTCODECOPY",
       0x3f: "EXTCODEHASH", 0xfd: "REVERT", 0xf3: "RETURN", 0x00: "STOP", 0xfe: "INVALID"}


def opname(o):
    if o in OPN: return OPN[o]
    if 0xa0 <= o <= 0xa4: return "LOG%d" % (o - 0xa0)
    return "0x%02x" % o


def first_diff(fb, fs):
    n = min(len(fb), len(fs))
    for i in range(n):
        a, b = fb[i], fs[i]
        if a[D] != b[D] or a[CODE] != b[CODE] or a[SEL] != b[SEL]:
            return i, "structure"
        if a[ST] != b[ST]:
            return i, "status"
    if len(fb) != len(fs):
        return n, "length"
    return None, None


def subtree(fs, i):
    d0 = fs[i][D]
    j = i + 1
    while j < len(fs) and fs[j][D] > d0:
        j += 1
    return range(i, j)


def parent(fs, i):
    d0 = fs[i][D]
    for j in range(i - 1, -1, -1):
        if fs[j][D] < d0:
            return j
    return None


def culprit(fb, fs):
    """Deepest frame in the sim trace that halted (OOG etc.) inside the first divergent subtree."""
    if not fs:
        return {"top_level": True, "no_frames": True, "depth": 0, "code": None, "err": "", "err_op": "",
                "capped_by_caller": False, "stipend": False, "selector": None, "caller_code": None}
    i, why = first_diff(fb, fs)
    if i is None:
        return None
    if i >= len(fs):
        i = len(fs) - 1
    best = None
    for j in subtree(fs, i):
        f = fs[j]
        if f[ST] != "success" and f[ERR]:
            if best is None or f[D] >= fs[best][D]:
                best = j
    if best is None:
        # no halt: a revert or a different branch; take the first divergent frame
        best = i
    f = fs[best]
    # nearest ancestor-or-self whose gas was capped by its caller (gas argument < 63/64 cap)
    cap = None
    j = best
    while j is not None:
        g = fs[j]
        if g[D] > 0 and not g[CR] and g[REQ] < g[AVAIL]:
            cap = j
            break
        j = parent(fs, j)
    capd = None
    if cap is not None:
        pc_ = parent(fs, cap)
        capd = {"code": fs[cap][CODE], "selector": fs[cap][SEL], "gas_req": fs[cap][REQ], "avail": fs[cap][AVAIL],
                "caller_code": fs[pc_][CODE] if pc_ is not None else None, "caller_selector": fs[pc_][SEL] if pc_ is not None else None,
                "stipend": bool(fs[cap][VAL]) and fs[cap][GAS] == 2300}
    p = parent(fs, best)
    pf = fs[p] if p is not None else None
    capped = False
    stipend = False
    if f[D] > 0 and not f[CR]:
        stipend = f[VAL] and f[GAS] == 2300
        capped = f[REQ] < f[AVAIL]
    return {
        "first_div": i, "why": why, "frame": best, "depth": f[D], "kind": f[K], "create": f[CR],
        "code": f[CODE], "target": f[TGT], "selector": f[SEL], "gas": f[GAS], "gas_req": f[REQ], "avail": f[AVAIL],
        "status": f[ST], "err": f[ERR], "err_op": opname(f[OP]) if f[ERR] else "", "err_pc": f[PC],
        "caller_code": pf[CODE] if pf else None, "caller_selector": pf[SEL] if pf else None,
        "capped_by_caller": capped, "stipend": stipend,
        "top_level": f[D] == 0, "cap": capd, "reason": reason(f[REV]) if len(f) > REV else "",
    }


def analyze(paths):
    txs = 0
    cls = collections.Counter()
    gas_base = gas_sim = 0
    sg_total = 0
    ratios = []
    rows = []
    per_block = collections.defaultdict(lambda: [0, 0, 0])  # base gas, sim exec, sim state
    blocks = set()
    for path in paths:
        for line in (gzip.open(path, "rt") if path.endswith(".gz") else open(path)):
            t = json.loads(line)
            txs += 1
            blocks.add(t["b"])
            b, s = t["base"], t["sim"]
            pb = per_block[t["b"]]
            pb[0] += b["gu"]
            if s["inv"]:
                c = "invalid_" + s["inv"]
                r0 = t.get("r0")
                cls[c] += 1
                rows.append({"cls": c, "t": t, "cul": None})
                continue
            pb[1] += s["eg"]
            pb[2] += s["sg"]
            gas_base += b["gu"]
            gas_sim += s["gu"]
            sg_total += s["sg"]
            if b["gu"]:
                ratios.append(s["gu"] / b["gu"])
            if b["ok"] and not s["ok"]:
                r0, r1 = t.get("r0"), t.get("r1")
                if r0 and r0["ok"]:
                    c = "ok_to_fail_fixable_gaslimit"
                elif r1 and r1["ok"]:
                    c = "ok_to_fail_needs_gas_above_2^24"
                elif (r0 and r0["gap"]) or (r1 and r1["gap"]):
                    c = "ok_to_fail_unknown_witness_gap"
                else:
                    c = "ok_to_fail_broken_even_10x"
                cul = culprit(t["fb"], t.get("fr") or t["fs"]) if c != "ok_to_fail_fixable_gaslimit" else culprit(t["fb"], t["fs"])
                cls[c] += 1
                rows.append({"cls": c, "t": t, "cul": cul})
            elif not b["ok"] and s["ok"]:
                cls["fail_to_ok"] += 1
                rows.append({"cls": "fail_to_ok", "t": t, "cul": culprit(t["fb"], t["fs"])})
            elif t["fdiff"]:
                r0 = t.get("r0")
                fr = t.get("fr")
                if r0 and fr is not None:
                    i0, _ = first_diff(t["fb"], fr)
                    if i0 is None:
                        c = "inner_differ_fixed_by_gaslimit"
                        cul = culprit(t["fb"], t["fs"])
                    else:
                        c = "inner_differ_persists_10x"
                        cul = culprit(t["fb"], fr)
                else:
                    c = "inner_differ_no_halt_or_no_rescue"
                    cul = culprit(t["fb"], t["fs"])
                cls[c] += 1
                rows.append({"cls": c, "t": t, "cul": cul})
            elif t["ldiff"]:
                c = "same_status_log_topics_differ" if t.get("ltdiff") else "same_status_log_data_differ"
                cls[c] += 1
                rows.append({"cls": c, "t": t, "cul": None})
            else:
                cls["unchanged_outcome"] += 1
            if s["gap"]:
                cls["sim_witness_gap"] += 1
    ratios.sort()
    q = lambda p: ratios[min(len(ratios) - 1, int(p * len(ratios)))] if ratios else 0
    over = sum(1 for v in per_block.values() if max(v[1], v[2]) > 0 and max(v[1], v[2]) > 0)
    out = {
        "txs": txs, "blocks": len(blocks), "classes": dict(cls),
        "gas_base": gas_base, "gas_sim": gas_sim, "state_gas_total": sg_total,
        "gas_ratio_quantiles": {p: round(q(p), 3) for p in (0.1, 0.25, 0.5, 0.75, 0.9, 0.99)},
        "per_block": {k: v for k, v in sorted(per_block.items())},
        "ratio_hist": dict(collections.Counter("%.2f" % r for r in ratios)),
        "rows": [{"cls": r["cls"], "b": r["t"]["b"], "i": r["t"]["i"], "h": r["t"]["h"], "from": r["t"]["from"],
                  "to": r["t"]["to"], "sel": r["t"]["sel"], "gl": r["t"]["gl"], "base_gu": r["t"]["base"]["gu"],
                  "sim": r["t"]["sim"], "r0": r["t"].get("r0"), "r1": r["t"].get("r1"), "cul": r["cul"]} for r in rows],
    }
    return out


def main():
    json.dump(analyze(sys.argv[1:]), sys.stdout)


if __name__ == "__main__":
    main()
