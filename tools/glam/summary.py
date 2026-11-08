#!/usr/bin/env python3
"""Rolling summary of a glam-monitor run: <live-dir>/summary.md (+ summary.json, table.json).

usage: python3 -I summary.py <live-dir> [--no-names]

Reads the monitor's per-block digests (digest-*.jsonl), per-block fetch log (blocklog-*.jsonl),
events.jsonl and state.json. The per-contract table is table.py's: responsible contract = the
caller that set a capped gas argument, else tx.to; "real break" = fails even at 10x gas, needs
gas above 2^24, or an inner call fails silently even at 10x. Names: public Blockscout API via
names.py (cached in names.json, at most 25 new lookups per run).
"""
import collections, glob, importlib.util, json, os, statistics, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def jsonl(pattern):
    for p in sorted(glob.glob(pattern)):
        with open(p) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        pass  # a torn last line while the monitor is writing


def ranges(nums):
    nums = sorted(set(nums))
    out = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def fmt_ranges(rs, limit=30):
    s = ", ".join(str(a) if a == b else "%d–%d" % (a, b) for a, b in rs[:limit])
    return s + (" …" if len(rs) > limit else "")


def quant(hist, ps):
    items = sorted((float(k), v) for k, v in hist.items())
    tot = sum(v for _, v in items)
    out = {}
    for p in ps:
        want, acc = p * tot, 0
        for k, v in items:
            acc += v
            if acc > want:
                out[p] = k
                break
        else:
            out[p] = items[-1][0] if items else 0
    return out


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p * len(xs)))] if xs else 0


def main():
    live = sys.argv[1]
    do_names = "--no-names" not in sys.argv
    st = {}
    if os.path.exists(os.path.join(live, "state.json")):
        st = json.load(open(os.path.join(live, "state.json")))
    classes, fix_entry, fix_mech, inv_to = (collections.Counter() for _ in range(4))
    hist = collections.Counter()
    rows, blocks = [], set()
    txs = gas_base = gas_sim = sg = 0
    over60 = 0
    exec_ratio = []
    max_state = 0
    for d in jsonl(os.path.join(live, "digest-*.jsonl")):
        txs += d["txs"]
        classes.update(d["classes"])
        fix_entry.update(d["fix_entry"]); fix_mech.update(d["fix_mech"]); inv_to.update(d["inv_to"])
        hist.update(d["ratio_hist"])
        gas_base += d["gas_base"]; gas_sim += d["gas_sim"]; sg += d["state_gas_total"]
        rows.extend(d["rows"])
        for b, v in d["per_block"].items():
            blocks.add(int(b))
            if max(v[1], v[2]) > 60_000_000: over60 += 1
            if v[0]: exec_ratio.append(v[1] / v[0])
            max_state = max(max_state, v[2])
    bl = list(jsonl(os.path.join(live, "blocklog-*.jsonl")))
    ev = list(jsonl(os.path.join(live, "events.jsonl")))
    ok = [b for b in bl if b.get("status") == "ok"]
    failed = [b for b in bl if b.get("status") == "import_fail"]
    werr = [b for b in bl if b.get("status") == "witness_error"]
    skipped = []
    for e in ev:
        if e.get("ev") == "skip":
            skipped.extend(range(e["from"], e["to"] + 1))
    pauses = [e for e in ev if e.get("ev") == "pause"]
    wit = [b["wit_s"] for b in bl if "wit_s" in b]
    imp = [b["imp_s"] for b in bl if "imp_s" in b]
    lag = collections.Counter(b.get("lag") for b in bl if "lag" in b)
    first = min([b["n"] for b in bl] + skipped, default=None)
    last = max([b["n"] for b in bl] + skipped, default=None)
    span = (last - first + 1) if first is not None else 0

    names_path = os.path.join(live, "names.json")
    names = json.load(open(names_path)) if os.path.exists(names_path) else {}
    T = load("table")
    tab = T.table({"rows": rows}, names)
    if do_names:
        want = []
        for r in tab[:40]:
            for a in [r["contract"]] + [x[0] for x in r["entry"]] + [x[0] for x in r["capped_callee"]] + [x[0] for x in r["failing"]]:
                if a and a.lower() not in names and a.lower() not in want:
                    want.append(a.lower())
        if want:
            try:
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "names.py"), names_path] + want[:25],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            except subprocess.TimeoutExpired:
                pass
            names = json.load(open(names_path)) if os.path.exists(names_path) else {}
            tab = T.table({"rows": rows}, names)
    prior = set()
    pp = os.path.join(live, "prior-table.json")
    if os.path.exists(pp):
        prior = {r["contract"].lower() for r in json.load(open(pp)) if r.get("contract")}

    now = time.time()
    L = []
    w = L.append
    w("# Glamsterdam live breakage monitor — rolling summary")
    w("")
    w("Generated %s UTC. Run started %s UTC (%.1f h ago), ends %s UTC. Simulated schedule: EIP-8037/8038/2780/7976/7981/… as merged 2026-11-08 (see glamsterdam-breakage-2026-11-08.md). Each tx is replayed on its exact pre-state under current rules and the simulated rules; rescue runs at 10× gas (≤ 2^24) and above 2^24."
      % (time.strftime("%Y-%m-%d %H:%M", time.gmtime(now)), time.strftime("%Y-%m-%d %H:%M", time.gmtime(st.get("start", now))),
         (now - st.get("start", now)) / 3600, time.strftime("%Y-%m-%d %H:%M", time.gmtime(st.get("deadline", now)))))
    w("")
    w("## Coverage")
    w("")
    w("| | blocks |")
    w("|---|---:|")
    w("| range seen | %s |" % ("%d–%d (%d)" % (first, last, span) if first is not None else "—"))
    w("| processed, current rules exact | %d |" % len(ok))
    w("| processed, current-rules import failed (witness gap etc.; sim rows still counted) | %d |" % len(failed))
    w("| witness RPC error (skipped) | %d |" % len(werr))
    w("| skipped (behind > 3, pauses) | %d |" % len(set(skipped)))
    w("| coverage of range | %s |" % ("%.1f%%" % (100.0 * (len(ok) + len(failed)) / span) if span else "—"))
    w("")
    if skipped:
        w("Skipped: " + fmt_ranges(ranges(skipped)))
        w("")
    if failed:
        w("Import failures: " + ", ".join(str(b["n"]) for b in failed[:40]) + (" …" if len(failed) > 40 else ""))
        w("")
    w("reth IPC: %d requests; witness time median %.2f s, p90 %.2f s, max %.2f s; zest-import median %.2f s; lag at fetch (head − n): %s."
      % (st.get("ipc_calls", 0), statistics.median(wit) if wit else 0, pct(wit, 0.9), max(wit, default=0),
         statistics.median(imp) if imp else 0, dict(sorted((k, v) for k, v in lag.items() if k is not None))))
    w("")
    if pauses:
        w("Pauses: " + "; ".join("%s %s (%d min)" % (time.strftime("%H:%M", time.gmtime(e["t"])), e["reason"], e["secs"] // 60) for e in pauses[-20:]))
    else:
        w("Pauses: none.")
    hv = [e for e in ev if e.get("ev") == "headvote"]
    if hv:
        e = hv[-1]
        w("")
        w("Head-vote check (last, %s UTC): %s" % (time.strftime("%H:%M", time.gmtime(e["t"])), e["note"]))
    w("")
    w("## Outcome classes (%d txs in %d blocks)" % (txs, len(blocks)))
    w("")
    w("| Class | Txs | Share |")
    w("|---|---:|---:|")
    for k, v in sorted(classes.items(), key=lambda x: -x[1]):
        w("| %s | %d | %.2f%% |" % (k, v, 100.0 * v / max(1, txs)))
    q = quant(hist, (0.5, 0.75, 0.9, 0.99))
    w("")
    w("Gas used sim/current per tx: median %.2f, p75 %.2f, p90 %.2f, p99 %.2f. Total %.0f M → %.0f M (%+.1f%%), of which state gas %.0f M. Blocks over 60M in either dimension: %d of %d; exec-dimension ratio per block median %.3f; max state dimension %.1f M."
      % (q[0.5], q[0.75], q[0.9], q[0.99], gas_base / 1e6, gas_sim / 1e6, 100.0 * (gas_sim / gas_base - 1) if gas_base else 0, sg / 1e6,
         over60, len(blocks), statistics.median(exec_ratio) if exec_ratio else 0, max_state / 1e6))
    w("")
    real = sum(r["n"] for r in tab)
    w("## Real breaks by responsible contract (%d txs, %d contracts)" % (real, len(tab)))
    w("")
    w("Responsible = the contract that set the gas (caller of the nearest capped frame), else tx.to. Classes: f10 = fails even at 10×, big = succeeds only above 2^24, silent = tx succeeds but an inner call fails even at 10×. *new* = not in the 249-block study of 2026-11-08.")
    w("")
    w("| # | Responsible | Name | Txs (f10/big/silent) | Capped callee (gas arg) | Failing frame / op | Revert reasons | Example txs |")
    w("|---|---|---|---|---|---|---|---|")
    for i, r in enumerate(tab[:80], 1):
        c = r["classes"]
        callee = "; ".join("%s %s %s" % (a[:10] + "…", (n or "")[:30], s) for a, n, s, _ in r["capped_callee"][:2])
        if r["gas_arg_range"]:
            callee += " (%d–%d)" % tuple(r["gas_arg_range"])
        fail = "; ".join("%s %s" % ((a or "?")[:10] + "…", (n or "")[:30]) for a, n, _ in r["failing"][:2])
        ops = ", ".join("%s×%d" % (o, n) for o, n in r["ops"][:2])
        rs = "; ".join("%s×%d" % (x[:50].replace("|", "/"), n) for x, n in r["reasons"][:2])
        new = "" if (r["contract"] or "").lower() in prior else " *new*"
        w("| %d | %s%s | %s | %d (%d/%d/%d) | %s | %s %s | %s | %s |" % (
            i, ("`%s`" % r["contract"]) if r["contract"] else "(contract creation)", new, (r["name"] or "")[:60].replace("|", "/"), r["n"], c.get("ok_to_fail_broken_even_10x", 0),
            c.get("ok_to_fail_needs_gas_above_2^24", 0), c.get("inner_differ_persists_10x", 0), callee, fail, ops, rs,
            " ".join("`%s`" % h for h in r["tx"][:3])))
    if len(tab) > 80:
        w("")
        w("(%d more contracts in table.json)" % (len(tab) - 80))
    w("")
    w("## Not real breaks (sender can fix by re-estimating)")
    w("")
    w("Fixable by raising the tx gas limit — by mechanism: " + ", ".join("%s %d" % kv for kv in fix_mech.most_common(6)))
    w("")
    w("Top entry contracts (tx.to): " + ", ".join("`%s` %s %d" % (a, (names.get((a or "").lower()) or {}).get("name") or "", n) for a, n in fix_entry.most_common(12)))
    w("")
    w("Invalid under the new intrinsic/floor rules — top tx.to: " + ", ".join("`%s` %d" % kv for kv in inv_to.most_common(8)))
    w("")
    w("Files: digests `digest-*.jsonl`, full per-tx output with call-frame traces `sim-*.jsonl.gz` (analyze.py/report.py read .gz), per-block fetch log `blocklog-*.jsonl`, events `events.jsonl`, failed blocks in `failed/`, new bytecodes `codes-*.tsv.gz`.")
    tmp = os.path.join(live, "summary.md.tmp")
    with open(tmp, "w") as f:
        f.write("\n".join(L) + "\n")
    os.replace(tmp, os.path.join(live, "summary.md"))
    with open(os.path.join(live, "table.json.tmp"), "w") as f:
        json.dump(tab, f, indent=0)
    os.replace(os.path.join(live, "table.json.tmp"), os.path.join(live, "table.json"))
    with open(os.path.join(live, "summary.json.tmp"), "w") as f:
        json.dump({"t": now, "txs": txs, "blocks": len(blocks), "classes": classes, "ok": len(ok), "failed": len(failed),
                   "witness_errors": len(werr), "skipped": len(set(skipped)), "real_txs": real, "real_contracts": len(tab),
                   "wit_median": statistics.median(wit) if wit else None}, f)
    os.replace(os.path.join(live, "summary.json.tmp"), os.path.join(live, "summary.json"))


if __name__ == "__main__":
    main()
