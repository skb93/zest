#!/usr/bin/env python3
"""Follow mainnet's head on the local reth and replay every new block under current rules and a
simulated Glamsterdam schedule (zest-import --sim-glamsterdam), looking for contracts that break.

    sudo python3 -I tools/glam-monitor.py --hours 24 [--live DIR] [--cores 42,46]
    python3 -I tools/glam-monitor.py --self-test      # guardrail tests on a fake reth + fake clock

Root is needed only for reth's IPC socket (reached through /proc/<pid>/root, as fetch-witness.py);
zest-import, the digest and the summary run as the invoking user (SUDO_UID), pinned with taskset
to --cores under nice 19 (launch the unit with CPUQuota=100%). All output is under --live (default /home/eth/zest-vectors/glam-live).

reth backs live validators, so the guardrails are hard rules:
  * one IPC request in flight (a single synchronous socket) and >= 1 s between requests;
  * never queue a backlog: more than 3 blocks behind the head -> skip to the head (recorded);
    never fetch a block older than head - 3;
  * a debug_executionWitness slower than 20 s, or eth_syncing != false (checked at start, every
    25 blocks and after every pause) -> pause 15 min, then resume at the head;
  * hourly, the head-vote monitor's CSV (read-only): last-hour head-vote rate < 97 % -> pause 1 h
    (no rows in the last hour -> check skipped and noted);
  * hourly, `docker logs --tail 4 vero-validator-1` (read-only) must still say "no active or
    pending validators"; if not (3 tries 15 s apart) -> pause until restarted by hand (validators
    going live tightens the contention rules);
  * IPC connection lost -> pause 15 min, reconnect;
  * exits by itself after --hours, on SIGTERM/SIGINT, or when <live>/STOP exists.
Per block: <live>/blocks/N.json (witness, deleted after a successful run; kept in failed/ on a
current-rules import failure), daily sim-YYYYMMDD.jsonl.gz (full per-tx output), digest-*.jsonl,
blocklog-*.jsonl, codes-*.tsv.gz (bytecodes not seen before in this run), events.jsonl,
state.json, glam-monitor.pid; summary.md regenerated hourly (tools/glam/summary.py).
"""
import argparse, gzip, importlib.util, json, os, re, signal, socket, statistics, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
MIN_GAP = 1.0          # s between IPC requests (end of one to start of the next)
MAX_BEHIND = 3         # blocks
MARGIN = 1             # follow head - 1 (one block of reorg margin)
WITNESS_SLOW = 20.0    # s
SYNC_EVERY = 25        # blocks
PAUSE = 900            # s
HV_EVERY = 3600        # s
HV_PAUSE = 3600        # s
HV_MIN = 0.97
VERO_EVERY = 3600      # s
VERO_IDLE = "no active or pending validators"
SUMMARY_EVERY = 3600   # s
POLL = 3.0             # s between head polls when caught up (plus MIN_GAP)
DISK_SOFT = 4.5e9      # bytes in --live: stop keeping failed blocks / new codes above this
DISK_HARD = 5.0e9      # bytes in --live: exit
FREE_MIN = 50e9        # bytes free on the --live filesystem: exit below


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class IpcDown(Exception):
    pass


class Rpc:
    """One synchronous connection: never more than one request in flight; >= MIN_GAP between requests."""

    def __init__(self, connect, clock, sleep):
        self.connect, self.clock, self.sleep = connect, clock, sleep
        self.ipc = None
        self.last = -1e18
        self.calls = 0
        self.busy = False

    def call(self, method, params):
        assert not self.busy, "nested IPC request"
        gap = self.last + MIN_GAP - self.clock()
        if gap > 0:
            self.sleep(gap)
        self.busy = True
        t = self.clock()
        try:
            if self.ipc is None:
                self.ipc = self.connect()
            self.calls += 1
            r = self.ipc.call(method, params)
        except (ConnectionError, OSError, socket.timeout, subprocess.CalledProcessError, ValueError) as e:
            self.ipc = None
            raise IpcDown(f"{method}: {e}")
        finally:
            self.busy = False
            self.last = self.clock()
        return r, self.last - t


def headvote_last_hour(csv_path, now, window=3600):
    """(checked, head_misses) over CSV rows with ts in [now - window, now]; None if unreadable."""
    try:
        with open(csv_path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - (8 << 20)))
            data = f.read().decode("utf-8", "replace").replace("\0", "")
    except OSError:
        return None
    checked = miss = 0
    for line in data.splitlines():
        p = line.split(",")
        if len(p) < 7:
            continue
        try:
            ts, head = int(p[0]), int(p[3])
        except ValueError:
            continue
        if now - window <= ts <= now + 60:
            checked += 1
            miss += head <= 0
    return checked, miss


class Monitor:
    def __init__(self, a, rpc, process, clock, sleep, wall, headvote, summary, log, vero=lambda: VERO_IDLE):
        self.a, self.rpc, self.process, self.clock, self.sleep, self.wall = a, rpc, process, clock, sleep, wall
        self.vero = vero
        self.headvote, self.summary_fn, self.log = headvote, summary, log
        self.start = wall()
        self.deadline = self.start + a.hours * 3600
        self.next = None             # next block to fetch; None = (re)start at the head
        self.last_attempt = None     # last block number fetched or skipped
        self.paused_until = 0.0
        self.pause_reason = ""
        self.need_sync = True
        self.since_sync = 0
        self.next_hv = self.clock()
        self.next_vero = self.clock()
        self.next_summary = self.clock() + SUMMARY_EVERY
        self.stop = False
        self.fetched = []            # (n, head) of every block fetched (self-test checks)
        self.stats = {"processed": 0, "failed": 0, "witness_errors": 0, "skipped": 0, "pauses": 0}

    def event(self, ev, **kw):
        self.log("events", dict(t=self.wall(), ev=ev, **kw))

    def pause(self, secs, reason):
        self.paused_until = max(self.paused_until, self.clock() + secs)  # never shortens a pause; inf = until restarted
        self.pause_reason = reason
        self.next = None
        self.need_sync = True
        self.stats["pauses"] += 1
        self.event("pause", secs=secs if secs != float("inf") else -1, reason=reason)

    def skip(self, lo, hi, reason):
        if hi < lo:
            return
        self.stats["skipped"] += hi - lo + 1
        self.event("skip", **{"from": lo, "to": hi, "reason": reason})

    def stopping(self):
        if self.stop:
            return "signal"
        if os.path.exists(os.path.join(self.a.live, "STOP")):
            return "STOP file"
        if self.wall() >= self.deadline:
            return "deadline"
        return None

    def hv_check(self):
        self.next_hv = self.clock() + HV_EVERY
        r = self.headvote(self.wall())
        if r is None:
            note = "head-vote CSV unreadable: check skipped"
        elif r[0] == 0:
            note = "no head-vote rows in the last hour (no active validators?): check skipped"
        else:
            rate = 1 - r[1] / r[0]
            note = "last-hour head-vote rate %.2f%% (%d duties, %d misses)" % (100 * rate, r[0], r[1])
            if rate < HV_MIN:
                self.event("headvote", note=note + " < 97% -> pause 1 h")
                self.pause(HV_PAUSE, "head votes " + note)
                return
        self.event("headvote", note=note)

    def vero_check(self):
        self.next_vero = self.clock() + VERO_EVERY
        for i in range(3):
            out = self.vero()
            if out is not None and VERO_IDLE in out:
                self.event("vero", note="validator client idle (no active or pending validators)")
                return
            if i < 2:
                self.sleep(15)
        self.event("vero", note="vero-validator-1 no longer idle (or logs unreadable): %r" % (out or "")[-300:])
        self.pause(float("inf"), "Vero has active/pending validators (or its logs are unreadable): paused until restarted by hand")

    def run(self):
        self.event("start", hours=self.a.hours, deadline=self.deadline, cores=self.a.cores)
        why = None
        while True:
            why = self.stopping()
            if why:
                break
            now = self.clock()
            if now >= self.next_summary:
                self.next_summary = now + SUMMARY_EVERY
                self.summary_fn()
            held = self.paused_until == float("inf")
            if now >= self.next_vero and not held:
                self.vero_check()
            if now >= self.next_hv and not held:
                self.hv_check()
            if self.paused_until > now:
                self.sleep(min(10.0, self.paused_until - now))
                if self.clock() >= self.paused_until:
                    self.event("resume", after=self.pause_reason)
                continue
            try:
                self.step()
            except IpcDown as e:
                self.event("ipc_down", err=str(e))
                self.pause(PAUSE, "IPC connection lost: " + str(e)[:200])
            except RuntimeError as e:  # an RPC error on eth_syncing / eth_blockNumber: back off
                self.event("rpc_error", err=str(e)[:300])
                self.pause(PAUSE, "RPC error: " + str(e)[:200])
        self.event("exit", why=why, **self.stats, ipc_calls=self.rpc.calls)
        self.summary_fn()
        return why

    def step(self):
        if self.need_sync:
            syncing, _ = self.rpc.call("eth_syncing", [])
            if syncing is not False:
                self.pause(PAUSE, "reth eth_syncing = %s" % json.dumps(syncing)[:200])
                return
            self.need_sync = False
            self.since_sync = 0
        h, _ = self.rpc.call("eth_blockNumber", [])
        head = int(h, 16)
        tip = head - MARGIN
        if self.next is None:
            if self.last_attempt is not None and tip > self.last_attempt + 1:
                self.skip(self.last_attempt + 1, tip - 1, "resumed at head after pause")
            self.next = tip if self.last_attempt is None else max(tip, self.last_attempt + 1)
        if self.next > tip:
            self.sleep(POLL)
            return
        if tip - self.next + 1 > MAX_BEHIND:
            self.skip(self.next, tip - 1, "more than %d behind head" % MAX_BEHIND)
            self.next = tip
        n = self.next
        if n < head - MAX_BEHIND:  # never fetch an old block (unreachable by construction)
            self.skip(n, n, "older than head-3")
            self.next = None
            return
        self.next = n + 1
        self.last_attempt = n
        self.since_sync += 1
        if self.since_sync >= SYNC_EVERY:
            self.need_sync = True
        self.fetched.append((n, head))
        rec = {"n": n, "head": head, "lag": head - n, "t": self.wall()}
        try:
            raw, rec["raw_s"] = self.rpc.call("debug_getRawBlock", [hex(n)])
            w, rec["wit_s"] = self.rpc.call("debug_executionWitness", [hex(n)])
        except RuntimeError as e:  # RPC error (e.g. the in-memory overlay moved): skip, never retry
            rec["status"] = "witness_error"
            rec["err"] = str(e)[:300]
            self.stats["witness_errors"] += 1
            self.log("blocklog", rec)
            return
        try:
            rec.update(self.process(n, raw, w))
        except Exception as e:  # a local failure (disk, subprocess): record it, give up after 20
            rec["status"] = "local_error"
            rec["err"] = repr(e)[:300]
            self.stats["local_errors"] = self.stats.get("local_errors", 0) + 1
            if self.stats["local_errors"] > 20:
                self.stop = True
        if rec.get("status") == "ok":
            self.stats["processed"] += 1
        else:
            self.stats["failed"] += 1
        self.log("blocklog", rec)
        if rec["wit_s"] > WITNESS_SLOW:
            self.pause(PAUSE, "debug_executionWitness(%d) took %.1f s" % (n, rec["wit_s"]))


# ---------------------------------------------------------------- real side effects

class Live:
    def __init__(self, a):
        self.a = a
        self.uid = int(os.environ.get("SUDO_UID", os.getuid()))
        self.gid = int(os.environ.get("SUDO_GID", os.getgid()))
        self.seen_codes = set()
        self.keep_extra = True
        for d in ("blocks", "failed", "work"):
            os.makedirs(os.path.join(a.live, d), exist_ok=True)
        self.disk = self.du()
        self.n = 0
        self.hv_csv = a.headvote_csv
        self.state = {}

    def own(self, p):
        try:
            os.chown(p, self.uid, self.gid)
        except OSError:
            pass

    def day(self):
        return time.strftime("%Y%m%d", time.gmtime())

    def log(self, kind, rec):
        p = os.path.join(self.a.live, "events.jsonl" if kind == "events" else "%s-%s.jsonl" % (kind, self.day()))
        new = not os.path.exists(p)
        with open(p, "a") as f:
            f.write(json.dumps(rec) + "\n")
        if new:
            self.own(p)
        if kind == "events":
            print(json.dumps(rec), flush=True)

    def du(self):
        tot = 0
        for root, _, files in os.walk(self.a.live):
            for fn in files:
                try:
                    tot += os.path.getsize(os.path.join(root, fn))
                except OSError:
                    pass
        return tot

    def sub(self, cmd, timeout, **kw):
        full = ["taskset", "-c", self.a.cores, "nice", "-n", "19"] + cmd
        return subprocess.run(full, capture_output=True, text=True, timeout=timeout,
                              user=self.uid if os.getuid() == 0 else None,
                              group=self.gid if os.getuid() == 0 else None, **kw)

    def append_gz(self, src, dst):
        new = not os.path.exists(dst)
        with open(src, "rb") as fi, gzip.open(dst, "ab", compresslevel=6) as fo:
            while True:
                b = fi.read(1 << 20)
                if not b:
                    break
                fo.write(b)
        if new:
            self.own(dst)

    def process(self, n, raw, w):
        live = self.a.live
        path = os.path.join(live, "blocks", "%d.json" % n)
        with open(path + ".tmp", "w") as f:
            json.dump({"number": n, "block": raw, "witness": w}, f)
        os.replace(path + ".tmp", path)
        self.own(path)
        mb = os.path.getsize(path) / 1e6
        out = os.path.join(live, "work", "%d.jsonl" % n)
        rec = {"mb": round(mb, 1), "nodes": len(w.get("state", [])), "codes": len(w.get("codes", []))}
        t = time.time()
        try:
            r = self.sub([self.a.zest_import, "--sim-glamsterdam", out, path], timeout=600, cwd=os.path.join(live, "work"))
            text = r.stdout + r.stderr
        except subprocess.TimeoutExpired:
            text = "TIMEOUT"
        rec["imp_s"] = round(time.time() - t, 2)
        m = re.search(r"TOTAL: ok (\d+)\s+fail (\d+)", text)
        ok = bool(m) and m.group(1) == "1" and m.group(2) == "0"
        sm = re.search(r"SIM glamsterdam: txs (\d+)", text)
        rec["txs"] = int(sm.group(1)) if sm else None
        rec["status"] = "ok" if ok else "import_fail"
        if not ok:
            rec["err"] = " | ".join(l for l in text.splitlines() if "FAIL" in l or "error" in l.lower())[:400] or text[-400:]
        if os.path.exists(out) and os.path.getsize(out) > 0:
            try:
                d = self.sub([sys.executable, "-I", os.path.join(HERE, "glam", "digest.py"), out], timeout=300)
                if d.returncode == 0 and d.stdout.strip():
                    dig = json.loads(d.stdout)
                    dig["b"] = n
                    dig["block_ok"] = ok
                    self.log("digest", dig)
                    rec["real"] = sum(v for k, v in dig["classes"].items() if k in (
                        "ok_to_fail_broken_even_10x", "ok_to_fail_needs_gas_above_2^24", "inner_differ_persists_10x"))
                else:
                    rec["digest_err"] = (d.stderr or "")[-300:]
            except (subprocess.TimeoutExpired, ValueError) as e:
                rec["digest_err"] = str(e)[:300]
            self.append_gz(out, os.path.join(live, "sim-%s.jsonl.gz" % self.day()))
        codes = out + ".codes.tsv"
        if os.path.exists(codes):
            if self.keep_extra:
                tmp = codes + ".new"
                kept = 0
                with open(codes) as fi, open(tmp, "w") as fo:
                    for line in fi:
                        p = line.split("\t")
                        if len(p) >= 5 and p[1] not in self.seen_codes and p[4].strip() != "-":
                            self.seen_codes.add(p[1])
                            fo.write(line)
                            kept += 1
                if kept:
                    self.append_gz(tmp, os.path.join(live, "codes-%s.tsv.gz" % self.day()))
                os.remove(tmp)
                rec["new_codes"] = kept
            os.remove(codes)
        if ok:
            os.remove(path)
        elif self.keep_extra:
            os.replace(path, os.path.join(live, "failed", "%d.json" % n))
            with open(os.path.join(live, "failed", "%d.log" % n), "w") as f:
                f.write(text)
        else:
            os.remove(path)
        if os.path.exists(out):
            os.remove(out)
        self.n += 1
        if self.n % 25 == 0:
            self.disk = self.du()
            if self.disk > DISK_SOFT and self.keep_extra:
                self.keep_extra = False
                self.log("events", {"t": time.time(), "ev": "disk", "note": "> 4.5 GB: no longer keeping failed blocks / codes"})
        return rec

    def vero(self):
        try:
            r = subprocess.run(["docker", "logs", "--tail", "4", "vero-validator-1"], capture_output=True, text=True, timeout=30)
            return r.stdout + r.stderr
        except (OSError, subprocess.TimeoutExpired):
            return None

    def headvote(self, now):
        return headvote_last_hour(self.hv_csv, now)

    def summary(self):
        try:
            self.sub([sys.executable, "-I", os.path.join(HERE, "glam", "summary.py"), self.a.live], timeout=900)
        except subprocess.TimeoutExpired:
            self.log("events", {"t": time.time(), "ev": "summary_timeout"})


def connect_ipc(container):
    fw = load("fetch_witness", os.path.join(HERE, "fetch-witness.py"))
    ipc = fw.Ipc(fw.ipc_path(container))
    ipc.s.settimeout(120)
    return ipc


def main_live(a):
    if os.getuid() != 0:
        sys.exit("needs root for reth's IPC socket (sudo python3 -I ...)")
    os.makedirs(a.live, exist_ok=True)
    pidf = os.path.join(a.live, "glam-monitor.pid")
    if os.path.exists(pidf):
        try:
            old = int(open(pidf).read())
            os.kill(old, 0)
            sys.exit(f"already running (pid {old})")
        except (ValueError, ProcessLookupError, PermissionError):
            pass
    with open(pidf, "w") as f:
        f.write(str(os.getpid()))
    live = Live(a)
    rpc = Rpc(lambda: connect_ipc(a.container), time.monotonic, time.sleep)
    # config.json for zest-import (eth_config, once)
    cfg, _ = rpc.call("eth_config", [])
    cp = os.path.join(a.live, "blocks", "config.json")
    with open(cp, "w") as f:
        json.dump(cfg, f, indent=1)
    live.own(cp)
    mon = Monitor(a, rpc, live.process, time.monotonic, time.sleep, time.time, live.headvote, live.summary, live.log, live.vero)

    def save_state():
        st = dict(start=mon.start, deadline=mon.deadline, pid=os.getpid(), cores=a.cores, ipc_calls=rpc.calls,
                  paused_until_wall=(time.time() + mon.paused_until - time.monotonic()) if mon.paused_until > time.monotonic() else None,
                  pause_reason=mon.pause_reason, next=mon.next, disk_bytes=live.disk, **mon.stats)
        with open(os.path.join(a.live, "state.json.tmp"), "w") as f:
            json.dump(st, f)
        os.replace(os.path.join(a.live, "state.json.tmp"), os.path.join(a.live, "state.json"))
        live.own(os.path.join(a.live, "state.json"))

    orig_log = live.log

    def log(kind, rec):
        orig_log(kind, rec)
        save_state()
    mon.log = log

    def on_sig(*_):
        mon.stop = True
    signal.signal(signal.SIGTERM, on_sig)
    signal.signal(signal.SIGINT, on_sig)
    try:
        why = mon.run()
    finally:
        try:
            os.remove(pidf)
        except OSError:
            pass
    print("exit:", why, mon.stats, "ipc calls", rpc.calls, flush=True)


# ---------------------------------------------------------------- self-test (no reth, virtual time)

def self_test(a):
    import shutil, tempfile
    base = os.path.join(a.live, "work")  # never the root SSD (/tmp is on it)
    os.makedirs(base, exist_ok=True)
    made = []
    fails = []

    def check(name, cond, info=""):
        print(("PASS " if cond else "FAIL ") + name + ((": " + str(info)) if info and not cond else ""), flush=True)
        if not cond:
            fails.append(name)

    def scenario(name, hours=0.5, witness_s=lambda n: 3.0, proc_s=lambda n: 1.0, syncing=lambda c: False,
                 hv=lambda now: (0, 0), err=lambda n: False, stop_at=None, drop_at=None, vero=lambda: "x " + VERO_IDLE):
        T = {"t": 0.0}
        reqs = []
        clock = lambda: T["t"]
        def sleep(s):
            T["t"] += max(0.0, s)
            if stop_at is not None and T["t"] >= stop_at:
                open(os.path.join(d, "STOP"), "w").close()
        head0 = 26_400_000

        class FakeIpc:
            def call(self, m, p):
                reqs.append((T["t"], m))
                if drop_at is not None and drop_at[0] <= T["t"] < drop_at[1]:
                    raise ConnectionError("IPC closed")
                head = head0 + int(T["t"] // 12)
                if m == "eth_blockNumber":
                    T["t"] += 0.01
                    return hex(head)
                if m == "eth_syncing":
                    T["t"] += 0.01
                    return syncing(len([r for r in reqs if r[1] == "eth_syncing"]))
                n = int(p[0], 16)
                if n > head:
                    raise RuntimeError("block not found")
                if m == "debug_getRawBlock":
                    T["t"] += 0.05
                    return "0x"
                if m == "debug_executionWitness":
                    T["t"] += witness_s(n)
                    if err(n):
                        raise RuntimeError("state trie overlay cannot be anchored")
                    return {"state": [], "codes": [], "keys": []}
                raise RuntimeError(m)

        d = tempfile.mkdtemp(prefix="selftest-", dir=base)
        made.append(d)
        ns = argparse.Namespace(**{**vars(a), "hours": hours, "live": d})
        evs = []
        def log(kind, rec):
            evs.append((kind, rec))
        def process(n, raw, w):
            T["t"] += proc_s(n)
            return {"status": "ok", "imp_s": proc_s(n)}
        rpc = Rpc(lambda: FakeIpc(), clock, sleep)
        mon = Monitor(ns, rpc, process, clock, sleep, lambda: 1_800_000_000 + T["t"], hv, lambda: None, log, vero)
        why = mon.run()
        gaps = [b[0] - a_[0] for a_, b in zip(reqs, reqs[1:])]
        check(f"{name}: >= 1 s between IPC requests", not gaps or min(gaps) >= MIN_GAP - 1e-9, min(gaps) if gaps else None)
        old = [(n, h) for n, h in mon.fetched if n < h - MAX_BEHIND]
        check(f"{name}: never fetched a block older than head-3", not old, old[:3])
        return mon, evs, why, reqs, d

    mon, evs, why, reqs, d = scenario("normal")
    ns_ = [n for n, _ in mon.fetched]
    check("normal: consecutive blocks, nothing skipped", ns_ == list(range(ns_[0], ns_[0] + len(ns_))) and mon.stats["skipped"] == 0, (len(ns_), mon.stats))
    check("normal: ~1 block per 12 s for 30 min", 140 <= len(ns_) <= 151, len(ns_))
    check("normal: exits at deadline", why == "deadline", why)
    check("normal: eth_syncing checked at start and every 25 blocks", sum(1 for r in reqs if r[1] == "eth_syncing") >= len(ns_) // 25, sum(1 for r in reqs if r[1] == "eth_syncing"))
    check("normal: head-vote 'no data' noted, no pause", any(k == "events" and r["ev"] == "headvote" and "skipped" in r["note"] for k, r in evs) and mon.stats["pauses"] == 0)

    mon, evs, why, reqs, d = scenario("lag", proc_s=lambda n: 60.0 if n == 26_400_010 else 1.0)
    sk = [r for k, r in evs if k == "events" and r["ev"] == "skip"]
    check("lag: falling > 3 behind skips to the head (recorded)", len(sk) == 1 and sk[0]["to"] - sk[0]["from"] + 1 >= 3, sk)

    mon, evs, why, reqs, d = scenario("slow witness", witness_s=lambda n: 25.0 if n == 26_400_005 else 3.0)
    ps = [r for k, r in evs if k == "events" and r["ev"] == "pause"]
    check("slow witness: > 20 s pauses 15 min", len(ps) == 1 and ps[0]["secs"] == 900 and "took 25.0" in ps[0]["reason"], ps)
    t_pause = [t for t, m in reqs if m == "debug_executionWitness"]
    big = max(b - a_ for a_, b in zip(t_pause, t_pause[1:]))
    check("slow witness: no witness requests during the pause", big >= 900, big)
    after = [n for n, _ in mon.fetched if n > 26_400_005]
    check("slow witness: resumes at the head (skip recorded)", after and after[0] >= 26_400_000 + 900 // 12 and any(r["ev"] == "skip" for k, r in evs if k == "events"), after[:2])

    mon, evs, why, reqs, d = scenario("syncing", syncing=lambda c: {"startingBlock": "0x1"} if c == 3 else False)
    ps = [r for k, r in evs if k == "events" and r["ev"] == "pause"]
    check("syncing: eth_syncing != false pauses 15 min", len(ps) == 1 and "eth_syncing" in ps[0]["reason"] and ps[0]["secs"] == 900, ps)

    mon, evs, why, reqs, d = scenario("head votes", hours=2.5, hv=lambda now: (930, 40))
    ps = [r for k, r in evs if k == "events" and r["ev"] == "pause"]
    check("head votes: rate 95.7% < 97% pauses 1 h, re-checked hourly", len(ps) >= 2 and all(p["secs"] == 3600 for p in ps), ps)
    check("head votes: nothing fetched while paused", len(mon.fetched) == 0, len(mon.fetched))
    mon, evs, why, reqs, d = scenario("head votes ok", hours=0.2, hv=lambda now: (930, 5))
    check("head votes: 99.5% does not pause", mon.stats["pauses"] == 0)

    mon, evs, why, reqs, d = scenario("witness error", err=lambda n: n == 26_400_003)
    check("witness RPC error: block skipped, not retried", mon.stats["witness_errors"] == 1 and [n for n, _ in mon.fetched].count(26_400_003) == 1)

    mon, evs, why, reqs, d = scenario("ipc drop", drop_at=(300, 310))
    ps = [r for k, r in evs if k == "events" and r["ev"] == "pause"]
    check("IPC lost: pause 15 min, then reconnect", len(ps) == 1 and "IPC" in ps[0]["reason"] and mon.stats["processed"] > 50, (ps, mon.stats))

    calls = {"n": 0}
    def vero_live():
        calls["n"] += 1
        return "2026 - AttestationService - INFO : Published attestations" if calls["n"] > 1 else "WARNING: " + VERO_IDLE
    mon, evs, why, reqs, d = scenario("vero live", hours=2.2, vero=vero_live)
    ps = [r for k, r in evs if k == "events" and r["ev"] == "pause"]
    fetched_after = [n for n, h in mon.fetched if n >= 26_400_000 + 3600 // 12]
    check("vero: validators no longer idle -> paused until restart, no more fetches", len(ps) == 1 and ps[0]["secs"] == -1 and not fetched_after and calls["n"] == 4, (ps, len(fetched_after), calls))
    check("vero: idle at start -> runs normally for the first hour", 280 <= len(mon.fetched) <= 301, len(mon.fetched))
    mon, evs, why, reqs, d = scenario("vero unreadable", hours=0.2, vero=lambda: None)
    check("vero: logs unreadable -> paused (fail safe)", mon.stats["pauses"] == 1 and not mon.fetched, mon.stats)
    mon, evs, why, reqs, d = scenario("stop file", stop_at=200)
    check("STOP file: exits", why == "STOP file", why)

    # real head-vote CSV (read-only)
    r = headvote_last_hour(a.headvote_csv, time.time())
    print("info: head-vote CSV last hour:", r, flush=True)
    tmp = tempfile.mkdtemp(prefix="selftest-hv-", dir=base)
    made.append(tmp)
    p = os.path.join(tmp, "hv.csv")
    now = int(time.time())
    with open(p, "w") as f:
        for i in range(100):
            f.write("%d,1,%d,%d,1,1,ok\n" % (now - 100, i, 0 if i < 4 else 2000))
        f.write("%d,1,1,0,1,1,ok\n" % (now - 7200))
    check("head-vote CSV parser: last hour only, misses = head_gwei <= 0", headvote_last_hour(p, now) == (100, 4), headvote_last_hour(p, now))
    for x in made:
        shutil.rmtree(x, ignore_errors=True)
    print("SELF-TEST", "FAILED: " + ", ".join(fails) if fails else "OK", flush=True)
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--live", default="/home/eth/zest-vectors/glam-live")
    ap.add_argument("--cores", default="42,46")
    ap.add_argument("--container", default="lodestar-reth-execution-1")
    ap.add_argument("--zest-import", dest="zest_import", default="/home/eth/zest-vectors/glam-live/bin/zest-import")
    ap.add_argument("--headvote-csv", default="/home/eth/headvote-monitor/headvotes.csv")
    ap.add_argument("--self-test", action="store_true", help="guardrail tests on a fake reth with a virtual clock (no IPC)")
    a = ap.parse_args()
    if a.self_test:
        sys.exit(self_test(a))
    main_live(a)


if __name__ == "__main__":
    main()
