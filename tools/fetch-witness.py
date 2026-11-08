#!/usr/bin/env python3
"""Fetch mainnet blocks + execution witnesses from the local reth, read-only, over its IPC socket.

    sudo python3 -I tools/fetch-witness.py <out-dir> <first-block> <count> [container]
    sudo python3 -I tools/fetch-witness.py <out-dir> @<list-file> 0 [container]   # block numbers, one per line

Politeness (reth backs live validators): at least ZEST_FETCH_SLEEP (default 1.0) seconds between
blocks, and `eth_syncing` must be false before every batch of 25 blocks, else stop.

reth's HTTP endpoint does not enable the `debug` namespace, but its IPC socket serves every
namespace and is only reachable on this host (through /proc/<pid>/root, hence sudo). Writes
<out-dir>/<n>.json = {"number", "block": raw RLP hex, "witness": debug_executionWitness result}
and <out-dir>/config.json = eth_config. Never writes to reth; one block at a time.
"""
import json, os, socket, subprocess, sys, time

def ipc_path(container):
    pid = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", container], text=True).strip()
    return f"/proc/{pid}/root/tmp/reth.ipc"

class Ipc:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.dec = json.JSONDecoder()
        self.buf = ""
        self.id = 0

    def call(self, method, params):
        self.id += 1
        self.s.sendall(json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}).encode())
        while True:
            try:
                obj, end = self.dec.raw_decode(self.buf.lstrip())
                self.buf = self.buf.lstrip()[end:]
                break
            except ValueError:
                chunk = self.s.recv(1 << 22)
                if not chunk:
                    raise ConnectionError("IPC closed")
                self.buf += chunk.decode()
        if "error" in obj:
            raise RuntimeError(f"{method}: {obj['error']}")
        return obj["result"]

def main():
    out, count = sys.argv[1], int(sys.argv[3])
    if sys.argv[2].startswith("@"):
        with open(sys.argv[2][1:]) as f:
            numbers = [int(x) for x in f.read().split()]
    else:
        numbers = list(range(int(sys.argv[2]), int(sys.argv[2]) + count))
    pause = float(os.environ.get("ZEST_FETCH_SLEEP", "1.0"))
    calls = 0
    container = sys.argv[4] if len(sys.argv) > 4 else "lodestar-reth-execution-1"
    os.makedirs(out, exist_ok=True)
    rpc = Ipc(ipc_path(container))
    head = int(rpc.call("eth_blockNumber", []), 16)
    with open(os.path.join(out, "config.json"), "w") as f:
        json.dump(rpc.call("eth_config", []), f, indent=1)
    calls += 2
    for i, n in enumerate(numbers):
        if i % 25 == 0:
            syncing = rpc.call("eth_syncing", [])
            calls += 1
            if syncing is not False:
                print(f"stop: reth is syncing ({syncing})", flush=True)
                break
        if i:
            time.sleep(pause)
        if os.path.exists(os.path.join(out, f"{n}.json")):
            continue
        if n > head and os.environ.get("ZEST_FETCH_FOLLOW"):  # follow the head: wait for new blocks
            for _ in range(10):
                time.sleep(6)
                head = int(rpc.call("eth_blockNumber", []), 16)
                calls += 1
                if n <= head - 2:  # a couple of blocks behind the tip (reorg margin)
                    break
        if n > head:
            print(f"stop: {n} > head {head}")
            break
        t = time.time()
        try:
            raw = rpc.call("debug_getRawBlock", [hex(n)])
            calls += 1
            w = rpc.call("debug_executionWitness", [hex(n)])
            calls += 1
        except RuntimeError as e:  # e.g. reth's in-memory overlay moved under us: skip, never hammer
            calls += 1
            print(f"{n}: skipped: {e}", flush=True)
            continue
        path = os.path.join(out, f"{n}.json")
        with open(path + ".tmp", "w") as f:
            json.dump({"number": n, "block": raw, "witness": w}, f)
        os.replace(path + ".tmp", path)
        print(f"{n}: {len(w['state'])} nodes, {len(w['codes'])} codes, {len(w['keys'])} keys, "
              f"{os.path.getsize(path) / 1e6:.1f} MB, {time.time() - t:.1f}s", flush=True)
    print(f"ipc calls: {calls}", flush=True)
    uid = int(os.environ.get("SUDO_UID", os.getuid())); gid = int(os.environ.get("SUDO_GID", os.getgid()))
    for name in os.listdir(out):
        os.chown(os.path.join(out, name), uid, gid)
    os.chown(out, uid, gid)

if __name__ == "__main__":
    main()
