#!/usr/bin/env python3
"""Fetch mainnet blocks + execution witnesses from the local reth, read-only, over its IPC socket.

    sudo python3 -I tools/fetch-witness.py <out-dir> <first-block> <count> [container]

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
    out, first, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    container = sys.argv[4] if len(sys.argv) > 4 else "lodestar-reth-execution-1"
    os.makedirs(out, exist_ok=True)
    rpc = Ipc(ipc_path(container))
    head = int(rpc.call("eth_blockNumber", []), 16)
    with open(os.path.join(out, "config.json"), "w") as f:
        json.dump(rpc.call("eth_config", []), f, indent=1)
    for n in range(first, first + count):
        if n > head:
            print(f"stop: {n} > head {head}")
            break
        t = time.time()
        raw = rpc.call("debug_getRawBlock", [hex(n)])
        w = rpc.call("debug_executionWitness", [hex(n)])
        path = os.path.join(out, f"{n}.json")
        with open(path + ".tmp", "w") as f:
            json.dump({"number": n, "block": raw, "witness": w}, f)
        os.replace(path + ".tmp", path)
        print(f"{n}: {len(w['state'])} nodes, {len(w['codes'])} codes, {len(w['keys'])} keys, "
              f"{os.path.getsize(path) / 1e6:.1f} MB, {time.time() - t:.1f}s", flush=True)
    uid = int(os.environ.get("SUDO_UID", os.getuid())); gid = int(os.environ.get("SUDO_GID", os.getgid()))
    for name in os.listdir(out):
        os.chown(os.path.join(out, name), uid, gid)
    os.chown(out, uid, gid)

if __name__ == "__main__":
    main()
