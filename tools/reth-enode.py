#!/usr/bin/env python3
"""Print the local reth's enode (admin_nodeInfo), read-only, over its IPC socket.

    sudo python3 -I tools/reth-enode.py [pid]

One JSON-RPC call (`admin_nodeInfo`), nothing written. The socket is only reachable through
/proc/<pid>/root (hence sudo); the pid defaults to the first `reth node` process.
Prints the enode URL, then the eth protocol info reth reports (network, genesis, forkid).
"""
import json, socket, subprocess, sys

def reth_pid():
    out = subprocess.check_output(["pgrep", "-f", "^reth node"], text=True).split()
    return out[0]

def main():
    pid = sys.argv[1] if len(sys.argv) > 1 else reth_pid()
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"/proc/{pid}/root/tmp/reth.ipc")
    s.sendall(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "admin_nodeInfo", "params": []}).encode())
    dec, buf = json.JSONDecoder(), ""
    while True:
        try:
            obj, _ = dec.raw_decode(buf.lstrip())
            break
        except ValueError:
            chunk = s.recv(1 << 20)
            if not chunk:
                raise ConnectionError("IPC closed")
            buf += chunk.decode()
    if "error" in obj:
        raise RuntimeError(obj["error"])
    r = obj["result"]
    print(r["enode"])
    print(json.dumps({"ports": r.get("ports"), "protocols": r.get("protocols")}, indent=1))

if __name__ == "__main__":
    main()
