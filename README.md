# zest

A combined Ethereum **execution + consensus** client in **Zig**: one process, one binary, one
data directory. Priorities, in order: correctness, block-processing latency, disk footprint.

> Status: **milestone 1 of 8** — RLP + Merkle-Patricia root builder, passing the official
> `ethereum/tests` RLPTests and TrieTests. Not a node yet.

## Why Zig / why combined

* No production Zig client exists (Phant and Zeam were research/experimental).
* Zig gives manual memory layout with no GC or runtime, comptime-specialised opcode
  tables per fork, native `u256` integers, and zero-cost calls into the C crypto libraries
  every client already uses (blst, c-kzg, libsecp256k1).
* Combined EL+CL removes the Engine API JSON-RPC/JWT round-trips and duplicate block
  storage. Honest note: on localhost that overhead is ~1 ms/slot — the real wins come
  from design (below), not from merging the processes.

## Design for speed and minimal storage

| Area | Choice |
|---|---|
| State | Flat account/storage tables keyed by hashed address/slot; **no trie nodes on disk** |
| State root | Incremental: only dirty paths re-hashed each block, intermediate hashes cached in RAM, tree rebuilt from flat state at startup |
| History | EIP-4444 expiry: keep only recent blocks/receipts (configurable window); no tx-hash index by default |
| Beacon side | Finalized state + recent blocks only; blobs pruned at the 4096-epoch retention boundary |
| Sync | Checkpoint sync (CL) + snap-style state download (EL) — never full replay from genesis |
| Execution | Interpreter with per-fork comptime jump tables, stack on a fixed array, gas checked per basic block |
| Crypto | Vendored C: blst (BLS), c-kzg-4844, libsecp256k1; Keccak from Zig std (to benchmark vs XKCP) |

## Roadmap

1. ✅ **Primitives** — RLP (strict canonical decode), MPT root builder, test harness on official vectors.
2. **EVM** — u256 interpreter, gas schedule, Prague/Osaka opcode set; pass EEST state tests.
3. **Transactions & blocks** — all tx types (legacy, 2930, 1559, 4844, 7702), signature recovery, header validation; pass EEST blockchain tests.
4. **Flat state DB + incremental state root** — custom storage engine; measure bytes/account vs reth.
5. **Engine-side import** — import mainnet blocks from a local reth over RPC, compare roots, benchmark ms/block.
6. **devp2p / snap** — RLPx, discv4/discv5, eth/68+ and snap sync.
7. **Consensus** — SSZ, beacon state transition, fork choice, libp2p + gossipsub (no Zig libp2p exists: largest risk).
8. **Combined node** — in-process EL⇄CL, checkpoint sync, Hoodi testnet first.

Mainnet validators **never** point at zest until it has run on Hoodi for an extended period.

## Build / test

```sh
zig build                 # → zig-out/bin/zest   (Zig 0.17.1)
zig build test            # unit + official vectors
zig build test -Dvectors=/path/to/ethereum-tests
```

Vectors: sparse checkout of `ethereum/tests` (`RLPTests`, `TrieTests`) at `../zest-vectors/ethereum-tests`.
