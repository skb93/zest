# zest — production-readiness checklist

"Production ready" = zest can run as the execution client of a real node: sync a public network from
peers, follow the head driven by a consensus client, survive restarts/crashes/reorgs, serve the JSON-RPC a
user and a CL need, and pass the community conformance suites. Order = dependency order. Each item is done
only with tests + gates (HANDOFF "How to verify") and an honest measurement where it is about speed.

Hard rule throughout: **the live validator ensemble on this host never points at zest.** Hoodi first,
mainnet last, and mainnet only as a non-validating follower.

## P1 — Consensus correctness
- [x] Prague + Osaka (+ BPO1–4) — all EEST state/blockchain/engine suites
- [x] Fork schedule in `src/chain/spec.zig` (mainnet ForkID verified vs reth)
- [x] Cancun rules (11-08: state 16,847, blockchain + engine 17,685; the 98 CancunToPrague fixtures pass)
- [x] Differential fuzzing harness (`zest-fuzz`) — keep extending (EVM programs vs a reference, RLP of blocks)
- [ ] ethereum/tests legacy suites that still apply (GeneralStateTests ≥ Cancun), EEST develop refresh

## P2 — Persistence
- [x] Disk state store (LMDB, flat state + branch records), per-block changesets + `unwind`
- [x] Reorgs on disk (tree ↔ `State.unwind`), real block numbers/hashes in commits (11-08; 9,250 forked EEST pairs pass on disk)
- [x] Chain DB: headers, bodies, receipts, canonical index, tx-hash lookup, block tree persisted — agent 20
      (`src/db/chaindb.zig`, same LMDB env + txn as the state; format v3)
- [x] Restart recovery: reopen at the last committed block, fork choice restored, crash test (SIGKILL loop) — agent 20
      (`Tree.open`, `zest-crashtest`; incl. `overlap_sync`)
- [ ] Pruning: ✅ changesets ≤ finalized + side blocks that can no longer be canonical (agent 20);
      receipts/history expiry (EIP-4444 style) still open (`chaindb.Options.receipts` has only `.keep`)
- [ ] `zest-engine --db` (`src/rpc/engine.zig` `Node` on the persisted tree: see HANDOFF item 2b)

## P3 — Sync
- [x] RLPx, Hello, eth/68+69 Status, ForkID
- [x] discv4 + eth header/body download + peer manager (11-08: Hoodi blocks 0..20,000 downloaded live from Geth peers and verified from genesis, two-peer confirmation; HANDOFF 7c)
- [x] Genesis loader + execute Hoodi from genesis (11-08: blocks 1–20,000 from a public RPC, every root exact)
- [x] Full sync pipeline over p2p: headers → bodies → execute → commit, peer scoring, timeouts, retries (11-08, agent 26: `sync/pipeline.zig` — one process, chain DB as the downloader's store, bounded queue + backpressure, resumable from the stored head; live Hoodi from genesis, see HANDOFF 7d; header skeleton still open)
- [x] snap/1 state sync (account/storage ranges + proofs, healing) — required for mainnet (11-08, agent 30: `p2p/snap.zig`,
      `sync/rangeproof.zig`, `db/snapshot.zig`, `sync/snap.zig`, `zest-snap-sync`; HANDOFF 7e). Live Hoodi: the full state (52.5 M accounts, 283 M slots)
      at pivot 3,974,049, root exact after one heal round, 117 min live over 3 resumed runs
- [ ] Hand-off snap → full sync at the pivot (chain base = pivot header + the 256 headers below it for BLOCKHASH;
      the downloader then links from the pivot)
- [~] Serving peers: ✅ GetBlockHeaders/Bodies/Receipts from the chain DB (eth/69 receipts, 1024 items / 2 MiB), Status = our head, eth/69 BlockRangeUpdate (agent 26, `p2p/serve.zig`); open: tx gossip (eth/68 announcements), inbound listener

## P4 — Engine API
- [x] HTTP + JWT, newPayloadV4, forkchoiceUpdatedV3, getBlobs (no pool), capabilities, client version
- [x] Block building + tx pool + getPayloadV4/V5 (11-08; 22,889/22,889 built blocks VALID, 22,586 byte-identical to fixtures; blob txs rejected until sidecars)
- [ ] `zest-engine --db` (persistent node), SYNCING with backfill from p2p, newPayloadV3 (Cancun)
- [ ] Blob pool (EIP-4844 sidecars, Osaka cell proofs) → real getBlobsV1/V2

## P5 — User JSON-RPC
- [ ] eth_getBalance/Code/StorageAt/TransactionCount, eth_call, eth_estimateGas, eth_getLogs (+ bloom
      index), receipts, eth_feeHistory, eth_gasPrice/maxPriorityFeePerGas, debug_traceTransaction (later)
- [ ] Hive `rpc-compat` conformance

## P6 — Operations
- [ ] One `zest` binary with a real CLI/config (network, datadir, ports, JWT, peers)
- [ ] Prometheus metrics, structured logs, graceful shutdown, bounded memory under load
- [ ] Resource limits / DoS: request size, peer limits, tx pool caps, RPC timeouts

## P7 — Conformance + live trials (need Sam's OK: they run Docker / extra services on this host)
- [ ] Hive simulators (engine, rpc-compat, devp2p, consensus) — Hive runs clients in Docker
- [ ] zest + a Hoodi consensus client, following head for ≥ 7 days (no validator keys)
- [ ] Mainnet non-validating follower (after snap sync), side by side with reth

## P8 — Hardening
- [x] Fuzz every network-facing decoder (11-08: 12 `zest-fuzz` targets — Snappy, RLPx handshake + frames,
      discv4, ENR, p2p/eth messages, ForkID, JSON-RPC, JWT, HTTP, newPayload, block RLP; 2 pre-auth HTTP crashes,
      Snappy over-allocation, BlockBodies padding, ForkID rule 1a fixed; HANDOFF "Network-facing decoders")
- [ ] External-style security review of p2p/RPC/engine attack surface; JSON-RPC batch-size / nesting caps;
      re-fuzz decoders the peer manager / downloader / user RPC add (snap/1, receipts, tx gossip)
- [ ] Release build, reproducible version string, upgrade notes
