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
- [ ] Cancun rules (Hoodi genesis fork; the 98 CancunToPrague fixtures) — agent 17
- [x] Differential fuzzing harness (`zest-fuzz`) — keep extending (EVM programs vs a reference, RLP of blocks)
- [ ] ethereum/tests legacy suites that still apply (GeneralStateTests ≥ Cancun), EEST develop refresh

## P2 — Persistence
- [x] Disk state store (LMDB, flat state + branch records), per-block changesets + `unwind`
- [x] Reorgs on disk (tree ↔ `State.unwind`), real block numbers/hashes in commits (11-08; 9,250 forked EEST pairs pass on disk)
- [ ] Chain DB: headers, bodies, receipts, canonical index, tx-hash lookup, block tree persisted
- [ ] Restart recovery: reopen at the last committed block, fork choice restored, crash test (SIGKILL loop)
- [ ] Pruning: changesets below finalized, receipts/history policy (EIP-4444 style)

## P3 — Sync
- [x] RLPx, Hello, eth/68+69 Status, ForkID
- [~] discv4 + eth header/body download (11-08: built + vectors; Hoodi ForkID matches peers; no live download yet — all peers too_many_peers; peer manager = agent 21)
- [ ] Genesis loader + execute Hoodi from genesis (RPC-fed first) — agent 17
- [ ] Full sync pipeline over p2p: headers → bodies → execute → commit, peer scoring, timeouts, retries
- [ ] snap/1 state sync (account/storage ranges + proofs, healing) — required for mainnet
- [ ] Serving peers: answer GetBlockHeaders/Bodies/Receipts, tx gossip (eth/68 announcements)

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
