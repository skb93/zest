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
- [x] Cancun rules (11-08: state 16,847, blockchain + engine 17,685; the 98 CancunToPrague fixtures pass;
      17,745 with the 60 ShanghaiToCancun since Shanghai)
- [x] Shanghai rules (EIP-3651/3855/3860/4895; 17-field header, pre-6780 SELFDESTRUCT, `engine_newPayloadV2`):
      EEST Shanghai state/blockchain/engine + the 60 ShanghaiToCancun cases (11-08, HANDOFF 9). Paris and earlier:
      out of scope (mainnet sync = snap from a post-Cancun pivot)
- [x] Differential fuzzing harness (`zest-fuzz`) — keep extending (EVM programs vs a reference, RLP of blocks)
- [x] ethereum/tests legacy suites that still apply: v17.2 filled GeneralStateTests (Cancun, Prague),
      BlockchainTests (Shanghai, Cancun, Prague), TransactionTests (`zest-txtest`) — 0 failures after the fixes in HANDOFF 9 (11-08)
- [x] EEST refresh: `tests@v21.0.2` (execution-specs, 2026-10-26), Shanghai … Osaka — HANDOFF 9
- [ ] Amsterdam (Glamsterdam) EIPs — in EEST v21 stable; list in HANDOFF 9 (not started)
- [ ] RPC server routes for `engine_newPayloadV2/V3` (`src/rpc`, other owner); fork-correct header JSON

## P2 — Persistence
- [x] Disk state store (LMDB, flat state + branch records), per-block changesets + `unwind`
- [x] Reorgs on disk (tree ↔ `State.unwind`), real block numbers/hashes in commits (11-08; 9,250 forked EEST pairs pass on disk)
- [x] Chain DB: headers, bodies, receipts, canonical index, tx-hash lookup, block tree persisted — agent 20
      (`src/db/chaindb.zig`, same LMDB env + txn as the state; format v4 since agent 28)
- [x] Restart recovery: reopen at the last committed block, fork choice restored, crash test (SIGKILL loop) — agent 20
      (`Tree.open`, `zest-crashtest`; incl. `overlap_sync`)
- [x] Pruning: changesets ≤ finalized + side blocks that can no longer be canonical (agent 20; incremental
      since agent 28: O(new blocks) per finalization); history expiry (EIP-4444 style, agent 28):
      `chaindb.Options.history = .full | .since_block(N) | .keep_last(N)`, mainnet/Sepolia pre-merge presets
      (geth's prune points), bounded batches at finalization + `Tree.expireHistory` catch-up, `HistoryExpired`
      reads; receipts stored without blooms (format v4, eth/69 form). Open: the RPC/p2p mapping (HANDOFF 2b hooks)
- [x] Engine API `Node` on the persisted tree (`Node.openDisk`, the `zest` binary's `--datadir`; 11-08, agent 32, HANDOFF 5e)

## P3 — Sync
- [x] RLPx, Hello, eth/68+69 Status, ForkID
- [x] discv4 + eth header/body download + peer manager (11-08: Hoodi blocks 0..20,000 downloaded live from Geth peers and verified from genesis, two-peer confirmation; HANDOFF 7c)
- [x] Genesis loader + execute Hoodi from genesis (11-08: blocks 1–20,000 from a public RPC, every root exact)
- [x] Full sync pipeline over p2p: headers → bodies → execute → commit, peer scoring, timeouts, retries (11-08, agent 26: `sync/pipeline.zig` — one process, chain DB as the downloader's store, bounded queue + backpressure, resumable from the stored head; live Hoodi from genesis, see HANDOFF 7d; header skeleton still open)
- [x] snap/1 state sync (account/storage ranges + proofs, healing) — required for mainnet (11-08, agent 30: `p2p/snap.zig`,
      `sync/rangeproof.zig`, `db/snapshot.zig`, `sync/snap.zig`, `zest-snap-sync`; HANDOFF 7e). Live Hoodi: the full state (52.5 M accounts, 283 M slots)
      at pivot 3,974,049, root exact after one heal round, 117 min live over 3 resumed runs
- [x] Hand-off snap → full sync at the pivot, then follow the head (11-08, agent 36: `sync/handoff.zig`,
      `chaindb.putAnchoredBase`, `download.zig` follow mode, `zest-p2p-sync --db DIR --follow 1`; HANDOFF 7e
      "Hand-off"): chain base = the pivot (its header, body and receipts, checked against its roots) + the 256 headers
      below it (hash-linked, canonical index only: BLOCKHASH); root check against the stored state; one txn; history
      range = pivot..head; the head is polled (no block gossip post-merge). Live Hoodi: hand-off at pivot 3,974,049 in
      15.7 s, 1,744 blocks executed root-exact, caught up in 108 s, head followed 30 min (138 blocks, lag mean 2.6 s,
      p99 7.0 s) until a real 1-block Hoodi reorg orphaned our head; reorgs ≤ 64 deep are now followed (fork-point
      search + `Pipeline.rewind`; run 2 recovered from that very orphan in ~20 s).
      Open: fork choice from a consensus client (the follower's head = what two peers serve), reorgs > 64 blocks
- [x] Chain as a parameter of the p2p/sync tools (Hoodi | mainnet: `p2p/chains.zig`, `--chain`), mainnet bootnodes + DNS
      list from go-ethereum, store bound to its chain; pivot rules that survive a real network (robust head, header age
      vs wall clock, stuck peers dismissed), pipelined snap requests, distinct-node dial budget (11-08, agent 37, HANDOFF 7f)
- [~] Serving peers: ✅ GetBlockHeaders/Bodies/Receipts from the chain DB (eth/69 receipts, 1024 items / 2 MiB), Status = our head, eth/69 BlockRangeUpdate (agent 26, `p2p/serve.zig`);
      ✅ inbound listener (`--p2p.listen`, off by default: inbound ≤ ⌊2·max_peers/3⌋, per-IP / pending / throttle caps,
      handshake timeout, bans; discv4 answers + advertises tcp/udp in the ENR only when listening), ✅ eth/68 tx gossip
      (announce / fetch / broadcast to √n / serve, per-peer known sets, every tx through `Pool.add` before it is passed on,
      blob txs fetched in network form + KZG-verified, penalties), ✅ snap/1 serving from the disk store (head state only)
      — 11-09, agent 41, HANDOFF 7g. Open: a real inbound port (Sam's approval: router dst-nat + UFW), snap serving of the
      last ~128 states (changeset overlay). Hive devp2p (ethtest of geth aa1f2fcf): eth 18 / 19, snap 3 / 5 — the misses are
      a v1 sidecar on a Prague chain and two older-root snap requests (HANDOFF 7g)

## P4 — Engine API
- [x] HTTP + JWT, newPayloadV4, forkchoiceUpdatedV3, getBlobs (no pool), capabilities, client version
- [x] Block building + tx pool + getPayloadV4/V5 (11-08; 22,889/22,889 built blocks VALID, 22,586 byte-identical to fixtures; blob txs only in network form with sidecars, see below)
- [x] Persistent node (`zest --datadir`), SYNCING with backfill from p2p: unknown-parent payloads kept + imported later,
      fcU to an unknown head → hash walk back to our chain (+ forward download for long gaps) → execute → VALID;
      -38006 / ACCEPTED for reorgs beyond the changeset history (11-08, agent 32, HANDOFF 5e; ✅ newPayloadV2/V3 routes, agent 22)
- [x] Blob pool (EIP-4844 sidecars, Osaka cell proofs) → real getBlobsV1/V2: ✅ core (11-08, HANDOFF 5c "Blob pool core":
      network-form decode + KZG blob/cell proof checks, geth-style pool with caps/eviction/limbo/reorg, builder
      `blobsBundle` V1/V2, lookups by versioned hash; KZG vectors 255/255); ✅ RPC wiring (11-08, agent 38, HANDOFF 5g:
      `engine_getBlobsV1/V2/V3`, `blobsBundle` in getPayloadV4/V5, `onNewHead` / `finalize` on forkchoiceUpdated; HTTP
      end to end Osaka + Prague, both wrapper versions). Open: on-disk sidecar store, the pool following blocks the
      sync pipeline executes (only Engine API forkchoice moves it)

## P5 — User JSON-RPC
- [x] eth_getBalance/Code/StorageAt/TransactionCount, eth_call, eth_estimateGas, eth_createAccessList, eth_getLogs,
      receipts, blocks/txs by hash/number/index, eth_feeHistory, eth_gasPrice/maxPriorityFeePerGas/blobBaseFee,
      net_/web3_ — agent 22 (11-08; separate no-JWT port, `zest-engine --http`; `zest-rpctest` over every EEST engine
      chain: 21,686 / 21,686; HANDOFF 5d)
- [x] eth_getProof + debug_trace* cores (11-08, agent 34; HANDOFF 5f): proofs in memory + on disk with an independent
      verifier (EEST Osaka: 338,242 account + 2,304,843 slot proofs verified against head roots, memory and disk), tracer
      hooks (+0.013 % instructions off), struct logger / callTracer / prestateTracer (+ diffMode), historical replay;
      geth tracer goldens 7 / 7 applicable exact. ✅ RPC routes (11-08, agent 38, HANDOFF 5g): `eth_getProof`,
      `debug_traceTransaction`, `debug_traceBlockByNumber/Hash`, `debug_traceCall` (`--http.api …,debug`; time /
      entries / bytes caps per request); verified over HTTP on every EEST Osaka engine chain (`zest-rpctest`) and the 7
      goldens via `zest-tracetest --rpc`. Open: historical traces/proofs in disk mode (head only today)
- [x] WebSocket (`--ws`, RFC 6455), `eth_subscribe` newHeads / logs (removed logs on reorgs) /
      newPendingTransactions / syncing, polling filters (`eth_newFilter` & co., 5 min expiry, caps), `eth_simulateV1`
      (11-09, agent 40; HANDOFF 5h): bounded per-connection queues (slow consumer → close 1008), 5 MiB messages,
      256 connections, 128 subscriptions each, 1,024 filters; simulate ≤ 256 blocks / 1,000 calls / the gas cap.
      E2E: `zest-subtest` on every EEST Osaka / Prague side-chain case over real sockets (9,250 + 9,312, 110 + 110
      removed logs, filters = subscriptions; mutation `removed: false` → the 89 cases with removed logs fail);
      `zest-fuzz ws` 8.1 M inputs, 0 failures; simulateV1 goldens 70 / 95 on the chain-independent fields (11
      movePrecompileToAddress, 14 depend on hive's chain).
      Open: simulateV1 in disk mode (memory mode only, `simulate.zig`) + `movePrecompileToAddress`, WebSocket on the
      Engine API port. (Pending-tx notifications from p2p gossip: wired since agent 41: `NodeTxPool.add` → `subs.pendingTx`.)
- [ ] Still open:
      txpool_*, a log bloom index beyond the per-block header bloom, concurrent (lock-free) reads (S4).
      (`chaindata.ChainDb` IS wired in disk mode: `Node.openDisk`.)
- [ ] Hive `rpc-compat` conformance — its test chain starts at Frontier (PoW blocks 1–35) and ends in Amsterdam: zest
      cannot import it (Cancun–Osaka only); 27 / 30 chain-independent golden cases match (the 3 others expect Amsterdam gas; HANDOFF 5d)

## P6 — Operations
- [x] One `zest` binary with a real CLI/config (network, datadir, ports, JWT, peers, sync target, cores) — 11-08, agent 32
      (README "Running a node"; no config file yet, flags only)
- [~] ✅ Prometheus `/metrics` (loopback), structured `key=value` logs, graceful SIGINT/SIGTERM shutdown (restart needs no
      repair; `zest-nodetest`), 11-08 agent 32; open: bounded memory under load (measured only for the sync pipeline)
- [~] Resource limits / DoS: request size, batch / nesting caps, eth_call gas cap + estimate timeout, trace time /
      size caps, proof key cap (user port, 11-08); open: peer limits audit, tx pool caps by price, per-IP rate limits

## P7 — Conformance + live trials (need Sam's OK: they run Docker / extra services on this host)
- [~] Hive simulators — 11-09 agent 39: client definition `hive/clients/zest/` + `zest import` + inbound devp2p
      (`--p2p.listen`, `--networkid`) + fcU V2 / getPayload V2–V3; EEST v21.0.2 consume-engine 2,805 / 2,805 (sampled: all Osaka EIP tests,
      Shanghai, Cancun/Prague EIP subsets, BPO1/2, transitions), consume-rlp 550 / 550, devp2p eth 13 / 13 block-serving
      tests, engine-cancun 122 / 150 first run (+ fixes); 5 zest bugs fixed (blobsBundle, BlockRangeUpdate, re-sent
      payload, invalid-tx latestValidHash, genesis extraData)
      (HANDOFF "Hive (P7)"). Open: consume-enginex at scale, the devp2p tx/blob gossip and snap/1 serving
      Hive suites (implemented in agent 41; Hive devp2p eth 18 / 19, snap 3 / 5, see P3),
      Engine API V1 (Paris), an EEST exception mapper for zest; rpc-compat needs pre-merge execution
- [ ] zest + a Hoodi consensus client, following head for ≥ 7 days (no validator keys)
- [~] Mainnet non-validating follower (after snap sync), side by side with reth — stage 1 (11-08, agent 37, HANDOFF 7f):
      snap-sync the mainnet state from mainnet peers, hand-off, follow the head without a CL. Reached in the 10 h budget: the
      whole state downloaded (431 M accounts, 1.58 B slots, 2.88 M codes) + records built, healing resumable but not
      converged (whole storage tries healed node by node) → root check, hand-off and following still open; DB
      `/mnt/data6/zest-mainnet/db` (197 GB). Open: storage-range re-download during healing, then hand-off + follow,
      pairing with a CL (no validator keys), the comparison with reth
      — stage 2 (11-09): healing converged (VERIFIED at pivot 26,375,656), hand-off + follower (agent 42); then
      (agent 43, HANDOFF 7h) the **`zest` node on that store driven by its own Lighthouse v8.3.3** (checkpoint-synced,
      no VC / keys, outbound only): 978 blocks all VALID, zest's head = the CL's at every 5-min sample, reth
      cross-checks (block hash, state root, WETH balance) all match; two Engine API fixes found live (fcU to an
      ancestor unwound the state; the CL's 1-s liveness probes queued behind newPayload). Then a crash on a bytecode
      the snapped store lacked (131 of 2.97 M code hashes; snap resume skipped saved code tasks, heal codes were not
      persisted) → fixed: missing code = SYNCING + GetByteCodes + retry, snap fixes, `--check-codes`/`--repair`;
      a pipeline backfill after Engine API imports hung (`resync` left the decoder cursor) → fixed. Multi-day soak running
      (`zest-node` + `zest-cl` + `zest-soak` units; logs `/mnt/data6/zest-mainnet/soak/`). Open: newPayload p50
      ~0.8 s / p99 ~4.5 s on two shared cores (zest CPU only ~15 %: likely cold LMDB reads), fcU about as slow
      (suspected: `Pool.onNewHead`'s nonce read per pooled sender under the node lock — not measured), days-long results

## P8 — Hardening
- [x] Fuzz every network-facing decoder (11-08: 12 `zest-fuzz` targets — Snappy, RLPx handshake + frames,
      discv4, ENR, p2p/eth messages, ForkID, JSON-RPC, JWT, HTTP, newPayload, block RLP; 2 pre-auth HTTP crashes,
      Snappy over-allocation, BlockBodies padding, ForkID rule 1a fixed; HANDOFF "Network-facing decoders")
- [x] eth/68 tx gossip decoders + the gossip state machine + snap/1 requests fuzzed (11-09, agent 41: `zest-fuzz txgossip`; HANDOFF 7g)
- [x] WebSocket frame decoder + handshake fuzzed (11-09, agent 40: `zest-fuzz ws`, 8.1 M inputs, 0 failures; HANDOFF 5h)
- [~] External-style security review of p2p/RPC/engine attack surface (11-08, agent 33:
      `SECURITY-REVIEW-2026-11.md`, PoCs in `zig build secpoc`; fixed: HTTP connection cap + read deadlines,
      discv4 Neighbors flood, per-IP/24 dial limits, getLogs filter size, feeHistory percentiles, JSON value
      cap, listeners without SO_REUSEPORT, metrics read deadline; open: long-gap sync + snap pivot anchoring
      (S6/S7/S18), tx pool flooding (S2), blob KZG before cheap checks (S19), eth_call State-arena growth
      (S3), user RPC on the engine mutex (S4)); JSON-RPC batch-size / nesting caps ✅ (agent 22);
      re-fuzz decoders the peer manager / downloader / user RPC add (snap/1, receipts, tx gossip)
- [ ] Release build, reproducible version string, upgrade notes
