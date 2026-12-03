# zest — handoff notes

State as of 2026-11-10 (`main` after the review fixes). Read `README.md`, then `REVIEW-2026-11-10.md`
(what went wrong in the last round and the working rules), then this file. The full history of every
round up to 2026-11-10 (2,300 lines: per-agent notes, measurements, live-run logs) is in
`docs/history/HANDOFF-through-2026-11-10.md` — search it, don't load it.

## Where things are
| path | what |
|---|---|
| `src/rlp.zig`, `src/trie.zig` | strict RLP, MPT root builder |
| `src/proof.zig`, `src/evm/tracer.zig`, `src/chain/trace.zig` | eth_getProof core (memory + disk, verifier, JSON), debug_trace tracers (struct logger, callTracer, prestateTracer), historical tx replay (item 5e) |
| `src/evm/` | interpreter (`interpreter.zig`), journaled state (`state.zig`), tx processing (`transaction.zig`), precompiles |
| `src/crypto/` | BN254 (generic tower; `reference` oracle + `fast`), BLS12-381 (blst), KZG (c-kzg shim), P-256 |
| `src/chain/` | tx decoding + sender recovery (`tx.zig`), header/body decode, validation, block execution (`block.zig`) |
| `src/db/` | LMDB binding (`lmdb.zig`), stream trie builder with opaque subtrees (`builder.zig`), disk state store (`statedb.zig`), chain store in the same env (`chaindb.zig`: headers, bodies, receipts, canonical + tx index, fork choice, pruning) |
| `src/chain/payload.zig` | Engine API `engine_newPayloadV3` (Cancun) / `V4` (Prague, Osaka): JSON params → payload, payload → block (blockHash + blob versioned hashes), VALID / INVALID / -32602 / -38005 |
| `src/chain/blobtx.zig`, `src/chain/blobpool.zig` | blob txs in network form (EIP-4844 / EIP-7594 wrapper: decode, verify, encode, v0→v1), the blob pool (`Pool.blobs`: caps, eviction, limbo, reorg, getBlobs lookups) — 5c "Blob pool core" |
| `src/chain/spec.zig` | `ChainSpec`: chain id + fork schedule (`configAt(timestamp)`), EIP-2124 fork id, built-in `mainnet` and `hoodi`, `fromFixture` (EEST networks), `fromGenesis` (geth `config`) |
| `src/chain/genesis.zig` | geth `genesis.json` → spec + alloc state + genesis header (go-ethereum `toBlock` rules; Cancun must be active at genesis) |
| `src/chain/tree.zig` | block tree: blocks by hash, side chains, `checkout` = move the state to any known block (in memory: snapshot + re-execution; on disk: changeset unwind to the fork point + re-execution) |
| `src/p2p/` | devp2p: secp256k1 keys/ECDH/sign, ECIES, RLPx handshake + frames, Snappy, Hello/Disconnect/Status, ForkID, `Conn`, discv4 + ENR, eth header/body download, live `session.Peer`, Hoodi params, peer manager (`peers.zig`), scripted test peers (`testpeer.zig`), snap/1 codecs (`snap.zig`) (see known gaps 7, 7b, 7c, 7e). Note: ForkID now exists twice (`src/chain/spec.zig` and `src/p2p/forkid.zig`, both tested against 0x07c9462e; Hoodi only in the p2p one) — consolidate onto the spec, `hoodi.zig`, `mainnet.zig`, `chains.zig` |
| `src/rpc/` | Engine API server: `jwt.zig` (HS256, ±60 s `iat`), `jsonrpc.zig` (framing, batches, error codes), `engine.zig` (`Node`: the methods over tree + State, one mutex), `server.zig` (HTTP/1.1, loopback-only, thread per connection, clean `stop`; minimal test `Client`); user JSON-RPC: `eth.zig` (eth_/net_/web3_ methods, item 5d), `call.zig` (eth_call execution), `chaindata.zig` (receipts + tx-lookup interface: `Mem`, `ChainDb`), `debug.zig` (debug_trace* routes, trace guard + caps, item 5g) |
| `src/node/` | the `zest` node (item 5e): `node.zig` (datadir, servers, p2p, lifecycle, `/metrics` content), `sync.zig` (CL-driven sync driver), `log.zig`, `metrics.zig`, `discovery.zig`, `synctest.zig`; `tools/zest.zig` = the CLI, `tools/nodetest.zig` = `zest-nodetest` |
| `src/sync/` | `download.zig` (header/body downloader over the peer manager, two-peer confirmation), `store.zig` (`Store` interface, append-only `FileStore`, `MemStore`), `pipeline.zig` (download → execute → commit into the chain DB, serving provider), `rangeproof.zig` (snap range proofs), `snap.zig` (snap/1 state sync driver), `handoff.zig` (snap → full-sync hand-off at the pivot; tests in `handoff_test.zig`); `download.zig` follow mode (head polling) — known gaps 7c, 7d, 7e |
| `tools/` | `zest-p2p-probe`, `zest-p2p-crawl` (Hoodi discovery + dial + download), `zest-p2p-sync` (Hoodi blocks 0..N over the peer manager + downloader; `--db DIR --follow 1` = snap hand-off + head following), `enrtree-fetch.py` (EIP-1459 DNS node list), `zest-statetest`, `zest-blocktest`, `zest-enginetest`, `zest-bench`, `zest-import`, `zest-kzgtest` (c-kzg / consensus-spec KZG vectors), `zest-engine` (the server), `zest-rpcreplay` (engine fixtures over HTTP), `zest-rpctest` (user JSON-RPC over HTTP, item 5d), `zest-sync-rpc` (Hoodi from genesis over public JSON-RPC, item 8), `fetch-hoodi-genesis.sh`, `zest-snap-sync` (snap/1 state sync, item 7e), `zest-tracetest` (geth tracer goldens, item 5f); `fixture.zig` = shared runner pieces (`caseSpec`, hex, pre-state, genesis header, totals) |
| `hive/clients/zest/` | ethereum/hive client definition (`zest.sh`, `mapper.jq`, `enode.sh`, `Dockerfile.local` / `Dockerfile`, `hive.yaml`) — section "Hive (P7)" |
| `vendor/` | c-kzg-4844 v2.1.8 sources, blst v0.3.17 headers, libsecp256k1 v0.6.0 (see VENDORED.md in each) |

## How to verify (all must stay green)
```sh
zig build test                                   # unit + RLP/Trie vectors
zig build -Doptimize=ReleaseFast
# state tests (stable = Prague, develop = Osaka)
cd ../zest-vectors/eest/fixtures/state_tests         && ../../../../zest/zig-out/bin/zest-statetest --fork Prague .
cd ../zest-vectors/eest-develop/fixtures/state_tests && ../../../../zest/zig-out/bin/zest-statetest --fork Osaka .
# blockchain tests
cd ../zest-vectors/eest/fixtures/blockchain_tests         && ../../../../zest/zig-out/bin/zest-blocktest --fork Prague .
cd ../zest-vectors/eest-develop/fixtures/blockchain_tests && ../../../../zest/zig-out/bin/zest-blocktest --fork Osaka .
# disk-backed state (scratch dir on tmpfs is fine; per-test DBs are deleted)
zest-blocktest --fork Osaka --db /tmp/zbt --cold --verify-root .     # all reads hit LMDB
zest-blocktest --fork Osaka --db /tmp/zbt --record-min 2 --verify-root .  # exercises branch records
zest-blocktest --fork Osaka --db /tmp/zbt --record-min 2 --unwind .       # + undo every block from its changeset
zest-blocktest --fork Osaka --witness .                                   # every block again on partial tries
zest-blocktest --fork Osaka --witness-lazy .                              # same, nothing preloaded (lazy proof reads)
zest-enginetest --fork Osaka --db /tmp/zet --verify-root .                # engine payloads on disk (reorgs via changesets)
python3 -I tools/sidechain-fixtures.py blockchain_tests . /tmp/sc --network Osaka   # forked chains from real tests (item 2)
zest-crashtest --scratch /tmp/zc --fork Osaka [--overlap] [--separate-fc] [--finalize-lag 1] .  # SIGKILL loop (item 2b)
# engine tests (the same chains fed as engine_newPayloadV4 calls; Cancun payloads V3)
cd ../zest-vectors/eest/fixtures/blockchain_tests_engine         && ../../../../zest/zig-out/bin/zest-enginetest --fork Prague --verify-root --negative .
cd ../zest-vectors/eest-develop/fixtures/blockchain_tests_engine && ../../../../zest/zig-out/bin/zest-enginetest --fork Osaka --verify-root --negative .
cd ../zest-vectors/eest-develop/fixtures/blockchain_tests_engine && ../../../../zest/zig-out/bin/zest-rpctest --fork Osaka .   # user JSON-RPC over HTTP (127.0.0.1:48800-48899)
# Cancun (stable fixtures): state 16,847, blockchain 17,745, engine 17,745 (incl. the 60 ShanghaiToCancunAtTime15k)
zest-statetest --fork Cancun . ; zest-blocktest --fork Cancun --verify-root . ; zest-enginetest --fork Cancun --verify-root --negative .
# Shanghai (stable fixtures, item 9): state 1,745, blockchain 1,849 (+40 ParisToShanghai unsupported), engine 1,849 (+40)
zest-statetest --fork Shanghai . ; zest-blocktest --fork Shanghai --verify-root . ; zest-enginetest --fork Shanghai --verify-root --negative .
# Transaction tests (item 9): ethereum/tests TransactionTests and EEST transaction_tests
zest-txtest --fork Prague /home/eth/zest-vectors/ethereum-tests-tx/TransactionTests
# Hoodi from genesis (network: ≤ 5 req/s to a public endpoint, blocks cached; --offline = cache only)
zest-sync-rpc --db /scratch/hoodi-db --to 1000
# pipelined sync (live Hoodi; resumes at the stored head) / the same pipeline offline from a block store
zest-p2p-sync --db DBDIR --enrs enrs.txt [--serve 1] ; zest-p2p-sync --db DBDIR --source BLOCKSTORE --check-root 1 --verify-db 1
# snap/1 state sync of Hoodi (live; resumes from the store's progress keys)
zest-snap-sync --db DBDIR --enrs enrs.txt [--max-secs 3600]
# snapped store → hand-off at the pivot → pipeline to the head → follow it (live; resumes at any stage)
zest-p2p-sync --db DBDIR --enrs enrs.txt --follow 1 [--lag-csv FILE] [--max-secs 3600]
# mainnet (item 7f): the same two tools with --chain mainnet (DNS list: all.mainnet.ethdisco.net)
zest-snap-sync --chain mainnet --db DIR --enrs mainnet-enrs.txt --max-dials 1500 --max-attempts 12000 --redial-ms 60000 --pipeline 2
zest-p2p-sync --chain mainnet --db DIR --enrs mainnet-enrs.txt --follow 1 --lag-csv lag.csv
```
Fixtures: EEST v5.4.0 `fixtures_stable` / `fixtures_develop` release tarballs (`state_tests`, `blockchain_tests`,
`blockchain_tests_engine` only). Also (item 9, not commit gates): EEST `tests@v21.0.2` in
`../zest-vectors/eest-v21.0.2/fixtures`, ethereum/tests v17.2 filled fixtures in `../zest-vectors/ethereum-tests-filled`,
`TransactionTests` in `../zest-vectors/ethereum-tests-tx`.


## Open items (in order)
1. **Gates on the current head**: `../zest-vectors/gates/gates.sh` (systemd unit `zest-gates`, see memory /
   history "Gate runs"). It now ends with a **ReleaseSafe pass** of the consensus gates and `zig build secpoc`.
   A panic / trap in that section is a bug (ReleaseFast turns `.?`, `unreachable`, `@intCast` into silent UB:
   mainnet block 26,375,986, commit 87d5a7a).
2. **Unchecked unwraps** in consensus-critical code (`src/evm/state.zig`, `src/mpt.zig`, `src/db/statedb.zig`,
   `src/chain/tree.zig`): replace `.?` on map lookups with explicit errors / messages; network- and RPC-facing
   code must never reach `.?` / `unreachable` / `@intCast` on peer-controlled values. ~870 `.?` in `src/`.
3. **Journal-sequence fuzz target** (random SSTORE/TSTORE/create/selfdestruct/revert vs a copy-the-state reference).
4. **Mainnet soak** (units zest-cl, zest-node, zest-soak; scripts + logs in /mnt/data6/zest-mainnet): restarted
   2026-11-11 05:12 UTC on a **ReleaseSafe** build of 8e722cd. Lessons from the restart:
   * The 11-09 stop ("host swap +3.9 GiB") was not a zest leak: zest's cores are on NUMA node 0 with
     ethrex-lighthouse; zest's LMDB page cache + its Lighthouse filled the node and the kernel swapped the
     *validator* clients. Now `MemoryHigh=4G` (node) and `8G` (cl; 6G throttled Lighthouse into timeouts).
     Never run the soak and the gates at the same time (both land on node 0).
   * ReleaseSafe found a segfault in 7 min: `disc.handle` kept a pointer into `self.peers` across `addNode`
     (from the S5 fix) — fixed in 8e722cd. Same class as 87d5a7a: pointers into hash maps across inserts.
   * **RESULT 2026-11-12 (soak stopped by hand): the memory growth is ANONYMOUS memory, not page cache.** The node
     reached `MemoryHigh=4G` on 11-11 ~09:30 UTC (anon 3.6 G, file 0) after ~4 h and ~10,000 blocks, and was then
     throttled to a standstill for 32 h (memory.pressure some=96 %, head stuck at 26,390,740, engine calls waiting
     20+ min for the lock, 519 SYNCING vs 287 VALID; reth cross-checks 26/26 match, 0 INVALID, 0 traps).
     So there is a real leak or an unbounded structure: ~1 GB/h while executing. Not the log arena (reset per
     block). Suspects, unmeasured: `State.arena` (loaded + deployed code is never freed), `Node.chain_mem`, tx
     gossip known/announce sets (1.2 M announcements), peer candidate table (11,619 dials), kept payload bodies.
     NEXT: a counting allocator per subsystem exposed in /metrics, run 1 h, read which one grows. Until then a
     soak is pointless; do not just raise the limit (uncapped it swaps the validator clients).
   * **2026-12-03 (`2fb2cd2`, gates `gates-2fb2cd2.out`: green incl. ReleaseSafe; secpoc S4 as before, S7 missed its
     timing in the run and reproduced on a rerun):** the jumpdest-cache leak (`23ee562`) plus per-subsystem counting
     allocators (`src/node/alloc.zig`): `zest_alloc_live_bytes{subsystem}`, peak, totals, `zest_memory_unaccounted_bytes`
     (RssAnon + VmSwap minus tracked: libc, stacks, jumpdest caches, slack) on /metrics and a `mem` line in the status log.
     State caches also drop at 256 MiB of bytecode / 2 M slots; `Node.invalid`, gossip `q_full` and `txList` capped;
     `--txpool.blobcap` (MiB; default 2048: set it when the node runs under a memory cap). **Not proven yet: flat
     memory over hours of execution** (soak restarted 12-03; see the next entry). Old-log evidence: blob txs 4 → 648 in
     the hour before the 11-11 stall, so the blob pool may be a late contributor. `p2p/peers.zig` not audited for growth.
     Traps: `readFileAlloc` returns 0 bytes for procfs files (0.17.1 trusts the stat size): use `readerStreaming`;
     `zig build test` does not compile `tools/zest.zig` (build everything before the gates).
5. newPayload latency on mainnet (p50 ~520–650 ms, p99 ~1.8 s); then a multi-day soak; then Amsterdam EIPs.
6. Known flaky under load: `snap sync: wholesale storage changes are healed with ranges…` (timing-dependent
   bounds; 12/12 alone, failed once inside the full suite on two shared cores).
7. `zig build secpoc` is informational: the "(fixed)" tests must pass; of the "poc" tests, S4 no longer reproduces
   with `engine_exchangeCapabilities` (lock-free since 131438a — re-aim it at newPayload to see whether S4 is
   really closed) and S7 is time-budgeted (fails under nice on two shared cores). Neither proves a fix.
8. Open security findings: `SECURITY-REVIEW-2026-11.md` (S2 pool flooding, S3, S4, S6/S7/S18, S19).

## Gemini 4 Argon review 2026-11-12 (`docs/history/review-gemini-argon-2026-11-12.md`)
14 findings, each checked against the code before acting:
* Fixed: #1 our own discv4 ping reflected back = null deref (`disc.handle`, now `error.SelfPacket`);
  #2 pipeline: head moved backwards when the Engine API had already advanced it, and the decoder
  allocated from a chunk arena `finalize` could free (now under `chunk_mu`; queued blocks keep
  their chunk); #3 witness rollback after SSTORE + deletion left in-block values cached (cache
  dropped, test added); #4 a job whose request failed to encode/send never completed (submitter
  waited for ever — a plausible part of the 11-12 soak stall: "bodies" with 0 peers); #5 /metrics
  read node fields without the lock (now a snapshot taken in `onLeave`, atomics elsewhere); #6
  `eth_getFilterChanges` double free on OOM; #7 just-included txs invisible while a fork choice is
  unpersisted (`canonicalTx` scans in-memory canonical blocks); #8 fcU did not check finalized ≤
  safe (memory mode; disk mode lost the order by clamping); #9 no write timeouts on RPC / metrics /
  p2p sockets (SO_SNDTIMEO; note: in a Debug build the std maps EAGAIN to a panic); #10 unsolicited
  pings could fill / grow the discv4 node set; #11 snap decoders allocated per declared item
  before any check (cap 16,384); #12 Engine API port forwarded every eth_ method (now the spec's
  subset; nodetest sends eth_ calls to the user port); #13 tx gossip re-fetched txs that arrived
  by broadcast / RPC; #14 stale PRODUCTION.md lines.
* Gemini wrong (verified): simulateV1 and historical traces / proofs are NOT available in disk
  mode (it claimed they are); its #12 named the wrong S12 (S12 is `catch unreachable` on setHead —
  the memory-mode branch still had it: now a named panic). #8.1 (ancestor head returns VALID
  without checking safe/finalized) matches the spec's MAY-skip and geth: kept.
* Correction to commit 341e8a8's message: there is no "session scratch" arena to cap — snap
  serving decodes into a per-request arena freed after each answer (`snapserve.DiskServer.answer`),
  so Gemini's "retained for the life of the session" (#11) was wrong; the per-list item cap is the fix.
* Not done: recordSlot after a deletion records 0 in disk / witness mode (latent: those values
  are never used — documented at `recordSlot`).

## Fixed 2026-11-10 (review round)
* Recovered + merged the ranged snap heal (agent 42) that existed only as uncommitted worktree files.
* Merged the security review branch (agent 33). Its `listenExclusive` cleared SO_REUSEPORT *after* bind, which
  does nothing on Linux 7.0 (second bind succeeded; its own tests hung): now bound by hand without the option.
* `Tree.setForkChoiceLazy` let deferred fork choices pile up (nodetest SIGKILL 4/6 since 59f1cca): at most one
  deferred now. Crash bound in overlap mode = two acknowledged fcUs behind (one deferred + the stepped-back
  commit); nodetest checks exactly that.
* ReleaseSafe gate, first run (gates-c5dd341.out): consensus paths clean (state tests, engine tests, both
  mainnet replays; ~10–13 % slower than ReleaseFast); one runner bug (blocktest trace/receipt loop over unequal
  lengths) fixed. Unchecked unwraps in state / mpt / statedb / tree replaced by `primitives.must` (f9319b8).
* Gate script: block store moved to `../zest-vectors/hoodi-8k`; ReleaseSafe + secpoc section added.

## Runner invariants (don't weaken)
* Every block test ends with: head == `lastblockhash` AND from-scratch root of the final state == head
  state root. The second check caught a deliberately broken rollback (1,190 failures) that the first missed.
* A state-store error (`error.StateStore`) is a hard failure, never an "expected invalid block".
* Disk mode: every case ends with `fixture.checkChainStore` (chain store = the tree, through the read APIs);
  `zest-crashtest` checks `chaindb.verify` *before* `Tree.open` repairs anything (that is what catches state
  committed without its chain data).
* Disk mode: `--cold` matters. Without it the cache answers every read and a disabled DB read path
  still passed 100% (found by mutation). With `--cold`: no account reads → 20,299 failures, no storage
  reads → 5,637.
* `statedb` unit tests compare against an in-memory model + `trie.root` and run `checkRecords`
  (every branch record re-derived from the flat state); mutations of the ext-gap scan and of
  stale-record deletion are both caught.

## Disk store design notes (`src/db/statedb.zig`)
* Records exist for branches with ≥ `record_min` leaves (ancestor-closed). Each holds its own ref,
  leaf count, child mask, and for children with ≥ `ref_min` leaves: ext nibbles down to the child's
  top branch + that branch's ref + count. Opaque items are always *branches at their exact path*, so
  collapses/merges around unchanged subtrees stay exact.
* A record key is `0x00‖nibbles` (account trie) or `keccak(addr)‖nibbles` (storage); one byte per nibble.
* `apply()` must get changes sorted by key; it is idempotent within a txn (the runner may call
  `commitRoot` twice with `--verify-root`).
* `apply()` never reads its own writes: every walk sees a *base* state plus the changes as an overlay
  (`Walk.scan` merges flat entries with `Job.changed`). On a clean txn the base is a read snapshot (last
  commit) — worker threads each open a read txn while the caller writes flat state. On a dirty txn
  (a second `apply` before commit) the base is the write txn itself: single-threaded, all writes after
  all roots. Mutation (always use the snapshot) → 6 statedb tests fail (blocks left uncommitted).
* Split tries: 16 per-nibble tasks; the caller rebuilds the root branch from their 16 items and owns the
  root record (rewrite/delete). Covered by the "root record shrinks away or collapses" test (mutation
  caught). `Options.threads/parallel_min/split_min`; a build with `parallel_min = 0, split_min = 1`
  passed the three `--db` EEST gates (~5 s slower: spawns per tiny block).
* **Changesets (format version 2, 11-07).** Table `undo`: block number (8 B BE) → how to undo that block:
  block hash + root, the previous head (or the pre-state root), and per changed account its value at the start
  of the transaction (or "absent" → undo = delete, nothing else stored), the previous values of its changed
  slots (len-0 = absent), or — if the block wiped/deleted its storage — *all* its previous slots ("complete");
  plus the code hashes the block inserted (deleted on undo; code is otherwise never deleted). Collected in
  `writeFlat` from values it reads anyway (first touch per transaction wins, so a second `apply` in a dirty txn
  and the double `commitRoot` of `--verify-root` add nothing). **Branch records are not stored**: `unwind`
  feeds the inverse changes to `apply`, which rewrites exactly the records the block invalidated (records are
  a function of the flat state). Tests compare all five state tables *byte for byte* (`fingerprint`) with the
  state after each block, plus `referenceRoot` and `checkRecords`. Every commit now writes `meta/head`;
  `Db.commit()` = `commitBlock(head+1, zero hash)`; `commitBlock` requires `number == head + 1`. `unwind`
  checks all needed changesets exist before touching anything, then undoes one block per transaction and
  verifies each resulting root against the stored previous root. Pruning on commit: blocks ≤ head − history.
  `meta/version` = 4 since 11-08 (3: chain tables, 4: compact receipts + expiry, item 2b); versions 1..3 are upgraded in place (additive; v3 receipt values stay readable), a higher one refused.
  Mutations (unit tests, 11-07): not recording slot pre-values / the full storage before a wipe /
  account pre-values / first-wins merge, not deleting inserted code, not rewriting records during undo,
  not restoring the head → each fails 4–6 of the changeset tests. EEST `--unwind` (Osaka, record_min 2):
  slot pre-values → 2,677 failures; the wipe mutation → 0 (EEST chains hardly ever wipe a pre-existing
  account's storage: only the unit tests cover it).
* `unwind` refuses a dirty transaction (`error.UncommittedChanges`): the `Db.dirty` invariant (a clean txn =
  the last commit, so roots come from a read snapshot) is what lets each undo step run the parallel path.
  During `unwind` `recording` is off (nothing is collected; the undo commit writes no changeset).
* **Overlapped commit (opt-in `Options.overlap_sync`, 11-07).** MDB_NOSYNC; `commit` returns after the
  in-map commit and a thread runs `mdb_env_sync`; the next transaction's first *write* (`waitSync` in
  `apply`'s flat-write task, `commitBlock`, `commitBase`) waits for it, reads don't. Crash = some committed
  block ≤ 2 behind the last commit; the argument (LMDB never overwrites trees T-1, T-2 during txn T) is in the
  statedb header. Recovery: marker file `zest-unsynced` present at open → `lmdb.rollbackToPreviousSnapshot`
  (copies the older meta page over the newer: LMDB 1.0's MDB_PREVSNAPSHOT, absent in 0.9.33; meta layout
  checked by a unit test). Tested with fork + SIGKILL at random points (reopen → root = model root of the
  head's block, `checkRecords`, changesets still unwind). The kill point is progress-based since agent 28
  (it was wall-clock only: 5–166 ms after fork, so under host load a child could die before committing and
  `recovered >= 4` failed, e.g. seed 0x95751b53): trial 0 kills 5 ms after fork (open / first commits, maybe
  none), trials 1..7 wait until the commit of block 50·t returned, then kill after 1–4 ms; now
  `recovered >= 7` and `done >= 50·t` are asserted. 60/60 runs with seed 0x95751b53, two busy loops pinned
  to the same 2 cores + a concurrent ReleaseFast build, host load ~17. Not testable here: power loss (page-cache loss);
  that part rests on the argument.
* `MDB_WRITEMAP` is on: the data file is *sparse at the map size* (1 TB default). Fine on ext4, but
  keep data dirs out of backup paths; the bench deletes its DB.
* DUPSORT sub-trees are not in per-table `mdb_stat`; measure with `copyCompact` (see bench).

## Gotchas
- **Never move the working state off a pending payload for a read-mostly job** (11-09, item 7h): in disk mode a
  `tree.checkout(head)` between newPayload(N) and fcU(N) unwinds N, and the fcU re-executes it. Use
  `Node.poolState` (tx pool) and keep new users off the head-checkout pattern. Measure with the `engine phases`
  log lines (fcU `checkout` must be ~0).
- **`zig build test` needs ~6 GB peak RSS** (11-09: the snap-serving disk tests): under a 6G scope it is OOM-killed
  ("run test stderr" + "failed command" is then the only sign); use a 10G cap.
- **A matching state root does not mean every bytecode is there** (11-09, item 7h): the trie commits to code
  *hashes*. Check a snapped store with `zest-snap-sync --check-codes 1` (mainnet: 13 min for 431 M accounts).
  LMDB keys sort bytewise: `snap/code/…` < `snap/st/…` — a cursor over a key family starts at the common prefix.
- **A CL can be behind the EL** (checkpoint sync, restart): fcU to a canonical ancestor is VALID and changes nothing
  (geth semantics); and the CL's liveness probes (`eth_syncing`, exchangeCapabilities, getClientVersion) must never
  wait on the node lock (Lighthouse gives them 1 s).
- **Mainnet peers** (11-08, item 7f): outbound-only, nearly every node is full (`too_many_peers` ~88 % of dials); the
  nodes with free slots are crawlers and **stuck nodes** (e.g. Geth at a head 18 days old) — two of them once agreed on
  an old pivot header. Never trust announced heads or a two-peer header alone: the pivot is the second-highest announced
  head and its header timestamp must be within 15 min of the wall clock (`snap.Options.max_pivot_age_s`). Nethermind
  answers some GetStorageRanges empty while it serves the root: only empty *account* answers say "root gone".
  Never `pkill -f` a pattern like `zig build -Doptimize=ReleaseFast` on this host: other agents run the same command.
- **Tx gossip** (11-09): an announced size is the *wire* size (`type ‖ payload`; a blob tx's network form incl. the
  sidecar) — a delivered tx of another size or type is a breach (geth drops the peer too). A blob tx's hash is
  keccak(`0x03 ‖ rlp(body)`), not keccak of the network form (`txgossip.txIdent`). Never call the pool while holding the
  gossip lock (the node's pool adapter takes the node lock; the executor holds it per block). Validation runs against our
  head and zest's pool rules: on Hoodi most rejections were FeeCapBelowBaseFee / SenderLimit / NonceGap — policy, not the peers' fault.
- **Following the head** (11-08): post-merge there is no NewBlock / NewBlockHashes to wait for, and eth/69 peers send
  BlockRangeUpdate only every few dozen blocks, so the announced heads lag the tip: the downloader polls
  (`Config.follow`: GetBlockHeaders from `last + 1` every second, round robin) and, in follow mode, does not filter
  tip requests by announced heads. A reorg below the executed head shows up as `tip_forks` (no ban); two
  distinct peers → fork-point search → `Pipeline.rewind` (changeset unwind) — reorgs do happen on Hoodi
  (1-block, 11-08: one in 30 min). Without a CL the "head" is what two peers serve, not fork choice. `zest-p2p-sync --db` on a snapped store needs `--follow 1` or `--last N`
  above the pivot. LMDB with WRITEMAP sizes the file to the map (never below the used pages): open a snapped
  store (1 TiB sparse map) with at least its file size or it shrinks to 64 GiB (`zest-p2p-sync` does).
- **snap/1** (11-08): message ids follow eth's (0x10 + 17 for eth/68, + 18 for eth/69 — BlockRangeUpdate takes one);
  geth sends *no* slot list for a requested account without storage in the served state (lists then shift against
  the request), so only accounts of the root being asked go into one GetStorageRanges batch; an eth/69 peer's
  announced head (Status / BlockRangeUpdate) can be dozens of blocks stale — never filter pivot-header requests by
  it (a pivot move once hung for minutes asking the single peer whose head was fresh); devp2p/snap.md on master is
  snap/2 (GetTrieNodes removed) — snap/1 is what geth serves by default.
- **No AVX-512 anywhere** (11-07): `build.zig` wraps the target in `noAvx512` (native CPU minus every AVX-512
  feature; the CPU model must be set to native explicitly or Zig serializes "baseline"). Check after build changes:
  `objdump -d --no-show-raw-insn zig-out/bin/* | grep -c zmm` → 0. This host's Xeon 6246 downclocks under AVX-512
  and shares cores with live validators.
* Zig 0.17.1: `zig init` hangs on this host; std APIs differ from older docs (`std.Io`, `@Int`, unmanaged
  containers, no `**` array repetition, `dupeSentinel`/`bufPrintSentinel` instead of the `Z` variants).
* blst `assembly.S` must go through `addCSourceFiles` (needs the C preprocessor).
* `perf` needs `sudo perf stat/record` (`perf_event_paranoid=4`). On the shared host whole-run cycles
  swing ±8%: compare `instructions:u` of `zest-import --repeat 4` minus `--repeat 1` (deterministic),
  and per-symbol cycles from `perf record -c 1000003` (or a microbenchmark) for latency-only changes.

## Interpreter invariants (`src/evm/interpreter.zig`)
* `run` executes `Frame.padded`: the code followed by `code_pad` (33) zero bytes, from the analysis
  cache (by code hash) or `Bufs.code` (initcode). There is no end-of-code check: running off the end
  reads a real 0x00 (STOP) and PUSH data never needs a bounds check. JUMP targets are still checked
  against the real code length + bitmap. (Mutation: non-zero padding fails the unit tests.)
* `run` keeps `sp`, `gas` and the instruction pointer in locals. Ops left out of line (CALL*, CREATE*,
  SSTORE, LOG) read/write `Frame.sp`/`Frame.gas`; `run` stores its locals there before and reloads
  after. (Mutation: dropping the gas reload after CALL fails 11,198 of 19,517 Osaka state tests.)
* Zero-value CALL/STATICCALL touch (EIP-161) the target only when it is empty or absent. Coverage gap:
  removing the touch entirely still passes all 19,517 Osaka state tests, so this rests on reasoning
  (a non-empty account can only become empty through a balance change, which touches it).
* `Frame.ret` borrows the child's output (child-depth `Bufs.mem` or `Evm.pre_out`); only this frame's
  next CALL/CREATE can reuse those buffers, and both reset `ret` first.
* `run` is instantiated per fork (comptime op table) and never inlined into `execute`. Register
  allocation in the big switch is fragile: a change elsewhere in `run` once spilled the op-table
  pointer and cost +0.6 G instructions. After editing `run`, check `instructions:u` and look at the
  dispatch (`objdump -d`, search for `jmp *%rax`): ip, sp, gas and the stack base should be registers.
* Since 11-08 `run` is threaded: `dispatch: switch (ip[0]) { inline else => |op| … }`, every handler ends in its own
  `continue :dispatch ip[0]` (JUMP/JUMPI too), and the op-table entry is `comptime ops[op]`. A `continue` inside the
  body must name the label. Check after edits: ~164 `jmp *` in each `Frame.run__func_*` (one per opcode family), not 1.
* Never point the live validator ensemble on this host at zest.
* There are no spare cores: the pairs handed to agents (e.g. `taskset -c 26,34`) are live validator clients'
  cpusets (26,34 = the ethrex-lighthouse pair). Run every build / test / benchmark as `nice -n 19 taskset -c …`
  so the clients always win; expect noisier timings and alternate old/new runs.

