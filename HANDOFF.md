# zest — handoff notes

State as of 2026-11-09 (commit after this file lands). Read `README.md` first.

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

## Known gaps / next steps (in order)
1. ✅ **Fork transitions** (11-07): the runner picks the fork per block by timestamp (`Network` in
   `tools/blocktest.zig`); Prague→Osaka and BPO1–4 (Osaka rules + own blob schedule) pass. A transition runs under
   `--fork` of the fork it ends in. Mutation check: switch at 15,001 instead of 15,000 → 33 Osaka failures.
   ✅ **Chain spec in `src/`** (11-07): `src/chain/spec.zig` — `ChainSpec{chain_id, forks (ordered timestamp
   activations), genesis_hash, block_forks}`, `configAt(ts) ?blk.Config` (null for forks zest does not implement:
   pre-Shanghai; Cancun since 11-08, item 8; Shanghai since 11-08, item 9), `forkId(number, time)` (EIP-2124, for p2p Status). Built-in `mainnet`: Prague
   1746612311, Osaka 1764798551, BPO1 1765290071 (10/15/8346193), BPO2 1767747671 (14/21/11684671); verified against
   reth's `eth_config` (BPO2 time + blobs, forkId 0x07c9462e — a CRC over *every* activation, pinned by the unit test
   "mainnet fork ids") and ethrex v30's embedded mainnet genesis config (all times + blob schedules).
   `fromFixture(network, config)` builds EEST networks (`Osaka`, `<A>To<B>AtTime15k`); `zest-blocktest` and
   `zest-enginetest` use it (`fixture.caseSpec`), `zest-import` uses `spec.mainnet` per block timestamp and only
   cross-checks `config.json` (`current`/`next`/`last`: time, chain id, blobs, P256VERIFY ⇔ Osaka, fork id).
   When a new fork is scheduled: add it to `mainnet_forks`, and the fork-id test (from reth's `eth_config`).
   Mutations: fixture switch at 15,001 → 33 Osaka blocktest + 33 enginetest failures (+ unit test); mainnet BPO2
   +1 s → 2 spec unit tests fail and `zest-import` stops with "config.json `current` … activation time".
2. ✅ **Side chains / reorgs (in memory 11-07, on disk 11-08)**: `src/chain/tree.zig` `Tree` — imported blocks by hash, a block
   may extend any known block; `checkout(hash)` moves the working `State` to that block's post-state from the nearest
   ancestor snapshot (`State.clone`; base always, every `snapshot_interval`-th block) or from the current block, by
   re-executing the blocks in between (`ancestry` gives each branch its own BLOCKHASH window). `blk.execute` is
   unchanged. Runners: `zest-blocktest` / `zest-enginetest` import against the block's real parent; final head =
   `lastblockhash` (blocktest: may differ from the import head only if the fixture forked). **EEST v5.4.0 has no side
   branches for Prague/Osaka**: 0 of 63,581 tests (stable 20,957 + develop 42,624 whose network names
   Prague/Osaka/BPO; 68,295 valid + 4,935 invalid blocks, every one a child of the then-head), so the capability is
   covered by unit tests ("side chain: …": fork at block 1, longer branch wins, reorgs both ways, interval 0/1/2;
   blocks sealed on independent linear reference states, balances checked analytically). Mutations: replay that
   skips re-execution → 2 of 3 fail (the every-block-snapshot case never replays); checkout without the snapshot
   restore → 3 of 3 fail.
   ✅ **Disk reorgs** (11-08): the store holds exactly the chain base..`at`, every block under its real number and
   hash — `State.finalizeBase(number, hash)` (= `Db.commitBase`: genesis / imported state, no changeset) and
   `State.finalizeBlockAs(number, hash)` (= `Db.commitBlock`); `State.finalizeBlock()` (store-numbered, zero hash)
   still exists for callers that don't know the block. `Tree.init`/`add`/`checkout` check the store head
   (`error.StoreHeadMismatch`). `checkout(hash)` on disk: fork point = newest common ancestor of `at` and the target
   (walk both by number); an open dirty txn (the empty re-apply after a rejected block) is discarded
   (`rollbackBlock`); `State.unwind(fork)`; then the target branch's blocks are re-executed from the tree
   (`replay`, committing each with `finalizeBlockAs`). **Limit**: the fork point must be ≤ `Options.history` (128)
   blocks below the store head, else `error.ReorgTooDeep` before anything changes (also when `Db.unwind` finds a
   changeset missing: `ChangesetPruned` → `ReorgTooDeep`). History does not regrow by unwinding: undone blocks'
   changesets are deleted and the ones below were pruned against the old, higher head, so after unwinding k blocks
   the reach is history − k until new blocks are committed. A failure part-way through an unwind (root mismatch)
   leaves `at` = the store head. No snapshots on disk; every reorg = unwind + full re-execution of the new branch.
   Runners: `zest-blocktest --db` and **`zest-enginetest --db <dir> [--cold] [--record-min N]`** (new) commit the
   pre-state as base, each block as itself, and reorg through the tree; blocktest `--unwind` now takes the expected
   roots from the head's branch (not from the import order). Unit tests ("side chain on disk: …", record_min 2,
   cache_limit 0 so every read hits LMDB): (1) fork at block 1, B longer wins, reorgs both ways + middle of each +
   straight down/up a branch, each step against an in-memory `Tree` on the same blocks (roots, balances, store
   head, `checkRecords`, unwind/replay counts, changeset 2 keyed by B2's hash with prev A1); (2) history = 2:
   A1..A4, B3..B5 off A2 (fork exactly at the limit: works), fork points 3 and 4 below → `ReorgTooDeep` with the
   state/head unchanged, unwind 2 then A4 out of reach (pruned), forward replay still fine, a side block on an
   out-of-reach parent cannot be imported; `Tree.init` on a wrong base → `StoreHeadMismatch`.
   **EEST-shaped check**: `tools/sidechain-fixtures.py` pairs real EEST tests that share network + config + genesis
   (same pre-state) into forked chains — blocktest: A's blocks then B's (B forks at genesis), `lastblockhash` = A's
   tip (final reorg back) or B's; engine: A then B and B then A (every VALID payload becomes the head). Blocks are
   sealed by EEST, not zest. Osaka develop: 4,625 pairs → 9,250 cases each (454 files, ~470 MB, scratch only; pairs
   need ≥ 1 valid block per side, so these hold no invalid blocks/payloads). Results: blocktest in memory 9,250 /
   9,250, `--db --cold --verify-root --unwind` 9,250 / 9,250; enginetest (18,536 VALID payloads) in memory and
   `--db --cold --verify-root` 9,250 / 9,250. The 11-07 binary (`ReorgNeedsChangesets`) fails all 9,250 on disk.
   Mutations: checkout without the unwind → both disk unit tests fail (InvalidStateRoot on re-execution) and
   the side-chain fixtures fail 9,250 / 9,250 blocktest `--db` and 9,247 / 9,250 enginetest `--db` (blocks of
   one branch executed on the other's state: InvalidTransaction; plain EEST is unaffected, it never forks); replay
   committing with `finalizeBlock()` (zero hash) → both fail (`StoreHeadMismatch` at the next checkout); `ChangesetPruned` not mapped → the history test fails (StateStore instead of ReorgTooDeep).
   Open: `zest-engine`/`Node` (`src/rpc/engine.zig`) has no `--db` yet (see 2b, 5c); finer reorgs (keep the
   changesets of undone blocks to re-apply instead of re-execute); a reorg-depth answer for the Engine API.
2b. ✅ **Chain database + restart recovery (11-08, agent 20; compact receipts, history expiry, incremental prune:
   agent 28)** — `src/db/chaindb.zig`, `Tree.commitBase` / `commitBlock` / `setForkChoice` / `expireHistory` /
   `open` in `src/chain/tree.zig`, `zest-crashtest`.
   * **Tables** (format version 4; in the state store's LMDB env, see `chaindb.zig` header): `hdr` hash → header
     RLP; `body` hash → eth/68 BlockBodies entry `[[tx…],[],[withdrawal…]]`; `rcpt` hash → `0x00` ‖ the eth/69
     Receipts entry `[[tx-type, status-or-root, cumulative-gas, logs]…]` (EIP-7642, no blooms; v3 stores held the
     eth/68 entry with blooms, first byte ≥ 0xc0, still read: v3 → v4 is a version rewrite, nothing converted);
     `blocks` number‖hash → RLP length (every stored block incl. side chains, number
     order); `canon` number → hash (base..fork-choice head); `txidx` tx hash → block hash‖index (canonical only);
     `meta/forkchoice` head‖safe‖finalized, `meta/chain_base`, `meta/history_tail` (expiry), `meta/prune_floor`
     (incremental prune). v1/v2 stores upgrade in place (additive), but have
     no chain data: `Tree.init`/`open` answer `error.NoChainData` (restart from a base with `commitBase`).
   * **Atomicity**: one env, so `chaindb.putBlock` writes into the block's open write txn (`Db.writeTxn`: waits
     for the overlapped sync like any first write, marks the txn writing) and `Db.commitBlock` commits state +
     chain data together. Two envs cannot share a txn, and `overlap_sync`'s recovery rolls back one env's meta
     page only. Invariant (`chaindb.verify`): the state head is a stored block with the store's root; `canon` =
     the fork-choice head's branch; `txidx` = exactly its txs. The state may sit on another stored block than the
     fork-choice head (payload executed before forkchoiceUpdated): `Tree.open` moves it to the head.
   * **Fork choice**: `setForkChoice(head, safe, fin)` (and `setHead`, `commitBlock(.make_head)` in the block's
     own txn) rewrites `canon` from the fork point (first already-canonical ancestor) up, dropping the old
     entries above it and their `txidx` entries, then writes the pointers — one txn. Safe/finalized must be
     ancestors of the head (`InvalidForkChoice`).
   * **Restart** (`Tree.open(gpa, spec, st, .{ .keep, .chain })`): root = finalized, or `keep` (default
     `history` = 128) below min(head, state head), lowered until the state head's branch meets `canon`; every
     stored block descending from the root is decoded back into the tree (tree-owned arena); `at` = state head;
     if ≠ head → `checkout(head)` (`repaired`). BLOCKHASH below the root comes from `canon` (`ancestry`).
   * **Pruning** (when `finalized` moves, in the fork-choice txn): `chaindb.prune` drops stored blocks that can
     never be canonical (non-canonical at/below finalized, and above it everything not descending from it), and
     changesets ≤ finalized (`Db.pruneChangesetsTo`; head − history still applies); deferred if the state head
     would be dropped. The tree drops the same nodes, finalized becomes its root. **Incremental** (agent 28):
     `meta/prune_floor` = every stored block at or below it is canonical; the scan starts above it, visits at most
     `Options.prune_scan` (64 Ki) entries up to the finalized number (stops at a number boundary, the floor stops
     there, the next finalization resumes) and every block above finalized; `putBlock` (a block attached at or
     below the floor) and `setCanonical` (a reorg whose fork point is below it) lower the floor; `verify` checks
     it (`SideBlockBelowPruneFloor`). Unit test "prune: incremental …": the second and later prunes visit exactly
     the entries above the previous floor (20 of 43, …), a side block attached below the floor is found, a
     bounded scan resumes. Then one history-expiry batch runs in the same txn (next bullet).
   * **History expiry** (EIP-4444 style; agent 28): `chaindb.Options.history = .full | .{ .since_block = N } |
     .{ .keep_last = N }`; `Options.since(chaindb.pre_merge.mainnet)` = since_block 15,537,393 + its hash
     `0x55b11b91…bb286` (also `pre_merge.sepolia` = 1,450,409 / `0x229f6b18…02db`). **Source**: go-ethereum
     `core/history/historymode.go`, `staticPrunePoints[KeepPostMerge]` (the `--history.chain postmerge` mode;
     "pruning should truncate *up to* but excluding the given block"); 15,537,393 is the terminal PoW block
     (difficulty 11,055,787,484,078,698; its child 15,537,394 = first PoS block, difficulty 0, parent hash =
     0x55b11b91… — both checked on Blockscout 11-08). reth documents `--prune.receipts.before 15537394` (one block
     higher); we keep the terminal PoW block like geth. With a cutoff hash nothing is deleted until the cutoff
     block is canonical with that hash (`CutoffHashMismatch`, `waiting`). Deleted for canonical blocks in
     (base, tail): body, receipts, their tx-index entries; kept: header, `blocks`, `canon` (BLOCKHASH via
     `ancestry`, number → hash, header sync). `meta/history_tail` only moves up. Target = the policy's cutoff
     (keep_last: finalized + 1 − N, N ≥ 1), capped at the finalized block and at the block where the state
     head's branch meets `canon`, so `Tree.open` (root = finalized or that meeting point) and every reorg the fork
     choice still allows find their bodies; skipped when the prune is deferred. Batches: `chaindb.expire(db, ar,
     opts, max_blocks, max_txs)`; at finalization inside the fork-choice txn with `Options.expire_blocks` (64) /
     `expire_txs` (16 Ki: bounds the random txidx deletes per txn); `Tree.expireHistory(max_blocks, max_txs)`
     = one batch in its own txn for catching up (call between blocks while `!stats.done()`; e.g. switching an
     existing mainnet store to pre-merge expiry: ~15.5 M blocks). Reads: `Reader.block` / `blockByNumber` /
     `receipts` / `receipts69` of an expired block → `error.HistoryExpired` (an expired block with an empty body
     still decodes: nothing was lost); `receiptByTxHash` / `txLocation` → null (index gone); `historyTail`,
     `isExpired(n)`, `historyRange()` = eth/69 `{earliest, latest}` (earliest = tail, or the base if nothing
     expired). `verify`: canonical blocks below the tail have no body/receipts (`ExpiredBodyKept`,
     `ExpiredReceiptsKept`), txidx = the txs of canonical blocks ≥ tail (`TxIndexExtra`), tail ≤ finalized,
     body/rcpt counts. `fixture.checkChainStore` checks the expired range through the read APIs.
   * **Read APIs** (`chaindb.Reader`, `.of(db)` = the store's txn or `.begin(db)`/`.end()` = a read-only snapshot
     for another thread): `canonicalHash`, `header`, `block` (by hash, senders recovered), `blockByNumber`,
     `receipts` (consensus encodings, blooms recomputed from the logs: `chaindb.logsBloom`), `receipts69` (the
     eth/69 entry: the stored bytes), `txLocation`, `receiptByTxHash`, `forkChoice`, `base`, `historyTail`,
     `isExpired`, `historyRange`.
   * **Runners**: `zest-blocktest --db` / `zest-enginetest --db` commit through the tree (blocktest: `.make_head`
     in the block's txn; engine: `commitBlock` then `setHead` = the fcU as its own txn) and end every case with
     `fixture.checkChainStore` (verify + every canonical block by number/hash re-decoded, receipts root
     recomputed from the stored receipts, every tx's receipt by hash). `zest-import --chain-db <dir>` stores
     mainnet blocks for size/time numbers.
   * **Crash test** (`zest-crashtest --scratch <dir> [--iters N] [--overlap] [--finalize-lag K] <fixtures>`): see
     the tool header. Kills: timer-based (uniform over the measured base-commit..end window, 1 in 8 over the whole
     run) and 1 in 4 a self-SIGKILL inside the commit hook right before/after a random commit (the transaction
     boundaries exactly). Results (11-08, Osaka develop: all 364 cases with ≥ 2 valid blocks; side-chain pairs
     from `sidechain-fixtures.py`), 8 iterations per case, **0 failures in 24,448 runs (14,614 kills)**:
     | campaign | runs | killed (self-kills) | killed before the base | reopened 1 commit behind | repaired on open |
     |---|---|---|---|---|---|
     | EEST, plain | 2,912 | 1,611 (650) | 400 | 0 | 0 |
     | EEST, `--overlap` | 2,912 | 1,776 (669) | 924 | 1,137 | 0 |
     | EEST, `--separate-fc` | 2,912 | 1,541 (666) | 332 | 0 | 311 |
     | EEST, `--finalize-lag 1` | 2,912 | 1,551 (658) | 359 | 0 | 0 |
     | side-chain pairs (800) | 6,400 | 3,858 (1,375) | 948 | 0 | 1,325 |
     | side-chain pairs, `--overlap` (500) | 4,000 | 2,669 (850) | 1,088 | 1,659 | 614 |
     | side-chain pairs, `--separate-fc --overlap` (300) | 2,400 | 1,608 (500) | 568 | 937 | 564 |
     (`killed before the base` = the store reopened empty and the parent started it fresh; "finished before the
     kill" runs are still checked.) Overlap mode reopens exactly one commit behind when the kill came after a
     commit (`rollbackToPreviousSnapshot`); never 2 (that needs a power loss). **Found by it** (fixed, unit test
     `lmdb: an interrupted environment creation…`): a process killed inside the *first* `mdb_env_open` leaves a
     `data.mdb` that LMDB refuses (MDB_INVALID: empty, all-zero after the WRITEMAP extension, or with only meta
     page 0 when the 2-page pwrite was cut short) and the overlap path's rollback failed on it (MetaIo):
     `Db.open` now removes such a never-committed file first (`lmdb.removeUnfinishedCreate`).
     **Mutations**: chain data in its own txn after the state commit → 239 / 364 cases fail
     (`StateHeadNotStored` before open); canonical index not rewritten on a reorg (`setCanonical` returns when the
     fork point is below the old top) → the unit test "chain store: …" fails and side-chain `zest-blocktest --db`
     fails 4,625 / 9,250 (`fixture.checkChainStore`; plain EEST passes: it never reorgs).
     **With history expiry** (agent 28, 11-08; `--history keep_last:N|since:N`, `--expire-batch B` = blocks per
     batch in the fork-choice txn, `--expire-step S` = an extra `Tree.expireHistory(S)` txn after each head; the
     self-kills land right before/after those commits too; every reopen runs `chaindb.verify` with the policy
     before and after `Tree.open`, the end `checkChainStore` incl. the expired range). Osaka develop, all 111 cases
     with ≥ 3 valid blocks, 8 iterations each, **0 failures in 3,552 runs (1,978 kills), 52,089 blocks expired**:
     | campaign | runs | killed (self) | before base | 1 behind | repaired | expired blocks |
     |---|---|---|---|---|---|---|
     | `--finalize-lag 1 --history keep_last:1 --expire-batch 1` | 888 | 465 (191) | 55 | 0 | 0 | 16,865 |
     | same `--expire-step 1 --overlap` | 888 | 507 (191) | 91 | 172 | 0 | 16,933 |
     | `--expire-batch 0 --expire-step 1 --separate-fc` (catch-up path only) | 888 | 471 (191) | 59 | 0 | 62 | 16,828 |
     | `--history since:3 --expire-batch 1 --overlap --separate-fc` | 888 | 535 (191) | 103 | 127 | 113 | 1,463 |
     The `osaka/` gate dir (33 cases, mostly 2-block chains) with four expiry campaigns: 0 failures in 1,056 runs
     but only ~23 blocks expired per campaign (lag 1 + keep_last 1 needs ≥ 3 blocks). **Mutations** (unit tests,
     11-08): expiry also deleting `canon` entries, or headers → 3 of the 4 expiry tests fail; deleting the tx
     index but not bodies/receipts → 4 fail (`ExpiredBodyKept`); receipts read back with a zero bloom → 5 fail
     (both receipt tests + 3 expiry tests: receipts root); `putBlock` not lowering the prune floor → the
     incremental-prune test fails.
   * **Per-block overhead** (`zest-import --chain-db`, mainnet-50 = 50 blocks / 13,056 txs, real disk): encoded
     header 644 B, body 160.8 KB, receipts **205.0 KB** per block (format v4, compact; v3 with blooms: 273.6 KB,
     −25.1 %); in the B-trees **371 KB/block** (hdr 1.4 K, body 162 K, rcpt **207.3 K** (v3: 275.7 K, −24.8 %),
     blocks 81 B; v3 total 440 KB, −15.6 %). Same run, same cores (11-08, agent 28; v3 = the main checkout's
     binary): puts 1.03 vs 1.05 ms/block, write+commit 3.68 vs 3.66 ms/block — no measurable write cost. Reads
     pay one keccak per log address/topic to rebuild the blooms (not measured; ~3.5 per log on mainnet); the tx index adds an estimated 80–110 B/tx (a 78 B LMDB entry + page
     slack: ≈ 20–29 KB/block at 260 txs) and `canon` ~50 B/block — estimated, not measured (`zest-import` stores
     no chain base, so it cannot build the canonical index). Time: the puts ≈ 1.0 ms/block on the critical
     path (inside the block's commit); a chain-only commit with fsync 3.5 ms/block. In a node the fsync is the
     state commit's (one txn), so the extra cost is the puts + ~110 more dirty pages to flush.
   * **Hooks for the other modules (history expiry / compact receipts; wired in the node by agent 32, item 5e — agent 28 did not touch
     src/rpc, src/p2p, src/sync)**: *node/engine*: pass the policy as `Tree.open(…, .{ .chain = opts })` or set
     `tree.chain_opts` after `Tree.init` (CLI e.g. `--history full|postmerge|keep-last:N`, postmerge =
     `chaindb.Options.since(chaindb.pre_merge.mainnet)`); when idle, `tree.expireHistory(64, 16384)` until
     `.done()`. *p2p (eth/69)*: Status / BlockRangeUpdate `earliestBlock`, `latestBlock` =
     `Reader.historyRange()` (send a BlockRangeUpdate when `ExpireStats.blocks > 0` or the head moves);
     GetReceipts: eth/69 → `Reader.receipts69` (the stored bytes, no re-encoding), eth/68 → `Reader.receipts`
     (consensus encodings with blooms); GetBlockBodies / GetReceipts for an expired block (`HistoryExpired`) →
     leave it out of the answer (the eth spec allows shorter answers), headers are always served. *JSON-RPC*:
     `HistoryExpired` → error code 4444 "pruned history unavailable" (EIP-4444 "JSON-RPC changes"; go-ethereum
     `history.PrunedHistoryError`, reth `PrunedHistoryUnavailable`) for eth_getBlockBy* with bodies,
     eth_getBlockReceipts, eth_getLogs over an expired range (`isExpired(from)`); eth_getTransactionByHash /
     Receipt of an expired tx is null (index gone) — answer null like geth. *sync*: with a since/keep_last
     policy the pipeline needs bodies/receipts only from `historyTail()` (or the cutoff) up; headers below it
     still have to be downloaded and verified (the canonical chain is kept whole).
   * **For `zest-engine --db`** (done: `engine.Node.openDisk`, the `zest` binary, item 5e): open `statedb.Db`, `st.attach`,
     `enableTracking`; if `db.getHead()` is null → load the genesis alloc, `commitRoot`, `Tree.commitBase(st,
     &genesis)`, `Tree.init`; else `Tree.open(gpa, spec, st, .{})` (do not reload the alloc). newPayload VALID →
     `tree.commitBlock(b, rlp_len, st.last_receipts, .{})` instead of `finalizeBlock` + `add`; forkchoiceUpdated →
     `tree.setForkChoice(head, safe, finalized)` instead of `setHead` + `n.safe/n.finalized` (it checks the
     ancestors itself; map `InvalidForkChoice` → -38002, `StateStore` → internal error), then `checkout(head)` when
     convenient; `ReorgTooDeep` from checkout → an answer, not a crash; `eth_getBlockBy*` /
     `eth_getTransactionReceipt` → `chaindb.Reader`.
3. **Milestone 5: import from the local reth.** ✅ **5a (11-07): stateless witness import.**
   `sudo python3 -I tools/fetch-witness.py <dir> <first> <count>` → `zest-import <dir>`. reth's HTTP
   RPC has no `debug` namespace; its IPC socket (`/proc/<pid>/root/tmp/reth.ipc`, host-only) serves
   `debug_executionWitness` + `debug_getRawBlock` + `eth_config` with no config change. Witness keys
   = addresses (20 B) + slots (32 B). **Nothing is preloaded (11-07):** `State` in witness mode
   (`enableWitnessTracking(root, nodes, codes)`) proves each account on its first read through the
   partial account trie (`mpt.Trie.get`, expansions reused by the root update) and each slot through
   the account's partial storage trie; results are cached (proven-absent accounts in `absent`, zero
   slots as explicit zeros). An unprovable read (missing/malformed node) or bytecode that execution
   needs (`State.code`/`codeOf`: CALL, EXTCODESIZE/COPY, sender/authority checks, system calls) but
   the witness lacks is recorded in `State.read_error`; `blk.execute` then returns `error.StateStore`
   whatever the block did with the placeholder. Never read as absent/zero. Hash-only uses (EIP-161
   emptiness, EXTCODEHASH, CREATE collision) need no bytes. `--check-preload` runs the old eager
   preload (account proofs + `SlotWalk`, itself checked against per-pair `mpt.lookup`) and requires the
   lazy reader to agree on every listed key, including a hard error exactly where the preload found
   the key unprovable. `tools/witness-negative.py <zest-import> <block.json> <scratch>` drops the
   coinbase's account leaf / the EIP-4788 slot leaf / the EIP-4788 bytecode from a real witness and
   requires a FAIL naming that account / slot / bytecode (the pre-lazy binary instead reported
   InvalidTransaction, a put-time missing node, and InvalidStateRoot: wrong verdicts).
   `zest-blocktest --witness-lazy` runs the witness path with no preload at all.
   The witness JSON is parsed by a fixed-shape reader that hex-decodes in place; `--verbose` prints a PHASES line.
   Lessons: witnesses omit bytecode that execution never loads (keep the code hash, empty body);
   reth's witnesses carry no proof for SYSTEM_ADDRESS, so system calls must not read it: a zero-value
   CALL no longer debits/touches the caller (geth: `SubBalance(0)` is a no-op; every other caller is
   non-empty, so this is unobservable). A touched-but-never-existing account must not be deleted
   from the trie (no-op, and the witness has no absence proof for it). A CALL pays its access (+ 9000
   transfer) cost before reading the target, and the delegate's access cost before reading the EIP-7702
   delegate (11-08): revm skips the cold load when the gas left cannot cover it (`skip_cold_load`), so an
   out-of-gas CALL's target has no proof (mainnet 26367202 tx 120: cold CALL with 1,782 gas left;
   26367222 tx 96: value CALL with 4,504 < 11,600; both FAILed "unprovable read of account" before;
   mainnet-glam now 199 / 199).
   Unit test "CALL reads its target only after …" (both mutations — old order, delegate charged after
   its read — fail it). Other account-reading ops (BALANCE, EXTCODE*, SELFDESTRUCT) already charge first.
   **Transient-storage revert (11-09, mainnet 26375986, CONSENSUS bug in every mode):** the journal unwind
   of a TSTORE did `transient.getPtr(slot).?.* = prev`, but an entry of the same slot unwound before it with
   `prev == 0` had already *removed* the slot. tx 0 (0x Settler, 0xaddc26a3…): parent holds lock k = A, a
   reverted self-call writes k = 0, k = B, k = 0; unwinding the third put B back, the second removed k, the
   first unwrapped a null `getPtr` — in ReleaseFast A was written into another slot (the re-entrancy key
   0xcd1e95…), the parent's next TLOAD saw its own address there and reverted → tx 0 failed (944,266 gas vs
   2,299,490 ok) → `InvalidGasUsed`. Now `put`. UB, so the outcome depends on the hash map's layout: the
   disk-mode follower happened to accept the block (head 26375985 → 26375986 in `follow-a42.log`), the
   fresh witness state did not. Unit test "revert: a transient slot set to 0, re-set, …" (old code: null-
   unwrap panic in Debug). Debug aid: `zest-import --tx-gas` (per-tx gas/status/logs to stderr, diff against
   `eth_getBlockReceipts`) and `--trace-tx <i> call|struct <out.json>` (diff against reth's
   `debug_traceBlockByNumber` callTracer; reth's `debug_traceTransaction` answers "transaction not found":
   its tx-hash index is pruned). Any `getPtr(..).?` in `State.revert` must be backed by an invariant that no
   later-recorded entry removes the key (`.created` is recorded at insertion, so it is unwound last).
   **5b (open): full-state import** into the disk store, using `State.attach(db)`.
   Needs: a head/genesis bootstrap (no snap yet → start from a small chain or a state export; load it
   with `apply` + `Db.commitBase(number, hash)`, which writes no changesets), cache eviction smarter than
   "drop everything above `cache_limit`". ✅ Changesets for reorgs (11-07, below).
3b. **Speed round (11-07, 5 parallel agents + Gemini 4 Argon review)** — see README Benchmarks:
   2.8× exec+root on mainnet-50. Review consensus items FIXED (11-07, each with a unit test that fails
   without it): emptiness by `code_hash` (witness accounts without bytecode), `hasStorage` in witness
   mode (EIP-7610), witness rollback of a deleted account (AccountPre keeps storage_root/fresh).
   **`zest-blocktest --witness`** runs every EEST block a second time on partial tries built from an
   exported witness (same verdict required; rejected blocks must roll back to the exact pre-root):
   Osaka 21,667 / Prague 20,859 pass; mutation (drop storage nodes) → 5,569 failures.
   ✅ Lazy, proof-checked witness reads in State (item 3).
   Full review: /home/eth/zest-vectors/review-argon-2026-11-07.md (outside the repo).
4. **Disk-store speed**: ~52 ms/block on the synthetic bench with 2 threads (was ~130 single-threaded;
   44 ms in RAM; breakdown in README). Left: leaf refs in records. ✅ Batch hashing in the disk builder (11-08,
   item 7e: a branch's single-leaf children go through one `keccakMany`).
   ✅ Overlapped commit (11-07, opt-in `Options.overlap_sync`): with 30 ms of "execution" between blocks the
   ~19 ms fsync is fully hidden (commit 1.1 ms, wait 0.0 ms); without a gap it only moves into `apply`.
   To use it for real, turn it on where blocks are imported (`zest-import`/the future node), not in tests.
   ✅ 4-way Keccak exists (11-07, `keccak.keccakMany`, AVX2-only module, see README);
   the in-memory `mpt.Trie` uses it, and since 11-08 `src/db/builder.zig` too (single-leaf children of a
   branch, per branch; batching across a whole level would give fuller 4-lane groups).
   Also unbatched: the witness index in `tools/import.zig` (`nodes.putAssumeCapacity(P.keccak(b), b)`
   over 15–20k independent nodes per block: ~4% of a `--repeat 4` profile, ~11% of a single run).
5. ✅ **Engine API payload import** (11-07): `src/chain/payload.zig` (`fromJson` → `checkParams` → `toBlock` →
   `newPayload`) + `zest-enginetest`. Osaka 21,686 / Prague 20,878 pass (98 `CancunToPragueAtTime15k` unsupported:
   Cancun not implemented; their first payloads are V3). Order of checks = Engine API: params structure
   (-32602: missing V4 fields, EIP-7685 list not strictly ascending / empty `request_data`) → version vs fork
   (-38005) → `blockHash` (INVALID) → tx decode + blob versioned hashes (INVALID) → parent (SYNCING) →
   `validateHeader`/`execute` (INVALID ⇒ `rollbackBlock`). The fixture's `validationError` kind is not compared
   (same as zest-blocktest); `errorCode` is. Mutations: no blockHash check → 3 fixture failures per fork
   (`test_withdrawals_root` only; the requests+hash cases hit -32602 first), 20,410 Osaka with `--negative`;
   no versioned-hash check → **0 fixture failures** (v5.4.0 has no mismatch case; verified by decoding every
   blob tx), 20,407 with `--negative` + unit test; no -32602 requests check → 20 per fork; no rollback → 1,178 Osaka.
   ✅ **Engine API JSON-RPC server** (11-07): `src/rpc/` + `zest-engine` + `zest-rpcreplay` — see 5c below.
   Open: SYNCING handling (unknown parents are answered, not fetched). ✅ `zest-enginetest --db` and disk reorgs
   (11-08, item 2): Osaka 21,686 / 21,686 on disk with `--verify-root`.
5c. ✅ **Engine API server** (11-07). Layers: `jwt.zig` → `jsonrpc.zig` → `engine.zig` (`Node`) → `server.zig`.
   * **Transport**: HTTP/1.1 POST, keep-alive, thread per connection, all methods under one mutex (in order).
     Binds loopback only (`isLoopback`: 127/8, ::1) unless `allow_non_loopback` / `--allow-non-loopback`.
     `Server.stop()` shuts down the listener (wakes `accept`) and every connection, joins all threads.
     The server sends its FIN first (connLoop shuts the socket down on exit) so TIME_WAIT lands on its
     SO_REUSEADDR socket — otherwise this host's ephemeral range (32768–60999, which covers 486xx) left client
     TIME_WAIT sockets that made re-binding a test port fail with AddressInUse (seen: 298 cases).
   * **JWT**: `Authorization: Bearer`, HS256 only (`none`/others rejected), HMAC checked in constant time before
     the claims are parsed, `iat` integer within ±60 s, other claims ignored; secret = 64 hex digits (optional 0x).
     Any failure → HTTP 401 `{"error":"<reason>"}` + connection close, before the body is read.
   * **JSON-RPC**: single + batch; -32700 (not JSON, id null), -32600 (not a request object, bad `jsonrpc`/
     `method`/`params`/`id`, empty batch), -32601, -32602 (incl. by-name params); notifications unanswered
     (all-notification batch → empty 200 body); -32000 carries `data.err`, other errors `data: null`.
   * **Methods / edge cases**: see the header comment of `src/rpc/engine.zig` (single source of truth).
     Key choices: newPayloadV4 never answers ACCEPTED (side chains are executed via `tree.checkout`); a payload
     on a known-INVALID parent → INVALID with that parent's latestValidHash; INVALID from blockHash / tx decode /
     blob hashes → latestValidHash null, from header/execution → the parent. forkchoiceUpdatedV3 with
     payloadAttributes applies the forkchoice, then answers -38003 (timestamp ≤ head) or builds and returns a
     payloadId (11-08, see "Block building" below; -32000 + reason if unbuildable). getBlobsV1 → -38005 once the head
     is Osaka, else per hash from the blob pool; getBlobsV2 / V3 from the blob pool (item 5g). safe/finalized must be zero or a known ancestor of
     the head (-38002). No reorg-depth limit (-38006 never sent). Client code "ZS" (unregistered), commit from
     `-Dcommit=<8 hex>` (default zeros).
   * **Small src/chain change**: `payload.newPayloadIn` (block built in a caller-kept arena, execution scratch
     in another; `newPayload` = both the same) and `Result.on_parent` (INVALID decided on top of the parent).
     `fixture.genesisHeader` moved from zest-enginetest to `tools/fixture.zig` (+ `loadEngineCase`).
   * **Tests**: unit — jwt (valid / ±60 s edges / ±61 s / wrong secret / missing / tampered bytes / alg none,
     HS512, missing alg / missing or string iat / extra claims), jsonrpc (routing, batches, -32700/-32600 forms),
     server over real sockets on 127.0.0.1:48690–48699 (401 forms, keep-alive, batch, loopback refusal), engine
     routing + forkchoice edge cases on a genesis-only chain. `zest-rpcreplay` (end to end, HTTP + JWT, a fresh
     node + server per case on 127.0.0.1:48600–48649, `--node` spawns the real `zest-engine` on 48650–48689 and
     stops it through stdin EOF): Osaka (develop) **21,686 / 21,686** — 372,762 HTTP requests, 21,686 server
     start/stops, newPayload VALID 22,889 / INVALID 1,644 / JSON-RPC error 20, forkchoiceUpdated 22,889, 195,174
     edge checks, 14 auth + 16 framing checks, `zest-engine` binary 50 / 50 cases, no listener or process left
     afterwards; Prague (stable) **20,878 / 20,878** (98 unsupported). ~45 s for Osaka on 2 cores.
     Mutations (Debug, replay over `osaka/` = 1,362 cases): JWT check removed → unit test "server: JWT required…"
     fails (73/74) and the replay fails each worker's first case ("no Authorization header: HTTP 200, expected
     401"); forkchoiceUpdated not moving the head → 1,339 / 1,362 replay failures (the 23 survivors have no VALID
     payload: their head *is* genesis); the unit tests do not catch that one (no block in the engine unit test).
   * ✅ **Block building** (11-08): `src/chain/builder.zig` (`build`), `src/chain/pool.zig` (`Pool`, `Iterator`),
     engine methods `forkchoiceUpdatedV3`+attributes → `payloadId`, `getPayloadV4/V5`, `eth_sendRawTransaction`
     (contracts in the header comments of those three files; `engine.zig`'s is the method list).
     - Builder: header per fork (base fee `blk.baseFee(parent)`, excess blob gas `blk.excessBlobGas` with the
       fork-at-timestamp blob schedule incl. BPO + EIP-7918, gas limit = geth `CalcGasLimit` toward
       `Options.gas_limit_target`, default 60M, `zest-engine --gas-limit/--extra-data`), 4788 + 2935 system calls,
       txs from the source while ≥ 21,000 gas is left; a tx that does not fit (gas, blob gas, EIP-7934 size — exact
       header length with gasUsed bounded by the tx gas limit) or fails `evm.transaction` validation is skipped and
       its sender dropped for the block (geth `commitTransactions`); withdrawals, 6110 deposits + 7002/7251 system
       calls (missing/failing contract → unbuildable, -32000), requests hash, all roots, block hash. The state is
       always rolled back to the parent (`rollbackBlock`): the payload is imported only via newPayload.
       **block.zig change (additive):** `blockEnv`, `systemCall`, `addToBloom`, `encodeReceipt`, `depositData`,
       `deposit_event_topic`, `max_block_size` made `pub`; `blk.execute` untouched.
     - Pool: chain id, signature, nonce ≥ account (gaps queued), EOA sender, intrinsic gas + 7623 floor, ≤ head gas
       limit and Osaka 2^24 cap, initcode size, tip ≤ fee cap, fee cap ≥ next base fee, balance ≥ gas·feeCap + value
       (per tx, vs the head), replacement needs +10 % on fee cap *and* tip, 64 per sender / 4096 total (no eviction).
       Order: per sender by nonce (candidate = the tx whose nonce equals the *live* account nonce, re-read at every
       `peek`, so in-block EIP-7702 nonce bumps are followed), across senders highest effective tip, ties by arrival.
       Dropped on inclusion (newPayload VALID: per sender all nonces ≤ the included one). Not done: re-injection on
       reorg, eviction, pending/queued limits by price.
       **Blob txs** are accepted only in the network form with a verified sidecar and go to `Pool.blobs` (see "Blob
       pool core" below); a canonical type-3 tx is rejected (`BlobSidecarMissing`). `Pool.Options.accept_blobs_without_sidecar`
       exists for the reproduction harness only (fixture blob txs → plain pool, `blobsBundle.missing` counts them).
     - Engine: `payloadId` = sha256(parent ‖ attributes)[0..8] (same attributes → same id, job reused); last 16
       jobs kept; getPayload on a job whose pool version moved rebuilds on the same parent and keeps the new block
       if its value is not lower; V4 ⇔ Prague, V5 ⇔ Osaka/BPO, else -38005; unknown id -38001. Building is
       synchronous inside fcU (a full 60M block is one block execution, tens of ms).
     - Tests: unit — pool (validity errors, nonce gap, replacement bump, caps, tip order, live nonce, blob reject),
       builder (geth `CalcGasLimit` steps, block passes `validateHeader` + `blk.execute`, skips an underfunded tx,
       blockValue, state restored, empty source, extra-data / timestamp errors, base fee / beacon-root mutations
       caught by the importer), engine (sendRawTransaction → fcU → same id → getPayloadV4 -38005 → V5 → rebuild
       after a new tx → newPayload VALID → pool empty → fcU). **`zest-buildtest`** (fixture reproduction + round
       trip, see README): Osaka (develop) 21,686 / 21,686 cases, **22,889 / 22,889 built blocks VALID on a fresh
       node**; **22,586 byte-identical** (blockHash; stateRoot / gasUsed equal 22,601, receiptsRoot 22,586, requests
       22,889). The other 303 are policy, not header bugs: 288 = `test_sufficient_balance_blob_tx_pre_fund_tx`
       (the sender is funded by an earlier tx *in the same block*; the pool's balance check runs against the head,
       as geth's does) and 15 = `test_valid_multi_type_requests` (the fixture orders a 7-wei-tip tx between two
       1-gwei ones; the pool orders by tip). Prague (stable): 20,878 / 20,878 (98 unsupported), 21,559 / 21,559
       round trip, 21,256 identical, the same 288 + 15 differ. ~35 s for Osaka on 2 cores. Found while measuring:
       a conservative header-size bound left 10 EIP-7934 at-the-limit blocks one tx short (now exact), and the
       per-block nonce snapshot missed 6 EIP-7702 same-block cases (now the live nonce). `--http` = the same over HTTP + JWT
       on 127.0.0.1:48700–48799 (two servers per case). `zest-rpcreplay` now expects a payloadId for valid
       attributes and fetches the payload (V5/V4, the other version -38005; parentHash = head): Osaka 21,686 /
       21,686, 21,672 payloads built + fetched over HTTP, 6 answered -32000 (chains whose final state cannot carry
       another block, e.g. a broken system contract), the rest have no valid successor timestamp.
       Mutations (osaka/ = 1,362 cases): base fee + 1 → 2 unit tests + 1,339 buildtest failures (round trip
       InvalidBaseFee; the other 23 cases have no valid payload); skipping the 4788 call → 3 unit tests + 1,339
       (InvalidStateRoot); blockValue = gas × full price → 2 unit tests (builder, engine), 0 buildtest (fixtures
       carry no block value).
   * ✅ **Blob pool core** (11-08, P4; no RPC wiring): `src/chain/blobtx.zig` (network form), `src/chain/blobpool.zig`
     (`BlobPool`, `Pool.blobs`), `src/crypto/kzg.zig` + `src/c/kzg_shim.c` (full c-kzg settings), builder `blobsBundle`.
     - **KZG** (c-kzg-4844 v2.1.8 as vendored — it already has the EIP-7594 API, nothing new vendored): the full
       trusted setup (Lagrange G1 + FK20 tables, ~1.7 s, loaded once on the first blob tx: `kzg.ensureFull`) next to
       the precompile's verifier-only settings. Exposed: `verifyBlobProofBatch` (`verify_blob_kzg_proof_batch`),
       `verifyBlobProof`, `verifyCellProofBatch` (`verify_cell_kzg_proof_batch`), `computeCells` /
       `computeCellsAndProofs` (`compute_cells_and_kzg_proofs`, cells or proofs may be NULL), `blobToCommitment`,
       `computeBlobProof`. `zest-kzgtest <tests dir>` runs the c-kzg v2.1.8 `tests/` vectors (= consensus-specs
       `general/{deneb,fulu}/kzg`; `/home/eth/zest-vectors/kzg/tests`, from `archive/refs/tags/v2.1.8.tar.gz`, sha256
       28c9b216…ec38a4, kept in `kzg/dl/`): **255 / 255** — verify_blob_kzg_proof_batch 24, verify_cell_kzg_proof_batch
       32, verify_blob_kzg_proof 29, compute_cells_and_kzg_proofs 11, compute_cells 11, blob_to_kzg_commitment 11,
       compute_blob_kzg_proof 15, verify_kzg_proof 122 (precompile settings); 89 skipped (compute_kzg_proof,
       recover_cells, the two internal challenge functions). Multi-line flow lists in the YAML are joined.
     - **Network form** (`blobtx`): `0x03 ‖ rlp([body, blobs, commitments, proofs])` (version 0) and
       `0x03 ‖ rlp([body, 1, blobs, commitments, cell_proofs])` (version 1, 128 cell proofs per blob, blob-major);
       told apart from the canonical form by the first outer element being a list. `decode` = structure (item
       sizes 131,072 / 48 / 48, wrapper version 1 only) + the tx (`0x03 ‖ body` is the canonical envelope, hash and
       sender); `verify` = counts (blobs = commitments = versioned hashes; proofs = blobs or 128·blobs), versioned
       hash = 0x01 ‖ sha256(commitment)[1..], then the KZG batch (v1: `compute_cells` per blob, one
       `verify_cell_kzg_proof_batch` over all 128·n cells); `encode` is the inverse (round trip byte-identical);
       `toCellProofs` converts v0 → v1.
     - **Pool rules** (header comment of `blobpool.zig`, after the shared `pool.zig` checks — fee cap ≥ base fee is
       *not* required for blob txs, geth ranks them instead): ≥ 1 blob, ≤ fork max per block, ≤ 6 per tx in Osaka,
       hash version 0x01; sidecar version = fork's (v1 before Osaka → rejected; v0 in Osaka → converted, option
       `convert_legacy`); KZG; gapless nonces (`NonceGap`); replacement +100 % on fee cap, tip and blob fee cap;
       cumulative balance over the account's pooled blob txs; 16 per account; `max_bytes` 2 GiB of sidecars (limbo
       excluded) — over it, the lowest-ranked account's highest nonce goes (geth `evictionPriority`: log₁.₁₂₅ fee
       jumps of fee cap vs base fee and blob fee cap vs blob base fee, ⌈log₂⌉-bucketed, the worse of the two, then
       the tip; account = min over its txs), a newcomer that would rank lowest is `Underpriced`; plain vs blob txs
       per sender are exclusive (`AccountReserved`). In memory only (geth uses an on-disk store).
     - **Chain events**: `Pool.removeIncluded` (already called on newPayload VALID) moves included blob txs to the
       limbo (sidecars still served) and drops lower nonces; `Pool.onNewHead(st, cfg, head)` re-validates against a
       head — limbo txs whose nonce ≥ the account nonce are re-injected (reorg), stale nonces dropped, a gap or an
       unaffordable tx drops the rest of the account, v0 sidecars converted once Osaka is active, byte cap re-applied,
       plain txs below the account nonce dropped; `Pool.finalize(st, number)` frees limbo entries ≤ number.
     - **Builder**: blob txs only while the fork's `blobs.max` fits (BPO schedule from `cfg`), and only with the
       fork's sidecar version (else skipped like an unfitting tx); `Built.blobs: BlobsBundle` = `version` (1 = V1
       for getPayloadV4, 2 = V2 for getPayloadV5), `commitments`, `proofs` (n or 128·n), `blobs`, all copied into the
       job arena in block order; `missing` = blob txs without a sidecar (test switch only).
     - **For the src/rpc owner** (✅ wired 11-08, item 5g; the original call list):
       `engine_getBlobsV1` → `n.pool.blobs.getBlobsV1(ar, hashes) ![]?BlobAndProofV1` (`.blob: *const [131072]u8`,
       `.proof: *const [48]u8`; null per missing hash; keep -38005 once Osaka is active).
       `engine_getBlobsV2` → `n.pool.blobs.getBlobsV2(ar, hashes) !?[]BlobAndProofV2` (`.blob`, `.proofs: *const
       [128][48]u8`; null if any hash is missing; `getBlobsV2Partial` gives per-hash nulls for a V3). Pointers are
       valid until the pool changes (fine under the Node mutex).
       `writePayload`: `"blobsBundle": {"commitments": b.blobs.commitments, "proofs": b.blobs.proofs, "blobs":
       b.blobs.blobs}` as 0x-hex arrays (same three fields for V1 and V2; V5 ⇔ `b.blobs.version == 2`).
       On a forkchoiceUpdated that moves the head: after `tree.checkout(head)`, `n.pool.onNewHead(n.st, &cfg_of_head,
       &head)`; on a new finalized block: `n.pool.finalize(n.st, finalized.number)`. `eth_sendRawTransaction` needs no
       change (`Pool.add` detects the network form); `pool_mod.reason` has the new error strings. At the Osaka boundary
       the RPC passes the head's fork to `add`: v0 sidecars are then accepted and converted by `onNewHead`.
     - **Tests**: unit — kzg (compute/verify blob and cell proofs, mutations, malformed index), blobtx (round trip,
       wrong commitment / proof / blob byte, hash version 0x02, counts, wrapper version 2, 47-byte proof, chain id,
       v0→v1 = sender's v1), blobpool (admission + version rules + replacement + gaps + caps + cumulative balance +
       reservation; mutated sidecars; eviction order; limbo / getBlobs / reorg re-injection / stale and balance
       drops / finality; Osaka conversion on head), builder (V1 + V2 bundles, blob limit, `newPayload` VALID with the
       bundle's hashes and INVALID with one flipped, wrong-version sidecar skipped then included after conversion).
       `zest-buildtest --synthetic-blobs` (fixture senders' keys are not recoverable — 0 of 3,628 Osaka blob-tx senders
       is an EEST `eoa_by_index` key — so each case gets one side block of two synthetic blob txs from a funded EEST key on
       a fixture parent): Osaka 240 blocks, 480 txs, 1,680 blobs (cell proofs), Prague 251 / 502 / 2,259 (blob proofs);
       all bundles verify, getBlobs served all, newPayload VALID 240/240 + 251/251, flipped hash INVALID and missing
       hash INVALID every time; the normal buildtest totals are unchanged (21,686; 22,586 identical).
       Mutations (unit tests, blob/kzg/builder filter): versioned-hash check removed → 2 tests fail (blobtx, blobpool
       mutated sidecars); KZG verdict ignored → 2; wrapper version unchecked → 2; replacement bump 100 → 10 % → 1
       (admission); eviction ignores the blob fee → 1 (eviction order); bundle drops a blob → 1 (builder); no limbo
       re-injection → 1 (reorg); nonce gaps allowed → 1 (admission).
   * **For a CL to drive zest on a testnet** (missing, in order): a state bootstrap for a real network (genesis
     JSON with a large alloc, or snap/reth export — `zest-engine` only takes an EEST fixture today); SYNCING with
     download (devp2p, or keep unknown-parent payloads and import when the parent arrives); ~~the blob pool's RPC wiring~~
     (✅ item 5g); persistence
     (`--db` mode for `Node`: superseded by the call list in item 2b; the old note: the tree + changesets reorg on disk, see item 2 — `Node` must commit the
     pre-state with `st.finalizeBase(genesis.number, genesis.hash)` before `Tree.init`, call
     `st.finalizeBlockAs(number, hash)` instead of `finalizeBlock()` for VALID payloads, and map
     `Tree.checkout`'s `error.ReorgTooDeep` to an answer instead of an internal error; today everything is in
     memory and every block's arena is kept);
     pruning below finalized; `eth_` methods a CL actually uses beyond these (`eth_getBlockByNumber` exists;
     `eth_syncing`, deposit-contract logs pre-Electra are not needed post-Prague); WebSocket/IPC transports.
5d. ✅ **User JSON-RPC (`eth_`/`net_`/`web3_`, 11-08, agent 22)** — `src/rpc/eth.zig` (methods + edge cases in its
   header comment: the single source of truth), `src/rpc/call.zig` (message execution for eth_call / estimateGas /
   createAccessList), `src/rpc/chaindata.zig` (receipts + tx lookup interface), `tools/rpctest.zig` (`zest-rpctest`).
   * **Listener**: `server.Server` with `secret = null` (no JWT; same loopback-only rule, `allow_non_loopback` to
     expose) and `eth.handler(node)`; `zest-engine --http [--http-addr 127.0.0.1] [--http-port 8545]`. The user port
     serves only `eth_`/`net_`/`web3_` (engine methods → -32601). The Engine API port forwards every non-`engine_`
     method to the same `eth.dispatch`, so a CL gets `eth_getLogs`, `eth_call`, … there too.
   * **Concurrency**: one lock — every call (both ports, each batch element) takes `Node.mutex`, the Engine API's
     mutex. A reader/writer scheme is not safe as things stand: a historical read moves the shared working `State`
     (`Tree.checkout(block)` then back to the head) and eth_call/estimateGas write to it and roll back
     (`State.rollbackBlock`). Cost: a long estimateGas (~20 executions) or a wide eth_getLogs delays newPayload;
     bounded by `eth.Options` (gas cap 50M / 2^24 under Osaka, ≤ 10,000-block log ranges, ≤ 20,000 logs, ≤ 1,024
     fee-history blocks, ≤ 16 access-list rounds). Making reads concurrent needs read-only state views (a snapshot
     `State` per historical block or LMDB read txns in disk mode) — not done.
   * **Limits** (the user port has no authentication): request body ≤ 5 MiB (`eth.user_max_body`, HTTP 413;
     the Engine API port keeps 64 MiB), batch ≤ 100 requests and JSON nesting ≤ 32 (`eth.user_limits`,
     checked by `jsonrpc.handleLimited` before any method runs: -32600 "batch too large" / "nesting too deep";
     the Engine API port uses `jsonrpc.engine_limits` 1024 / 128; plain `jsonrpc.handle` has none, the fuzz
     oracle's semantics); eth_call / estimateGas gas ≤ `gas_cap` (50M, geth's RPCGasCap; 2^24 under Osaka),
     estimateGas / createAccessList ≤ `call_timeout_ms` (5 s) of wall clock across their runs (checked between
     executions — a single run is bounded by the gas cap only: the interpreter cannot be preempted) and ≤ 16
     access-list rounds; eth_getLogs ≤ 10,000 blocks and ≤ 20,000 results (-32005); eth_feeHistory ≤ 1,024
     blocks. Unit tests: "jsonrpc: limits", "eth: user port over HTTP" (413, batch 101, depth 35), "eth: call,
     …" (gas cap clamps eth_call and estimateGas, timeout 0 → "execution timeout", fee-history cap), "eth: state,
     …" (log range and result caps).
   * **Historical state**: any block in the tree (in memory: snapshot restore + re-execution, then back to the
     head); disk mode (`st.backend != null`): only the block the store holds, else -32000 "historical state not
     available" (unwinding the store for a read would be wrong).
   * **Receipts / tx lookup interface** (`chaindata.ChainData`, vtable): `putBlock(block, receipts)` (importer,
     newPayload VALID, side blocks too; receipts = consensus encodings, i.e. `State.last_receipts` of the block's
     execution copied into the block's arena), `receipts(ar, block_hash) ?[][]u8`, `txLocations(ar, tx_hash)
     [](block, index)` (all blocks holding the tx; the RPC picks the canonical one via its number → hash index over
     the tree). `chaindata.decodeReceipt` decodes an encoding (status, cumulative gas, bloom, logs).
     Implementations: `Mem` (in memory, slices into the node's block arenas: what `Node` uses) and `ChainDb`
     (over `chaindb.Reader.of(db)`: `receipts` = `Reader.receipts`, `txLocations` = `Reader.txLocation` (canonical
     only), `putBlock` a no-op because `Tree.commitBlock` stores the receipts in the block's transaction). `ChainDb`
     compiles and is not wired: `Node` has no `--db` mode yet (item 2b); when it gets one, set
     `node.chain = node_chaindb.chainData()` and keep the rest (headers/bodies still come from the tree).
   * **No change to block execution**: receipts come from `State.last_receipts` (main's chain-DB work). Additive
     outside src/rpc: `evm/transaction.zig` `applyAuthorization` made `pub` (eth_call with an authorizationList);
     `tools/engine.zig` `--http*`; `server.Options.secret` is now optional (`?jwt.Secret`); `jsonrpc.RpcError` got
     `message` (override) and `data` (raw JSON, e.g. the revert data of error 3) + codes 3 / -32001 / -32005.
   * **Engine API (also here)**: `engine_newPayloadV2` (Shanghai) and `engine_newPayloadV3` (Cancun) next to V4
     (V2 ⇔ Shanghai, V3 ⇔ Cancun, V4 ⇔ Prague/Osaka, else -38005; all through `payload.newPayloadIn`), listed in
     exchangeCapabilities; block/header objects are fork-correct: Shanghai (17-field, `no_blob_fields`) omit
     blobGasUsed / excessBlobGas / parentBeaconBlockRoot / requestsHash, Cancun (20-field, `no_requests_hash`)
     omits requestsHash (unit test "eth: header fields per fork").
   * **Tests**: unit (`eth:` ×4, `chaindata:` ×2, `call:` ×2) on a 3-block chain built through the Engine API
     (contract deploy + transfer, a store-and-log call, an empty block, a pooled tx): every method incl. tags,
     EIP-1898 objects, unknown block → null / -32000 / -32001, bad params → -32602, pending nonce, receipts
     (contractAddress, cumulative gas, effectiveGasPrice, logs, per-tx bloom), getLogs filters + range errors +
     -32005, eth_call revert → 3 + data + "execution reverted: assert(false)", INVALID → -32000, overrides
     (stateDiff, state, balance), estimate (21000 shortcut, E succeeds and E−1 fails, revert → 3, balance cap),
     createAccessList (recipient excluded but its slot listed, revert error string), gasPrice/maxPriorityFee/
     feeHistory (rewards, next base fee, percentile errors)/blobBaseFee, the state root unchanged and `at == head`
     afterwards, plus one test over real HTTP (127.0.0.1:48800–48809, batch, engine method refused).
     **`zest-rpctest`** (see its header): `osaka/` (1,362 cases, 2 workers, ~3 min): **1,362 / 1,362**;
     58,817 HTTP requests, 1,362 server start/stops; 23,857 accounts (+ 92,318 slots) checked at `latest`, 23,185 `pre`
     accounts at `earliest`; 1,375 blocks, 1,671 txs / receipts (receipts root, blooms, gas and status/logs vs
     re-execution all equal); estimateGas answered 1,432 times (25 errors: reverts / halts at the cap), eth_call at
     the estimate succeeded 1,432 / 1,432, at estimate − 1 failed 1,414; 18 non-monotone (estimates near the 2^24
     cap or with 63/64 subcalls: a lower limit also succeeds — gas-dependent execution, not an estimator bug;
     `--verbose` lists them). Logs: 0 in `osaka/` (the full run covers prague/ deposits etc.). After every case the
     node's state root = the head's and `at == head`. **Whole `blockchain_tests_engine` (Osaka, 2 workers, ~12 min): 21,686 / 21,686**;
     753,337 HTTP requests, 21,686 server start/stops; 295,036 accounts (+ 1,629,537 slots) at `latest`, 278,610 `pre`
     accounts at `earliest`; 22,889 blocks, 24,785 txs / receipts (receipts root + blooms + gas vs header, status /
     gas / logs vs re-execution), 1,951 logs (`eth_getLogs` over each chain = the receipts' logs); estimateGas
     answered 20,088 (2,063 errors), eth_call at the estimate succeeded 20,088 / 20,088, at estimate − 1 failed
     13,037 and succeeded 7,051 times. Those 7,051 are not counted as failures: like geth, the search's lower bound
     is the gas used at the cap − 1, and when execution is gas-dependent (a subcall that is forwarded all gas and
     burns it, a GAS check) a lower limit also succeeds, so the answer is safe but not minimal; they were not
     classified one by one (the `osaka/` sample: estimates next to the 2^24 cap).
     Stable fixtures (EEST v5.4.0) under the older rules, through newPayloadV3 / V2: **Cancun 17,745 / 17,745**
     (475,994 requests; 173,926 accounts + 247,986 slots; 18,865 blocks, 19,022 receipts, 5,712 logs; 15,820
     estimates, all callable at E, 8,956 fail at E − 1, 6,864 non-monotone) and **Shanghai 1,849 / 1,849** (40
     ParisToShanghai unsupported; 3,079 blocks, 2,807 receipts, 240 logs; 1,537 estimates, 183 non-monotone). The
     runs use the user port's limits (5 MiB, batches split at 100, depth 32).
     **Found by it:** the estimateGas plain-transfer shortcut returned 21,000 without executing when the recipient
     has no code — wrong for a precompile (ecrecover with no input needs 24,000: 24 `test_gas_diff_pointer_vs_direct_call`
     cases failed `eth_call` at the estimate); like geth it now runs at 21,000 first and falls through to the
     search when that fails (unit test: estimate to 0x…01 = 0x5dc0).
   * **rpc-compat**: the execution-apis `tests/` (fetched 11-08 as a tarball into `/home/eth/zest-vectors/rpc-compat/dl/`, 272 `.io`
     files) run against hive's test chain (`chain.rlp`, 60 blocks + `genesis.json`): Frontier→London PoW blocks 1–35,
     merge at 36, Shanghai 390, Cancun 420, Prague 450, Osaka 480, BPO1/2, **Amsterdam 570** (blocks 58–60). zest
     cannot import it (no pre-Cancun or Amsterdam rules), so the golden answers are **not applicable** as such.
     What was run instead (`compat.py` in the agent scratch dir, not in the repo): all 127 `.io` cases of the methods
     zest implements against `zest-engine --http` on an Osaka EEST chain (result = exact JSON, error = same code):
     32 / 127 match (the rest name hive-chain blocks/txs/accounts); of 30 cases picked beforehand as independent of
     the chain (unknown hashes / accounts → null / zero / "0x", storage-key and log-range errors → -32602, eth_syncing,
     net_listening, unfunded-sender calls) **27 / 30** match; the 3 others (`estimate-simple-transfer`,
     `estimate-unfunded-sender`, `create-al-unfunded-sender`) expect 15,000 gas for a plain transfer, i.e.
     Amsterdam's lower intrinsic cost — 21,000 is right for zest's Osaka chain. Field sets of blocks / txs (all five
     types) / receipts / logs were taken from those goldens (incl. `blockTimestamp` on logs and txs, `yParity`).
   * Mutations: (each in `src/rpc/eth.zig`; unit tests `eth:` + `zest-rpctest` on `osaka/eip7939_count_leading_zeros` +
     `osaka/eip7825_transaction_gas_limit_cap` = 638 cases): state reads at the parent's state → 1 unit test, 621 / 638
     cases; estimateGas returning the lower bound → 1 unit test, 618 / 638 (the rest: plain-transfer shortcut or no
     answer); receipts' `cumulativeGasUsed` + 1 → 1 unit test, 621 / 638 (receipts root / gasUsed checks; the
     survivors have no receipts).
   * Open: ~~eth_getProof / debug_* routes~~ (✅ item 5g), ~~eth_simulateV1, filters/subscriptions (eth_newFilter, WebSocket)~~ (✅ item 5h),
     txpool_*, a bloom index for long log ranges (today: per-block header bloom), receipts expiry, concurrent reads,
     `eth_call` failure reasons (the interpreter reports only "failure": the message says "execution halted (out of
     gas or an invalid operation)" where geth names the halt), state-override code is copied into the state arena
     (grows with repeated overrides until the node exits).
5e. ✅ **One `zest` node binary: persistent Engine API node, CL-driven sync, ops (11-08, agent 32)** — `src/node/`
   (`node.zig` wiring + lifecycle, `sync.zig` sync driver, `log.zig`, `metrics.zig`, `discovery.zig`, `synctest.zig`),
   `tools/zest.zig` (CLI, replaces the `src/main.zig` stub), `tools/nodetest.zig` (`zest-nodetest`), disk mode of
   `src/rpc/engine.zig` `Node`. How to run: README "Running a node".
   * **`Node.openDisk`** (exactly the 2b list): the caller opens `statedb.Db`, `st.attach`, `enableTracking`; a
     fresh store gets the base state (`Base.load`: Hoodi's embedded genesis.json, `--genesis`, or an EEST fixture's
     pre-state) + `commitRoot` + `Tree.commitBase`; then `Tree.open` (head / safe / finalized restored). newPayload
     VALID → `tree.commitBlock(b, rlp_len, st.last_receipts, .{})` (one txn); forkchoiceUpdated → `checkout(head)`
     first (`ReorgTooDeep` → **-38006**, nothing changed), then `setForkChoice` (`InvalidForkChoice` → -38002,
     `StateStore` → internal error); a safe / finalized hash that is canonical but below the tree's root (e.g. the
     node finalized further during a sync) is mapped to the root — finalization never moves back. A side payload
     whose fork point is out of reach → **ACCEPTED**. Block arenas of disk-mode imports are freed once the tree drops
     the block (`freePrunedArenas`). User RPC: `chain = chaindata.ChainDb` (receipts, tx index), blocks / headers /
     canonical hashes below the tree's root from `chaindb.Reader` (`Node.blockNode` / `headerOf` / `canonicalBelow`,
     a per-call cache of ≤ 64 decoded blocks; `eth.zig`'s `n.tree.get/header` became those), `earliest` = the chain
     DB's base, `eth_syncing` / `net_peerCount` from the node (`sync_highest`, `peer_count`).
   * **Threads and the one lock**: every Engine API / user RPC call and every block the pipeline executes runs under
     `Node.mutex` (`enter` / `leave`; the pipeline via the new `pipeline.Options.lock` hook, per block). `leave` runs
     `on_leave` (publishes the head for p2p Status / metrics), then **closes the LMDB write transaction**
     (`closeTxn`: abort if clean, `rollbackBlock` if a rejected block left writes): `Db` keeps one write txn open
     lazily and it is bound to the thread that began it, and calls arrive on different connection threads. (The
     first version closed it before `on_leave`, whose header read re-opened a txn on the RPC thread → the next
     thread's `mdb_txn_begin` waited forever on LMDB's writer mutex.)
   * **SYNCING state machine** (`src/node/sync.zig` header has the diagram). `--sync-target cl` (default): the Engine
     API tells the driver (`Node.sync_hook.target`, called under the lock) about an fcU head it does not have, or the
     parent (number − 1) of a newPayload whose parent is unknown — that payload is **kept** (`Node.pending`, ≤ 64) and
     imported by `drainPending` once its parent exists (after every VALID import, at every fcU, by the driver after a
     job). Driver job: (1) **skeleton** — GetBlockHeaders by hash, reverse, from the target, one request at a time,
     each answer checked by hash linkage (the CL vouches for the head: no two-peer rule), until a header's parent is
     in our tree; a target whose chain meets ours below the tree's root → job fails (`TargetForksBelowFinalized`);
     (2) if `skeleton_max` (65,536) headers are walked without linking: **forward** — the existing downloader (by
     number, two-peer confirmation) to lowest − 1, whose executed tip must be the lowest walked header's parent
     (else `PeersChainDiffersFromCl`); (3) **bodies** — the link block becomes the head (checkout + setHead: a reorg
     if needed), `pipeline.resync()`, GetBlockBodies (128 per request, ≤ 4,096 ahead, verified against the headers,
     empty bodies not fetched) fed in order to the pipeline (backpressure = `room()`); (4) **executing** — until the
     pipeline head is the target, then `drainPending` → the kept payloads become VALID, the next fcU is VALID. A newer
     target during (1) restarts the walk from it; during (2)–(4) it is the next job. `--sync-target latest` (no CL):
     the downloader with its `last` raised to the highest eth/69 `latest` any session announces (the pre-node
     behaviour). Pipeline hooks (small, in `sync/pipeline.zig`): `Options.lock`; a block already in the tree
     (imported meanwhile by the Engine API) is made the head and skipped; with `lock`, a parent ≠ `at` is checked out
     instead of `NotOnHead`; `resync()` (restart `put` at the tree head when nothing is queued); `queued()`.
   * **History expiry hooks** (agent 28's chain DB v4): `--history full|postmerge|keep-last:N|since:N` →
     `Tree.open(.{ .chain = … })`; while idle the main loop runs `tree.expireHistory(64, 16384)` batches until
     `done()`; p2p Status / BlockRangeUpdate `earliest` = `Reader.historyRange().earliest`; GetReceipts: `ChainView`
     now returns the eth/68 consensus entry (`Reader.receipts` → `encodeReceipts`, blooms recomputed; v4 stores the
     eth/69 form, which `serve.receipts69` derives back), an expired block is left out (the answer stops there);
     user RPC: a `HistoryExpired` read sets `expired_hit` → **4444** "pruned history unavailable" for
     eth_getBlockBy*, eth_getBlockReceipts, eth_getLogs, tx-by-block-index / count; expired tx lookups → null.
     Not exercised beyond unit tests (no expiry policy in the node tests yet).
   * **Ops**: SIGINT / SIGTERM → stop the RPC servers (no new calls; in-flight ones finish, threads joined) → sync
     driver → discovery + peer manager (Disconnect) → pipeline (the block being executed is committed, the queue
     dropped) → metrics → `Node.destroy`, `Db.close` (overlap mode: waits for the background fsync, removes the
     unsynced marker) → "stopped cleanly …" with head / state root; a second signal = immediate exit. On open, `db
     opened … clean=true|false` (false = the unsynced marker was left: the store was rolled back to its last durable
     commit). Logs: `TIME LEVEL component message key=value…` on stderr (`log.zig`, `--log.level`). `/metrics`
     (loopback only): `zest_head_number`, `zest_head_timestamp_seconds`, `zest_safe_number`, `zest_finalized_number`,
     `zest_tree_blocks`, `zest_engine_pending_payloads`, `zest_txpool_transactions`, `zest_sync_blocks_total`,
     `_txs_total`, `_gas_total`, `_exec_seconds_total`, `_commit_seconds_total`, `zest_sync_queue_blocks`,
     `zest_sync_rate_blocks_per_second`, `zest_sync_highest_block`, `zest_sync_state{state}`, `zest_sync_jobs_total`,
     `_jobs_failed_total`, `zest_p2p_peers`, `_dialing`, `_candidates`, `_dials_total`, `_sessions_total`,
     `_tcp_in_bytes_total`, `_tcp_out_bytes_total`, `_served_requests_total`, `zest_engine_new_payload_total`,
     `_forkchoice_updated_total`, `zest_engine_payload_status_total{status}`, `zest_rpc_requests_total{method}`,
     `zest_rpc_errors_total{method}`, `zest_rpc_duration_seconds_sum/_count{method}` (time incl. waiting for the node
     lock), `zest_rpc_http_requests_total`, `zest_rpc_unauthorized_total`, `zest_rpc_user_http_requests_total`,
     `zest_db_size_bytes` (LMDB pages in use), `zest_db_map_size_bytes`, `zest_log_lines_total{level}`,
     `zest_uptime_seconds`. `--cores` = `sched_setaffinity` before any thread starts.
   * **Tests**: (a)/(b) `zest-nodetest --zest zig-out/bin/zest --scratch DIR [--cases N] [--kill term|kill]` (header
     of `tools/nodetest.zig`): the real binary, `--fixture` + `--datadir`, HTTP + JWT on 127.0.0.1:48900–48902,
     payloads + fcUs, stopped part-way, restarted, finished, every `postState` account checked over `eth_*`, restarted
     again (byte-identical latest block, same accounts). Results (11-08, ReleaseFast, Osaka develop, first 20 runnable cases with ≥ 2 VALID
     payloads, one per file): **SIGTERM mid-replay 20 / 20** (40 restarts, 6,334 HTTP requests, 706 accounts + 3,410
     slots checked after restarts, every reopen `clean=true`); **SIGKILL at a random request 20 / 20** (40 restarts,
     6,362 requests; 8 reopened one commit behind — the overlapped fsync lost the last commit, never more; 12 killed
     between a newPayload and its forkchoiceUpdated). No process, datadir or listener left afterwards.
     (c) unit test "sync: CL targets beyond our chain …" (`src/node/synctest.zig`): two scripted RLPx peers with blocks
     0..300 of a real chain, the node at genesis on disk: fcU(200) → SYNCING → 150-header walk + forward sync to the
     walk's bottom + bodies → VALID, `eth_blockNumber` 0xc8; newPayload(301, parent unknown) → SYNCING, kept; fcU(301)
     → SYNCING; walk 300..201 (linked at 200) → executed → 301 imported from the kept payload → newPayload / fcU VALID,
     head 301, state root = block 301's, `chaindb.verify`, every canonical hash, a block below the tree's root served
     by `eth_getBlockByNumber` from the chain DB. Also: `log:` (line format), `metrics:` (GET /metrics, 404,
     non-loopback refused), `node:` (embedded Hoodi genesis hashes to Hoodi's), `discovery:` (enode parsing).
   * **Live Hoodi (11-08, no CL, `--sync-target latest`, outbound only, ≤ 8 dials at once, ≤ 10 sessions, ≤ 600
     dials per run, EIP-1459 list (334 ENRs) + discv4; DB = a sparse copy of `agent26-db` in `zest-vectors/agent32-db`;
     `taskset -c 18,22`)**: run 1 (720 s) opened at 102,800 (`clean=true`, 0 restored-tree repair) and synced to
     **111,866** (9,066 blocks, 12.6 blocks/s average; 24–25 blocks/s in the first 3 min, then 6–12 blocks/s with the
     executor's queue full: execution-bound — the pipeline measured 320 Mgas/s exec over the first 5,414 blocks —
     and the host's live Lighthouse was using ~90 % of core 22 at the time); SIGTERM → "stopped cleanly" in 1.5 s
     (RPC servers, driver, p2p Disconnects, pipeline, store) exit 0. Run 2 (300 s) reopened `clean=true` at
     **111,866** (the same head and state root as the shutdown line) and continued to **114,214** (2,348 blocks,
     7.8 blocks/s; 169 Mgas/s exec), SIGTERM, exit 0. `eth_syncing` answered `{startingBlock, currentBlock,
     highestBlock ≈ 3.97 M}`; peers 3–4 Geth/Nethermind; 400 + 236 dials; 0 requests served (we are 3.8 M blocks
     behind). DB 2.4 → 2.6 GB used.
   * **Mutations** (Debug, `zest-nodetest`): restart re-initialises from genesis instead of reopening the tree (`fresh`
     always true) → the restarted node cannot open the datadir, 0 / 2; SIGTERM not handled → "did not exit normally
     after SIGTERM (signal TERM)", 0 / 2; SIGTERM handled but the store never closed (`exit(0)` before `Db.close`) →
     "reopen after SIGTERM was not clean (store needed repair)" (the overlap-sync marker was left: rollback on open),
     0 / 2; unmutated 2 / 2.
   * **Gates at commit** (taskset -c 18,22, merged with main c923f10): unit tests pass; blocktest `--witness`
     21,667 / 21,667; blocktest `--db --cold --verify-root --unwind` 21,667; enginetest `--verify-root --negative`
     21,686; rpcreplay 21,686 + `zest-engine` 20 / 20; rpctest 21,686; zest-import mainnet-50 ok 50; zest-nodetest
     SIGTERM 20 / 20, SIGKILL 20 / 20; 0 zmm instructions. The user-port HTTP unit test now binds port 0 (a fixed
     48800+ range collided with other agents' tests).
   * ✅ **Proofs / tracers wiring** and ✅ **Blob pool wiring**: done, item 5g (`--http.api …,debug` on `zest`).
   * Open: an inbound listener (Sam's call), discv5, eth/68-only peers in `latest` mode (no number in their Status),
     a reorg of the forward-synced part when the CL's chain differs from the peers' (today: job fails), payload
     building / blob pool unchanged, `zest-engine`
     stays the in-memory fixture server (rpcreplay's `--node` gate).
5f. ✅ **Cores of `eth_getProof` and `debug_trace*` (11-08, agent 34; no RPC routes — the RPC owner wires them)**.
   * **Proofs (EIP-1186), `src/proof.zig`**: `prove(ar, st, addr, slots) !AccountProof` (disk when `st.backend`, else
     memory), `proveMemory` (the State's incremental tries: `mpt.Trie.prove`, root first, hash-referenced nodes + the
     root, geth `Trie.Prove`; a state without tries builds temporary ones; witness mode proves from the witness nodes),
     `proveDisk` (`statedb.Db.proveAccount` / `proveStorage`: the root walk runs with the key as the only "changed"
     key overlaid with its *current* value, so it descends exactly the records on the key's path, emits every subtree
     off the path as an opaque item and the small subtree around the key as flat leaves; each node on the path is then
     rebuilt with `bld.Builder.node` at its depth — works for any `record_min`, i.e. when records stop above the key).
     Absent account → exclusion proof, balance/nonce 0, empty code hash + storage root, its slots 0 with `[]` proofs;
     absent slot → exclusion proof; empty trie → `[]`. `verifyProof(root, key, proof)` / `verifyAccount(root, &r)`: an
     independent verifier (no `NodeMap`, no `mpt.lookup`; strict: element i must be the i-th hash-referenced node,
     every element used). `writeJson(w, &r, key_strings)` = geth's object (keys echoed as the request spelled them).
     Tests: "proof: memory and disk proofs identical…" (record_min 2/4/16/64, 3–300 accounts, 12 rounds): **1,468
     account proofs (96 exclusion), 26,072 slot proofs, 76,066 nodes, memory = disk byte for byte, all verified; 6,338
     mutated proofs rejected** (node dropped at the end / in the middle, value changed, storage node dropped). Real
     data: `zest-blocktest --prove` proves every pre/post account of each EEST chain (+ 2 absent, + every fixture slot,
     + 2 absent slots) at the final head and checks it against the head's state root and `postState`: Osaka 21,667
     cases, **338,242 account + 2,304,843 slot proofs verified** in memory, on disk (`--db --cold`, record_min 64) and on
     disk with `--record-min 2` — 0 failures.
   * **Tracer hooks, `src/evm/interpreter.zig`**: `Evm.tracer: ?*const Tracer` (vtable: `tx_start`, `tx_end`, `step`,
     `step_end(depth, cost, fault)`, `enter`, `exit`, `log`). `execute` runs `run(fork, traced=true)` only when a tracer
     is set (a second comptime instantiation; the untraced one is unchanged). Per step: pc, op, gas before, depth,
     stack, memory, return data; its cost = gas before − gas at the next step of the frame, except CALL* (cost fixed when
     the child gas is deducted: geth includes the forwarded gas, not the stipend) and CREATE* (static + dynamic, not the
     forwarded gas). Faults geth records on the step: out of gas (cost = charged so far + the failed charge, from
     `trace_oog`, written only by the traced `chargeT` and by `Frame.useGas` when a tracer is set), stack under/overflow
     (static cost, geth's text with lengths), undefined opcodes (zest's stack check fails them: reclassified as invalid
     opcode, cost 0). Frames: `Evm.call`/`create` → `callTraced`/`createTraced` (geth's from/to for DELEGATECALL /
     CALLCODE, the would-be CREATE address, create output = deployed code), plus the frames geth enters before its
     depth / balance / nonce checks (in `opCall`/`opCreate`) and SELFDESTRUCT. `transaction.applyTraced(gpa, st, env,
     tx, &tracer)` (OnTxStart before any state change; OnTxEnd with the receipt's gas used). Historical txs:
     `chain/trace.zig` `traceTx(gpa, ar, cfg, st, block, hashes, base, index, &tracer, &call_tracer.log_base)` on the
     parent state (block-start system calls + txs 0..i-1 untraced), then `State.rollbackBlock`.
   * **Zero cost when off**: `instructions:u` of `zest-import mainnet-50 --repeat 4` minus `--repeat 1` (taskset 36,38):
     base 50,476,578,044, with the hooks 50,483,330,257 → **+0.013 %** (≤ 0.1 % required). Found by measuring: a
     thread-local store on `chargeGas`'s failure path alone cost **+2.8 %** (the TLS address in all 13 inlined sites
     upset `run`); it now lives only in the traced instantiation.
     After merging agent 29's threaded dispatch (labeled switch, `continue :dispatch` per opcode): the step hook sits
     at the top of each `inline else` prong (`if (traced)`), `run` needs `@setEvalBranchQuota(4000)`; against agent 29's
     binary 48,194,790,107 → 48,201,544,303 (**+0.014 %**).
   * **Tracers, `src/evm/tracer.zig`** (geth master 2026-11 JSON): `StructLogger` (enableMemory, disableStack,
     disableStorage, enableReturnData, limit; storage captured on SLOAD/SSTORE steps without a fault, cumulative per
     contract; `refund` from the state), `CallTracer` (onlyTopCall, withLog; error / revertReason via geth's
     `UnpackRevert` incl. Panic codes; failed frames' logs cleared; log index block-wide via `log_base`),
     `PrestateTracer` (diffMode, disableCode, disableStorage, includeEmpty; lookups of a step that faults are dropped,
     like geth's OnOpcode with err). Op names = geth's table (incl. EOF / Amsterdam names).
   * **Goldens**: `zest-tracetest` over go-ethereum's `eth/tracers/internal/tracetest/testdata` (fetched 11-08 as a
     tarball into `/home/eth/zest-vectors/tracetest/`, 62 cases in call_tracer, call_tracer_withLog,
     call_tracer_legacy, prestate_tracer, prestate_tracer_with_diff_mode, prestate_tracer_legacy). **Applicable =
     genesis config activates Shanghai+ at the context's time: 7 / 7 pass exactly** (call_tracer/blob_tx,
     prestate_tracer/{7702_delegate, blob_tx, create_create, setcode_tx}, diff_mode/{eip7702_deauth, suicide_cancun}).
     The other 55 are Frontier…London (pre-Berlin gas, pre-EIP-158 nonces): `--all` runs them as Shanghai — 10 / 42
     (non-legacy) match exactly; `--all --ignore-gas` (gas / gasUsed / balance not compared): **37 / 42**, the 5 others
     differ only by the post-EIP-158 nonce 1 of created contracts (the fixtures predate EIP-158). The 13 `_legacy`
     cases are the old JS tracers' format (not compared). Found by them: CREATE frames had no output (zest's
     `createInner` returns none: now the deployed code); a CALL's pending prestate lookups were lost when the child's
     first step reset them. Struct logger: hand-checked programs (unit tests "struct logger: …", gas worked out by
     hand: SSTORE 22100, warm SLOAD 100, MSTORE + 1 word, CALL = 2600 + forwarded 0x1000, child at depth 2, REVERT
     expansion, SSTORE out of gas (attempted 22100), stack underflow text, undefined opcode name); callTracer nested
     revert with `Error("no")` (gasUsed 66 by hand). Replay: `zest-blocktest --trace` replays every tx of every
     block from its parent state under the callTracer (`traceTx`), rolls back, and checks gas used + status against
     the block's receipts: Osaka 21,667 cases, **24,785 traced replays, all equal to the receipts** (the top call
     frame's gasUsed / error agree with the outcome too).
   * Mutations (11-08, each run, then restored): `proveIn` without the root element → the differential proof test
     fails (and the verifier itself rejects the 6,338 mutated proofs above); struct-logger cost + 1 → both struct-logger
     unit tests fail; callTracer without revertReason → the callTracer unit test fails.
   * Known differences from geth (documented in `tracer.zig`): an opcode failing *inside* (write protection, return
     data out of bounds) reports its static cost; a failing precompile is "out of gas" (geth: its own text for bad
     input); memory-expansion out of gas inside `run` reports the static cost (the expansion is charged in
     `expandMem`, which records nothing).
   * **RPC wiring (owner of src/rpc)** (✅ done 11-08, item 5g; the original plan): `eth_getProof(addr, keys, block)`: state at the block as for eth_getBalance
     (disk: head only), `const r = try zest.proof.prove(ar, st, addr, slots)`, `zest.proof.writeJson(w, &r,
     key_strings)` (keys: geth accepts ≤ 32-byte hex, echoes the input string). `debug_traceTransaction(hash, {tracer?,
     tracerConfig?, enableMemory, disableStack, disableStorage, enableReturnData, limit})`: find the tx's block + index
     (`txLocations`), `tree.checkout(parent)`, build `StructLogger{.ar, .cfg}` / `CallTracer{.ar, .cfg}` /
     `PrestateTracer{.ar, .cfg}`, `const t = x.tracer();`, `chain.trace.traceTx(gpa, ar, &cfg, st, &block, hashes, base,
     index, &t, &ct.log_base or null)`, `st.rollbackBlock()`, `tree.checkout(head)`, `x.writeJson(w)`.
     `debug_traceBlockByNumber/Hash`: the same per index (geth returns `[{txHash, result}]`). `debug_traceCall`: like
     eth_call but through `transaction.applyTraced` (or set `evm.tracer` in `call.zig`).
5g. ✅ **RPC wiring: blob pool → Engine API, proofs + tracers → user RPC, port-0 test servers (11-08, agent 38)** —
   `src/rpc/engine.zig`, `src/rpc/eth.zig`, `src/rpc/debug.zig` (new), `src/rpc/call.zig`, `src/rpc/server.zig`,
   `src/chain/trace.zig` (`blockStart`), `src/chain/builder.zig` (Shanghai/Cancun blocks, `system_contract_code`),
   `src/node/node.zig` + `tools/zest.zig` (`--http.api`), `tools/engine.zig` (`--http-api`), `tools/rpctest.zig`,
   `tools/tracetest.zig` (`--rpc`), `tools/nodetest.zig` (disk proofs), `tools/rpcreplay.zig` (ephemeral ports).
   * **Blob pool → Engine API** (edge cases in the engine.zig header): `engine_getBlobsV1` (≤ 128 hashes else -38004,
     -38005 once the head is Osaka, per hash `{blob, proof}` from a v0 sidecar in pool or limbo, else null),
     `engine_getBlobsV2` (`[{blob, proofs[128]}]` or `null` if any hash is missing / only v0), `engine_getBlobsV3`
     (new, in capabilities: same objects, null per missing position; `getBlobsV2Partial`); getPayloadV4/V5
     `blobsBundle` = `Built.blobs` (0x-hex commitments / proofs / blobs, block order); forkchoiceUpdated, after the
     forkchoice is applied: head moved → (memory mode: `tree.checkout(head)` first — setHead alone does not move the
     state) `pool.onNewHead(st, cfg_of_head, head)`; finalized hash changed → `pool.finalize(st, number)` (disk: the
     stored, possibly root-mapped hash). Best effort (logged, the fcU answer is unchanged). `eth_sendRawTransaction`
     unchanged (the pool detects the network form; head's fork passed).
     Test (unit, "engine: blob txs end to end over HTTP …", Engine API with JWT + user port, both on port 0): per fork
     Osaka / Prague, three senders: own-version wrapper (2 blobs), other-version wrapper (Osaka: v0 accepted +
     converted; Prague: v1 refused -32000), own-version (1 blob), canonical type-3 refused; getBlobs before inclusion
     (Osaka V2 = the blobs + 128 proofs, V1 -38005, a missing hash → V2 null / V3 null at that position; Prague V1 =
     blob + proof, V2 null), 129 hashes → -38004; fcU + attributes → getPayloadV5 / V4 (other version -38005): bundle
     counts (n, 128·n / n), blobs = the sent ones in tip order, commitments → the versioned hashes, `blobtx.verify`
     (KZG) passes; getBlobs with those hashes = the bundle; newPayloadV4 with one hash flipped → INVALID, with the
     hashes → VALID; limbo holds the included txs; fcU(head) → still in limbo; Osaka: fcU(finalized = block) → limbo
     freed, V2 null, V3 all null; Prague: fcU back to genesis (reorg) → re-injected into the pool, a new build on the
     genesis carries the same bundle, V1 serves again.
     Mutations (each run, then restored): the memory-mode `poolForkchoice` call removed → the blob end-to-end test fails (limbo / reorg re-injection never happens: expected 0 / 3); the guard's size check disabled → the eth getProof/debug test fails (no -32005). Found by the RPC path: the prestate guard indexed past `pre` after tx end shrank it (geth-style removal of untouched entries) — now clamped; `zest-rpctest`'s traceCall-vs-eth_call check found that eth_call of a create returned `0x` (the untraced create carries no output) where geth returns the deployed code: `call.zig` now returns the created account's code.
   * **`eth_getProof(address, storageKeys, block?)`** (eth.zig): keys as eth_getStorageAt (hex ≤ 32 bytes, else
     -32602; geth's text), echoed as spelled, ≤ `Options.max_proof_keys` (1024); state as the other state reads (memory:
     any tree block, checkout + back; disk: the head only, else -32000 "historical state not available"); on both
     ports (eth namespace).
   * **`debug_*`** (debug.zig header = the contract): only on the user port and only with `--http.api …,debug`
     (`eth.Apis`: namespaces eth / net / web3 / debug, default the first three; a disabled namespace → -32601; the
     Engine API port forwards eth/net/web3 only). `debug_traceTransaction` (canonical tx → checkout parent →
     `traceTx` → rollbackBlock → checkout head), `debug_traceBlockByNumber/Hash` (`[{txHash, result}]`, one pass:
     `chain.trace.blockStart` + `applyTraced` per tx with a fresh tracer, log base from the stored receipts),
     `debug_traceCall` (eth_call's `prepare` / gas cap / overrides via `call.executeTraced`, which also settles the
     refund + tip so prestate diff mode sees them). Config: struct logger fields, `tracer` callTracer /
     prestateTracer (+ tracerConfig), `timeout` (Go duration, can only lower the limit), unknown tracer → -32000
     "tracer not found". **Limits**: a guard tracer wraps the real one — clock every 256 opcodes (abort via the hook's
     error → rollback → -32000 "execution timeout"; also between a block's txs), size after every hook (struct log
     entries ≤ `trace_max_entries` 1 M, bytes ≤ `trace_max_bytes` 128 MiB: the logger's estimate, call frames / logs
     / prestate accounts + code + slots by the guard), the JSON through a capped writer → -32005 "trace too large".
     Disk mode: historical traces → "historical state not available"; traceCall at the head works.
     Unit test "eth: getProof … and debug_* …": proofs verified (`proof.verifyAccount`) at latest / block 1 / absent
     account, key errors, key cap; namespace gate (default off, never on the Engine API port, net off → -32601);
     callTracer = in-process traceTx JSON, gas = receipt; struct logger (SSTORE storage, LOG1); prestate diff (slot 0
     0 → 3); blocks = per-tx traces, empty block `[]`, genesis / unknown errors; traceCall output at latest, with a
     stateDiff override, at block 1, struct logs; caps (entries 3 → -32005 for tx and block, bytes 300 → -32005 for
     callTracer + prestate, `limit` truncates without error), timeout 0 s on an infinite loop → "execution timeout",
     timeout 0 between block txs; state at the head afterwards.
   * **zest-rpctest** (now also, default on, `--no-debug` skips): eth_getProof for every postState account (all its
     fixture slots, keys echoed) + every removed pre account, verified against the head root and = postState, one
     proof at earliest; every tx's debug_traceTransaction(callTracer, withLog) = in-process `traceTx` (byte-equal after
     re-serialization), top frame gasUsed / error = the receipt; every block's debug_traceBlockByNumber = the per-tx
     traces; per case the first tx under the struct logger (gas / failed = receipt, or -32005) and prestate diff mode;
     debug_traceCall output = eth_call for the `--estimates` txs. Results (whole Osaka `blockchain_tests_engine`, 2 workers, 127.0.0.1:49200–49299, ~20 min): 935,388 HTTP
     requests; **316,722 eth_getProof accounts (+854,586 slots) verified** against head roots; **24,784 / 24,785 txs'
     callTracer traces = the in-process replay and the receipts**, 22,888 / 22,889 block traces = the per-tx traces;
     struct logger 20,373 (+17 over the size cap → -32005), prestate diff 20,390, traceCall 21,837. The one block not
     traced is `stStaticCall/static_Return50000_2`: its callTracer JSON is **5,009,200,385 bytes** (measured in
     process), so -32005 is the right answer — that full run reported it as 21,685 / 21,686; the tool now accepts
     -32005 when the in-process reference is ≥ ¼ of the cap (the guard's estimate is checked against it) and counts
     it: that directory then passes 434 / 434 (re-run after the change; the full run was not repeated).
   * **Goldens through the RPC**: `zest-tracetest --rpc` builds a node whose genesis is the golden's alloc (number /
     gas limit / base fee of the context, gas used = target), sends the tx over HTTP, builds the block in process
     (the builder now also makes Shanghai (17-field, no 4788) and Cancun (20-field, no 2935 / requests) blocks — the
     Engine API still builds Prague+ only), imports it via newPayloadV2/3/4 and asks debug_traceTransaction over HTTP:
     **7 / 7** native goldens exact (Shanghai create_create, Cancun blob_tx ×2 + suicide_cancun, Prague 7702 ×3).
   * **zest-nodetest** (disk mode, the real binary): eth_getProof of every postState account at latest verified
     against the latest state root after each restart, and at earliest → "historical state not available". Osaka `osaka/` with `--cases 10 --kill term --port-base 49250`: 6 / 6 runnable cases, 12 restarts, 118 accounts + 466 slots, **118 disk proofs verified**.
   * **Flaky unit tests**: every server unit test binds port 0 and reads `Server.port` back (`server.zig`
     `startTestServer` was 48690–48699; the eth and engine HTTP tests already / now use 0). The 413 check now sends
     only a head declaring 4,9xx bytes > `max_body` 4096 (`Client.sendRaw` + `readResponse`, new): the server
     answers 413 from the declared length and closes without unread request bytes, so it never RSTs (the body-sending
     form depended on the server reading the whole body in one read before closing; the old "expected 413, got 200"
     was the fixed-port collision: another run's server with a 5 MiB limit answered); then EOF is checked.
     `zest-rpcreplay` defaults to ephemeral ports too (`--port-base 0`; `--node` passes `--port 0` to zest-engine and
     reads the port from its "listening on" log line). 30 consecutive runs: `zig build unit` with the rpc filters (eth:, engine:, server:, debug:, jsonrpc:, jwt:, chaindata:, call: — 28 tests), a fresh compile per run, while blocktest / enginetest / buildtest / rpcreplay / nodetest / ReleaseFast builds ran on the same two cores: **30 / 30 runs, 28 / 28 each**.
   * Gates at commit (ReleaseFast, `nice -n 19 taskset -c 18,22`, on 2507c64 + this work): `zig build test
     -Dvectors=…` 225 / 226 — the one failure is `sync.handoff_test` "…follow the head; restarts", a known agent-36
     bug on 2507c64 (not touched here; the coordinator reset main to b8e6bfc meanwhile); blocktest `--verify-root
     --witness` 21,667 / 21,667; enginetest `--verify-root --negative` 21,686 / 21,686; buildtest `--synthetic-blobs`
     21,686 + 240 / 240 VALID; rpcreplay 21,686 / 21,686 + zest-engine 20 / 20 (ephemeral ports); rpctest 21,685 /
     21,686 + the cap case above; nodetest SIGTERM 6 / 6 (osaka/ has 6 runnable files); zest-import mainnet-50 ok 50;
     tracetest 7 / 7 and `--rpc` 7 / 7; 0 zmm instructions.
5h. ✅ **WebSocket, subscriptions, polling filters, eth_simulateV1 (11-09, agent 40)** — `src/rpc/ws.zig` (new: RFC 6455
   handshake / frame decoder / encoder / `Sink` / test client), `src/rpc/subs.zig` (new: `Hub` of subscriptions +
   filters, `Session` per WebSocket connection), `src/rpc/simulate.zig` (new), `src/rpc/server.zig` (WebSocket
   upgrade + per-connection writer thread, `max_conns`), `src/rpc/eth.zig` (methods routed, `userCallApis`, a few
   helpers made `pub`, `writeLogR` with `removed`), `src/rpc/engine.zig` (`Node.subs`, fed by `leave`; pending txs
   from `sendRawTransaction`), `src/rpc/call.zig` (`executeSim`: refund + tip settled, tracer hooks, nonce check),
   `src/node/node.zig` + `tools/zest.zig` (`--ws`, `--ws.addr/.port`, `--ws.api`), `tools/subtest.zig`
   (`zest-subtest`, new), `test/fuzz/net.zig` (`ws` target), `build.zig` (`zest-subtest`; steps `zig build subtest` / `zig build engine`).
   The header comments of ws.zig / subs.zig / simulate.zig are the contracts; the essentials:
   * **WebSocket** (`zest --ws [--ws.addr 127.0.0.1] [--ws.port 8546] [--ws.api eth,net,web3[,debug]]`, default off,
     loopback unless `--allow-non-loopback`): a `server.Server` with `Options.ws` set (never with a JWT secret); a GET
     with `Upgrade: websocket` → 101 (`ws.checkUpgrade` on the raw head, never std.http's HeaderIterator: the
     fuzz-found head-cut bug), bad version → 426, bad key / missing `Connection: upgrade` → 400; POSTs still served
     on that port. Per message (text or binary, fragments reassembled): one JSON-RPC body under the user port's
     limits (batch ≤ 100, depth ≤ 32), messages ≤ 5 MiB (1009 above, checked from the frame header before
     buffering), ≤ 256 connections (`max_conns`, more are closed at accept). Client frames must be masked, RSV = 0,
     known opcodes, minimal lengths, control frames FIN + ≤ 125 bytes (else 1002), text valid UTF-8 (1007); pings
     answered, close echoed, then the socket is shut. Threads: the connection thread reads and dispatches, a writer
     thread drains the connection's `ws.Sink` (responses + notifications). **Backpressure**: responses wait for room
     (the client's own requests), notifications never wait: a queue over 10,000 messages or 64 MiB → the queue is
     dropped and the connection closed with 1008 "subscription queue overflow (slow consumer)"; a writer still
     blocked in a write (peer not reading) is shut down by the next producer after 2 s (`Sink.kick`).
   * **Events** (`subs.Hub.onLeave`, from `engine.Node.leave` under the node lock — Engine API calls, user RPC calls,
     sync-driver steps all end there): head moved → fork point by walking both heads back (≤ 4,096 steps), then,
     oldest block first, every leaving block's logs with `removed: true`, then per arriving block its header
     (`newHeads`, block filters) and its logs (`removed: false`); ≤ 256 blocks per head change (the newest; a sync
     batch jumping further notifies its last 256, without removals if the old head is out of reach). Logs are
     read from the stored receipts (header bloom first). Pending txs: hashes recorded by
     `sendRawTransaction`, flushed at the same `leave` (only RPC-submitted txs: there is no p2p tx gossip yet).
     `syncing`: on change only. No subscriber and no filter → `onLeave` only records the head.
   * **Subscriptions**: `eth_subscribe` `newHeads` / `logs` ({address, topics}; from/to/blockHash → -32602) /
     `newPendingTransactions` (`true` = full tx objects) / `syncing`; ids as geth (0x + 16 random bytes, leading zeros
     trimmed); ≤ 128 per connection (-32005); `eth_unsubscribe` → true / -32000 "subscription not found"; over HTTP →
     -32601 "notifications not supported"; a closed connection's subscriptions are dropped under the node lock
     (`Sessions.close`) before its sink is freed.
   * **Polling filters** (any transport, both ports): `eth_newFilter` (criteria as eth_getLogs; numeric from/to
     bound the logs' block numbers, tags = unbounded, blockHash → -32602), `eth_newBlockFilter`,
     `eth_newPendingTransactionFilter`, `eth_getFilterChanges` (since the last poll, then cleared; log filters get
     the removed logs too), `eth_getFilterLogs` (eth_getLogs on the stored criteria; log filters only),
     `eth_uninstallFilter`. 5 min idle → removed (geth's deadline), ≤ 1,024 filters (-32005), a filter's buffer ≤
     10,000 entries / 16 MiB: past that it is removed and the next poll answers -32005 "filter overflowed" once.
   * **eth_simulateV1** (in-memory mode; disk mode → -32000, see open items): blocks on the base block (default
     latest; gaps filled with empty blocks), number / time / gasLimit / feeRecipient / prevRandao / baseFeePerGas /
     blobBaseFee / withdrawals overrides (difficulty / unknown keys → -32602, order errors -38020 / -38021),
     state overrides per block (`movePrecompileToAddress` → -32602, not supported), the fork's system calls
     (4788 with a zero root, 2935, then 7002 / 7251 and the requests hash), real header commitments (state root via
     the incremental tries, `commitRoot` per block, rolled back at the end) and keccak(rlp(header)) hashes (BLOCKHASH
     in later simulated blocks sees them). Calls run as block transactions (`call.executeSim`: refund to the
     sender, tip to the coinbase, nonce bump; the state carries over to the next call and block); validation:
     nonce -38010 / -38011, the block base fee (EIP-1559 from the parent; 0 without validation) applies to every
     call -38012; both modes: intrinsic -38013, funds -38014, block gas -38015, initcode -38025. Per call:
     returnData, logs (block-wide logIndex), gasUsed, maxUsedGas, status, error 3 (revert, reason decoded) / -32015
     (halt). `traceTransfers`: ERC-20 `Transfer` logs from 0xeeee…eeee for every value transfer (call, create,
     selfdestruct; not delegatecall / callcode / staticcall) in execution order, dropped with a reverted frame,
     not in blooms / receipts (a `call.SimOpts.tracer` that collects logs per frame). Calls → unsigned transactions
     (types 0 / 2 / 3 / 4, v = r = s = 0) for hashes / `returnFullTransactions`. Limits: 256 blocks (incl. fillers)
     and 1,000 calls (-38026), the `gas_cap` budget (50 M) shared by all calls, 2^24 per call under Osaka.
   * **Tests** (unit): `ws:` ×3 (RFC 6455 accept example, handshake checks, fragmented message with an interleaved
     ping, 300-byte 16-bit length, close; 15 malformed streams → the right close code incl. a 2^63−1 length that
     allocates nothing; sink overflow), `subs:` (WebSocket + HTTP on port 0 over a 3-block Engine-API chain: subscribe
     newHeads, logs by address, all logs, pending hashes + full; HTTP block / log / pending filters; three reorgs
     (fcU back to b1 while mining a side chain, back to b3, forward to b5′): 10 newHeads in order, 6 log events with
     the expected removed flags and blocks, pending = the sent tx (hash, and the full object for `[…, true]`); `syncing`:
     true + status when `sync_highest` passes the head, then false; each filter's changes = the subscription's events
     (log JSON byte-equal), drained after one poll, getFilterLogs = the canonical log; unsubscribe; filter cap,
     overflow → -32005 once, expiry; ping → pong, a 5,000-byte message over a 4,096 cap → 1009, an unmasked frame →
     1002; a 200-byte queue → the first notification closes the connection with 1008), `simulate:` (two chained
     blocks with traceTransfers, transfer logs not in the bloom, logIndex across calls, revert / halt results,
     12 error codes, validation success with the parent-derived base fee and full txs, a 3-block gap, state root
     unchanged afterwards).
   * **zest-subtest** (end to end over real sockets, 127.0.0.1 port 0; header of `tools/subtest.zig`): on every
     `tools/sidechain-fixtures.py` pair (A's blocks then B's: each VALID payload becomes the head, so the head reorgs
     from A's tip onto B's branch) a WebSocket client subscribed to newHeads + logs and HTTP block + log filters
     while the chain is imported; expected events from the fixture's parent links alone: newHeads = exactly the arriving
     blocks in order (parentHash checked), logs = per head change the leaving blocks' receipt logs with `removed: true`
     then the arriving ones' with `removed: false` (each JSON-equal to `eth_getBlockReceipts` with only `removed`
     flipped), the filters' changes = the subscriptions' events, a second poll empty, nothing left after unsubscribe /
     close. **Osaka 9,250 / 9,250 cases, Prague 9,312 / 9,312** (`--network Osaka --network Prague`: 18,562 cases = 9,281
     pairs in both orders, 915 files; 2 workers): 18,536 + 18,658 forkchoice updates, 9,250 + 9,312 reorgs (one per case: B's first block forks off A's chain); 18,536 + 18,658 newHeads notifications;
     330 + 330 log notifications, **110 + 110 with `removed: true`** (89 + 89 cases with removed logs — the rest of the
     pairs have no logs on the abandoned branch).
   * **Mutation**: `blockLogs` emitting `removed: false` for leaving blocks → the `subs:` unit test fails
     ("expected true, found false"); built into `zest-subtest`, the Osaka run then fails **89 / 9,250** cases — exactly
     the 89 with removed logs (each "logs[k]: … removed: false … want … removed: true").
   * **Fuzz** (`zest-fuzz ws`, `test/fuzz/net.zig`): generated streams (1–6 messages, 1–4 fragments, pings in
     between, payloads up to 70 KB with 16/64-bit lengths, masks, close frames, caps 1 B – 64 KiB) must decode to
     exactly the sent events or to 1009 at the right frame; mutated / lying-length streams must not panic and stay
     within the allocation budget (8 MiB + 64 × input); the handshake classifier on mutated heads. Campaign (ReleaseSafe,
     seed 40, on the two shared cores while the gates ran): **8,127,808 inputs in 600 s, 0 failures**; the `zig build
     test` smoke run covers the target too. A first build of the target failed to compile only on name shadowing (`ws`,
     `payload` in net.zig), fixed before the run.
   * **eth_simulateV1 goldens** (execution-apis `tests/eth_simulateV1`, 95 `.io` files, against `zest-engine --http` on
     an EEST Osaka genesis; script `simcompat.py` in the agent scratch dir): they were generated on hive's chain
     after Amsterdam (EIP-7708 protocol transfer logs from 0xff…fe, EIP-8037 gas, blockAccessListHash, slotNumber),
     so block numbers / hashes / roots / gas are not comparable; compared: error codes, block count, miner / mixHash
     / baseFeePerGas, per call status / returnData / error code / logs (address, topics, data; 0xff…fe logs dropped,
     or mapped to 0xeeee when the request set traceTransfers). **70 / 95 match.** The 25 others: 11 use
     `movePrecompileToAddress` (not supported: -32602), 14 depend on hive's chain — explicit block numbers next to its
     head 60 (9: 6 where the gap fillers make 60 more blocks here, 3 `empty-with-block-num-set-*` naming blocks this chain
     lacks), BLOCKHASH of a hive block (1), contracts returning the block's number / time / base fee (3), the base fee
     derived from hive's head (1, `empty-validation`). Fixed on the way: equal timestamps are an error (-38021), gap
     fillers are 12 s apart regardless of the next override (two -38021 goldens), nonce checks come before the fee check
     (nonce max → -32603, as geth), a failed call's `returnData` is empty (the revert data is `error.data`).
   * Gates at commit (ReleaseFast, `nice -n 19 taskset -c 18,22`, final sources): `zig build test -Dvectors=…` exit 0
     (11 / 11 steps); blocktest `--verify-root --witness` 21,667 / 21,667; enginetest `--verify-root --negative` 21,686 /
     21,686; rpctest 21,686 / 21,686 (the 5 GB-trace block counted via the cap rule); nodetest SIGTERM 6 / 6;
     zest-import mainnet-50 ok 50; 0 zmm instructions in all 22 binaries.
   * Open: WebSocket on the Engine API port (geth serves it with JWT), `eth_simulateV1` in disk mode (state root
     of simulated blocks needs the in-memory tries), `movePrecompileToAddress`, p2p tx gossip → pending
     notifications, per-IP connection limits, `eth_subscribe("logs")` with history (geth sends none either).
6. Perf: cyclotomic squaring + endomorphism subgroup check in BN254. (ecrecover now libsecp256k1, `src/secp256k1.zig`.)
   Interpreter: the per-op loop is ~30 instructions for ADD (fetch, 8-byte op-table entry, one stack
   compare, gas, jump table); what is left is block-level analysis (static gas / stack bounds per
   basic block, evmone-style — GAS and the dynamic-gas ops then need the not-yet-executed part of the
   block back) or fewer hash-map ops per call/SLOAD/SSTORE in `state.zig`.

7. **devp2p groundwork (M6, 11-07)** — `src/p2p/` (exported as `zest.p2p`), nothing else touched:
   | file | what |
   |---|---|
   | `secp.zig` | node keys, ECDH (raw x via a hash callback), RFC 6979 recoverable sign / recover (libsecp256k1 `ecdh` + `recovery`; one lazily created signing context, the static context for the rest) |
   | `ecies.zig` | RLPx ECIES: concat KDF (SHA-256, counter 1), AES-128-CTR, HMAC-SHA256(sha256(kM), iv‖c‖auth_data) |
   | `rlpx.zig` | `Handshake` (EIP-8 auth/ack with 100–199 B random padding; pre-EIP-8 307/210-byte packets decoded, detected by first byte 0x04), `secrets`, `Session(Mac)` frame codec (generic over the MAC so geth's fake-hash golden frame runs) |
   | `snappy.zig` | Snappy block format, own code: strict decoder (limit checked before allocation), greedy hash-table encoder (64 KiB window) |
   | `proto.zig` | p2p Hello / Disconnect / Ping-Pong payloads, capability negotiation, eth Status (eth/68 and eth/69 layouts) |
   | `forkid.zig` | EIP-2124 fork id + validation (geth semantics incl. `timestampThreshold`), mainnet schedule |
   | `conn.zig` | `Conn` over any `std.Io.Reader`/`Writer`: `initiate`/`accept`, `write`/`read` (msg-id RLP ‖ payload, Snappy after Hello) |
   | `tools/p2p_probe.zig` | `zest-p2p-probe enode://…` / `<ip:port> --pubkey <hex>`: RLPx → Hello → Status → Disconnect, prints the peer |
   | `tools/reth-enode.py` | `sudo python3 -I tools/reth-enode.py`: one read-only `admin_nodeInfo` over reth's IPC socket |
   | `tools/rlpx-testpeer.py` | independent Python RLPx recipient (own Keccak/RLP/ECDSA recovery/Snappy, `cryptography` for ECDH/AES/HMAC), 127.0.0.1 only, one connection: `python3 -I tools/rlpx-testpeer.py 30399` prints its enode, then run the probe against it |

   Vectors in unit tests: EIP-8 Auth₁/₂/₃ + Ack₁/₂/₃ (decrypted with keys A/B: pubkey, nonce, version, extra
   elements), the (Auth₂, Ack₂) secrets from both sides (aes, mac, ingress-mac("foo")), EIP-8 Hello packet,
   go-ethereum `TestFrameReadWrite` golden frame, go-ethereum `TestCreation` mainnet fork ids (38 cases, up
   to BPO2 `0x07c9462e`) + 29 `TestValidation`-style cases, two libsnappy 1.2.2 compressed blobs. The vectors'
   auth signature was not made with RFC 6979, so zest's own signature differs; the test checks it recovers
   to the same ephemeral key instead. Snappy encoder output was cross-checked once against libsnappy
   (126 inputs, 0 rejected; a wrong literal-length mutation → 35 rejected): harness in the agent scratch
   dir (`snap/gen.py` ctypes + `snap/enc.zig`), not in the repo since libsnappy has no headers here.
   Mutations caught by the unit tests: a flipped header-MAC / header-ct / frame-MAC / frame-ct byte
   (BadMac), a flipped handshake ciphertext byte or the wrong static key (BadHandshake), a changed nonce or
   auth byte (secrets / MAC init differ). Code mutations: swapping the nonces in `shared` → the EIP-8
   secrets test fails; dropping the digest XOR from the frame-MAC seed → **passed every test at first**
   (geth's golden frame uses a constant fake hash, the in-memory test is symmetric), now caught by a
   two-frame vector with real keccak MACs produced by `tools/rlpx-testpeer.py`.
   Loopback interop (`zest-p2p-probe` ↔ `rlpx-testpeer.py`, independent Python code): auth/ack, Hello,
   eth/69 Status both ways (zest's Snappy copies decoded by the Python decoder), Disconnect, every MAC checked.
   **Live reth: not completed.** reth (`--max-peers 100` → 33 outbound / 67 inbound) reported 99–100 peers
   (`net_peerCount`, read-only HTTP) throughout; 3 probe runs (11-07) were closed by reth right after TCP
   accept: run 1 `ReadFailed` (RST: reth closed with our unread auth), runs 2 and 3 `EndOfStream` after 0 ms
   (run 3 fired when the count dipped to 98). That is the inbound-capacity rejection that happens before
   ECIES, not a decrypt failure (that would come after reth reads the auth). Did not touch reth's config
   (a trusted-peer entry or a free inbound slot would let it through). Retry when reth has inbound room:
   `sudo python3 -I tools/reth-enode.py` → `zest-p2p-probe <enode with 192.168.86.69:30333>`.
   Probe status: zest's own Status claims a genesis-only node (eth/69: blocks 0..0; eth/68: td 2^34) with the
   Frontier fork id `0xfc64ec04`/1150000, which an up-to-date peer accepts as syncing (EIP-2124 rule 2). The
   probe never answered Ping and sent nothing after Status except Disconnect (fixed in 7b: it now runs on
   `session.Peer`).
   **7b. discv4, eth download, Hoodi (11-08):**
   | file | what |
   |---|---|
   | `enr.zig` | EIP-778 records, "v4" scheme: decode + verify (≤ 300 B, keys strictly sorted, `id`=v4, compressed `secp256k1`, ip/tcp/udp(6), `eth` = `[[hash, next], …]`), `encode` (signs; RFC 6979 so the EIP vector re-encodes byte for byte), text `enr:` form |
   | `discv4.zig` | packet codec (hash check, signer recovery, type, RLP with EIP-8 extras and trailing data ignored, `now` → error.Expired), all six packet types incl. EIP-868 enr-seq, `logDistance`, Kademlia `Table` (k=16, 256 buckets, LRU order, `closest`), `Ip.isPublicV4` |
   | `disc.zig` | `Service`: one UDP socket (`std.Io.net` `bind` + `receiveTimeout`), bonding (ping → pong + their ping answered), `queryNeighbors`, `requestEnrs` (record must be signed by the responder's key), `lookup` (α=3 of the k closest unqueried per round); `max_nodes` cap; contact policy below |
   | `eth.zig` | GetBlockHeaders/BlockHeaders/GetBlockBodies/BlockBodies codecs, `parseHeader` (15–21 fields, so pre-Prague headers too; `chain/block.zig` is Prague-only), `verifyHeaders`, `verifyBody` |
   | `session.zig` | `Peer`: `connectTimeout` (raw Linux non-blocking connect + poll — Zig 0.17's `IpAddress.connect` *panics* with a timeout: "TODO implement netConnectIpPosix with timeout"), `TimedReader` (an `Io.Reader` whose reads go through `io.operateTimeout(.net_read)`; error.Timeout in `readError()`), Hello, Status (genesis-only node; peer validated by EIP-2124 at wall-clock time), `getHeaders`/`getBodies` with request ids; while waiting it answers Ping, answers GetBlockHeaders/Bodies/Receipts/PooledTxs with empty lists, skips gossip, ignores stale ids |
   | `hoodi.zig` | chain/network id 560048, genesis hash, fork times, bootnodes, genesis header builder (Cancun layout) |
   | `tools/p2p_crawl.zig` | `zest-p2p-crawl [--genesis genesis.json] [--out DIR] [--max-nodes ≤200] [--max-secs ≤300] [--dial ≤5] [--headers 1000] [--skip k16,…] [--dial-boot 1] [--recent 1]` |

   Contact policy (`disc.Service`, outbound client): sends only to public unicast IPv4 (RFC 1918, CGNAT,
   loopback, link-local, multicast, documentation ranges refused — so never the LAN, incl. the local reth),
   never to our own external address (learnt from the bootnodes' Pong `to`), and answers a packet only if
   it comes from the exact endpoint of a node we pinged first (`accept_unsolicited` is for tests). The crawl
   tool dials one TCP connection at a time. Probe gaps from 7 closed: Pings answered (`--hold`), read
   deadlines via `std.Io`, Hoodi Status with `--hoodi`.

   Vectors / tests: the five EIP-8 discovery packets (ping v4 + v555, pong, findnode, neighbours: every
   field), EIP-778 record (decode, node id, signature bytes, byte-exact re-encode), round trip of every
   packet type, table vs brute-force sort, loopback 3-node discovery (bond, Neighbors, ENR, lookup),
   unsolicited-ping test, eth codec + chain/body checks, a session against a scripted RLPx peer over
   loopback TCP (Ping, unservable request, gossip, stale id, headers, 300 ms timeout), Hoodi fork ids
   (genesis `0xbef71d30`/next Prague, Prague `0x0929e24e`). Input mutations: every flipped hash byte →
   BadHash; any flipped byte after the hash (hash recomputed) → never the signer; expiry +1 s → Expired;
   every flipped ENR byte → rejected; every flipped body byte → rejected; forked header → BrokenChain.
   Code mutations (each caught): hash check removed (discv4 mutations test), ENR signature check removed
   (ENR mutations test), parent-link check removed (header chain test), withdrawals-root check removed
   (body test), expiry check removed (discv4 mutations + round trip), private-IP filter removed
   (unsolicited/contact test). Loopback interop with `tools/rlpx-testpeer.py` still passes.

   **Hoodi parameters:** from eth-clients/hoodi `metadata/genesis.json` + `enodes.yaml` (fetched 11-08):
   chain id 560048, genesis time 1742212800, Shanghai/Cancun at genesis, Prague 1742999832, Osaka
   1761677592, BPO1 1762365720, BPO2 1762955544. `zest-p2p-crawl --genesis` recomputes the state root of
   the 335-account alloc (`0xda87d7f5f91c51508791bbcbd4aa5baf04917830b86985eeb9ad3d5bfb657576`) and the
   genesis header hash `0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b` (match).
   ForkID now: `0x23aa1351`, next 0 — the same as the ENR `eth` entry of EF bootnode dcl1; 11, 5, 20
   and 7 ENRs per run carried it (dcl1 included; the runs overlap). (The most common other ids: `0x22d523b2`, mainnet `0x07c9462e`,
   `0x62ebcfaf`, `0xd38cc282`, which have not been identified.)

   **Live runs (11-08, 4 runs, our node key random per run):** 6 bootnodes → 5 bonded (the Lodestar one
   never answered UDP); 200 nodes seen after 34–51 s (3–4 lookups), 98–181 bonded, 47–165 ENRs (0–1 bad),
   5–20 current-Hoodi nodes with a TCP port per run. Dialled 5+4+5+5 = 19 (sequentially, 18 distinct
   Hoodi ENR nodes + the Lodestar bootnode): **every Hoodi peer completed the RLPx handshake and then sent
   `Disconnect(too_many_peers)`** as its first frame; the bootnode closed TCP (EndOfStream). Run 4
   picked the newest ENR seqs (recently restarted nodes): same result. So no Hello, client id or Status from a
   real peer yet, and headers 0..1,000 were **not** downloaded live; download + verification are tested
   only against the scripted peer. Traffic per run: UDP 50–81 KB out / 83–136 KB in, TCP ~2–3 KB each way.
   Retry: `zest-p2p-crawl --genesis …/genesis.json --out DIR` (add `--skip` with the key prefixes
   of full peers from earlier runs); a real client would keep dialling dozens of peers until a slot opens.
   That needs a larger dial budget than this run was allowed (≤ 5 per run).

   **7c. Peer manager + downloader, live Hoodi 0..20,000 (11-08, agent 21):**
   | file | what |
   |---|---|
   | `p2p/peers.zig` | `Manager`: candidate pool (`addCandidate`, public IPv4 only, never `blocked_ip` = our external address), dial scheduler (`tick`), one thread per dial that becomes the session thread, per-peer state (`Slot`: client, eth version, eth/69 range kept fresh from BlockRangeUpdate, score, RTT EWMA, served/empty/timeouts/bad), downloader API (`idlePeers`, `submit`, `waitCompletions`, `report`), `stop` (Disconnect + join every thread), `Stats` (dial outcomes, disconnect reasons received while dialling / in session / sent, traffic) |
   | `p2p/testpeer.zig` | in-process scripted eth peers on 127.0.0.1 (real RLPx/Hello/Status, eth/68 or 69) serving a synthetic chain (every 3rd block 2 typed txs, every 5th a withdrawal) with behaviours: honest, `too_many_peers` after the handshake, silent, broken parent link, wrong tx root, empty answers, truncated answers, slow; `Chain.initFork` = same chain up to N, consistent fork after |
   | `p2p/session.zig` (+) | session-loop primitives: `waitReadable` (poll before a frame starts), `readMsg` (frame deadline), `sendEth`, `sendPing`, `answerUnservable` |
   | `p2p/forkid.zig` (+) | `isChainHash`: any fork hash of a schedule (older Hoodi fork ids are the same chain) |
   | `sync/download.zig` | `Downloader`: header tasks of 192 by number from every idle peer, segments linked from genesis / store head, two-peer confirmation, bodies (128 per request; blocks whose header commits to empty lists are not fetched), in-order commit into a `Store` |
   | `sync/store.zig` | `Store` interface (put / head / get / flush) for the real chain DB to replace; `FileStore` = `blocks.rlp` (block RLPs back to back, `geth export` layout) + `blocks.idx` (48-byte records: offset, length, hash), crash recovery on open; `MemStore` (tests) |
   | `tools/p2p_sync.zig` | `zest-p2p-sync --out DIR [--last 20000] [--max-secs ≤1800] [--max-dials ≤300] [--max-peers ≤10] [--max-dialing ≤8] [--max-nodes ≤5000] [--confirm 1] [--enrs FILE] [--verbose 1]`; `--verify DIR` re-checks a store offline; `--execute DIR --db DBDIR [--genesis FILE]` executes it from genesis; resumes at the store head |
   | `tools/enrtree-fetch.py` | EIP-1459 DNS list → `enr:` lines (root signature + every subtree hash checked; `dig` for TXT): `python3 -I tools/enrtree-fetch.py enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.hoodi.ethdisco.net > enrs.txt` |

   Manager rules: ≤ 8 dials at once, ≤ 10 sessions, ≤ `max_dial_attempts` TCP connects per run, one new dial
   per 250 ms (every 5 s once 3 sessions are up), never the same node within 2 min; Disconnect at Hello/Status
   (in practice always `too_many_peers`) → retry after 2, 4, 8 … 32 min; connect/RLPx failures → 5, 10 min,
   dropped after 3; wrong network/genesis/fork, no shared eth version, an eth/69 range that does not cover
   `need_from..need_to` (crawlers announcing 0..0, history-expired nodes), or bad data → banned. Session thread:
   Ping every 15 s (no Pong in 20 s → drop), answers Ping and GetBlockHeaders/Bodies/Receipts/PooledTxs with
   empty lists, ignores gossip, one request at a time with a 15 s timeout (late answers ignored by id), a frame
   once started must complete in 20 s. Score: served +1 (≤ 50), empty −3, timeout −5 (3 in a row → drop), bad →
   ban; ≤ −20 → evicted; with all slots full and fresh candidates waiting, the worst negative peer is evicted.

   Downloader rules: every answer is verified (`eth.verifyHeaders`, genesis hash for block 0, `eth.verifyBody`);
   bad data → `report(.bad)` (disconnect + ban) and the task is requeued avoiding that peer; empty / timeout →
   requeued (10 s avoid); short answers keep the verified prefix. Segments link from genesis by parent hash. A
   block is **committed only once a second peer agrees**: either a segment from another peer links on top, or
   another peer returns the same hash for the tail's last header (a confirm request whenever the tail is
   unconfirmed and another peer is idle). So the unconfirmed tail is always from one peer: one dissenting peer
   is noted, a second distinct dissenter rolls the tail back (bodies above it dropped, its peer banned) and it is
   refetched; if the tail is confirmed instead, the dissenters are banned. Bodies are fetched ahead of
   confirmation. `--confirm 0` turns the two-peer rule off (single-peer runs).

   Tests (fake peers over loopback TCP, 12 tests, ~8 s): too_many_peers backoff + redial count, Ping keepalive,
   empty answers to peer requests, Disconnect on stop; request timeout → 3 in a row → drop, dial budget held;
   eth/69 range filter → banned; download from 3 honest peers (eth/69 + eth/68 + 50-item truncation) byte-equal
   to the source chain; broken parent links → ban + refetch; wrong tx root → ban + refetch; silent + empty peers
   first → timeouts / empty → reassigned; a consistent fork from block 50 fully linked alone is never committed,
   then rolled back when two honest peers join; resume from a store head; FileStore torn-append / torn-index /
   corrupted-last-block recovery; two chains served in parallel are never joined; `link` without network (fork
   segment links legitimately, an honest segment on top is refused, a second dissenter rolls back).
   Code mutations (each makes a test fail): cross-segment parent check removed → "segments from two chains"
   + "link: … refused"; `verifyHeaders` skipped → "broken parent link"; `verifyBody` skipped → "wrong
   transactions root"; two-peer confirmation off → "three honest peers" + "consistent fork"; too_many backoff
   ignored → "too_many_peers backoff"; request timeout never firing → "silent and empty peers". The first
   version of the cross-segment mutation *survived* (the fork test fed only one chain at a time): the two
   tests above were added for it.

   **Live runs (Hoodi, 11-08; outbound only, no listening TCP port, ephemeral UDP, node key random per
   run, public IPv4 only, our external address blocked; 3 runs, ~12.5 min of live time in total):**
   | run | candidates | dials (distinct) | sessions | served | result |
   |---|---|---|---|---|---|
   | 1 (600 s, discv4 only) | 49 Hoodi ENRs of 3,000 nodes seen (1.6 %) | 126 (49) | 10: 6 `enrscout` crawler (blocks 0..0), 3 Geth, 1 reth v2.9.0 | reth: 43 header batches (8,256 headers, 30 ms RTT) | nothing committed: one peer's tail cannot be confirmed, and the lookahead stalled header tasks so the Geth peers got no work → fixed (confirm requests at any time, bodies ahead of confirmation, range filter) |
   | 2 (82 s, + DNS list) | 326 DNS-list ENRs | 287 (287) | 3: 2 Geth v1.17, 1 reth v2.10 (left at once: too_many_peers) | Geth 331 requests | **0..20,000 committed and verified**; 7 Nethermind turned away for `earliest = 1` → fixed |
   | 3 (37 s, fresh store) | 326 DNS-list ENRs | 129 (129) | 3: Nethermind v2.2.2 (104 requests, then dropped us with too_many_peers after 15 s), Geth v1.17.5 (168), reth (left at once) | 272 requests | **0..20,000 again, byte-identical store** (`cmp` of blocks.rlp/idx) |

   Dial outcomes, all runs (542 dials): Disconnect instead of Hello 298 and right after Status 150 (445 of
   these 448 = too_many_peers), RLPx failed 37, TCP timeout 20 / refused 6, useless range 15 (`enrscout`
   crawlers 0..0, reth/Nethermind/`ethereum-lisp` with expired history), sessions 16, of which 5 served data.
   A serving session ≈ 1 % of dials; clients that gave slots: Geth 6 (3 served), Nethermind 1 (served), reth 3
   (1 served; 2 dropped us at once with too_many_peers), `enrscout` 6. Discovery alone finds Hoodi nodes slowly (~1.6 % of discv4
   nodes carry a Hoodi `eth` entry; 49 in 10 min); the EIP-1459 list `all.hoodi.ethdisco.net` (326 ENRs,
   root signature checked) is what made runs 2–3 fast. Downloaded: blocks 0..20,000, 144,070 txs, 315,231
   withdrawals, 143 empty bodies not fetched, 88,358,667 bytes of block RLP (61 MB on the wire, Snappy),
   tip `0x6e3dcb0e6954d676c1f91df05f85b0dcc1156979dfe08e851de7290fdd23dd33`. Rate: run 3 committed 19,999
   blocks in 13.0 s (~1,540 blocks/s) once two peers were up; one peer delivers ~200 header batches/30 s.
   Re-check offline: `zest-p2p-sync --verify DIR` (genesis hash, every parent link, every body root).
   **Executed:** `zest-p2p-sync --execute DIR --db DBDIR [--genesis /home/eth/zest-vectors/hoodi/genesis.json]`
   runs the stored blocks through the same path as `zest-sync-rpc` (genesis.json → disk state, block 0 of the
   store must equal the genesis header hash; then `decodeBlock` → `validateHeader` → `execute` per block):
   **blocks 1..20,000 downloaded over devp2p all execute with every state root exact** (144,070 txs, 344 Ggas,
   1,147 Mgas/s exec+roots, 300 s on 2 cores; block 20,000 state root `0x01a27f8a…`).
   Notes: (1) peers do give outbound slots, but only a few % of dials — a real node keeps ~300 dials/10 min
   going; (2) Nethermind drops a genesis-only, non-serving peer after ~15 s (too_many_peers), so serving
   headers/bodies and an up-to-date Status will matter for long syncs; (3) no inbound port was needed for this
   range — an inbound port (Sam's approval) would add slots from peers dialling us.

   Open: a listener (inbound slots: needs an open port, Sam's call), discv5 (most Hoodi CL+EL nodes are on it),
   (serving headers/bodies/receipts and the pipelined download → execute → `Tree.commitBlock`: done in 7d), snap/1, header skeleton for long ranges (one peer can feed us a long fork until a second peer
   arrives; bounded by `lookahead`), consolidate ForkID onto `chain/spec.zig`, DNS lists in Zig (today: the
   Python fetcher).

   **7d. One sync pipeline + serving peers (11-08, agent 26):**
   | file | what |
   |---|---|
   | `sync/pipeline.zig` | `Pipeline`: the chain DB as the downloader's `Store` (`put` = enqueue a verified block; `room()` = backpressure; `head()` = executed head before the first put → resume), one executor thread (decode → `validateHeader` → `execute` → `Tree.commitBlock(.make_head)`, header+body+receipts+state in one LMDB txn), fork choice `(head, head−64, head−64)` every 2,048 blocks (prunes the tree + changesets), decoded blocks in per-256-block arenas freed once below the tree root; `failure()` (number, hash, stage, error); `provider()` = `serve.Provider` over `chaindb.Reader.begin` snapshots (`ChainView`); `blockRlp` (stored block → RLP, the base with its empty body) |
   | `p2p/serve.zig` | serving: `Provider` / `View` interfaces, `answer` (GetBlockHeaders / GetBlockBodies / GetReceipts → `[id, [...]]`), limits, eth/69 receipts (`receipts69`), `encodeRangeUpdate`, `MemChain` (tests) |
   | `p2p/peers.zig` (+) | `Config.provider` (Status = our head; answers from the provider; malformed request → `protocol_breach` + ban; a store error → empty answer), eth/69 BlockRangeUpdate when our head moved ≥ `range_update_blocks` (32), checked every `range_update_ms` (10 s); `Stats.served*`, `sessions_by_len` (< 1 min / 1–5 min / ≥ 5 min), `longest_session_ms` |
   | `p2p/session.zig` (+) | `exchangeStatusAt(net, now, head)`: eth/69 `earliest..latest` + head hash, eth/68 best hash = head with the genesis TD (post-merge: difficulty 0 after genesis), fork id of the head |
   | `p2p/testpeer.zig` (+) | `Chain.fromBlocks` (serve real block RLPs), `Options.script` (requests sent after Status, answers recorded), the client's decoded Status and its BlockRangeUpdates in `Stats` |
   | `sync/store.zig`, `sync/download.zig` (+) | `Store.VTable.room` (optional) and the downloader's commit loop stopping at `room() == 0` |
   | `tools/p2p_sync.zig` (+) | `--db DBDIR` pipelined mode (`--serve 0|1`, `--sync overlap|none|full`, `--source DIR` offline feed, `--check-root 1`, `--verify-db 1`), `--export DIR --db DBDIR` (chain DB → block store); caps raised to 600 dials / 5,400 s |

   Pipeline rules (`sync/pipeline.zig` header): the downloader's commit point is the last block *queued*; the queue
   holds ≤ 1,024 blocks / 128 MB (`room()` 0 → the downloader stops committing, header tasks stop `lookahead` =
   4,096 above the commit point, so everything held is ≤ ~5k blocks above the executed head); the executor is the
   only thread that touches `Tree` / `Db` after `start()` (the `Db` write txn is bound to the thread that began it —
   the first version handed a txn opened on the main thread to the executor and hung; `start()` now closes it on the
   caller's thread, `rollbackBlock` if a `commitRoot` re-apply left it dirty); a block failing decode / header rules /
   execution / commit stops the pipeline with the state rolled back to its parent (`failure()`, later `put`s fail).
   Fork choice every 2,048 blocks: `chaindb.prune` scans the whole `blocks` index from the start (O(stored blocks)
   per call — fine at 2,048-block intervals, would not be per block; a `prune` that starts at the previous finalized
   number is the follow-up for `chaindb.zig`). Restart: `Tree.open` (root = finalized or head − 128) → `Pipeline`
   → `Store.head()` = the stored head → the downloader starts at head + 1.

   Serving rules (`p2p/serve.zig` header): ≤ 1,024 headers / bodies / receipt lists per answer, 2 MiB soft limit
   (items added while below it), ≤ 4,096 hashes looked at; headers by number on the canonical chain (skip, reverse,
   u64 overflow → stop), by hash: that header (also a side block), continuing only if it is canonical; unknown
   origin → empty; bodies / receipts in request order up to the first unknown hash (a prefix: reth's semantics; geth
   skips unknown ones); eth/69 receipts `[type, status, cumulative gas, logs]` (no bloom), eth/68 the consensus
   encodings; the base (genesis) is served with the empty body / receipts its header commits to. A malformed request
   = `protocol_breach` + ban; a store error = empty answer. Each answer runs in its own read-only LMDB snapshot on
   the session thread. Status: eth/69 `earliest..latest` = chain base..executed head, eth/68 best = head with the
   genesis TD; fork id of the head (block number + timestamp). BlockRangeUpdate when the head moved ≥ 32 blocks,
   checked every 10 s.

   Tests (`zig build test`): `serve` unit tests on an in-memory chain (2,000 headers / 1,500 bodies: by number,
   skip, reverse, beyond head, limit 0, skip overflow, the 1,024 cap, the byte limit, by hash canonical / unknown /
   side block, every header = the canonical hash of its number; bodies in order, unknown hash → prefix / empty,
   1,024 cap, 2 MiB cap; receipts eth/68 = stored entry, eth/69 layout field by field; malformed requests →
   BadRequest; range update payload). Pipeline tests on a real chain (300 withdrawal-only Osaka blocks sealed on an
   independent in-memory state, served by two scripted RLPx peers via `Chain.fromBlocks`): from genesis with queue 8
   / chunk 8 / fork choice every 16 → stopped abruptly at ≥ 120 executed (queue dropped) → reopen → `Tree.open`
   restores the head, `Store.head()` = it, sync to 300; each stage checks head/at, incremental + from-scratch root,
   `chaindb.verify`, every canonical block byte-equal to the source; ≥ 5 fork-choice updates, ≥ 10 arenas freed,
   backpressure hit, queue ≤ 8. Failure test: block 25 with a wrong state root → `failure()` = {25, execute,
   InvalidStateRoot}, the store at 24, later `put` → PipelineFailed. Serving test: two peers see BlockRangeUpdates
   (0..≥ 32) while we sync 0..200 from them, our Status to them announced 0; then a scripted requesting peer gets
   our Status at 200 (+ hash) and 8 scripted requests answered from the chain DB (5 header requests incl. hash +
   reverse + skip, beyond-head, unknown hash, limit 5000 → all 201; bodies of genesis/7/150 byte-equal; unknown
   hash → prefix of 1; receipts).

   **Live runs (Hoodi, 11-08; outbound only, no listening port, ≤ 8 dials at once, ≤ 10 sessions, ≤ 600 dials per
   run, public IPv4 only, EIP-1459 list `all.hoodi.ethdisco.net` = 334 ENRs + discv4; DB `/home/eth/zest-vectors/agent26-db`
   on NVMe, `--sync overlap`; `taskset -c 26,34`, host shared with other agents' builds and my own gates/mutation builds
   during run 2):**
   | run | live | serving | blocks | rate | sessions (≥ 5 min) | notes |
   |---|---|---|---|---|---|---|
   | A | ~330 s (killed by SIGKILL when the agent was paused) | off (genesis Status, empty answers) | 1..~12,168 | ~37 blocks/s, 675 Mgas/s exec | 4: 3 Geth + 1 Nethermind, none ended; 3 at 287–314 s when killed | first block committed after ~15 s (two peers needed) |
   | B | 3,600 s | on | 12,169..102,800 (90,632) | 25.2 blocks/s, 459.7 Mgas/s wall; exec 3,169 s = 522 Mgas/s, commit 260 s, decode+header 109 s, fork choice 3.9 s (44), executor idle 59 s | 11: 8 Geth, 3 Nethermind; 8 ≥ 5 min, 1 at 1–5 min, 2 < 1 min; longest 3,583 s | resumed at the stored head after A's SIGKILL (overlap recovery, `repaired false`, 128 blocks restored, 71 ms); 600/600 dials (342 distinct): 540 `too_many_peers` at Hello/Status |
   **Every block 1..102,800 executed with its state root, receipts root, bloom and gas exact** (no failure; Prague from
   block 60,412 = the first block with timestamp ≥ 1742999832, per Hoodi Blockscout; zest switched rules by timestamp:
   21-field headers, 2935 history, EIP-7685 requests). Head 102,800 `0x1a7ae186…69bbbf`, state root `0xe58f5a6b…b9e97d`.
   Run B traffic: TCP 376 MB in / 4.1 MB out, UDP 5.4 MB in / 1.7 MB out; 974 header + 1,000 body requests (95,808
   headers, 95,564 bodies), 0 timeouts, 0 bad data, 475 tip confirmations; 2,368 BlockRangeUpdates sent.
   **Serving vs retention, honestly:** no peer sent us a single GetBlockHeaders/Bodies/Receipts in either run (0 served):
   our head is ~3.9 M blocks behind theirs, nobody syncs from us. Retention was already good in run A (serving off): the
   Geth and Nethermind peers kept the sessions because we keep requesting (the 11-08 agent-21 observation "Nethermind
   drops a non-serving peer after ~15 s" did not recur in A: one stayed 287 s). In B, 3 Nethermind dropped us with
   `too_many_peers` after 6–118 s and 2 Geth with `useless_peer` after 1,372 / 1,924 s (both had served us nothing:
   idle peers once the queue was full). So: no measurable effect of serving on retention at this distance from the head;
   the serving path is verified by the unit / scripted-peer tests, not by live requests. 
   **Kill-resume** (recorded source: blocks 0..8,000 exported from the live DB with `--export`; `--source` feeds the same
   pipeline offline, `--sync overlap`): 5 SIGKILLs after 4–21 s (resumed at 0, 274, 736, 1,590, 3,372, then 4,394 →
   8,000), each reopen through the overlap recovery + `Tree.open` (never `repaired`); final head 8,000 `0x5fa6d83c…`,
   state root `0x4c7d8cbd…e281be` = the header's = the from-scratch root of the flat state, `chaindb.verify` 8,001
   canonical blocks / 51,601 txs indexed. Plus the live SIGKILL of run A (resumed at 12,168).
   **Mutations:** serve the header of `num + 1` → "serve headers: …" + "serving: Status announces …" fail; ignore the
   stored head (`put_next = 1`) → "pipeline: … reopen resumes at the head" fails (expected 124, found 0). The first
   version of that test *hung* on the failure (the open node was never closed): now `defer n.closeIfOpen()`.
   **Disk:** chain DB at 102,800 = 2.2 GB (65 GB apparent: sparse LMDB map) — **left in place for reuse**
   (`zest-p2p-sync --db /home/eth/zest-vectors/agent26-db` resumes at 102,801).
   Open: header skeleton (not done: the unconfirmed tail is still bounded only by `lookahead` = 4,096), `chaindb.prune`
   from the previous finalized number, faster execution (the pipeline is execution-bound: 2 cores), receipts serving
   from pruned history, an inbound listener (Sam's call), tx gossip (snap/1: 7e).

   **7e. snap/1 state sync (11-08, agent 30):**
   | file | what |
   |---|---|
   | `p2p/snap.zig` | snap/1 codecs (GetAccountRange/AccountRange, GetStorageRanges/StorageRanges, GetByteCodes/ByteCodes, GetTrieNodes/TrieNodes), `Request` (dupe/free for the manager), slim ↔ full accounts, slot values, compact paths, `emptyAnswer`, `ethLength` (snap offset = 0x10 + 17 for eth/68, + 18 for eth/69) |
   | `sync/rangeproof.zig` | `verify(root, first, keys, values, proof)` = geth `trie.VerifyRangeProof` semantics; `prove` (proof from a full node map) |
   | `db/snapshot.zig` | `Writer` (range-replacing writes into `acct` / `stor` / `code`), `buildRecords` (all branch records + every storage root from the flat state, in 4-nibble groups) |
   | `sync/snap.zig` | `Syncer`: pivot, 16 account tasks, storage tasks (batched / large / 16 chunks), codes, pivot moves, progress in `meta/snap/…`, build + root check, healing (GetTrieNodes diff against `Db.snapSlotRef`), commit as base; tests with an in-process snap server |
   | `p2p/session.zig`, `peers.zig`, `testpeer.zig` (+) | `Peer.want_snap` / `snap_version`, `snapRel`/`sendSnap`; `Config.snap` / `require_snap` (DialOutcome `no_snap`, banned like `useless_range`), `Request.snap`, snap responses matched by id like eth, snap requests from peers answered empty; `PeerInfo.snap`; `testpeer.Options.snap` (a `SnapHandler` serves snap/1) |
   | `db/statedb.zig` (+, additive) | `snapRecordKey`, `snapRecordValue`, `snapSlotRef` (reference of the local node in any slot of the account / a storage trie: records + flat scan), `snapCommitBase` |
   | `tools/snap_sync.zig` | `zest-snap-sync --db DIR --enrs FILE [--max-secs ≤ 7200] [--max-dials ≤ 600] [--max-peers ≤ 10] [--max-dialing ≤ 8]` (resumes from the store); `--build-only 1`: offline record build + local root vs the saved pivot, aborted afterwards |

   **Range proofs** (`rangeproof.zig` header): instead of geth's mutable partial trie (proofToPath → unsetInternal →
   re-insert), the proof is walked along `first` and along the last key; every subtree strictly left of the first path
   / right of the last path becomes an opaque item of `db/builder.zig` (a branch slot's reference, or the exact leaf /
   the extension's child branch where a path ends), the given leaves go in between, and the rebuilt root must equal
   the root. Equal roots (collision resistance) ⇒ the rebuilt node tree is the trie, so the leaves are exactly its
   keys in [first, last]; `more` = any right subtree. geth special cases kept: no proof → the leaves are the whole
   trie; empty range with a proof → nothing at/after `first` (MoreEntries); non-increasing keys, empty values
   (deletions), keys before `first` → BadRange; malformed/missing nodes, items with prefix relations → BadProof (never a
   panic); extra proof nodes are fine. Tests (ported from go-ethereum `trie/proof_test.go`, on random tries built with
   `mpt.Trie`, proofs from `prove`): TestRangeProof (500 random ranges), …WithNonExistentProof (500), …WithInvalid-
   NonExistentProof (200), OneElement (exact / non-existent edge / 0x00 edge / last element / one-leaf trie incl. empty
   range after it), AllElements (no proof, existent + 0x00 edges), SingleSide, EmptyRange (after the last key ok; inside
   → MoreEntries; first key existing → MoreEntries), BloatedProof (all nodes), HasRightElement; TestBadRangeProof (400
   rounds: modified key, modified value, added key, removed middle key = TestGappedRangeProof, swapped values, empty
   value — every one rejected), not-increasing / duplicate keys, key before `first`, TestSameSideProofs, whole range
   without proof minus first/last leaf, every proof node dropped in turn, 8 random bit flips in every proof node; and a
   differential test over 24 tries (1..1,500 leaves, values 1..120 bytes so embedded nodes occur) × 60 random
   ranges with random `first` (between keys or on one): verify ⇔ the true slice, `more` ⇔ end < n, a dropped leaf
   anywhere but the last → rejected.

   **Snapshot write path**: verified ranges go straight into the flat tables (they are keyed by hash = trie order):
   `putAccounts(lo, hi, keys, accounts)` deletes whatever the store held in [lo, hi] and writes the range (a range
   re-downloaded from a newer pivot replaces the old one exactly); `putStorage(acct, lo, hi, slots)` the same within
   one account's DUPSORT list; codes by hash. Accounts are stored with the storage root the peer sent. Commits every
   64 MB with the progress keys (`meta`: `snap/pivot`, `snap/tasks` = 16 × (lo, hi, done), `snap/st/<acct‖lo>` =
   pending storage task, `snap/code/<hash>` = pending code), so a SIGKILL loses at most the uncommitted part and a
   rerun resumes. Then `buildRecords`: one pass over `acct`, each account's slots built into its storage trie (its
   root replaces the stored one if they differ — the local trie always describes the local data), the account trie in
   4-nibble groups (each group built alone with `builder.Builder`, branch records written for ≥ `record_min` leaves,
   the group's top branch joins the top build as an opaque item): memory = largest group + 65,536 top items. Unit
   test: 3,000 accounts / storage incl. a 5,000-slot trie written in shuffled chunks, stale entries first, storage
   twice → `buildRecords` root = `apply` on an empty store, all four state tables byte-identical, `checkRecords`
   equal, `snapSlotRef("")` = root, a later block applies identically. Final check = the built root equals the pivot
   header's state root; then `Db.snapCommitBase` (or `commitBase` after a heal `apply`) sets head = pivot.

   **Healing** (the choice: moving pivot + trie-node healing, not "fixed pivot, restart on expiry"): peers serve only
   their last ~128 states (geth), and Hoodi's state takes far longer than 128 blocks to download, so a fixed pivot
   cannot work. The pivot moves when the best announced head is > 96 blocks above it, or when ≥ max(2, half the snap
   peers) answered its root with nothing; unfinished tasks continue under the new root. Storage tasks remember the
   root their account came from: those are requested alone, and no list / a list that fails verification under a newer
   root is not blamed on the peer (the storage changed: left to healing). After `buildRecords`, if the root differs:
   walk the pivot's account trie from the root; a node whose reference equals `Db.snapSlotRef` at the same path is
   skipped, others are fetched with GetTrieNodes (≤ 384 paths per request, every node checked by hash), absent children
   / divergent extension or leaf paths delete the local keys under them, a leaf sets the account and — when its
   storage root differs from the local one — heals that storage trie the same way (`[account, path…]` path sets);
   missing code is fetched; the changes go through `Db.apply` (records maintained, root recomputed) and rounds repeat
   (with a fresh pivot if it went stale meanwhile) until the root matches (≤ 12 rounds).

   Tests (`zig build test`): `snap:` codec round trips, every truncation of every message rejected, offsets;
   `snapshot:` above; `snap sync:` three loopback snap peers (testpeer + an in-process server over full `mpt.Trie`
   node maps answering exactly like geth's handlers: byte limits, first key ≥ limit included, proofs only for
   origin ≠ 0 or truncation, no list for accounts without storage) — (1) 1,500 accounts, 300 storage tries incl.
   3,000 slots in one, 6 KB / 4 KB response limits (many ranges, a large trie split into chunks): root exact, no
   healing, head = pivot, `referenceRoot`, `checkRecords`, every account + code; (2) the server switches to a mutated
   state after 20 account answers (balances, 40 deleted accounts, 20 new ones with storage + new code, edited /
   deleted / added slots incl. the big trie): the pivot moves, healing converges to the new root.

   **Mutations** (run on a copy of the tree, `zig build unit -Dtest-filter=…`; all 8 caught): (M1) range proof without
   the rebuilt-root comparison — i.e. a range with a missing middle leaf or a forged edge proof accepted → all 3
   rangeproof tests fail; (M2) right-side subtrees dropped → 2 fail; (M3) keys before `first` allowed → TestBadRangeProof
   fails; (M4) `buildRecords` keeps the stored storage roots → snapshot test; (M5) `putStorage` without deleting the
   range first → snapshot test (caught only after the test got a stale slot that is not in the state: identical
   re-writes alone could not see it); (M6) healing: an absent branch child deletes nothing, (M7) storage tries never
   healed, (M8) a storage list from an older root that fails verification is blamed on the peer instead of dropped →
   the moving-pivot test fails each time (M8: peers banned, never converges).

   **Live Hoodi (11-08, agent 30; outbound only, no listening port, ≤ 8 dials at once, ≤ 10 sessions, ≤ 600 dials
   per run, public IPv4 only, EIP-1459 list `all.hoodi.ethdisco.net` = 334 ENRs + discv4; DB
   `/home/eth/zest-vectors/agent30-db` on NVMe; `taskset -c 2,10`, host shared with other agents' builds):** the full
   Hoodi state was snap-synced and **verified: the store's state root = the state root of pivot block 3,974,049
   (`0x7d356f19…2128`, root `0x43f859ad3a48e1a1f06c4b7fed63818d06dc7eb97e7849134abe30a0cbf33ee5`), store head = that
   block**. 52,533,758 accounts, 4,259,278 storage tries with 282,650,338 slots, ~5.0 M bytecodes written (1.5 GB of
   code in run 3 alone), 1,807,694 branch records (record_min 64). Three runs, 117 min of live network time in total:
   | run | live | pivots | what | notes |
   |---|---|---|---|---|
   | 1 | ~35 min | 3,973,509 | 0 → 31.6 % of the keyspace: 16.5 M accounts, 133 M slots, 1.59 M codes, 8.4 GB written | stopped by hand (SIGKILL): the first pivot move hung — the header request skipped every peer whose announced eth/69 head was stale, so only one peer was ever asked (fixed; HANDOFF Gotchas) |
   | 2 | ~32 min | 3,973,684, 3,973,773 | resumed at 31.6 % (from the `snap/…` progress keys) → 66.2 % | stopped by hand to deploy a fix: after each pivot move the older-root storage tasks went one account per request (20k requests); now batched with a solo retry on the first ambiguous list |
   | 3 | 49.8 min | 3,973,864, 3,973,953, 3,974,049 | resumed at 66.2 % → 100 % in 2,151 s, then `buildRecords` 822 s (52.5 M accounts, 4.26 M storage tries, 283 M slots), local root `0x6b8accf0…` ≠ pivot → **1 heal round, 10.5 s: 83 GetTrieNodes requests, 19,896 trie nodes, 752 accounts, 7,499 slots, 133 deletions → root exact** | 419 account / 12,509 storage / 6,654 code / 9 header requests, 6.0 GB of responses (TCP 3.83 GB in, Snappy), 0 bad answers, 0 timeouts, 8 gone; 532 dials (348 distinct), 21 sessions: Geth 5 (served 18,471 requests), Nethermind 8 (1,189), `enrscout` crawlers 8 (none); 460 `too_many_peers` at dial |
   Rate: ~20 k accounts/s with 2–3 Geth peers early on, falling to ~0.5 %/min of the keyspace in the last third:
   there the main thread was **disk-bound** (`rq_qos_wait`: LMDB writeback of range writes spread over a 30 GB B-tree
   on the shared NVMe, ~21 % CPU), not peer-bound. Healing was small because every pivot move happens ≤ ~100 blocks
   apart and all later ranges come from the newer roots: only the ranges of older pivots needed it. Disk: 35 GB
   (`du`; 1.1 TB apparent = the sparse LMDB map) — left in place (< 40 GB): `zest-snap-sync --db
   /home/eth/zest-vectors/agent30-db` reopens it (base = block 3,974,049). Hand-off: below.
   Open: overlap/no-sync commits or sorted per-task staging for the disk-bound phase; more than one request
   per peer; serving snap (we answer empty); `buildRecords` multi-threaded (822 s on one core); records for the
   heal of very large storage tries are fine but untested live beyond 7.5 k slots.

   **7e. Import throughput through the pipeline (11-08, agent 29)** — numbers in README Benchmarks ("Hoodi import
   through the sync pipeline"). Benchmark source: `/home/eth/zest-vectors/agent29/blocks` (blocks 0..102,800 exported
   from a copy of agent26-db; deleted at the end, re-export with `zest-p2p-sync --export DIR --db DB --last N`).
   | change | where | effect |
   |---|---|---|
   | threaded interpreter dispatch | `evm/interpreter.zig` `run`: `dispatch: switch (ip[0]) { inline else => \|op\| … continue :dispatch ip[0] }`; the old body is the inner `switch (op)` (comptime-resolved per prong); `info = comptime ops[op]`, gas charged only if non-zero | 164 indirect-jump sites instead of one; Hoodi 0..8,000 exec +45–50%; mainnet-50 `instructions:u` −4.5% |
   | decoder thread | `sync/pipeline.zig` `decodeLoop`: decodes queued blocks in order into the chunk arenas (`chunkFor` + `finalize` under `chunk_mu`); `Item.block` / `Item.err`; the executor waits for `ready()` and reports a decode error as stage `decode` at that block; `finish` releases the decoder after the executor; `Stats.decode_ns` = decoder thread, new `header_ns` | +7–10% on 0..8,000 (decode + ecrecover off the executor) |
   | batched leaf hashing (item 4) | `db/builder.zig` `Builder.node`: single-leaf children encoded into per-level `leaf_bufs[level][nib]`, ≥ 32-byte ones hashed with one `keccak.keccakMany` | −0.25% instructions on 60k..61k; not measurable in wall time here |
   | no storage-root read-back | `db/statedb.zig` `apply` → `applied_keys` / `applied_roots` (filled in `writeAccounts`, valid until the next `apply`); `evm/state.zig` `finalizeWith` binary-searches them (`State.applied`, cleared on finalize / rollback / unwind) instead of `getAccount` per block account | removes the post-commit `mdb_get` per changed account (3.2% of cycles in the ~33k profile) |
   Not done / measured no-go: **parallel sender recovery** beyond the decoder thread (decode was 4–5% of a run; one
   thread hides it); **commit cadence** (K blocks per LMDB txn): the biggest remaining lever for the state-heavy range
   (~24k..50k: kernel writeback/faults 23%, LMDB COW memcpy 9%, one msync per block), but blocks 2..K of a batch would
   take `apply`'s single-threaded dirty-txn path and the changeset/`commitBlock` API is per transaction — needs a
   `Db.endBlock` (changeset + head into the open txn) and a batch `commit`, plus crash-test coverage; **prefetch**
   (account reads in CALL are ~3.6% there) not tried. `overlap_sync` was already on in the pipeline.
   **Benchmark pitfall:** resuming a *copy* of a cleanly closed 30k snapshot (`cp --sparse=always` or `auto`) stalled in
   the first fsyncs (GBs of writeback per 5 s, sync thread in D state) for the base binary too, while a copy of the 60k
   snapshot resumed normally; not investigated — window benchmarks were therefore taken from the 60k snapshot only.
   **Also seen:** `zig build test` prints "failed command: …/test --listen=-" under the vectors test binary's stderr
   ("RLPTests: 55 cases passed", "TrieTests: 25 cases passed") on a fresh compile, yet exits 0 (`--summary all`: 11/11
   steps succeeded; the binary run directly: "All 2 tests passed") — the build runner echoing the command of a test
   that wrote to stderr, not a failure.
   **Hand-off snap → full sync, then following the head (11-08, agent 36):**
   | file | what |
   |---|---|
   | `sync/handoff.zig` | `status(db)` = `.empty` (snap, maybe resuming) / `.snapped` (state head, no chain base: hand-off pending) / `.ready`; `fetch` (one reverse GetBlockHeaders from the pivot *hash*, 257 headers, hash-linked by `eth.verifyHeaders` + decoded; GetBlockBodies + GetReceipts for the pivot, checked against tx / withdrawals / receipts roots, eth/69 receipts rebuilt into consensus encodings); `commit` (pivot header root = store head root = `snap.localRootOf` of the stored state, then `chaindb.putAnchoredBase` + `Db.snapCommitBase` in ONE txn); `run` = both if `.snapped`; `Unsafe` switches for the mutation tests |
   | `db/chaindb.zig` (+) | `putAnchoredBase(db, ar, base, anchors, full)`: `putBase` + the anchors (headers right below the base, checked contiguous + hash-linked) in `hdr` + `canon` only (not `blocks`: no state, no body), meta `chain_anchor` = lowest; `full` = the base's body, receipts (compact), real RLP length, tx index; `Reader.anchor()`; `verify` checks anchors (canonical, hash-linked down from the base; `canon` = canonical + anchors, `hdr` = stored + anchors) and a base with its own body (counted, txs indexed); `putBase` drops `chain_anchor`. `Verified.anchors` |
   | `sync/download.zig` (+) | `Config.follow` ("Following" in the header): head probes = GetBlockHeaders(`last + 1`, `probe_limit` 64) to an idle peer (round robin) every `probe_ms` (1 s) once all of `..last` has tasks; a non-empty answer becomes the segment at `last + 1` (linked + two-peer confirmed like any other) and moves `last`; empty = nothing new (no score); in follow mode requests are not filtered by announced heads and empty answers within `2 × probe_limit` of `last` are not scored; a non-linking segment on a confirmed chain = `tip_forks` (no ban); `confirm_retry_ms` (200) after an empty tip confirmation; `Stats.probes/probe_headers/tip_forks` |
   | `p2p/peers.zig` (+) | `Request.receipts` (GetReceipts, same `[id, [hash…]]` shape as GetBlockBodies) |
   | `p2p/testpeer.zig` (+) | `Chain.receipts69` / `receipts68` answers to GetReceipts |
   | `tools/p2p_sync.zig` (+) | `--follow 1` (no target: hand-off on a snapped store with its own ≤ 60-dial manager, then the pipeline from pivot + 1; `dl.cfg.last` also raised to the best announced eth/69 head; stops after 300 s without progress while `tip_forks` rise), `--lag-csv FILE` (per block: number, timestamp, commit wall time, lag; via the pipeline's `on_commit` hook on the executor thread); map size ≥ the existing file |

   Design notes. *Why 256 headers*: BLOCKHASH reaches 256 blocks back and `Tree.ancestry` reads below the tree's root
   from `canon`, so the first block above the pivot needs pivot − 255; EIP-2935's 8,191-block window is contract
   storage (part of the snapped state): nothing to fetch. *Why the pivot's body + receipts*: the pivot becomes a
   complete stored block (served, txs indexed), so eth/69 `earliestBlock` = `historyRange().earliest` = the pivot and
   no special case "base without body" is needed in serving; below it the store has headers only (no history mode).
   *Authenticity*: the pivot hash is the trusted input (two peers agreed when it was chosen; the snapped state verified
   against its root); everything fetched is checked against it (hash links, roots) — one peer suffices. *Atomicity*:
   chain base + state base commit share one LMDB txn; a crash before it leaves `.snapped` (rerun), after it `.ready`.
   *Following*: post-merge there is no NewBlock gossip to wait for; polling `last + 1` every second costs one tiny
   request per second (an empty answer is ~10 B).

   Tests (`zig build test`, `sync/handoff_test.zig`): a real 340-block Osaka chain built with `chain/builder.zig`
   (1,500 funded idle accounts; block 1 deploys a contract, every block calls it: `[N] = BLOCKHASH(N − 1 − 7N mod
   256)`, `[N + 2^16] = BLOCKHASH(N − 256)`, so pivot + 1 reads pivot − 255); 3 loopback peers (2 eth/69, 1 eth/68)
   serve its blocks, receipts and, over snap/1, its state at pivot 294 then (after 20 account answers) 300 —
   `snap.Syncer` moves the pivot and heals; restart (reopen) → still `.snapped`; hand-off fetched, written and aborted
   before the commit ("crash") → reopen → still `.snapped` → hand-off committed (256 anchors, pivot receipts from ≥ 2
   requests); pipeline in follow mode (no target) stopped abruptly at ≥ 306 → reopen → `Tree.open` at that head →
   follows to the peers' head 320 → the old peers leave, two new ones serve up to 340 → reached from probes alone.
   At 320 and 340: head, incremental and from-scratch root = header, `chaindb.verify` (256 anchors, canonical
   pivot..head, txs = blocks incl. the pivot's), `historyRange` = 300..head, canon hashes 44..head and nothing at 43,
   every block 300..head byte-equal to the source and its eth/69 receipts. **Mutations** (each makes it fail):
   M1 anchors not written to `canon` → `PipelineFailed` (InvalidStateRoot at 301); M1b no anchors at all → same;
   M2 `snap.Syncer.finish` never compares the built root with the pivot's (no healing; the test's heal assertion
   removed) → the hand-off's own root check → `PivotRootMismatch`; M3 = M2 + the hand-off check removed →
   `PipelineFailed` above the pivot. The same three are also kept as regular tests through `handoff.Unsafe` (asserting
   the failure), so the checks stay load-bearing.

   **Live Hoodi (11-08, agent 36; copy of agent 30's snapped DB = `/home/eth/zest-vectors/agent36-db`, pivot 3,974,049;
   outbound only, ≤ 8 dials at once, ≤ 10 sessions, ≤ 600 dials, `nice -n 19 taskset -c 2,10`):** one run, 2,232 s live.
   Hand-off 15.7 s (44 dials to get a session; 1 header request = 257 headers, 1 body, 1 receipts request; 0 bad).
   Then **blocks 3,974,050..3,975,793 (1,744) executed, every state root / receipts root / gas exact**: caught up
   (lag < 30 s) at block 3,975,656 after 108 s (1,606 blocks, 14.8 blocks/s; exec 665 Mgas/s, the first blocks ~420
   ms each on a cold cache, then ~50 ms), then **followed the head for 30.4 min: 138 blocks in 153 slots (15 empty /
   missed slots), lag (commit − block timestamp) mean 2.61 s, median 2.28, p90 3.91, p99 7.01, max 10.93 s; 13 blocks
   > 4 s, none a slot behind**. `chaindb.verify`: 1,745 canonical blocks, 52,029 txs indexed. Peers: 14 sessions (Geth
   9 served 3,897 requests, Nethermind 3, erigon 1, reth 1), 11 lasted ≥ 5 min; 299 dials (215 `too_many_peers`).
   **Then a real 1-block reorg**: we executed block 3,975,793 `0x1288d5c0…` (slot 15:41:36, confirmed by two peers),
   the next slot's block `0x143a1398…` (15:41:48) replaced it on the same parent `0x96054377…` (Blockscout marks ours
   `type: reorg`); every peer's 3,975,794 then failed to link (3,442 `tip_forks` in 5 min) and the run stopped itself
   after 300 s without progress — that version did not follow reorgs. Disk: 35 GB (`du`) after the run.

   **Follow-up: reorgs below the executed head (same day, agent 36).** `download.zig`: a non-linking segment on the
   committed chain records its peer (`fork_peers`) and the parent it names; once two distinct peers did so, one of them
   is asked for `reorg_depth` (64) headers backwards from that parent; the newest whose parent is our committed block
   at that height (linked headers in memory — follow mode keeps the last 64 committed — or the store's canonical block
   after a restart) is the fork point F → `Downloader.reorg = F`, nothing is committed until the caller rewinds;
   `Downloader.rewind(F)` drops everything above F (tasks, segments, bodies, in-flight requests by epoch/tag) and
   continues at F + 1; no fork point within 64 → `deep_forks`, nothing undone (the tool stops after 300 s without
   progress). In follow mode the unconfirmed-tail dissent logic drops instead of banning. `pipeline.zig` (+, additive):
   `Pipeline.rewind(F)` = stop (queue dropped) → `Tree.checkout(F)` (changeset unwind) → `Tree.setHead(F)` (canonical
   index + tx index rewritten; the replaced blocks stay stored as side blocks, pruned once finalized) → restart, `put`
   at F + 1; `Stats.rewinds`. With agent 29's decoder thread (merged later) `rewind` must also reset the decoder's
   cursor `dec_next` = F + 1 (`stop` joins both threads and the queue — decoded or not — is dropped): without it the
   decoder waited for a number past the new branch and the executor for a decoded block forever (the hand-off test
   timed out on the merged tree). `chunkFor` no longer lowers a chunk arena's `last` when numbers repeat after a
   rewind. Unit test "pipeline: rewind while the decoder holds decoded blocks of the old branch": executor held after
   block 20 by an `on_commit` hook, the decoder runs ahead through 21..30 of branch a (all decoded, asserted), rewind to
   18, branch b (other block 19) 19..40 executed, head = b's 40 with `expectAt` (roots, `chaindb.verify`, every block
   byte-equal), 1 rewind, arenas freed across the old/new numbers. Mutation: no `dec_next` reset → that test and the
   hand-off test both time out; `chunkFor` lowering `last` again → not caught (benign today: a lowered value is a
   new-branch number that later blocks raise before the root can pass it; kept as a defensive fix). `zest-p2p-sync --follow 1` drives both (`reorg …` line, summary: reorgs / deepest /
   rewinds / deep forks). Test: step 5 of the hand-off test now has the new peers serve a *different* block 320 and its
   branch to 340 (other prev_randao, other hashes), after a restart at our 320: exactly one reorg, one rewind, head =
   the new branch's 340 with every check of `expectNode` against the new chain. **Mutations**: M4 `rewind` without the
   checkout (state stays at the orphan) → `PipelineFailed`; M5 fork point matched against the header itself instead of
   its parent → never found → `Timeout`.
   **Live run 2 (resume on the same DB, whose head was the orphaned 3,975,793):** `Tree.open` at 3,975,793 (128 blocks
   restored, 236 ms), the first probes' 3,975,794 did not link (2 tip forks from 2 peers) → fork point **3,975,792
   `0x96054377…`** (= the parent Blockscout shows for both blocks) → 1 block undone → the canonical 3,975,793
   `0x143a1398…` and everything after it executed root-exact, at the head again (lag 3.9 s) ~20 s after start.
   Run 2 in total (2,700 s live): blocks 3,975,794..3,976,074 executed root-exact (283 incl. the redone ones), caught
   up after 24.5 s, then **followed for 44.5 min: 200 blocks in 225 slots, lag mean 3.43 s, median 2.72, p90 5.61,
   p99 17.6, max 22.3 s (36 blocks > 4 s, 7 > 12 s — the slow ones around Geth request timeouts and the reorgs)**, and
   **a second real 1-block reorg at 3,975,889** (`0x9d7ab8d8…` replaced on parent 3,975,888 `0x0ebd5e05…`): found and
   undone the same way (reorgs 2, deepest 1, rewinds 2, 4 tip forks in total, 0 deep forks, 0 bad data).
   `chaindb.verify` at the end: 2,026 canonical blocks, 60,330 txs indexed, 2,028 stored (the 2 orphans kept as side
   blocks until a finalization prunes them). 590 dials (355 distinct), 17 sessions (Geth 6, Nethermind 7, reth 3).
   (Blockscout confirmed the first orphan; its free quota ran out before the second could be checked — that one rests on
   two peers serving the other branch and the root-exact re-execution of it.) Live network time of this agent:
   2,232 + 2,700 s + the 16 s hand-off ≈ 82 min. DB `/home/eth/zest-vectors/agent36-db`: 35 GB (`du`), head 3,976,074
   `0xbc352af8…`, resumable with `zest-p2p-sync --db … --follow 1`.

   **7f. Mainnet (11-08, agent 37): chain parameter, mainnet peers, snap at mainnet scale:**
   | file | what |
   |---|---|
   | `p2p/mainnet.zig` | mainnet devp2p parameters: network id 1, genesis, `forkid.mainnet` schedule, genesis TD 2^34, bootnodes = go-ethereum `params/bootnodes.go` `MainnetBootnodes` (5 EF NodeOps ENRs kept verbatim + decoded, 4 legacy enodes), DNS list `enrtree://AKA3…@all.mainnet.ethdisco.net` (geth `KnownDNSNetwork`); tests: the decoded table = the ENRs (zest's own `enr.decodeText`), genesis-only fork id `0xfc64ec04`/next 1,150,000 (EIP-2124), today's `0x07c9462e` accepted both ways, Hoodi ids are not mainnet hashes and vice versa |
   | `p2p/chains.zig` | `Chain` = one descriptor per network (name, chain/network id, genesis, fork schedule, genesis TD, bootnodes, DNS tree, execution `ChainSpec`, `from_genesis`); `hoodi_chain`, `mainnet_chain`, `byName`; `net()` (Status), `matches()` (ENR `eth` filter = `forkid.isChainHash`); test: p2p ForkID = spec ForkID at every fork of both chains |
   | `tools/snap_sync.zig`, `tools/p2p_sync.zig` (+) | `--chain hoodi\|mainnet` (default Hoodi: every Hoodi command line unchanged); every former `hoodi.*` use (Status, ENR filter, bootnodes, genesis check, banner) goes through the chain; mainnet opens only a snap-synced store (`from_genesis = false`: no genesis.json, the built-in spec). SIGINT/SIGTERM = clean stop (progress committed / pipeline drained, summary printed; a second signal exits). Dial budget split: `--max-dials` = distinct nodes, `--max-attempts` = connects incl. redials, `--redial-ms` / `--max-backoff-ms` (too_many_peers backoff); snap: `--dial-ms`, `--slow-dial-ms`, `--slow-after`, `--pipeline`, `--max-heal-rounds` (default 10,000: the deadline is the bound), `--build-only 2` (records built offline + `snap/built`); p2p_sync: `--handoff-dials` |
   | `sync/snap.zig` (+) | `bindChain` (meta `net/genesis`: a store belongs to one chain; stores from before the key are Hoodi's); pivot rules for a real network: `robustHead` (second-highest announced head: one peer cannot set the pivot), `pivotFresh` (`max_pivot_age_s`: header timestamp vs wall clock), peers proven stuck (their head ≈ a rejected old header, or > `max_behind` below the robust head) dismissed, snap requests only to peers whose announced head reaches the pivot (`canServe`); only empty *account* / trie answers count towards a pivot move; pipelined requests (`busyPeer` = `peers.Config.pipeline` outstanding); `Options.cancel`; `netLine` (dial outcomes, disconnect reasons, every session) every 60 s; `snap/built` marker (`builtRoot`, `buildAndMark`); heal rounds committed (`persistHealRound`) and bounded (`heal_round_items`); only quick (< `stale_trie_ms`) empty trie answers count; `Stats.old_pivots/stuck_peers/max_pipelined/heal_commits` |
   | `p2p/peers.zig` (+) | `Config.pipeline` (1 … `max_pipeline` = 4 requests outstanding per peer, matched by request id; default 1 = the old behaviour for the eth downloader / hand-off / node), `Config.max_distinct_dials` (no new node beyond it; redials of tried nodes continue under `max_dial_attempts`), `dismiss(slot, gen)` (useless_peer, no redial), `statsCopy()` |

   **Why the pivot rules (live, 11-08).** The first mainnet runs picked pivot 26,238,397 — confirmed by two peers, but
   its header is from **2026-10-21** (18 days old; Blockscout): mainnet has stuck nodes (Geth v1.17.8 at 26,238,405 in
   several runs) and *their slots are the free ones* — nobody else keeps them — so a fresh outbound-only node meets
   them first. A stuck Geth serves snap for its own old root (800 k accounts arrived before this was noticed). Now the
   pivot is the second-highest announced head − 8, its header must be ≤ 900 s old, and the peers whose heads match a
   rejected header are dismissed. Then: Nethermind peers answered GetStorageRanges empty in ~20 ms while serving the
   root; two such empties made the pivot "stale" and the pivot choice then waited forever because the Geth peers still
   had (answered) requests in `inflight` (`busyPeer`) — both fixed (only account/trie empties count; the header
   requests ask any idle peer the manager accepts).

   **Mainnet peers, outbound only.** Of 1,000 DNS-list ENRs (root signature checked) 998 were mainnet candidates;
   ~88 % of dials end in `Disconnect(too_many_peers)` at Hello or Status, ~6 % RLPx failures, ~2 % timeouts; a
   *current* serving Geth ≈ 1 per 300–600 distinct dials (crawlers `enrscout` and stuck nodes are the rest of the
   sessions). Two current peers took 9.5 min in run 4. Redials of nodes that were full (backoff 60 s doubling to 8 min)
   find slots as their peers churn; the distinct-node budget (≤ 1,500/run) is the binding limit, connects are capped
   separately (≤ 12,000/run here).

   **Disk + size (chosen before the run).** Hoodi in zest's format: 52.5 M accounts / 283 M slots / ~5 M codes = 35 GB
   (`du`, agent 30) ≈ 104 B per account-or-slot. Public mainnet figure: geth `db inspect` at block 21,000,000 (Oct 2024,
   hackmd.io/@weiihann/eip7736-analysis): 261.4 M accounts (11.95 GiB), 1,197 M slots (86.29 GiB), 1.39 M codes
   (8.95 GiB); grown since → estimate ~200 GB for zest, ×1.5 = 300 GB needed. Drives (read-only `docker inspect` of the
   volume binds + `df`): data1 (nvme4n1p1, 655 G free) holds grandine's CL DB, data2 Nethermind, data4 ethrex +
   Lighthouse, data5 reth + Lodestar → excluded; **data6** (nvme1n1, Samsung 980 1 TB, 620 G free) holds Vero /
   web3signer data, monitoring, `/home` and docker but no EL/CL database → the only qualifying filesystem →
   `/mnt/data6/zest-mainnet/` (`db/`, `bin/` = the binaries used, logs, `guard.log`). Actual: **182 GB** (`du`) after
   the download (421.6 M accounts, 1.55 B slots, 2.88 M codes); free never below 47 % (floor 15 %).

   **Live mainnet (11-08, agent 37; outbound only, no listening port, ≤ 8 dials at once, ≤ 10 sessions, ≤ 1,500 distinct
   nodes per run, public IPv4 only; DNS list (1,000 ENRs, 998 mainnet) + discv4; every process a transient unit:
   `CPUQuota=200% IOWeight=10 Nice=19 CPUAffinity=36 38 MemoryMax=24G`; a guard unit stopped it on < 15 % free or
   Vero ≠ "no active or pending validators", checked every 10 min — never triggered):**
   | run | live | what |
   |---|---|---|
   | 1 | ~640 s | 1,047 dials → 2 peers; pivot 26,238,397 agreed by two peers — **18 days old** (stuck nodes); stalled in the pivot choice (no log); stopped |
   | diag | 198 s | verbose: 400 dials, 352 `too_many_peers`, 1 crawler session; SIGTERM handling verified |
   | 2 | 353 s | redials on; a stuck Geth v1.17.8 served 852 k accounts of the 18-day-old root (2.5 GB in) before a current Nethermind announced 26,371,716 → DB wiped |
   | 3 | 372 s | pivot age check rejects the old pivot (111 times: flood → stuck peers now dismissed) |
   | 4 | 1,405 s | fresh DB; current pivot 26,371,845 after 567 s (2 current Geth); 2.2 % of the keyspace (9.5 M accounts, 31.6 M slots), 2.5 GB of responses in ~380 s with pipelining 2 (6.5 MB/s); then two Nethermind empty *storage* answers made the pivot stale and the pivot choice hung (`busyPeer`) → fixed |
   | 5 | 10,694 s | resumed at 2.2 %; **download complete in 10,686 s**: 421,574,921 accounts, 1,550,086,790 slots, 2,880,447 codes, 103.8 GB written; 12 pivots 26,371,960 → **26,372,782** (moves every ~96 blocks); 0 bad answers, 2 timeouts, 265 empty, 8,380 storage tasks of older roots left to healing; 8,518 connects to 1,344 distinct nodes, 93 sessions (5–6 serving at a time, nearly all Geth v1.14–v1.17, a few Nethermind) |
   Rate: ~0.3–0.55 % of the keyspace per minute with 4–6 serving peers (≈ 5 MB/s of responses), CPU 30–60 % of one
   core (peer-bound, never disk-bound on the 980). Download live time 3.8 h over the runs above.
   The records were then built **offline** (`zest-snap-sync --build-only 2`, no network: the unit ran with the same caps;
   the snap unit was stopped with two SIGTERMs right after "download done" by `after-download.sh`): **4,600 s** (77 min on ≤ 2 cores, I/O-bound under the 24 GB memory cap: 157 GB read) —
   431,112,230 accounts, 28,729,060 storage tries, 1,581,868,457 slots, 9,483,205 branch records, 8,370 storage roots
   recomputed (tries of older roots), local root `0x5134973b…1bacd1` ≠ pivot 26,372,782 `0x95a8cb08…e0230f` → healing.
   (Counts exceed run 5's counters by run 4's 9.5 M accounts / 31.6 M slots: those counters are per run.)
   **Healing, run 1 (8,315 s live, 22:44–01:03 UTC): 13 rounds, pivots 26,372,782 → 26,373,842, 294,791 GetTrieNodes
   requests (8.2 GB of responses), 112.5 M trie nodes, 221 k accounts, 82.7 M storage slots, 52 k deletes — not
   converged, and lost:** every round was applied into one uncommitted transaction (the 7e design commits only at the
   matching root); its pending state reached 20 GB resident + 10 GB of swap under the 24 GB cap and filled the host's
   swap (31/31 GB) → stopped by hand to protect the host. Two causes, both fixed: (1) a heal round now commits
   (`persistHealRound`: head = (pivot, local root), `snap/built` = the local root — the hand-off refuses such a head;
   a rerun resumes healing; memory bounded per round; test: a committed bogus round is durable and healed back); (2)
   rounds ended every 1–3 min because geth answers GetTrieNodes *empty after 2–8 s* when it hits its serving time
   budget — that was counted as "root gone" → pivot move → the next round restarts at the root; only quick (< 1 s)
   empty trie answers count now. What was being healed: mostly whole storage tries — 8,380 storage tasks of older
   roots were dropped during the download (left to healing by design), and healing a multi-million-slot trie node by
   node runs at ~12 k slots/s against ~145 k slots/s for GetStorageRanges (open: re-download such tries as ranges).
   **Healing, run 2 (22 min live):** no second current peer in 22 min (three Geth v1.16.7 announcing 0..0 held
   slots) → restarted with those turned away (`need_to = 1`). **Run 3 (6,360 s live, 01:33–03:19):** pivots 26,374,068
   → 26,374,485; rounds now ~20 min (pivot age); **5 rounds committed**, 76.8 M slots / 104.6 M trie nodes healed in
   total, then the 6th round (13.5 M slots in memory) was **OOM-killed under the 24 GB cap while applying** — rounds 1–5
   survived (that is what the commit per round is for). Fixed: a round also ends after `heal_round_items` (3 M) healed
   slots/deletes (apply + commit, the next round continues from the root on the same pivot; test: 40-item rounds, ≥ 3
   committed rounds, root exact). **Run 4 (4,500 s live, 03:29–04:44, capped by `--max-secs` to stay inside the budget):** pivots 26,374,690 → 26,374,966, 13 rounds, **11 committed** (≤ 3 M items each, no memory trouble), 96,314 GetTrieNodes requests (2.9 GB), 36.5 M trie nodes, 26.3 M slots, 85 k accounts; still not converged (the walk keeps finding whole storage tries to fill).
   Live network time of this agent: download 3.8 h (runs 1–5) + healing 2.31 + 0.37 + 1.77 h + run 4 1.25 h ≈ **9.5 h** (34,180 s); offline record build 77 min not counted.
   **Not reached within the 10 h budget: the root check, the hand-off and following the head.** Where it stands and
   how to continue: `/mnt/data6/zest-mainnet/db` (197 GB `du`, `/mnt/data6` 58 % used), head = (pivot 26,374,966, *local* root `0x84ce2263…8eb58` — not the pivot
   header's: the hand-off refuses it), `snap/built` = that root, `snap/pivot` saved; rerun
   `/mnt/data6/zest-mainnet/bin/start-snap.sh LOG --max-secs S …` (the same flags as the runs above; it resumes healing
   from the last committed round), then `bin/start-follow.sh LOG --max-secs … --lag-csv …` once a run prints
   `VERIFIED`. Units: `zest-mainnet-snap` / `zest-mainnet-follow` + `zest-mainnet-guard-*`; stop = `sudo systemctl stop
   zest-mainnet-snap` (SIGTERM: commits, prints the summary). Next for zest itself: re-download storage tries that
   differ wholesale with GetStorageRanges instead of healing them node by node (12× faster), and keep storage tasks of
   older roots instead of dropping them; a parallel (2-thread) `buildRecords` (keccak is 46 % of it); the hand-off
   and follower then run unchanged (rewind fix e12482c included in the binaries in `bin/`).

   **7g. A full devp2p citizen: inbound listener, eth/68 tx gossip, snap/1 serving (11-09, agent 41):**
   | file | what |
   |---|---|
   | `p2p/peers.zig` (+) | listener (`Config.listen`, accept thread, `inboundMain`: RLPx recipient → Hello → Status → the same `sessionLoop`), limits (`max_inbound` = ⌊2·max_peers/3⌋, dialled ≤ max_peers − max_inbound while listening, `max_pending_inbound` 16, `max_per_ip` 2, `inbound_throttle_ms` 30 s, `handshake_timeout_ms` 5 s, bans / own key / duplicates refused before Hello, private sources only with `allow_private`), `InboundOutcome` stats, `Slot.inbound`, `Candidate.no_dial`, `banKey`, `inboundCounts`, `maxInbound` / `maxOutbound`; tx gossip in the session loop (`Config.txpool`, `gossip_ms`), snap/1 answers from `Config.snap_server` |
   | `p2p/txgossip.zig` (new) | eth/68 codecs (NewPooledTransactionHashes, GetPooledTransactions, PooledTransactions, Transactions, `txIdent` = hash + type of a wire-form tx incl. the blob network form), `TxPool` interface, bounded `HashSet`, `Gossip` (per-peer known sets + queues, tracked announcements, fetcher, propagation, serving, stats) — policy in its header |
   | `p2p/txpool.zig` (new) | `chain/pool.zig` ↔ gossip glue: `isFault` (which rejections are the sender's fault), `outcome`, `wireForm` (blob txs re-encoded in network form), `infoOf` (announced size = wire size, incl. sidecar, computed without encoding), `pendingInfos`, `Locked` (pool + fixed head behind a mutex: tests/tools) |
   | `p2p/snapserve.zig` (new) | `Server` interface + `DiskServer` (snap/1 from `statedb`, head state only, geth handler semantics / limits — its header) |
   | `p2p/session.zig` (+) | `Peer.acceptStream` (recipient handshake on an accepted stream), Hello `listen_port` both ways, `Peer.inbound` |
   | `p2p/disc.zig` (+) | `Options.listen_tcp` / `enr_eth`: only when listening, the ENR carries tcp/udp (+ ip once learnt from a Pong, seq+1; + `eth`), Pings announce the TCP port, unsolicited Ping/FindNode/ENRRequest answered from contactable (public) endpoints |
   | `db/statedb.zig` (+, additive, read-only) | `proveAccountTxn` / `proveStorageTxn` (the EIP-1186 proof walk on a caller's read transaction), `nodeAtTxn` (RLP of the node starting at a nibble path, geth `GetNode` semantics) — `proveIn` now calls `proveInTxn(db.tx(), …)` |
   | `rpc/engine.zig` (+, the pending-tx hook) | `Node.on_local_tx`: called after `eth_sendRawTransaction` pooled a tx (the node propagates it); gossiped txs reach `newPendingTransactions` through `subs.pendingTx` from `node.zig` |
   | `node/node.zig`, `node/discovery.zig`, `tools/zest.zig` (+) | `--p2p.listen ADDR:PORT` (TCP + discv4 UDP on the same port; non-loopback needs `--allow-non-loopback`), `--txgossip on|off` (default on), `NodeTxPool` (pool adapter: `Pool.add` against the head under the node lock, like eth_sendRawTransaction; lookups under the bare mutex), snap/1 serving with `--serve on` (default), metrics `zest_p2p_inbound_*`, `zest_p2p_snap_served_total`, `zest_txgossip_*`, a `txgossip` status line, shutdown summary (sessions by length, disconnect reasons, rejection reasons) |
   | `p2p/listen_test.zig`, `sync/snapserve_test.zig`, `test/fuzz/gossip.zig` (new) | the tests below, fuzz target `txgossip` |

   **Inbound.** Accept thread → admit (source IPv4 public or `allow_private`; pending / per-IP / throttle caps;
   refused = closed before reading) → handshake thread: `Conn.accept` (first use on real sockets; every read under
   `handshake_timeout_ms`), the remote key from the auth → refused before Hello if banned, our own, already connected /
   being dialled (`already_connected`), or no inbound room (`too_many_peers`, geth's post-handshake check) → Hello (we
   announce our listening port) → Status (same network / genesis / EIP-2124 checks as dials; no block-range filter) →
   capacity re-checked → slot (`inbound`), candidate entry (dialable only if its Hello named a port on a public address)
   → `sessionLoop`. **Not opened on the host**: no live inbound test (Sam's call, see "Opening a real inbound port").

   **Tx gossip** (`txgossip.zig` header has the full policy): announce → (arrive 500 ms) → GetPooledTransactions to an
   announcer (≤ 256 hashes / 128 KiB, one in flight per peer, 5 s timeout, next announcer on miss) → delivered txs
   checked against the request + announced type/size → `TxPool.add` (= `Pool.add`, blob txs through the blob pool's KZG
   checks) → only accepted txs propagate: ⌊√n⌋ peers that lack it get the full tx (plain ≤ 4 KiB), the rest an
   announcement, blob / large txs announcement only; known sets (32,768 per peer) mark the source on receipt, so a tx
   never goes back to whoever sent or announced it; finished hashes in a 16,384 `recent` set (not refetched). Faults:
   malformed message / unrequested or mismatched delivery / blob tx in Transactions → `protocol_breach` + ban; a tx
   rejected for the sender's fault (`txpool.isFault`: encoding, signature, chain id, sidecar / KZG) → score −10 (two →
   evicted at −20); state-dependent rejections (nonce, fees, funds, pool full) → nothing. A new session gets ≤ 512 of our
   pooled hashes announced. Served: GetPooledTransactions from the pool (unknown hashes skipped, ≤ 256 txs / 2 MiB).
   Local txs (`eth_sendRawTransaction`) propagate through `on_local_tx`. Locking: node lock → gossip lock only (the
   gossip never calls the pool while holding its own lock).

   **snap/1 serving**: head state only (the root in the read snapshot's `meta "head"`); other roots → empty answers.
   geth serves its last 128 states, so a geth-style syncer whose pivot is ~64 blocks behind will find nothing here and
   move on; serving the last ~128 roots needs an overlay of the last k changesets on the store's `Walk` (its `Job`
   overlay already exists) — not done. Proofs: `proveAccountTxn` / `proveStorageTxn`; GetTrieNodes: `nodeAtTxn`.

   **Tests** (`zig build test`): `listen:` two zest managers dial a third (inbound cap 2 of max_peers 3: the third gets
   `too_many_peers` before Hello), a banned key refused, per-IP cap 1, a 60 s throttle, private sources refused without
   `allow_private`, a silent TCP client times out in the handshake (300 ms) and frees its slot. `gossip:` A — B — C in a
   line plus a scripted peer S (testpeer) at B: A pools a small tx (broadcast in full), a 6 KB tx and an Osaka blob tx
   with a cell-proof sidecar (both announced → fetched; the blob tx verified by B's and C's blob pools); all three reach
   every pool, A never gets anything back (0 announcements, 0 txs), C gets each once (no `known`, no duplicate
   announcement); S's wrong-chain-id tx = fault (S at −10, `bad_txs` 1), its unfunded tx = no fault, neither reaches C.
   The safety switches are load-bearing: `unsafe_forget_source` → A gets its txs back; `unsafe_skip_validation` → C
   hears of S's txs (asserted as regular tests). `snap serving:` zest's own `snap.Syncer` (6 KB / 4 KB budgets, a
   3,000-slot trie chunked) syncs 2,500 accounts from a listening zest manager answering from `DiskServer` over a real
   LMDB store: root exact (and from scratch), every account / slot / code, 0 heal rounds, 0 bad; GetTrieNodes: a walk
   from the root requesting every hashed child by path gets each node with the referenced hash (account trie + the big
   storage trie, record_min 2^40 / 8 / 2), every path inside an extension → nothing, an absent path → nothing, a foreign
   root → empty, a 3-byte account in a storage path set → BadRequest. `listening:` (disc) ENR without tcp/udp unless
   listening; with: tcp/udp/eth, ip after a Pong (seq 2); an unsolicited ping is answered + bonded on the same port, the
   ENR fetched by the other side; a listener without `allow_private` ignores loopback. `txgossip:` codecs (every
   truncation rejected), `HashSet`; `txpool:` network-form size = encoder.
   `txgossip:` fetcher rules on a bare `Gossip` — a delivery with another type or size than announced, an unrequested
   or duplicated tx → breach; not delivered → asked from the next announcer, then pooled.

   **Mutations** (code edited, filtered unit tests run, reverted; all 7 caught): M1 the source never marked as knowing
   a tx (announce + delivery + broadcast) → gossip test (A got 3 back); M2 propagate without pool validation → gossip
   test (C heard of S's bad txs); M3 AccountRange without the last-key proof → the snap sync times out (ranges never
   verify); M4 GetTrieNodes synthesising a node inside an extension → the trie-walk test; M5 inbound cap ignored and M6
   per-IP cap ignored → listen test; M7 deliveries not checked against the announced type/size → fetcher test (the
   first M7 attempt did not compile, `if (false)` left a capture unused; redone).
   **Fuzz** (`zest-fuzz txgossip`, `test/fuzz/gossip.zig`): codecs (accepted ⇒ re-encodes byte for byte), the gossip
   state machine (3 peers, random announcements / broadcasts / deliveries for its own or random request ids / serve
   requests / session churn / propagations vs a fake pool; caps hold, every message it emits decodes, no leak) and
   snap/1 requests. 300 s, seed 41: **34.6 M iterations, 0 failures** (15.9 M announcements, 7.8 M requests, 9.6 M tx
   lists accepted, 5.66 M state-machine runs, 7.5 M snap requests). A first run flagged 20 snap requests with trailing
   list fields: `snap.decodeRequest` allows those by design (forward compatibility, as eth) — the oracle was wrong, now
   the re-encoding must be a prefix-tree of the input (`net.checkPrefix`), as for Hello.

   **Live Hoodi (11-09, outbound only — no listener, ephemeral UDP; `zest --network hoodi --sync-target latest
   --txgossip on --serve on`, ≤ 8 dials at once, ≤ 10 sessions, ≤ 600 dials, public IPv4 only, 308-ENR EIP-1459 list; a
   copy of agent36-db, deleted afterwards — 35 GB freed; `nice -n 19 taskset -c 2,10`), 1,800 s:** caught up from
   3,976,074 to the head (3,978,987) in ~3 min, then followed it to 3,979,113 (3,039 blocks executed, all roots exact;
   `stopped cleanly`, at_head). Tx gossip over the whole run: **47,433 hashes announced to us** (10,976 new → tracked),
   3,648 GetPooledTransactions (10,809 txs delivered, 49 not delivered, 0 fetch timeouts), 1,024 txs received by
   broadcast; **pool: 2,841 accepted (368 blob txs, fetched in network form with sidecars and KZG-verified by the blob
   pool), 550 already known, 8,442 rejected — FeeCapBelowBaseFee 6,002, SenderLimit (64 per sender) 1,571, NonceGap
   (blob txs must be gapless) 900, AccountReserved 6; 0 for the sender's fault, 0 protocol breaches**; pool size at the
   end 2,472. Out: 7,523 hashes announced, 820 txs broadcast, 12 GetPooledTransactions served (788 txs). In the 25 min
   after catching up: +32,521 announced, +3,403 fetched, +880 broadcast, +2,075 accepted (+363 blob), +1,742 rejected.
   (FeeCapBelowBaseFee is zest's pool policy — geth keeps such txs queued — so most rejections are policy, not invalid
   txs.) snap/1: offered, 0 requests (nobody snap-synced from us). **Retention, honestly:** 522 dials → 15 sessions
   (< 1 min 7, 1–5 min 3, ≥ 5 min 5, longest 1,778 s = the whole run); peers disconnected us with too_many_peers 5,
   useless_peer 2; 3–6 sessions at a time. Agent 36's run (no tx gossip, 37 min) had 14 sessions, 11 ≥ 5 min: **no
   measurable retention gain from gossiping / serving** in this run — the dial-out problem is slot scarcity
   (too_many_peers at Hello), which only an inbound port changes.

   **Gates (11-09, before the commit):** `zig build test -Dvectors=…` exit 0; blocktest Osaka `--witness` 21,667 / 21,667;
   `--db --cold --verify-root --unwind` 21,667 / 21,667; enginetest `--negative` 21,686 / 21,686 (22,889 valid payloads);
   `zest-import mainnet-50` ok 50; `zest-p2p-sync --source src8k` 8,000 blocks, head state root = header; zmm 0.
   **Gates after merging main 21f6c6b + the Hive fixes below** (every build / test in a 6 GiB no-swap scope, `nice 19`,
   cores 2,10): `zig build test` exit 0; blocktest `--witness` 21,667 / 21,667; `--db --cold --verify-root --unwind`
   21,667 / 21,667; enginetest `--negative` 21,686 / 21,686; zest-import ok 50; p2p-sync `--source` 8,000 blocks, head
   root = header; zmm 0.
   **Merged with the Hive work (main 21f6c6b, agent 39):** one listener — this one (limits, ENR, gossip) behind their
   API (`Manager.listen(addr) !u16`, `cfg.p2p_listen`, `--p2p.listen`, `--p2p.enode-file`, `--networkid`,
   `--discovery`); `node.zig` now calls `mgr.listen` *before* discovery so the ENR carries the port; their eth/69
   BlockRangeUpdate rule (earliest > latest = breach) kept; `session.Peer.accepted` kept next to `acceptStream`
   (`accepted` leaves the stream to the caller on failure). Semantics that changed for their test: an inbound-only
   identity is forgotten when its session ends *unless banned* (a ban is kept, so a reconnect is refused before Hello);
   with `max_peers 1` the inbound cap needs `max_inbound = 1` (default ⌊2·1/3⌋ = 0); a refused second session gets
   `too_many_peers` *instead of Hello* (geth's post-handshake check) rather than after Status.
   **Found by Hive and fixed** (each with a unit test): (1) GetTrieNodes answered geth-incompatibly — now one entry per
   requested path, **empty** where no node starts (incl. a path longer than 64 nibbles), a storage set's account taken
   as `BytesToHash` (short keys left-padded; unknown account → no entries), only an empty path set is a bad request (a
   short account key was a breach → the test peer was banned); (2) a broadcast of > 100 KiB of txs lost everything
   after the first packet (`outbound` cleared the whole full-tx queue) — the rest is re-queued; (3) a blob tx delivered
   without a valid sidecar is now a **breach** (`AddOutcome.breach`, `txpool.isSidecarFault`: disconnect + ban, as
   geth) and stays tracked so the next announcer is asked (it used to go to `recent`: never fetched again); (4)
   announcement claims are kept **per announcer** (type + size; a delivery is checked against the deliverer's own
   claim) — a second announcer with another size used to be ignored; (5) `--p2p.allow-private-inbound` (Hive's docker
   network; private sources then also skip the per-IP throttle, as LAN in geth), `--p2p.max-per-ip N`,
   `--txpool.accountslots N` (`Pool.max_per_sender`, default 64; Hive's `zest.sh` passes 4096 for LargeTxRequest's 2,000
   txs of one sender); a debug log line per rejected gossiped tx (reason, fault, breach).

   **Hive devp2p (11-09; hive 71234e3f + local patch, containers on cores 2,10 / 4 GiB via `HIVE_ZEST_CPUSET` /
   `HIVE_ZEST_MEM_GB` in `internal/libdocker/zestpin.go`, hive itself in a 6 GiB no-swap scope; scripts in the agent 41
   scratch dir `hive/`).** The simulator's pinned geth 854fbb8c ethtest decodes *every* NewPooledTransactionHashes as
   the eth/72 4-field packet (`NewPooledTransactionHashesPacket72`, `conn.go` `ReadEth`) — no eth/68/69 client can pass
   its tx tests (zest negotiates eth/69: "rlp: too few elements"). So the tx/snap runs use the ethtest of geth
   **aa1f2fcf** (2026-08-13, `--sim.buildarg geth_commit=aa1f2fcf512988eb8890d9352e601b898d6fdb2c`; chain Shanghai 0 /
   Cancun 60 / Prague 120, head 600): **eth 18 / 19, snap 3 / 5** (client-launch entries not counted):
   | suite | pass | fail |
   |---|---|---|
   | eth | Status, MaliciousHandshake, BlockRangeUpdate{Expired,Future,Invalid}, GetBlockHeaders, GetNonexistentBlockHeaders, SimultaneousRequests, SameRequestID, ZeroRequestID, GetBlockBodies, GetReceipts, GetLargeReceipts, **LargeTxRequest, Transaction, InvalidTxs, NewPooledTxs, BlobViolations, TestBlobTxWithoutSidecar** | TestBlobTxWithMismatchedSidecar: geth's tool only makes version-1 (cell-proof) sidecars, which a Prague-head chain cannot take (`SidecarVersionNotActive`, checked before the commitments; not counted as the peer's fault, so no disconnect). Treating it as a breach made it fail differently (the honest second peer was dropped too) — kept non-breach |
   | snap | Status, GetByteCodes, GetStorageRanges | AccountRange test 12 (a root 127 blocks old) and GetTrieNodes test 2 (the root of head − 1): **head-only serving** (see above); every other subtest of both passes |
   With the 854fbb8c tool (Osaka chain) the block-serving tests pass as before; its tx tests fail on the eth/72 decoding
   above, GetCells / BlobTxAvailabilityFailure skip (eth/72). Not run: the eth/72 / eth/71 (GetBlockAccessLists) tests.

   **Opening a real inbound port (needs Sam's approval; nothing was opened):** 30303 / 30323 / 30333 are taken by the
   live ELs, so e.g. **30343 TCP + UDP**. (1) MikroTik (WAN = ether5): `/ip firewall nat add chain=dstnat
   in-interface=ether5 protocol=tcp dst-port=30343 action=dst-nat to-addresses=192.168.86.69 to-ports=30343` and the same
   with `protocol=udp` (+ a forward accept if the filter chain drops by default). (2) Host UFW: `ufw allow 30343/tcp`,
   `ufw allow 30343/udp` — zest is a host process, so UFW applies; DOCKER-USER is only involved if zest is ever run in a
   container with a published port (Docker-published ports bypass UFW: then an ACCEPT for that port in DOCKER-USER
   instead). (3) zest: `--p2p.listen 0.0.0.0:30343 --allow-non-loopback` (the RPC listeners stay on 127.0.0.1 unless
   their own addresses are changed), Hoodi only, `--cores` on the zest pair. Limits that then apply: inbound ≤ ⌊2·maxpeers/3⌋,
   2 connections per IP, 16 handshakes, 5 s handshake, 30 s per-IP throttle; discv4 then answers unsolicited packets
   from public addresses only and advertises the port.

   **7h. Mainnet, driven by its own Lighthouse: the `zest` node on the snapped store (11-09, agent 43):**
   Setup (nothing of the validator ensemble touched; every process a transient unit on cores 36,38):
   | unit | what |
   |---|---|
   | `zest-cl` | Lighthouse **v8.3.3-57c2abc** (sigp release `lighthouse-v8.3.3-x86_64-unknown-linux-gnu.tar.gz`, sha256 `951eec41…906d6b` = GitHub's asset digest; `gpg --verify` of the `.asc`: good signature by `15E6 6D94 1F69 7E28 F493 81F4 2641 6DC3 F306 74B0` (Sigma Prime, the key named in the release notes)), `/home/eth/zest-cl/bin/lighthouse bn --network mainnet`, no VC, no keys, datadir `/home/eth/zest-cl/data`; checkpoint sync from `mainnet.checkpoint.sigp.io` — finalized epoch 487,988 root `0x00355750…26ea81e` (slot 15,615,616, exec block 26,376,013), the same root from `mainnet-checkpoint-sync.attestant.io` (both checkpointz `/checkpointz/v1/status`); p2p 9400 tcp/udp + QUIC 9401 (UFW drops inbound, no forward: outbound only), `--disable-upnp`, `--target-peers 50`, HTTP API 127.0.0.1:15052, metrics 127.0.0.1:15054; `Nice=10 CPUQuota=200% MemoryMax=10G MemorySwapMax=0 IOWeight=20`; script `/mnt/data6/zest-mainnet/bin/start-cl.sh` |
   | `zest-node` | `zest --network mainnet --datadir /mnt/data6/zest-mainnet/db --db.map-gb 1024`, Engine API 127.0.0.1:18551 with a new JWT `/home/eth/zest-cl/jwt.hex` (0600 eth, shared with zest-cl only), user RPC 127.0.0.1:18545, metrics 127.0.0.1:16060, `--p2p on` outbound only (no `--p2p.listen`), `--maxpeers 8 --maxdialing 2 --maxdials 700000`, `--history postmerge`; `Nice=10 CPUQuota=200% MemoryMax=12G MemorySwapMax=0`; script `bin/start-node.sh` |
   | `zest-soak` | `bin/soak-monitor.py` (64 MiB cap): every 5 min `soak/soak.csv` + `soak/monitor.log` (CL head / finalized, zest head / safe / finalized + lag, payload statuses, newPayload latency from Lighthouse's `execution_layer_request_times` histogram, RSS / CPU of both, DB size, host swap); every 30 min `soak/reth-check.csv` (zest's block at head − 2 and the WETH balance at zest's head vs the local reth over its IPC socket, read-only, ≥ 61 s between requests); STOPs zest-node + zest-cl on: Vero ≠ "no active or pending validators", `/mnt/data6` < 15 % free, host swap + 3 GiB, any INVALID, a finalized block ≠ reth's, > 64 blocks behind a synced CL for 60 min; `bin/soak-summary.py` prints the totals |
   **Open path:** the hand-off store opened as is — `Tree.open` restored 128 blocks above the hand-off base
   (26,375,656; the follower had stopped at 26,376,135), `clean=true`, 1.7 s. No store fix needed.
   **Found live and fixed** (each with a unit test that fails without it):
   (1) **fcU to a canonical ancestor unwound the state.** The checkpoint-synced CL started 122 blocks *behind* zest
   (exec 26,376,013 vs 26,376,135) and sent fcU(head = its checkpoint block): zest unwound 122 mainnet blocks through
   the changesets, then re-executed them one per fcU as the CL caught up — ~51 s in the first fcU, every Engine API
   call (incl. the CL's upcheck) waiting on the node lock, Lighthouse "Failed to update execution head … timed out"
   for ~3 min. Now (disk mode, no payload attributes) a head that is a canonical ancestor of ours — in the tree, or
   canonical below its root — is VALID and changes nothing (geth: "Ignoring beacon update to old head");
   `zest_engine_forkchoice_old_head_total`. Test: `sync: CL targets …` (fcU 299 and 3 with the head at 301 → VALID,
   head + state still 301, no sync job). A real reorg to an ancestor arrives as a payload on it (normal path).
   (2) **The CL's liveness probes queued behind newPayload.** Lighthouse's upcheck (`eth_syncing`) and
   `engine_exchangeCapabilities` / `engine_getClientVersionV1` time out after 1 s; with a mainnet newPayload holding
   the node lock for 0.5–2 s (more under load) they failed ~every few slots ("Error during execution engine
   upcheck", then "Execution engine online" again). Now answered without the lock (`Node.lockFree`: constants +
   atomics; `eth_syncing` from `head_number`, published by `leave`). Test: "engine: the CL's liveness probes …"
   (lock held by the test thread, the probes answer from another within 2 s; mutated = fails).
   **Pairing, stretch 1 (08:28–11:48 UTC, the 08:27 binary without the fixes above):** zest followed Lighthouse
   from 26,376,157 to **26,377,135 (978 blocks driven, 999 newPayloads VALID, 0 INVALID / SYNCING / ACCEPTED)**,
   zest's head = the CL's execution head at every 5-min sample (lag 0), finalized following the CL's (26,376,077 →
   26,377,068), no reorgs in Lighthouse's log. newPayload as Lighthouse measures it (its histogram, interpolated):
   **p50 668 ms, p90 1.5 s, p99 3.2 s** over 1,001 calls (5-min intervals: p50 median 636 ms, p99 median 1.9 s,
   worst 4.8 s with zest's own gates building on the same two cores); fcU p50 724 ms / p99 3.8 s. zest RSS 1.3–4.9
   GiB (mostly mmapped store pages), CPU 12–18 % of one core; Lighthouse 4.2–4.9 GiB, 57–80 %. Store 197.22 →
   197.63 GiB. reth cross-checks (7, every 30 min): block hash, state root and the WETH balance at zest's head all
   **match**. Then at **11:48:26, block 26,377,136: `panic: missing code for hash b01c14a0…5830d0`** in
   `State.loadCode` ← EXTCODESIZE ← newPayload: the snapped store lacked a bytecode (the state root commits to
   code hashes only, so VERIFIED could not see it). Lighthouse stayed up (el_offline).
   (3) **A missing bytecode is now a recoverable store error, not a crash.** Disk mode: `State.load` marks the
   account `code_missing` (as witness mode does), a read of its code records `read_error` (`error.CodeMissing`,
   hash in `ReadError.node`; `State.missingCode()`), `blk.execute` → `error.StateStore` (cleared at the start of each
   block in disk mode; `newPayloadIn` now rolls the state back on StateStore too). Engine API: the payload is kept
   (`Pending.code`), the hash queued (`Node.wantCode`), answer **SYNCING** (never INVALID); a resend is SYNCING
   without executing while the code is still missing. Sync driver: `codeStep` asks a snap peer (GetByteCodes, ≤ 64
   hashes, one request at a time; the node now always negotiates snap/1), `Node.codesArrived` checks keccak = a
   wanted hash, stores them (`Db.putMissingCodes`: own committed txn, no changeset) and imports the kept payloads.
   Pipeline (backfill): `Options.code_hook` — the executor reports the hash and re-executes the same block once the
   store has it (no pipeline failure). Metrics `zest_engine_codes_missing_total`, `_codes_fetched_total`,
   `_codes_wanted`. Test "sync: a store missing a bytecode …": the request contracts' code deleted from the store;
   newPayload(1) SYNCING twice, served → imported, VALID; then deleted again + fcU(20): the pipeline waits at block
   2, code fetched, 2..20 executed, root exact; 0 INVALID. Mutation (missing code → error instead of SYNCING):
   internal error, test fails.
   (4) **`Pipeline.resync` did not reset the decoder cursor** (found by that test): after Engine API imports, a
   backfill fed blocks the decoder never looked at (it waited for the old head + 1) — the pipeline hung silently.
   Now `dec_next` moves with `put_next` (as `rewind` does).
   (5) **Why the store lacked codes — two snap bugs:** (a) `loadProgress` started its cursor at `snap/st/`, but
   `snap/code/…` keys sort *before* it: **saved code tasks were never reloaded** on a resume (every heal / snap run
   after the first was a resume); (b) healing queued the codes of healed accounts only in memory (no `snap/code/`
   task): lost when a run stopped after a committed round, or when the last round ended early (item cap / pivot
   move) with them queued. Fixed: the cursor starts at `snap/`; healed accounts go through `wantCode` (task saved in
   the round's transaction); `finish` runs `drainCodes` before the base commit. Test "snap sync: bytecodes found
   while healing survive a stopped run …": pivot move + 40-item committed rounds while the peers withhold codes →
   run 1 stops at its deadline, run 2 resumes, every code present, `missingCodes` = 0; then two bodies deleted →
   found and repaired by `drainCodes`. Mutations: either fix reverted → codes missing, test fails (`drainCodes` in
   `finish` alone is a safety net: reverting only it is not caught — rounds wait for their codes unless cut short).
   (6) **`zest-snap-sync --check-codes 1 [--repair 1]`** (`snap.missingCodes`: one cursor pass over the account
   table, distinct code hashes in a set; repair = `drainCodes` + commit + re-check; script `bin/check-codes.sh`).
   **On the mainnet store (13:56, zest-node stopped): 431,251,886 accounts, 94,283,889 with code, 2,971,753 distinct
   code hashes, 131 without a body** (781 s, < 0.5 GiB); `--repair 1` (14:09): **131 / 131 fetched in one
   GetByteCodes request** (776 KB, 101 dials, 1 session), committed, re-checked: 0 missing.
   **Stretch 2 (14:23–, binary a43 `b641c6af…`):** reopened at 26,377,134 (`clean=false`: the crash lost the last
   overlapped commit, as designed), re-executed 26,377,135, then **26,377,136 (the crash block) and on** through the
   pipeline backfill — no missing code met (`zest_engine_codes_missing_total` 0) — caught up ~900 blocks behind
   Lighthouse in ~35 min, then VALID again: synced at 14:49 (lag 0, safe / finalized following), reth cross-check
   14:55 block 26,378,062 hash + state root + WETH balance **match**; Lighthouse "execution engine upcheck" errors
   **0** after 14:50 (stretch 1, before the lock-free probes: 817 in 3 h 20 min).
   **Gates (11-09, ReleaseFast, nice 19, cores 36,38, with the soak running):** `zig build test -Dvectors=…` 266 / 266;
   blocktest Osaka `--verify-root --witness` 21,667 / 21,667; enginetest Osaka `--verify-root --negative` 21,686 /
   21,686 (22,889 valid payloads, 49,768 negative copies); zest-nodetest 6 / 6 (12 restarts); zest-import mainnet-50
   ok 50; 0 zmm instructions in every binary.

   **Engine API latency (11-09, agent 44; numbers in README Benchmarks).** Before: Lighthouse saw newPayload p50
   735 ms / p99 3.1 s and fcU about the same. Measured first (no guessing): every newPayload / fcU now logs one
   `info: engine phases …` line (lock wait, decode, toBlock, exec, store point reads count + time, root, commit,
   sync wait, prefetch stats, major faults) and sums them in `zest_engine_phase_seconds_total{call,phase}`
   (`engine.Prof`; `statedb.Db.reads`; `blk.exec_end_ns`, `pl.to_block_ns` thread-locals). Analysis script:
   `phases.py` style percentiles over those lines. Findings and fixes:
   (1) **fcU re-executed the block it confirmed.** Between newPayload(N) and fcU(N) the head is still N−1;
   every gossiped tx (`NodeTxPool.add`, also `eth_sendRawTransaction`) did `tree.checkout(head)` → unwound N from
   its changeset; the fcU then checked N out again = re-executed and re-committed it (319 ms p50), and that
   commit's overlapped sync made the fork-choice write wait (155 ms). Now `Node.poolState`: in disk mode a working
   state on (a descendant of) the head is left alone (pool validation against the pending payload's state: its
   included nonces are simply "too low"). `eth.enter` serves "latest" by moving to the head only then. Test
   "engine (disk): pool validation between a newPayload and its fcU keeps the new block …" (mutated: fails at
   `tree.at` ≠ block). fcU p50 656 → 22 ms.
   (2) **Fork-choice persistence never waits for a sync** (`Tree.setForkChoiceLazy`): with the previous commit's
   overlapped `mdb_env_sync` still running (`statedb.Db.syncInFlight`), fcU changes the tree in memory only
   (`fc_unpersisted`, `fc_prune` when the finalized block moved) and answers; the main loop
   (`Node.flushForkChoice`, every 100 ms tick) writes it once the sync is done, shutdown flushes with `force`.
   Crash before the flush = the store's fork choice behind the answered one, the same state as a crash between
   newPayload and fcU (state head above the fork-choice head), which `Tree.open` already handles (nodetest kills
   between the two 5× per run). After (1) only ~15 % of fcUs hit it (`zest_engine_forkchoice_deferred_total`).
   (3) **Prefetch workers** (`src/chain/prefetch.zig`, `--prefetch N`, default 8; `zest-enginetest --db
   --prefetch N` exercises it on every EEST payload): newPayload's execution was ~75 % store point reads that
   missed the state cache *and* the page cache (2.3k per block, 0.16 ms each, strictly one at a time). Once the
   payload is decoded (`pl.before_execute` hook), N SCHED_IDLE threads take txs from a shared counter and execute
   them speculatively on throwaway `State`s reading the last commit through their own LMDB read txns
   (`statedb.read_txn` thread-local; sender nonce forced, balance topped up); when the executor is past the txs
   (`blk.on_txs_done`) they touch the branch-record paths (`Db.touchRecordPath`) of everything they loaded, which
   the root walks read next; joined right after the root (`Armed.disarm`; p50 0.5 ms, max 385 ms once). Nothing
   they compute is used. Isolation (same binary, `--prefetch 0`, 18:05–18:29): newPayload p50 593 vs 295 ms on
   (exec 350 vs 149 ms, cold-read time 262 vs 54 ms, root 193 vs 110 ms): the biggest single newPayload lever.
   (4) **Root threads 2 → 8** (`--db.threads`, `Config.db_threads`): `getCpuCount` under the 2-core affinity gave
   2 walkers; the walks are page-fault-bound, not CPU-bound. Not A/B'd alone: root p50 244 → 193 ms with prefetch off, but
   that window also lacked the replays of (1), so only part of it is the threads.
   Not done / next: the remaining ~55 ms of cold point reads (prefetch is not always ahead of the executor);
   prefetching the *next* block from the tx pool between slots; `engine_getBlobs*` still takes the node lock;
   Lighthouse's measurement runs ~100 ms above zest's own (its HTTP/JSON + both processes on the same 2 cores).
   Host: the soak monitor stopped zest-node + zest-cl at 15:52 on its "host swap +3 GiB" guard (the validator
   clients' swap grew; zest has MemorySwapMax=0); restarted 16:15 with the baseline reset (`start-soak.sh 16181`).
   Running at the end: binary `zest-node-a44` (= `bin/zest-node`, sha256 8266beea…, commit 7bd3771 + docs), defaults
   (`--prefetch 8`, `--db.threads 8`), restarted 18:29.
   **Gates (11-09, ReleaseFast, nice 19, cores 26,34):** `zig build test -Dvectors=…` 263 / 263 (needs a 10G cap —
   see Gotchas); blocktest Osaka `--verify-root --witness` 21,667 / 21,667; blocktest Osaka `--db --cold
   --verify-root --unwind` 21,667 / 21,667; enginetest Osaka `--verify-root --negative` 21,686 / 21,686; extra:
   enginetest `--db --cold --verify-root --prefetch 4` 21,686 / 21,686 (prefetch workers on every payload);
   zest-nodetest 6 / 6 (12 restarts; rerun with the final binary: 6 / 6); zest-import mainnet-50 ok 50 (295 Mgas/s);
   0 zmm instructions in every binary. (blocktest / enginetest / import binaries predate the one-line `eth.enter`
   change of 7bd3771, which they do not reach.)

8. ✅ **Cancun rules + Hoodi from genesis (11-08)**.
   * **Cancun** = `Fork.cancun` (before `.prague`, so `atLeast(.prague)` is the gate). Differences from Prague, each
     checked against execution-specs `forks/cancun` vs `forks/prague` (fork.py, transactions.py, vm/interpreter.py,
     vm/instructions/system.py, vm/gas.py, precompiled_contracts/mapping.py; `vm/instructions/environment.py` is
     identical, i.e. EXTCODE* never followed delegations):
     | rule | where |
     |---|---|
     | no EIP-7702: type-4 tx invalid (`type_not_supported`), EIP-3607 rejects *any* sender code, no delegation following in CALL*/the tx call/no delegated-address warming | `evm/transaction.zig`, `evm/interpreter.zig` (`executable`, `opCall`) |
     | no EIP-7623 calldata floor (neither the validity check nor the post-refund floor) | `evm/transaction.zig` |
     | precompiles 0x01–0x0a only (EIP-2537 BLS 0x0b–0x11 are Prague) — `index` and the EIP-2929 warm set | `evm/precompiles.zig` |
     | no EIP-2935 history system call; no EIP-6110 deposit parsing, no EIP-7002/7251 system calls, no requests hash | `chain/block.zig` `execute` |
     | 20-field header (no `requests_hash`): `Header.no_requests_hash` (false = 21 fields, the zero value on purpose: `std.mem.zeroes(Header)` in other files stays Prague); `decodeHeader` takes 20 or 21 fields, `validateHeader`/`execute` require the layout of the block's fork (`InvalidHeaderFields`) | `chain/block.zig` |
     | blob schedule 3 / 6 / 3338477 (EIP-4844; EIP-7691 is Prague) | `Config.blobs` from the spec; statetest defaults |
     | `engine_newPayloadV3` (3 params, no executionRequests; V3 ⇔ Cancun, V4 ⇔ Prague/Osaka, else -38005) | `chain/payload.zig` (additive: V3 header without requests hash) |
     Opcodes: identical tables (Cancun added TLOAD/TSTORE/MCOPY/BLOBHASH/BLOBBASEFEE; Prague added none);
     `Fork.cancun` reuses `op_table_prague` (`run` gets a third comptime instance). The 4788 beacon-root call
     is Cancun. Gates: EEST stable `--fork Cancun` state 16,847 / blockchain 17,685 / engine 17,685 (60
     `ShanghaiToCancunAtTime15k` unsupported each: no Shanghai rules); develop state 16,847; the 98
     `CancunToPragueAtTime15k` now pass under `--fork Prague` (blockchain 20,957, engine 20,976, 0 unsupported).
     Mutations: calldata floor (validity + post-refund floor) active in Cancun → 413 Cancun state + 509 Cancun
     blockchain failures (`intrinsic_gas_below_floor` on valid txs), Prague state still 18,869 / 18,869; EIP-2935 call
     active in Cancun → **0** EEST Cancun failures (their pre-states have no code at the 2935 address, so the call is
     a no-op) but Hoodi block 1 fails `InvalidStateRoot` (Hoodi predeploys the 2935/7002/7251 contracts at genesis):
     so `test/hoodi.zig` now also executes Hoodi block 1 (`test/hoodi/block1.rlp`, 593 B, rebuilt from the RPC JSON;
     the test checks its hash) on the genesis state: that unit test fails under the mutation (`InvalidStateRoot`).
   * **Genesis loader** (`src/chain/genesis.zig`): `parse` (config → `spec.fromGenesis`; header template per
     go-ethereum `Genesis.toBlock`: base fee 1 gwei unless given, withdrawals root = empty trie, blob gas fields
     from the JSON or 0, zero parent beacon root, requests hash = sha256("") only if Prague is at genesis),
     `loadAlloc` (balance / nonce / code / storage; numbers as JSON numbers, decimal or 0x-hex like geth's
     HexOrDecimal), `header(state_root)`. `spec.fromGenesis`: `<fork>Time` keys, forks at the same time collapse
     to the last (Shanghai + Cancun at 0 on Hoodi), a fork without a `blobSchedule` entry inherits the previous one
     (EIP-7892: Hoodi's Osaka), `<fork>Block` keys → `block_forks` for the fork id. `test/hoodi.zig` (in `zig build
     test`) embeds `test/hoodi/genesis.json` (50 kB, sha256 f1cb023a…0083) and checks: state root
     0xda87d7f5…7576 and hash 0xbbe31286…c971b (both = `eth_getBlockByNumber(0)` of the public RPC), schedule =
     built-in `spec.hoodi`.
   * **Hoodi fork schedule** (`spec.hoodi`; sources in the comment above it): chain id 560048, Shanghai + Cancun at
     genesis (1742212800), Prague 1742999832 (epoch 2048), Osaka 1761677592 (epoch 50688), BPO1 1762365720 (10/15/
     8346193), BPO2 1762955544 (14/21/11684671). From eth-clients/hoodi `metadata/genesis.json`; the CL
     `config.yaml` epochs × 384 s + 1742213400 give the same four times; EF blog (Pectra at epoch 2048, 2025-03-26
     14:37:12 UTC) and Lodestar v1.35.0 notes (Fusaka at epoch 50688, 2025-10-28 18:53:12 UTC). Unit test "hoodi fork
     ids" pins all of it (and the genesis hash, a CRC input) to go-ethereum's `core/forkid/forkid_test.go` Hoodi table
     (0xbef71d30 → 0x0929e24e → 0xe7e0e7ff → 0x3893353e → 0x23aa1351).
   * **`zest-sync-rpc`** (`tools/syncrpc.zig`): genesis.json → fresh LMDB store (`--db`, deleted first) → for n =
     1..N: `eth_getBlockByNumber(n, true)` from `<cache>/<n>.json` or the endpoint (std.http.Client, one keep-alive
     TLS connection, requests started ≥ 1/rate apart incl. retries, `--rate` ≤ 5), cached only after it parsed as block
     n; block RLP rebuilt from the JSON (legacy + types 1–4 re-encoded, each keccak = the tx `hash`; header encoded,
     keccak = block `hash`; withdrawals), then `decodeBlock` (sender recovery) → `validateHeader` against the parent →
     `execute` (state root, receipts root, bloom, gas used, tx/withdrawals roots) → commit. Stops at the first failure.
     Endpoint `https://rpc.hoodi.ethpandaops.io` (listed on hoodi.ethpandaops.io, the network's homepage per the
     eth-clients/hoodi README; no key). It is an erpc proxy over 12 geth/erigon upstreams; it ignores `eth_config`.
     **Result (11-08): Hoodi blocks 1..20,000 from genesis, all accepted, every state root / receipts root / gas
     used exact** (the fetch budget was 20,000 blocks; no failure seen). All Cancun (Prague begins at slot 65,536, timestamp 1742999832).
     144,070 txs (types 0 and 2 only: no blob or access-list txs this early), 344.1 Ggas, exec + roots + commit on
     the LMDB store 670 s = **513 Mgas/s** (`taskset -c 12,14`, host shared with other agents' builds; the Hoodi
     load here is repetitive 2.5 M-gas spam txs, 14 per block, so do not compare with mainnet-50's 318 Mgas/s);
     store 81 MB at block 20,000; wall 5,399 s (fetch-bound, ~3.7 blocks/s at `--rate 4.5`). Requests to the
     endpoint in total: 20,006 (20,000 block fetches incl. 1 by curl, 1 retry, 5 curl probes: genesis block,
     `eth_config`, 2 × `eth_blockNumber`); cache `/home/eth/zest-vectors/hoodi/blocks/` = 286 MB, 20,000 files, so
     `--offline --to 20000` replays it without the network.
   * Not done / next: ✅ Shanghai rules (item 9); the RPC server (`src/rpc`, other owner) has no
     `engine_newPayloadV3` route and prints `requestsHash` for Cancun headers too; `zest-sync-rpc` always restarts from
     genesis (no resume from a store: the store numbers commits itself, see item 2); blocks are fetched one per request
     (no batching), so a sequential run is latency-bound at ~2–4 blocks/s.

9. ✅ **Shanghai rules, legacy ethereum/tests, EEST refresh (11-08)**.
   * **Shanghai** = `Fork.shanghai` (before `.cancun`). Differences from Cancun, each checked against
     execution-specs `forks/shanghai` vs `forks/cancun` (default branch `forks/bogota` @ ce7375fe, 2026-11-07:
     fork.py, transactions.py, blocks.py, vm/gas.py, vm/instructions/{__init__,system,storage,memory,environment}.py,
     vm/precompiled_contracts/mapping.py, state_tracker.py; interpreter.py and block.py differ only in docstrings):
     | rule | where |
     |---|---|
     | no TLOAD/TSTORE (EIP-1153), MCOPY (EIP-5656), BLOBHASH (EIP-4844), BLOBBASEFEE (EIP-7516): `op_table_shanghai` = Prague's table with 0x49/0x4a/0x5c/0x5d/0x5e undefined; `run` gets a fourth comptime instance | `evm/interpreter.zig` |
     | SELFDESTRUCT (pre-EIP-6780): every one marks the account for deletion at tx end (balance to the beneficiary first, burnt if it is itself) — `if (fork == .shanghai or createdInTx)` | `evm/interpreter.zig` |
     | precompiles 0x01–0x09 (no point evaluation 0x0a) — `index` and the EIP-2929 warm set | `evm/precompiles.zig` |
     | type-3 (blob) tx: `type_not_supported` | `evm/transaction.zig` `staticCheck` |
     | 17-field header (`Header.no_blob_fields`: no blob_gas_used / excess_blob_gas / parent_beacon_block_root, decoded as zero; implies `no_requests_hash`); `layoutOk(fork, h)` in `validateHeader` and `execute`; no excess-blob-gas rule; no EIP-4788 call; blob base fee 0 (no blob schedule: `Activation.blobs` all zero, `ChainSpec.check` requires that) | `chain/block.zig`, `chain/spec.zig` |
     | `engine_newPayloadV2` (1 param, ExecutionPayloadV2: withdrawals required, blob fields → -32602 UnexpectedField; V2 ⇔ Shanghai, else -38005); no versioned-hash list | `chain/payload.zig` (additive) |
     EIP-3651/3855/3860/4895 were already in (Cancun has them). First Cancun block on a Shanghai parent: excess
     blob gas from parent zeros = 0 (execution-specs "at the fork block, these are defined as zero"). Also:
     `spec.mainnet` Shanghai now has rules (`configAt(1681338455..1710338134)` = Shanghai), `genesis.zig` accepts a
     Shanghai genesis (17-field header), fixture genesis headers without blob fields are Shanghai.
     Gates: EEST v5.4.0 stable `--fork Shanghai` state 1,745 / blockchain 1,849 / engine 1,849 (40
     `ParisToShanghaiAtTime15k` unsupported: Paris is out of scope); `--fork Cancun` blockchain and engine 17,745
     (the 60 `ShanghaiToCancunAtTime15k` pass, 0 unsupported). Develop has the same Shanghai cases.
     Interpreter: `instructions:u` of `zest-import --repeat 4` minus `--repeat 1` over mainnet-50: 50,470,189,795
     before, 50,469,734,941 after (−0.0009 %; the Osaka instance is untouched).
     Mutations: MCOPY left enabled in Shanghai → 1 Shanghai state (`test_all_opcodes`) + 3 Shanghai blockchain
     failures (thin: the 0x5e-before-Cancun cases are few); EIP-6780 applied in Shanghai → 48 Shanghai state + 59
     Shanghai blockchain failures, Cancun state still 16,847 / 16,847.
   * **`evm.transaction.staticCheck(fork, tx)`**: the checks that need neither state nor a block (types the fork
     has, blob / set-code structure, EIP-7594 per-tx blob cap, EIP-2681 nonce < 2^64−1, EIP-7825 gas cap, priority ≤
     max fee, gas × fee cap < 2^256, intrinsic gas, EIP-7623 floor, EIP-3860 initcode size). `apply` runs it first
     (same verdicts as before: everything it rejects was rejected before, the order of checks is unobservable).
     **`zest-txtest`** (`tools/txtest.zig`) = TransactionTests runner: strict decode (chain id 1, sender) +
     `staticCheck`; valid cases must match hash, sender and intrinsic gas.
   * **ethereum/tests** (develop c67e485 = v17.2, 2025-06-04, the last release; the repo ships *filled* fixtures as
     `fixtures_general_state_tests.tgz` / `fixtures_blockchain_tests.tgz`, extracted to
     `/home/eth/zest-vectors/ethereum-tests-filled/`; `TransactionTests/` fetched file by file (212, size-checked)
     into `/home/eth/zest-vectors/ethereum-tests-tx/`). Forks in them: state tests Cancun + Prague only; blockchain
     tests Cancun 20,313, Prague 18,572, Shanghai 5 (+ 5 each pre-Shanghai, out of scope); transaction tests every
     fork. Results: GeneralStateTests Cancun **19,732 / 19,732**, Prague **17,992 / 17,992**; BlockchainTests
     (`--verify-root`) Cancun **20,313 / 20,313**, Prague **18,572 / 18,572**, Shanghai **5 / 5**; TransactionTests
     Shanghai 210 / 210, Cancun 211 / 211, Prague 212 / 212. Not applicable: `EIPTests` (gone from develop),
     `DifficultyTests` / `PoWTests` / `BasicTests` difficulty (pre-merge), `KeyStoreTests`, `ABITests`,
     `GenesisTests` (pre-merge genesis format), `EOFTests` (EOF never shipped). `LegacyTests` = pre-Cancun forks.
     **Failures found + fixed** (both before any Shanghai change, on the Cancun runs): (1)
     `bcInvalidHeaderTest/GasLimitHigherThan2p63m1`: gas limit 2^63 on a 2^63−1 parent (inside ±1/1024) must be
     invalid — go-ethereum `params.MaxGasLimit`, reth `MAXIMUM_GAS_LIMIT_BLOCK`; execution-specs has no such cap
     (unbounded `Uint`), so EEST never tests it: `block.max_gas_limit` in `validateHeader` (+ unit test). (2)
     `bcExpectSection/filling_unexpectedException`: a block listed with both `expectException` and its decoded
     `blockHeader` (a retesteth self-test) whose `lastblockhash` *is* that block: zest-blocktest now follows
     go-ethereum `BlockTest.insertBlocks` (a block with `blockHeader` must import). (3) Runner crash: the tarballs
     contain `.meta/index.json` (not a test); the runners parsed it (ReleaseFast UB on `.object` of a string:
     segfault or silent garbage, depending on scheduling) — `fixture.collect` and statetest's `collect` now skip
     dot-directories. (4) Found on EEST v21 (below): zest-statetest built the tx from the JSON fields only and never
     looked at `txbytes`, so state tests whose only fault is the signature or chain id (`test_bad_v_r_s`,
     `test_unrecoverable_signature`, `test_invalid_chain_id`, `test_legacy_chain_id_over_64_bits`: 21 Shanghai, 26
     each Cancun/Prague/Osaka) were "accepted". The blockchain/engine forms of the same tests already passed (block
     import decodes and recovers every tx), so this was a runner gap, not a consensus bug. statetest now decodes
     `txbytes` like a block body item (`chain.tx.decode`: strict RLP, sender recovery, chain id) and requires the
     JSON sender; an undecodable tx counts as invalid.
   * **EEST refresh**: EEST moved into ethereum/execution-specs; its newest stable release is **`tests@v21.0.2`**
     (2026-10-26, `fixtures.tar.gz` 939 MB, sha256 e2fa7ea2…79ed9 = the release digest), extracted (state,
     blockchain, engine, transaction tests; not engine_x/sync/.meta) to `/home/eth/zest-vectors/eest-v21.0.2/`
     (layout `for_<fork>/<eip dir>/…`). The old v5.4.0 dirs are untouched. Results (0 failures after fix 4):
     | suite | Shanghai | Cancun | Prague | Osaka (+BPO1/2) |
     |---|---|---|---|---|
     | state | 4,086 | 11,578 | 13,919 | 14,665 |
     | blockchain `--verify-root` | 4,626 (+40 Paris→Shanghai) | 12,935 | 16,625 | 17,936 |
     | engine `--verify-root --negative` | 4,626 (+40) | 12,935 | 16,644 | 17,955 |
     | transaction (`zest-txtest`) | 39 | 39 | 94 | 94 |
     Run: `cd /home/eth/zest-vectors/eest-v21.0.2/fixtures/<state_tests|blockchain_tests|blockchain_tests_engine|transaction_tests>
     && zest-<statetest|blocktest|enginetest|txtest> --fork <F> [--verify-root [--negative]] .` (the runners filter by network).
     Newer forks zest does not implement (counted as "other", not run): **Amsterdam** (EIP-7773 meta; at tag
     tests@v21.0.2): EIP-2780 resource-based intrinsic tx gas, EIP-7708 ETH transfers emit a log, EIP-7778 block gas
     accounting without refunds, EIP-7843 SLOTNUM, EIP-7928 block-level access lists, EIP-7954 larger max contract
     size, EIP-7976 calldata floor increase, EIP-7981 access-list cost increase, EIP-7997 deterministic factory
     contract, EIP-8024 stack access instructions (DUPN/SWAPN/EXCHANGE), EIP-8037 state-creation gas increase,
     EIP-8038 state-access gas update, EIP-8246 remove SELFDESTRUCT balance burn, EIP-8282 builder execution
     requests; plus the synthetic `AmsterdamBPOIncrease/Decrease` blob forks and `BPO2ToAmsterdamAtTime15k`.
     Devnet-only releases (bogota/heze/frames/focil/glamsterdam devnets, zkevm, benchmark) not fetched.
   * Not done: the RPC server (`src/rpc`, other owner) has no `engine_newPayloadV2` route (nor V3) and prints the
     blob fields + requestsHash for every header (`eth_getBlockBy*` of a Shanghai block must omit
     blobGasUsed/excessBlobGas/parentBeaconBlockRoot); `src/p2p/eth.zig` `parseHeader` already takes 15–21 fields.
     Block building (`builder.zig`) still assumes Cancun+ (no getPayloadV2). → Done in item 10 (builder Shanghai /
     Cancun, fcU V2, getPayload V2 / V3; the newPayloadV2 / V3 routes exist since 5e).
10. ✅ **Hive conformance (P7, 11-09, agent 39)** — see the section "Hive (P7)" below.

## Hive (P7, 11-09, agent 39)
**Tooling** (all on data6): Go 1.27.3 at `/home/eth/.local/go` (go.dev tarball, sha256 checked against go.dev/dl
JSON); hive master `71234e3f` (2026-11-05) cloned to `/home/eth/zest-vectors/hive/src` (`GOPATH`/`GOCACHE` next to
it), built with `go build -o hive .`. **Local hive patch** (not upstreamable, host safety): `internal/libdocker/
container.go` gives every container hive creates `HostConfig{CpusetCpus "26,34", NanoCpus 2e9, Memory 8 GiB}` and
`builder.go` the same cpuset / quota / memory for image builds (classic builder) — so no watcher race; a watcher
(`docker update` on `label=hive.instance` containers) ran too and logged every container it saw as pinned. hive runs
under `nice -n 19 taskset -c 26,34`; containers sit on the default bridge, no port is published.
`simulators/devp2p/Dockerfile.zest` (local) pins geth to `854fbb8c` (2026-09-15): the newest ethtest chain without
Amsterdam (600 blocks, Shanghai at 0, Cancun 60, Prague 120, Osaka 180; geth master's chain has Amsterdam from
block 36, which zest cannot import). Driver script + result parsers: agent 39 scratch dir (`run-sim.sh`: checks Vero
"no active or pending validators" and ≥ 20 % free on /home before each run, starts the watcher, runs hive in a
user systemd unit; `runlog.py` = per-test results from hive's log, `results.py` = from the result JSON).

**Client** (`hive/clients/zest/`, README "Hive"): `zest.sh` + `mapper.jq` (same mapper as reth / ethrex) + `enode.sh`
+ `Dockerfile.local` (prebuilt binary, `ubuntu:26.04`: the binary needs GLIBC_2.38) / `Dockerfile` (source copy +
Zig 0.17.1; not exercised here). Use `- client: zest` / `dockerfile: local` in a hive `--config` file.
EEST simulators: `--sim.buildarg tag=v21.0.2` (zest's fixture release) and `--sim.buildarg
disable_strict_exception_matching=zest` — EEST has no exception mapper for zest, so strict matching fails every
invalid-block test on the error *string* ("UndefinedExceptionMapper"; the status and latestValidHash are still
checked); an upstream mapper (zest's `validationError` = the Zig error name, e.g. `InvalidTransaction`) is open.
`--sim.limit` for the EELS simulators is a Python regex *matched at the start* of the test id: prefix `.*`.

**Features added for hive** (all with unit tests):
* `zest import --datadir D --genesis G FILE…` (`node.importFiles` → `engine.Node.importBlockRlp`): concatenated RLP
  blocks per file, decode → header check against the parent → execute → `commitBlock(.make_head)`; the first
  rejected block ends its file (geth semantics), known blocks are skipped. hive's devp2p chain (600 blocks, 4 forks)
  imports in 3.3 s (Debug) with the head = `headblock.json`.
* Inbound devp2p (`peers.Manager.listen`, `session.Peer.accepted`; `--p2p.listen IP:PORT`, off by default, loopback
  unless `--allow-non-loopback`): listen side of RLPx, Hello, Status (same network / fork-id checks as a dial; the
  eth/69 range filter is not applied to inbound peers), then a normal slot + `sessionLoop` (serves the provider's
  headers / bodies / receipts, usable by the downloader); full → TooManyPeers; an inbound-only identity is dropped
  from the candidate table when its session ends (never redialled); `stop` shuts the listener and joins the accept
  thread. `--networkid N` gives a `--genesis` chain a devp2p network (fork id from its config + the genesis hash);
  `--discovery on|off`; `--p2p.enode-file`.
* `engine_forkchoiceUpdatedV2` (Shanghai) and V3 for Cancun (was Prague+ only), `engine_getPayloadV2` / `V3`;
  `builder.zig` builds Shanghai (17-field header, no beacon root / blob fields) and Cancun (20 fields, no requests,
  no EIP-2935 call) blocks — the version rules: V2 ⇔ Shanghai, V3 ⇔ Cancun+, attributes of the other version →
  -38003, wrong fork → -38005.
* Bug fixes found by hive: (1) **getPayload always sent an empty `blobsBundle`** although the builder includes pooled
  blob txs (the blob pool was wired after the JSON writer was written): a CL could not have published such a block;
  now the bundle carries the commitments / proofs / blobs (unit test over V2–V5). (2) **eth/69 BlockRangeUpdate with
  earliest > latest was accepted** — now a protocol breach (disconnect; devp2p `BlockRangeUpdateInvalid`).
  (3) consume-engine Shanghai fixtures use `engine_forkchoiceUpdatedV2` (missing → -32601 → 3 failures, fixed above).
  (4) **Genesis `extraData` > 32 bytes was rejected** (`InvalidGenesis`); geth's `ToBlock` has no limit and hive's
  engine simulator genesis carries a clique-style one → every engine test failed at start; the limit is gone for the
  genesis block only. (5) **A re-sent payload of a finalized block (below the tree's root, in the chain DB) was
  SYNCING** and made its parent a sync target; now VALID (`newPayload`: `known` also checks `headerOf`, disk mode;
  hive "Re-Execute Payload"; mutation-checked in "sync: CL targets …"). (6) **A tx that does not decode (e.g. another
  chain id) in a payload with a correct blockHash and a known parent was INVALID with `latestValidHash: null`**;
  now the parent (only a wrong blockHash / versioned-hash list keeps null), like geth; unit test + mutation. (7) fcU
  attributes of the other version (V3 without `parentBeaconBlockRoot`, V2 with one) → −38003 (first version said
  −32602; hive expects −38003).

**Results** (hive master 71234e3f, EEST tests@v21.0.2, `--sim.parallelism 1`; ~1 s per consume test):
| simulator (scope) | result | failures |
|---|---|---|
| `ethereum/eels/consume-engine` A: `tests/osaka/*` @Osaka + Shanghai + every implemented `…AtTime15k` | **1,531 / 1,531** Osaka 1,329, CancunToPrague 87, PragueToOsaka 66, OsakaToBPO1 25, BPO1ToBPO2 24 | 3 Shanghai: `engine_forkchoiceUpdatedV2` missing (−32601, ~30 s retries each) → run stopped, fixed, re-run in A2; ShanghaiToCancun (60) not reached (consume-rlp covers it) |
| consume-engine A2: Shanghai + `cancun/(eip1153\|4788\|5656\|6780\|7516)` @Cancun + `prague/(eip2935\|6110\|7002\|7251\|7685\|7691)` @Prague + BPO1/BPO2 | **1,274 / 1,274** (Shanghai 122, Cancun 521, Prague 251, BPO1 190, BPO2 190) | — |
| `ethereum/eels/consume-rlp` (`zest import` of `/blocks`): `osaka/(eip7825\|7934\|7918\|7594\|7823)` @Osaka + Shanghai + all transitions | **550 / 550** (Osaka 166, Shanghai 122, ShanghaiToCancun 60, CancunToPrague 87, PragueToOsaka 66, OsakaToBPO1 25, BPO1ToBPO2 24); 60 of them import a rejected block | — |
| `devp2p` eth (geth 854fbb8c ethtest, eth/69 negotiated) | **13 / 13** of the block-serving tests: Status, MaliciousHandshake, BlockRangeUpdate{Expired,Future,Invalid}, GetBlockHeaders, GetNonexistentBlockHeaders, SimultaneousRequests, SameRequestID, ZeroRequestID, GetBlockBodies, GetReceipts, GetLargeReceipts | BlockRangeUpdateInvalid failed on the first run (fix 2 above). Not supported (first run): LargeTxRequest, Transaction, InvalidTxs, NewPooledTxs, BlobViolations — zest has no tx gossip over devp2p (Transactions / NewPooledTransactionHashes / GetPooledTransactions are not handled); GetBlockAccessLists = eth/71 (Amsterdam); the blob-sidecar tests after BlobViolations hang the tool (it waits for a GetPooledTransactions that never comes) → excluded |
| devp2p snap | 0 / 5 | zest offers no snap/1 server (`could not negotiate snap protocol`): snap client only |
| `ethereum/engine` engine-cancun (35-min cap; 150 of the suite's tests ran) | **122 / 150** first run; re-run of the fcU / getPayload version tests + Re-Execute + Transaction ChainID on the final binary: **15 / 15** | fixed after the first run (fixes 5–7 + `"parentBeaconBlockRoot": null` in V2, which the −38003 change had broken for the CL mocker's own V2 calls): fcU attribute-structure errors want −38003 (3), Re-Execute Payload (1; a re-sent finalized payload was SYNCING), Transaction ChainID with known parent (2 + 2 Syncing=True; LVH null → parent). Not supported: Blob Transaction Ordering Multiple Clients, Request Blob Pooled Transactions Single / Multiple (tx gossip / GetPooledTransactions), 14 × "Invalid Missing Ancestor Syncing ReOrg" (a second client must sync the side chain from the first over devp2p; timed out — not investigated), Inconsistent Head (the alternative head's fork point is below finalization, zest pruned it → SYNCING instead of −38002) |
| engine-exchange-capabilities | 0 / 4 | by design: the expected sets include the Paris V1 methods (newPayloadV1, fcU V1, getPayloadV1), which zest does not implement; the "Not active" variants have a Paris genesis |
| engine-auth | 0 / 7 | by design: every test has a Paris (pre-Shanghai) genesis → `UnsupportedGenesis` at start |
| `ethereum/rpc-compat` | 0 / 1 (client launch) | by design: hive's test chain starts at Frontier (PoW 1–35, Amsterdam from 570) → `UnsupportedGenesis`; see 5d for the per-method comparison done instead |
| `consume-enginex` (one client per pre-alloc group; `fork_(Prague\|Cancun\|Osaka)`, stopped after 8 min) | **199 / 213** (Osaka, one client) | all 14: `engine_forkchoiceUpdated` back to genesis → **−38006 Too deep reorg**: a test with a > 128-block chain (`test_genesis_hash_available[256_empty_blocks]`) leaves the head deeper than the store's changeset history (`statedb` `Options.history` = 128, not a CLI option), so the next test's fcU(genesis) cannot unwind; a failed test leaves the head there, so it cascades. Fix: a `--db.history N` flag (hive client: large) — not done here |

Out of scope (fail by design): anything with a pre-Shanghai genesis (Paris engine tests, withdrawals suite's
Paris→Shanghai transition, auth, rpc-compat, Frontier…London EEST forks, ParisToShanghai), Amsterdam (EEST
`for_amsterdam*`, ethtest chains after geth 854fbb8c), Engine API V1, snap serving, tx gossip.
**Gates at 96c77bc** (taskset 26,34, nice 19): 0 zmm; unit tests (+ RLP/Trie vectors) rc 0; blocktest Osaka
`--verify-root --witness` 21,667 / 21,667; enginetest Osaka `--verify-root --negative` 21,686 / 21,686 (49,768
negative copies); buildtest 21,686; rpcreplay 21,686 (+ `zest-engine` 20 cases); zest-nodetest SIGKILL 6 / 6;
zest-import mainnet-50 ok 50; no listeners left.
**After merging main ddcb123** (one builder implementation: main's, plus this branch's Shanghai/Cancun builder test;
fcU V2 / getPayload V2–V3 / re-send / LVH fixes next to main's getBlobs V1–V3, poolForkchoice, debug + ws): unit
243 / 243; blocktest witness 21,667; enginetest negative 21,686; buildtest `--synthetic-blobs` 21,686; rpcreplay 21,686;
nodetest SIGKILL 6 / 6 (port base 49450); rpctest 21,686 (port base 49400); zest-subtest rc 0 (22,889 forkchoice updates, newHeads 22,889, logs 1,951 = the expected sequences and = eth_getFilterChanges); import ok 50; 0 zmm.
How to rerun: `run-sim.sh NAME --sim <sim> --config zest-local.yaml --client zest --sim.parallelism 1 --sim.limit …`
(EELS: `--sim.buildarg tag=v21.0.2 --sim.buildarg disable_strict_exception_matching=zest`; devp2p: the config
file also has `- simulator: devp2p` / `dockerfile: zest`).

## Differential fuzzing (`zig build fuzz` → `zig-out/bin/zest-fuzz`, 11-07)
Zig 0.17.1's built-in `zig build test --fuzz` fails here ("corrupted coverage file: pcs_len was zero"), so
`tools/fuzz.zig` is a deterministic seeded driver, built ReleaseSafe (bounds/overflow/unreachable checks on;
`-Dfuzz-optimize=Debug` for full traces). Targets in `test/fuzz/targets.zig`, oracles written from the specs in
`test/fuzz/ref.zig` (RLP decoder/encoder, RIPEMD-160, u32-limb modexp + EIP-2565/7883/7823 gas).
```sh
zest-fuzz list
zest-fuzz mpt --seconds 600 --seed 7 --out /scratch/fz      # mismatches/leaks/crashes saved as .bin there
zest-fuzz mpt --repro /scratch/fz/mpt-crash-7-123.bin       # replay in-process (stack trace)
zest-fuzz mpt --minimize /scratch/fz/mpt-crash-7-123.bin    # shrink (each try in a forked child) → .min
```
Each input is an opaque byte string that a `Gen` turns into structured choices, so a saved file replays exactly;
a watchdog panics an input that runs > `--timeout` s (default 20) and a counting allocator flags leaks.
`zig build test` runs `test/fuzz/regress.zig`: oracle self-checks, saved regression inputs, a short smoke run of
every target. Targets: `rlp` (validate/decode/uint vs the spec decoder, encoders, canonical rejection),
`mpt` (full trie vs `trie.root`; partial tries with random nodes removed — right answer or `MissingTrieNode`,
a failed op leaves the root unchanged; hash-linked malformed/grafted nodes must not panic or leak),
`u256` (bigint + every arithmetic/bitwise opcode run through the interpreter vs u512/i257),
`bn254` (fast vs `reference` instance, invalid/non-subgroup points), `hashes` (Keccak vs std, RIPEMD-160 vs
reference, BLAKE2F chained into BLAKE2b-512 vs std, SHA-256/identity gas, ecrecover precompile vs the pure-Zig
oracle), `secp` (libsecp256k1 vs pure Zig), `modexp` (result + Prague/Osaka gas), `tx` (generated txs of all
types vs an independent encoder + oracle sender; mutants must not crash, accepted ones re-encode byte-identically).
Findings (fixed in `src/mpt.zig`, each with a unit test that panics without the fix): `insert`/`remove`/`get`
indexed the key path out of bounds on a witness node at the wrong depth (a grafted subtree), `remove` unwrapped
null under an extension whose child is a leaf, a branch collapse overflowed `prependPath`; now `fits()` checks
every node against the remaining key length (`BadTrieNode`), also in `lookup`. `exportNodes` on a partial trie
read the undefined `cached` ref of embedded children of an expanded node (never hashed: the parent's hash was
known) — garbage map entries in ReleaseFast, a panic in safe builds; it now computes refs first.
First campaign after the fixes (one core each, host shared, 0 failures): mpt 4.1M inputs/20 min (24M partial-trie
puts, 5.5M on malformed tries), tx 4.0M/15 min (24M mutants, 1.8M accepted and re-encoded identically), rlp
84M/10 min, hashes 10.3M/10 min, u256 3.9M/10 min (~125M bigint triples + ~47M opcodes), secp 1.9M/10 min (7.5M
recoveries), modexp 464k/15 min (546k results + 928k gas checks), bn254 233k/16 min. Sensitivity check: dropping
RLP's `len < 56` long-form rejection fails `rlp` on input 0; accepting short tx addresses fails `tx` at input 14.
Not reported as a bug: Prague MODEXP with a length > 2^32 always fails, though EIP-2565 prices e.g. elen = 2^32,
blen = mlen = 1 at ~1.1e10 gas — above any block gas limit, so unobservable (the harness caps gas at 2^30).

### Network-facing decoders (P8, 11-08: `test/fuzz/net.zig`, seeds in `test/fuzz/seeds/`)
Twelve more targets, one per decoder that sees untrusted bytes. Oracles in `ref.zig`: a Snappy decoder written
from format_description.txt (output grown per element, never sized from the header), EIP-2124 id + validation
transcribed from the EIP / go-ethereum, `decodePrefixLoose` + `prefixOf` (an accepted EIP-8 message must
re-encode to a prefix-tree of its RLP: extra list elements dropped, nothing changed; parts a lazy decoder never
reads need not be well formed, as go-ethereum keeps tails as raw values). Allocation budget: `Target.alloc_ratio`
/ `alloc_base` cap live bytes per input (`overalloc` verdict); decoders whose inputs the target synthesises
(snappy, block, p2pmsg) additionally check single allocations / peak bytes against the decoded input's own size.
| target | what | oracle / invariant |
|---|---|---|
| `snappy` | `decodeAlloc` on raw, hand-built (lying headers, all element kinds) and mutated blocks; encode round trips | ref decoder agrees exactly; no allocation > 22 B per input byte |
| `rlpx` | `parseAuthBody`/`parseAckBody`, `readAuth`/`readAck` through ECIES (EIP-8 + legacy 307/210-byte), `packetLen`, `Handshake.handleAuth`→`handleAck`→`secrets` | fields + `rest` vs ref RLP; any tampered packet rejected; both sides derive equal secrets |
| `frame` | `Session.seal`/`openHeader`/`openBody`, `Conn.read` over sealed frames with garbage codes / lying Snappy | bit flips → `BadMac`; payload = ref Snappy decode, ≤ `max_payload` |
| `discv4` | generated packets (all 6 types), byte mutants, re-signed RLP mutants, expiry | round trip; tampered datagrams rejected; accepted ⇒ re-encoding is a prefix of the sent RLP |
| `enr` | `enr.encode` records with valid/invalid known entries, byte mutants, re-signed content mutants, text form | EIP-778 oracle with a pure-Zig signature check; zest and oracle agree both ways |
| `p2pmsg` | Hello, Disconnect, Status 68/69, GetBlockHeaders, `requestId`, BlockHeaders → `parseHeader` → `verifyHeaders` (as `Peer.getHeaders`), BlockBodies → `verifyBody` (fixture bodies + 40k-entry bulk bodies) | prefix oracle; Disconnect reason round trip; header field oracle; verifyHeaders vs reference rules; accepted body ⇒ same trie values / ommers / withdrawals; peak memory ≤ bytes + 200 B per gas-allowed tx |
| `forkid` | random schedules (dups, zeros, ≤ genesis time, u64 max, threshold ±1), heads at fork boundaries | `forks`, `forkId`, `validate` vs the EIP transcription |
| `jsonrpc` | generated requests/batches (bad versions/ids/params, dup keys, 3000-deep nesting, 300-digit / 1e400 numbers, bad UTF-8/escapes), mutated text | spec oracle: which elements are answered, ids echoed, error codes, handler-call count |
| `jwt` | `signRaw` tokens with alg variants (none/HS512/dup keys/escaped), iat kinds, wrong keys, mutated text, header prefixes | accepted ⇒ independent base64url + HMAC + iat-window check; genuine fresh tokens accepted |
| `http` | `Server.serveOne` over in-memory streams (`std.http.Server`), methods, auth variants, CL (lying/huge/dup/negative), chunked, CL+TE, Expect, mutations; `R‖bytes` replays a literal stream | handler runs at most twice per copy of the valid token in the stream; responses start with a status line |
| `payload` | the 7 EEST `engineNewPayloadV4` params in `seeds/payloads.json` (blobs, requests, 7702, legacy, extraData), JSON-tree and text mutations | `fromJson`/`checkParams`/`toBlock` never crash; ref header RLP hash = blockHash ⇔ not `InvalidBlockHash`; accepted ⇒ versioned hashes, tx bytes, and a getPayload-style re-encoding round-trip to the same block |
| `block` | `decodeBlock`/`decodeHeader`/`eth.parseHeader` on the 8 blocks in `seeds/blocks.hex` (Prague/Osaka 21-field, Cancun 20-field, a mainnet header + 2 txs of each type), byte + RLP-tree mutants, 20k-entry bulk bodies | accepted ⇒ byte-identical re-encoding; header oracle; no allocation sized by the item count |
Findings (each with a unit test in the module that fails without the fix; `http` ones also as `regress.zig` cases):
* **Snappy over-allocation** (`snappy.decodedLen`): the header was trusted up to the caller's limit, so a 4-byte
  message announcing 16 MiB made `Conn.read` allocate 16 MiB. Now a header above `maxDecodedLen(body) = 22·body`
  (no element emits more than 64 bytes per 3) is `Corrupt` before any allocation.
* **HTTP pre-auth crash #1** (`server.serveOne`): std.http (0.17.1) `HeadParser` ends the 21-byte head
  `"POST  HTTP/1.0\r\nx\r\n\r\n"` 2 bytes early; `Request.iterateHeaders()` then unwraps a missing CRLF (panic in
  safe builds, UB in ReleaseFast) — reachable by anyone who can connect to the engine port. zest now reads
  Authorization with its own tolerant scan (`server.authorizationHeader`). Upstream std bug, not reported yet.
* **HTTP pre-auth crash #2**: a non-POST with a Content-Length/chunked body cut short by EOF: the keep-alive 405 made
  std's `discardBody` hit `assert(r.state == .ready)`. 405 now closes the connection.
* **BlockBodies padding** (`eth.verifyBody`): an empty string appended to a body's transactions is an empty trie
  value (no entry), so the transactions root did not change and the padded body verified. Typed-tx items must now
  be ≥ 2 bytes with type < 0x7f.
* **Header kinds** (`eth.parseHeader`): extraData / baseFee / blob gas / beacon root / requests hash were not
  type-checked (a list extraData was accepted). Now typed as go-ethereum decodes them; gasLimit must fit u64.
* **ForkID** (`forkid.validate`): with no time forks the sentinel compared the head *time* (go-ethereum: block),
  accepting a peer whose announced FORK_NEXT the local block had passed (rule 1a); a head of 2^64-1 reached
  `unreachable`. Both fixed (accept at 2^64-1, as geth).
* **Disconnect** (`proto.encodeDisconnect`): reasons 0x80–0xff (accepted by `decodeDisconnect`) encoded as invalid
  RLP `c1 xx`; now a static 2/3-byte table, returning `[]const u8` (callers drop the `&`).
* Resource limits from the same runs: `Peer.getHeaders` checks `count ≤ limit` before allocating Headers (~200 B
  each per received byte); `blk.decodeBlock` grows txs/withdrawals per decoded item instead of `count()·400 B`;
  `eth.verifyBody` allows ≤ `gas_limit / 21000` transactions (16 MiB of `c0` built a 16M-entry trie) and requires
  withdrawals of exactly 4 fields.
Not fixed / notes: JSON-RPC has no batch-size or nesting cap (only `max_body` 64 MiB, after JWT — a deeply nested
64 MiB body costs memory proportional to its depth in std.json); float ids are echoed by value (`1.0` → `1`); `requestId` and
Disconnect read lazily (trailing garbage after the first element is ignored, as go-ethereum). Harness bugs found on
the way (aliasing `insert(i, items[i])`, shallow-copied `json.ObjectMap`, `&.{t}` of a temporary) are the
reason the json/tree mutators copy before inserting.
Campaign after the fixes (10 min each, seed 23, one core each of 2/10 shared with a gate run; rlpx, discv4, http
ran before the merge of main 09f43f9, whose changes do not touch their code; 0 failures everywhere): rlpx 2.35M
(321k full handshakes, 1.0M tampered packets rejected), discv4 1.60M (895k re-signed mutants accepted + prefix-checked),
enr 1.56M (733k accepted, both-way oracle agreement), frame 15.6M (8.0M frames opened, 6.1M tampered rejected,
7.5M `Conn.read`), snappy 10.8M (2.1M accepted vs ref, 5.4M round trips), p2pmsg 14.7M (1.1M bulk bodies,
2.1M accepted bodies, 5.4M headers parsed), forkid 38.1M (610M validations), jsonrpc 11.9M, jwt 95.7M (3.3M
accepted), http 66.6M (5.0M reached the handler), payload 2.18M (408k accepted + round-tripped, 101k blockHash
mismatches all InvalidBlockHash), block 2.40M (2.28M blocks re-encoded identically, 3.06M headers).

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
