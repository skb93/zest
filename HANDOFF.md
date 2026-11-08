# zest — handoff notes

State as of 2026-11-07 (commit after this file lands). Read `README.md` first.

## Where things are
| path | what |
|---|---|
| `src/rlp.zig`, `src/trie.zig` | strict RLP, MPT root builder |
| `src/evm/` | interpreter (`interpreter.zig`), journaled state (`state.zig`), tx processing (`transaction.zig`), precompiles |
| `src/crypto/` | BN254 (generic tower; `reference` oracle + `fast`), BLS12-381 (blst), KZG (c-kzg shim), P-256 |
| `src/chain/` | tx decoding + sender recovery (`tx.zig`), header/body decode, validation, block execution (`block.zig`) |
| `src/db/` | LMDB binding (`lmdb.zig`), stream trie builder with opaque subtrees (`builder.zig`), disk state store (`statedb.zig`), chain store in the same env (`chaindb.zig`: headers, bodies, receipts, canonical + tx index, fork choice, pruning) |
| `src/chain/payload.zig` | Engine API `engine_newPayloadV4`: JSON params → payload, payload → block (blockHash + blob versioned hashes), VALID / INVALID / -32602 / -38005 |
| `src/chain/spec.zig` | `ChainSpec`: chain id + fork schedule (`configAt(timestamp)`), EIP-2124 fork id, built-in `mainnet`, `fromFixture` (EEST networks) |
| `src/chain/tree.zig` | block tree: blocks by hash, side chains, `checkout` = move the state to any known block (in memory: snapshot + re-execution; on disk: changeset unwind to the fork point + re-execution); disk mode persists it (`commitBase`/`commitBlock`/`setForkChoice`) and `open` restores it after a restart/crash |
| `src/p2p/` | devp2p: secp256k1 keys/ECDH/sign, ECIES, RLPx handshake + frames, Snappy, Hello/Disconnect/Status, ForkID, `Conn` (see known gaps 7). Note: ForkID now exists twice (`src/chain/spec.zig` and `src/p2p/forkid.zig`, both tested against 0x07c9462e) — consolidate onto the spec |
| `src/rpc/` | Engine API server: `jwt.zig` (HS256, ±60 s `iat`), `jsonrpc.zig` (framing, batches, error codes), `engine.zig` (`Node`: the methods over tree + State, one mutex), `server.zig` (HTTP/1.1, loopback-only, thread per connection, clean `stop`; minimal test `Client`) |
| `tools/` | `zest-p2p-probe`, `zest-statetest`, `zest-blocktest`, `zest-enginetest`, `zest-bench`, `zest-import`, `zest-engine` (the server), `zest-rpcreplay` (engine fixtures over HTTP), `zest-crashtest` (SIGKILL loop on the disk node); `fixture.zig` = shared runner pieces (`caseSpec`, hex, pre-state, genesis header, totals) |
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
# engine tests (the same chains fed as engine_newPayloadV4 calls)
cd ../zest-vectors/eest/fixtures/blockchain_tests_engine         && ../../../../zest/zig-out/bin/zest-enginetest --fork Prague --verify-root --negative .
cd ../zest-vectors/eest-develop/fixtures/blockchain_tests_engine && ../../../../zest/zig-out/bin/zest-enginetest --fork Osaka --verify-root --negative .
```
Fixtures: EEST v5.4.0 `fixtures_stable` / `fixtures_develop` release tarballs (`state_tests`, `blockchain_tests`,
`blockchain_tests_engine` only).

## Known gaps / next steps (in order)
1. ✅ **Fork transitions** (11-07): the runner picks the fork per block by timestamp (`Network` in
   `tools/blocktest.zig`); Prague→Osaka and BPO1–4 (Osaka rules + own blob schedule) pass. A transition runs under
   `--fork` of the fork it ends in. Mutation check: switch at 15,001 instead of 15,000 → 33 Osaka failures.
   ✅ **Chain spec in `src/`** (11-07): `src/chain/spec.zig` — `ChainSpec{chain_id, forks (ordered timestamp
   activations), genesis_hash, block_forks}`, `configAt(ts) ?blk.Config` (null for forks zest does not implement:
   Shanghai/Cancun/pre-Shanghai), `forkId(number, time)` (EIP-2124, for p2p Status). Built-in `mainnet`: Prague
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
2b. ✅ **Chain database + restart recovery (11-08, agent 20)** — `src/db/chaindb.zig`, `Tree.commitBase` /
   `commitBlock` / `setForkChoice` / `open` in `src/chain/tree.zig`, `zest-crashtest`.
   * **Tables** (format version 3; in the state store's LMDB env, see `chaindb.zig` header): `hdr` hash → header
     RLP; `body` hash → eth/68 BlockBodies entry `[[tx…],[],[withdrawal…]]`; `rcpt` hash → eth/68 Receipts entry
     (consensus encodings); `blocks` number‖hash → RLP length (every stored block incl. side chains, number
     order); `canon` number → hash (base..fork-choice head); `txidx` tx hash → block hash‖index (canonical only);
     `meta/forkchoice` head‖safe‖finalized, `meta/chain_base`. v1/v2 stores upgrade in place (additive), but have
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
     would be dropped. The tree drops the same nodes, finalized becomes its root. Canonical receipts are kept
     (`chaindb.Options.receipts = .keep`, the only policy so far).
   * **Read APIs** (`chaindb.Reader`, `.of(db)` = the store's txn or `.begin(db)`/`.end()` = a read-only snapshot
     for another thread): `canonicalHash`, `header`, `block` (by hash, senders recovered), `blockByNumber`,
     `receipts`, `txLocation`, `receiptByTxHash`, `forkChoice`, `base`.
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
   * **Per-block overhead** (`zest-import --chain-db`, mainnet-50 = 50 blocks / 13,056 txs, real disk): encoded
     header 644 B, body 160.8 KB, receipts 273.6 KB per block (blooms are 256 B per receipt: ~25 % of that; a
     bloom-less receipt encoding is the obvious later saving); in the B-trees 440 KB/block (hdr 1.4 K, body
     162 K, rcpt 276 K, blocks 81 B); the tx index adds an estimated 80–110 B/tx (a 78 B LMDB entry + page
     slack: ≈ 20–29 KB/block at 260 txs) and `canon` ~50 B/block — estimated, not measured (`zest-import` stores
     no chain base, so it cannot build the canonical index). Time: the puts ≈ 1.0 ms/block on the critical
     path (inside the block's commit); a chain-only commit with fsync 3.5 ms/block. In a node the fsync is the
     state commit's (one txn), so the extra cost is the puts + ~110 more dirty pages to flush.
   * **For `zest-engine --db`** (`src/rpc/engine.zig`, not touched here): open `statedb.Db`, `st.attach`,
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
   from the trie (no-op, and the witness has no absence proof for it).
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
   44 ms in RAM; breakdown in README). Left: leaf refs in records, batch hashing in the disk builder.
   ✅ Overlapped commit (11-07, opt-in `Options.overlap_sync`): with 30 ms of "execution" between blocks the
   ~19 ms fsync is fully hidden (commit 1.1 ms, wait 0.0 ms); without a gap it only moves into `apply`.
   To use it for real, turn it on where blocks are imported (`zest-import`/the future node), not in tests.
   ✅ 4-way Keccak exists (11-07, `keccak.keccakMany`, AVX2-only module, see README);
   the in-memory `mpt.Trie` uses it, `src/db/builder.zig` does not yet: `Builder.node`'s branch loop
   (`while (i < items.len)`) could encode every single-leaf child group (`items[i..j].len == 1`, no
   `ref`) into its own buffer and hash them with one `keccakMany` before encoding the branch.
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
     payloadAttributes applies the forkchoice, then answers -38003 (timestamp ≤ head) or **-32000 "payload
     building not supported"** (no fake payloadId). getPayloadV4/V5 → -38001. getBlobsV1 → -38005 once the head
     is Osaka, else nulls; getBlobsV2 → null (no blob pool). safe/finalized must be zero or a known ancestor of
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
   * **For a CL to drive zest on a testnet** (missing, in order): a state bootstrap for a real network (genesis
     JSON with a large alloc, or snap/reth export — `zest-engine` only takes an EEST fixture today); SYNCING with
     download (devp2p, or keep unknown-parent payloads and import when the parent arrives); block building
     (`forkchoiceUpdated` attributes → payloadId, `getPayloadV5` with a tx pool and blobs bundle); persistence
     (`--db` mode for `Node`: superseded by the call list in item 2b; the old note: the tree + changesets reorg on disk, see item 2 — `Node` must commit the
     pre-state with `st.finalizeBase(genesis.number, genesis.hash)` before `Tree.init`, call
     `st.finalizeBlockAs(number, hash)` instead of `finalizeBlock()` for VALID payloads, and map
     `Tree.checkout`'s `error.ReorgTooDeep` to an answer instead of an internal error; today everything is in
     memory and every block's arena is kept);
     pruning below finalized; `eth_` methods a CL actually uses beyond these (`eth_getBlockByNumber` exists;
     `eth_syncing`, deposit-contract logs pre-Electra are not needed post-Prague); WebSocket/IPC transports.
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
   probe never answers Ping and sends nothing after Status except Disconnect.
   Open: discv4 (and v5), a listener (`Conn.accept` exists, untested on a socket), Ping/Pong handling in a
   long-lived session, eth/68 GetBlockHeaders/GetBlockBodies/Receipts, snap/1, peer management, read
   timeouts via `std.Io` (the probe uses SO_RCVTIMEO).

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
  `meta/version` = 3 since 11-08 (chain tables, item 2b); versions 1 and 2 are upgraded in place (additive), a higher one refused.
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
  head's block, `checkRecords`, changesets still unwind). Not testable here: power loss (page-cache loss);
  that part rests on the argument.
* `MDB_WRITEMAP` is on: the data file is *sparse at the map size* (1 TB default). Fine on ext4, but
  keep data dirs out of backup paths; the bench deletes its DB.
* DUPSORT sub-trees are not in per-table `mdb_stat`; measure with `copyCompact` (see bench).

## Gotchas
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
* Never point the live validator ensemble on this host at zest.
