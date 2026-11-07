# zest — handoff notes

State as of 2026-11-07 (commit after this file lands). Read `README.md` first.

## Where things are
| path | what |
|---|---|
| `src/rlp.zig`, `src/trie.zig` | strict RLP, MPT root builder |
| `src/evm/` | interpreter (`interpreter.zig`), journaled state (`state.zig`), tx processing (`transaction.zig`), precompiles |
| `src/crypto/` | BN254 (generic tower; `reference` oracle + `fast`), BLS12-381 (blst), KZG (c-kzg shim), P-256 |
| `src/chain/` | tx decoding + sender recovery (`tx.zig`), header/body decode, validation, block execution (`block.zig`) |
| `src/db/` | LMDB binding (`lmdb.zig`), stream trie builder with opaque subtrees (`builder.zig`), disk state store (`statedb.zig`) |
| `src/chain/payload.zig` | Engine API `engine_newPayloadV4`: JSON params → payload, payload → block (blockHash + blob versioned hashes), VALID / INVALID / -32602 / -38005 |
| `tools/` | `zest-statetest`, `zest-blocktest`, `zest-enginetest`, `zest-bench`, `zest-import`; `fixture.zig` = shared runner pieces (Network/fork choice, hex, pre-state, totals) |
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
   Production code still takes one `Config`; M5 needs the same per-block choice from a chain spec.
2. **Side chains / reorgs**: the block runner requires each block to extend the head. The disk store can now
   undo blocks (`statedb.Db.unwind(to)` / `State.unwind(to)`, last `Options.history` = 128 blocks, see the
   disk design notes); what's missing is the fork-choice side (keeping side-chain blocks, picking the head,
   re-executing the new branch after an unwind) and `commitBlock(number, hash)` calls from `src/chain`
   (today `State.finalizeBlock` → `Db.commit()` numbers blocks itself with a zero hash).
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
   44 ms in RAM; breakdown in README). Left: multi-lane Keccak for leaf batches, leaf refs in records.
   ✅ Overlapped commit (11-07, opt-in `Options.overlap_sync`): with 30 ms of "execution" between blocks the
   ~19 ms fsync is fully hidden (commit 1.1 ms, wait 0.0 ms); without a gap it only moves into `apply`.
   To use it for real, turn it on where blocks are imported (`zest-import`/the future node), not in tests.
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
   Open: a real `engine_*` JSON-RPC server (JWT auth, `forkchoiceUpdated` with payload building,
   `getPayload`, `exchangeCapabilities`), side chains / SYNCING handling, a chain-spec fork schedule in
   `src/` instead of the runner's `Schedule`, `--db` mode in zest-enginetest.
6. Perf: interpreter dispatch, cyclotomic squaring + endomorphism subgroup check in BN254. (ecrecover now libsecp256k1, `src/secp256k1.zig`.)

## Runner invariants (don't weaken)
* Every block test ends with: head == `lastblockhash` AND from-scratch root of the final state == head
  state root. The second check caught a deliberately broken rollback (1,190 failures) that the first missed.
* A state-store error (`error.StateStore`) is a hard failure, never an "expected invalid block".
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
  `meta/version` = 2; a store without it (version 1) is upgraded in place (additive), a higher one refused.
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
* Zig 0.17.1: `zig init` hangs on this host; std APIs differ from older docs (`std.Io`, `@Int`, unmanaged
  containers, no `**` array repetition, `dupeSentinel`/`bufPrintSentinel` instead of the `Z` variants).
* blst `assembly.S` must go through `addCSourceFiles` (needs the C preprocessor).
* `perf` is blocked (`perf_event_paranoid=4`); use `zest-bench` component timings.
* Never point the live validator ensemble on this host at zest.
