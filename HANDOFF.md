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
2. **Side chains / reorgs**: the block runner requires each block to extend the head.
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
   Needs: a head/genesis bootstrap (no snap yet → start from a small chain or a state export),
   changesets for reorgs (today a committed block cannot be undone), cache eviction smarter than
   "drop everything above `cache_limit`".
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
   44 ms in RAM; breakdown in README). Left: multi-lane Keccak for leaf batches, leaf refs in records,
   overlapped commit.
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
* `MDB_WRITEMAP` is on: the data file is *sparse at the map size* (1 TB default). Fine on ext4, but
  keep data dirs out of backup paths; the bench deletes its DB.
* DUPSORT sub-trees are not in per-table `mdb_stat`; measure with `copyCompact` (see bench).

## Gotchas
* Zig 0.17.1: `zig init` hangs on this host; std APIs differ from older docs (`std.Io`, `@Int`, unmanaged
  containers, no `**` array repetition, `dupeSentinel`/`bufPrintSentinel` instead of the `Z` variants).
* blst `assembly.S` must go through `addCSourceFiles` (needs the C preprocessor).
* `perf` is blocked (`perf_event_paranoid=4`); use `zest-bench` component timings.
* Never point the live validator ensemble on this host at zest.
