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
| `src/chain/spec.zig` | `ChainSpec`: chain id + fork schedule (`configAt(timestamp)`), EIP-2124 fork id, built-in `mainnet`, `fromFixture` (EEST networks) |
| `src/chain/tree.zig` | block tree: blocks by hash, side chains, `checkout` = move the state to any known block (in memory: snapshot + re-execution) |
| `src/rpc/` | Engine API server: `jwt.zig` (HS256, ±60 s `iat`), `jsonrpc.zig` (framing, batches, error codes), `engine.zig` (`Node`: the methods over tree + State, one mutex), `server.zig` (HTTP/1.1, loopback-only, thread per connection, clean `stop`; minimal test `Client`) |
| `tools/` | `zest-statetest`, `zest-blocktest`, `zest-enginetest`, `zest-bench`, `zest-import`, `zest-engine` (the server), `zest-rpcreplay` (engine fixtures over HTTP); `fixture.zig` = shared runner pieces (`caseSpec`, hex, pre-state, genesis header, totals) |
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
2. ✅ **Side chains / reorgs (in memory)** (11-07): `src/chain/tree.zig` `Tree` — imported blocks by hash, a block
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
   **Disk mode: not supported** — a committed block cannot be undone; `checkout` of anything but the current block is
   `error.ReorgNeedsChangesets`. Needs per-block changesets (pre-values of every flat account/slot written + the branch
   records rewritten/deleted, keyed by block hash), applied in reverse to unwind to the fork point, then re-execution
   (or forward changesets) along the new branch; plus pruning of changesets below finality.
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
   ✅ **Engine API JSON-RPC server** (11-07): `src/rpc/` + `zest-engine` + `zest-rpcreplay` — see 5c below.
   Open: SYNCING handling (unknown parents are answered, not fetched), `--db` mode in zest-enginetest (and
   disk reorgs, item 2).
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
     (`--db` mode + changesets for reorgs; today everything is in memory and every block's arena is kept);
     pruning below finalized; `eth_` methods a CL actually uses beyond these (`eth_getBlockByNumber` exists;
     `eth_syncing`, deposit-contract logs pre-Electra are not needed post-Prague); WebSocket/IPC transports.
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
* `MDB_WRITEMAP` is on: the data file is *sparse at the map size* (1 TB default). Fine on ext4, but
  keep data dirs out of backup paths; the bench deletes its DB.
* DUPSORT sub-trees are not in per-table `mdb_stat`; measure with `copyCompact` (see bench).

## Gotchas
* Zig 0.17.1: `zig init` hangs on this host; std APIs differ from older docs (`std.Io`, `@Int`, unmanaged
  containers, no `**` array repetition, `dupeSentinel`/`bufPrintSentinel` instead of the `Z` variants).
* blst `assembly.S` must go through `addCSourceFiles` (needs the C preprocessor).
* `perf` is blocked (`perf_event_paranoid=4`); use `zest-bench` component timings.
* Never point the live validator ensemble on this host at zest.
