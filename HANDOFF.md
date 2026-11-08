# zest — handoff notes

State as of 2026-11-08 (commit after this file lands). Read `README.md` first.

## Where things are
| path | what |
|---|---|
| `src/rlp.zig`, `src/trie.zig` | strict RLP, MPT root builder |
| `src/evm/` | interpreter (`interpreter.zig`), journaled state (`state.zig`), tx processing (`transaction.zig`), precompiles |
| `src/crypto/` | BN254 (generic tower; `reference` oracle + `fast`), BLS12-381 (blst), KZG (c-kzg shim), P-256 |
| `src/chain/` | tx decoding + sender recovery (`tx.zig`), header/body decode, validation, block execution (`block.zig`) |
| `src/db/` | LMDB binding (`lmdb.zig`), stream trie builder with opaque subtrees (`builder.zig`), disk state store (`statedb.zig`) |
| `src/chain/payload.zig` | Engine API `engine_newPayloadV3` (Cancun) / `V4` (Prague, Osaka): JSON params → payload, payload → block (blockHash + blob versioned hashes), VALID / INVALID / -32602 / -38005 |
| `src/chain/spec.zig` | `ChainSpec`: chain id + fork schedule (`configAt(timestamp)`), EIP-2124 fork id, built-in `mainnet` and `hoodi`, `fromFixture` (EEST networks), `fromGenesis` (geth `config`) |
| `src/chain/genesis.zig` | geth `genesis.json` → spec + alloc state + genesis header (go-ethereum `toBlock` rules; Cancun must be active at genesis) |
| `src/chain/tree.zig` | block tree: blocks by hash, side chains, `checkout` = move the state to any known block (in memory: snapshot + re-execution) |
| `src/p2p/` | devp2p: secp256k1 keys/ECDH/sign, ECIES, RLPx handshake + frames, Snappy, Hello/Disconnect/Status, ForkID, `Conn` (see known gaps 7). Note: ForkID now exists twice (`src/chain/spec.zig` and `src/p2p/forkid.zig`, both tested against 0x07c9462e) — consolidate onto the spec |
| `src/rpc/` | Engine API server: `jwt.zig` (HS256, ±60 s `iat`), `jsonrpc.zig` (framing, batches, error codes), `engine.zig` (`Node`: the methods over tree + State, one mutex), `server.zig` (HTTP/1.1, loopback-only, thread per connection, clean `stop`; minimal test `Client`) |
| `tools/` | `zest-p2p-probe`, `zest-statetest`, `zest-blocktest`, `zest-enginetest`, `zest-bench`, `zest-import`, `zest-engine` (the server), `zest-rpcreplay` (engine fixtures over HTTP), `zest-sync-rpc` (Hoodi from genesis over public JSON-RPC, item 8), `fetch-hoodi-genesis.sh`; `fixture.zig` = shared runner pieces (`caseSpec`, hex, pre-state, genesis header, totals) |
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
# engine tests (the same chains fed as engine_newPayloadV4 calls; Cancun payloads V3)
cd ../zest-vectors/eest/fixtures/blockchain_tests_engine         && ../../../../zest/zig-out/bin/zest-enginetest --fork Prague --verify-root --negative .
cd ../zest-vectors/eest-develop/fixtures/blockchain_tests_engine && ../../../../zest/zig-out/bin/zest-enginetest --fork Osaka --verify-root --negative .
# Cancun (stable fixtures): state 16,847, blockchain 17,685 (+60 unsupported ShanghaiToCancun), engine 17,685 (+60)
zest-statetest --fork Cancun . ; zest-blocktest --fork Cancun --verify-root . ; zest-enginetest --fork Cancun --verify-root --negative .
# Hoodi from genesis (network: ≤ 5 req/s to a public endpoint, blocks cached; --offline = cache only)
zest-sync-rpc --db /scratch/hoodi-db --to 1000
```
Fixtures: EEST v5.4.0 `fixtures_stable` / `fixtures_develop` release tarballs (`state_tests`, `blockchain_tests`,
`blockchain_tests_engine` only).

## Known gaps / next steps (in order)
1. ✅ **Fork transitions** (11-07): the runner picks the fork per block by timestamp (`Network` in
   `tools/blocktest.zig`); Prague→Osaka and BPO1–4 (Osaka rules + own blob schedule) pass. A transition runs under
   `--fork` of the fork it ends in. Mutation check: switch at 15,001 instead of 15,000 → 33 Osaka failures.
   ✅ **Chain spec in `src/`** (11-07): `src/chain/spec.zig` — `ChainSpec{chain_id, forks (ordered timestamp
   activations), genesis_hash, block_forks}`, `configAt(ts) ?blk.Config` (null for forks zest does not implement:
   Shanghai/pre-Shanghai; Cancun since 11-08, item 8), `forkId(number, time)` (EIP-2124, for p2p Status). Built-in `mainnet`: Prague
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
   **Disk mode: the store can now undo blocks** (agent 12: `statedb.Db.unwind(to)` / `State.unwind(to)`, last
   `Options.history` = 128 blocks, see the disk design notes), but the tree does not use it yet: `checkout` of anything
   but the current block is still `error.ReorgNeedsChangesets`. Left: tree `checkout` on disk = `State.unwind` to the
   fork point + re-execution along the new branch, and `commitBlock(number, hash)` calls from `src/chain` (today
   `State.finalizeBlock` → `Db.commit()` numbers blocks itself with a zero hash).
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
   * Not done / next: Shanghai rules (60 ShanghaiToCancun cases); the RPC server (`src/rpc`, other owner) has no
     `engine_newPayloadV3` route and prints `requestsHash` for Cancun headers too; `zest-sync-rpc` always restarts from
     genesis (no resume from a store: the store numbers commits itself, see item 2); blocks are fetched one per request
     (no batching), so a sequential run is latency-bound at ~2–4 blocks/s.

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
