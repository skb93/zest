# zest

A combined Ethereum **execution + consensus** client in **Zig**: one process, one binary, one
data directory. Priorities, in order: correctness, block-processing latency, disk footprint.

> Status: **milestones 1–4 done (of 8)** — zest decodes, validates and executes real blocks, with state on disk.
> EEST v5.4.0:
>
> | suite | Osaka (mainnet) | Prague | Cancun | Shanghai |
> |---|---|---|---|---|
> | state tests | 19,517 / 19,517 | 18,869 / 18,869 | 16,847 / 16,847 | 1,745 / 1,745 |
> | blockchain tests | 21,667 / 21,667 | 20,957 / 20,957 | 17,745 / 17,745 | 1,849 / 1,849 |
> | blockchain tests (engine: `engine_newPayloadV4`, Cancun `V3`, Shanghai `V2`) | 21,686 / 21,686 | 20,976 / 20,976 | 17,745 / 17,745 | 1,849 / 1,849 |
>
> 0 failures. Osaka includes the fork-transition tests `PragueToOsakaAtTime15k` and the blob-parameter-only
> transitions `OsakaToBPO1` … `BPO3ToBPO4`, Prague the 98 `CancunToPragueAtTime15k` cases, Cancun the 60
> `ShanghaiToCancunAtTime15k` cases (fork picked per block by timestamp). Only the 40 `ParisToShanghaiAtTime15k`
> cases are unsupported (Paris and earlier are out of scope: mainnet sync will start from a post-Cancun snap pivot).
> Also passing: ethereum/tests v17.2 filled GeneralStateTests / BlockchainTests / TransactionTests (Shanghai+) and
> the newer EEST `tests@v21.0.2` release (Shanghai … Osaka) — see HANDOFF item 9. **Hoodi from genesis**: zest builds the Hoodi genesis state + header from
> `genesis.json` (hash `0xbbe31286…c971b`, exact) and executes Hoodi blocks 1–20,000 (144k txs, 344 Ggas, on the
> disk store) fetched from a public RPC with every state root exact (`zest-sync-rpc`, roadmap 5). Over devp2p
> it syncs Hoodi from genesis in one pipeline (download → verify → execute → commit into the chain DB, serving
> peers from it): blocks 1..102,800 from live peers, every root exact, across Prague (roadmap 6); not a full node yet.

## Why Zig / why combined

* No production Zig client exists (Phant and Zeam were research/experimental).
* Zig gives manual memory layout with no GC or runtime, comptime-specialised opcode
  tables per fork, native `u256` integers, and zero-cost calls into the C crypto libraries
  every client already uses (blst, c-kzg, libsecp256k1).
* Combined EL+CL removes the Engine API JSON-RPC/JWT round-trips and duplicate block
  storage. Honest note: on localhost that overhead is ~1 ms/slot — the real wins come
  from design (below), not from merging the processes.

## Design for speed and minimal storage

| Area | Choice |
|---|---|
| State | LMDB: flat account/storage tables keyed by hashed address/slot (trie order = snap-sync order); slim account encoding; storage as DUPSORT under the account key; **no leaf nodes stored** |
| State root | Incremental: only dirty paths re-hashed; branch records persisted only for subtrees with ≥ 64 leaves (3.5 B/leaf), smaller subtrees re-derived from the flat state by range scan; one LMDB write txn per block (abort = exact rollback); per-block changesets for the last 128 blocks (`unwind` = reorg undo; branch records re-derived, not stored) |
| History | Headers, bodies, receipts, canonical + tx-hash index in the state store's LMDB env (one txn per block with its state); side blocks + changesets pruned at finalization; receipts stored without blooms (eth/69 form, blooms recomputed on read); EIP-4444-style history expiry (`chaindb.Options.history = .full / .since_block / .keep_last`, mainnet/Sepolia pre-merge presets) in bounded batches at finalization |
| Beacon side | Finalized state + recent blocks only; blobs pruned at the 4096-epoch retention boundary |
| Sync | Checkpoint sync (CL) + snap-style state download (EL) — never full replay from genesis |
| Execution | Interpreter with per-fork comptime jump tables, stack on a fixed array, gas checked per basic block |
| Crypto | blst v0.3.17 (hash-pinned Zig package) for BLS12-381; c-kzg-4844 v2.1.8 (vendored, see `vendor/`) for KZG; libsecp256k1 v0.6.0 (vendored) for ecrecover and devp2p (ECDH, signing), pure-Zig secp256k1 kept as its test oracle; BN254, RIPEMD-160, BLAKE2f in Zig; Keccak from Zig std (to benchmark vs XKCP) |

## Roadmap

1. ✅ **Primitives** — RLP (strict canonical decode), MPT root builder, test harness on official vectors.
2. 🚧 **EVM** — ✅ interpreter, gas, journaled state, tx processing (incl. EIP-7702, 7623, 4844 fees),
   all Prague precompiles (BLS12-381 via blst, KZG via c-kzg-4844, BN254 pure-Zig reference).
   ✅ Osaka: CLZ, EIP-7825 gas cap, EIP-7823/7883 modexp, EIP-7951 P256VERIFY, EIP-7594 per-tx blob cap.
   ✅ fast BN254: generic tower instantiated twice (u512 reference oracle + Montgomery/CIOS fast path),
   projective Miller loop, Frobenius final exponentiation; pairing(2) 356 ms → 1.7 ms.
3. ✅ **Transactions & blocks** — all tx types (legacy/EIP-155, 2930, 1559, 4844, 7702) with strict
   decoding and sender recovery; header rules (gas limit, base fee, excess blob gas incl. EIP-7918);
   4788/2935 system calls; receipts, bloom, withdrawals; EIP-7685 requests (6110/7002/7251);
   EIP-7934 block size cap. Every header commitment verified.
4. ✅ **Flat state DB + incremental state root** — mutable in-memory MPT (`src/mpt.zig`) + block undo
   log; disk-backed store (`src/db/`: LMDB 0.9.33, hashed flat state, pruned branch records, stream
   builder with opaque subtrees). All blockchain tests pass on disk with a cold cache and a per-block
   cross-check against a from-scratch root of the flat tables. Committed blocks can be undone
   (`Db.unwind`, changesets for the last 128 blocks; `zest-blocktest --db … --unwind` undoes every EEST
   chain block by block against the header roots). Opt-in overlapped commit (fsync in the background,
   crash-consistent).
5. 🚧 **Engine-side import** — ✅ **5a stateless mainnet import** (`zest-import`): real mainnet blocks
   executed from reth execution witnesses (fetched read-only over reth's IPC socket by
   `tools/fetch-witness.py`) on *partial* tries (`mpt.Trie.fromRoot`: unknown subtrees stay as hashes
   and expand on demand), every header commitment incl. the exact mainnet state root reproduced.
   Nothing is preloaded: each account, slot and bytecode is proven from the witness on first read,
   and a read the witness cannot prove fails the block as a state-store error (never "absent/zero").
   ✅ **Engine API payload import** (`src/chain/payload.zig`, `zest-enginetest`): `engine_newPayloadV4`
   params → header (tx/withdrawals roots, requests hash recomputed) → `blockHash` and blob versioned-hash
   checks → the same validation/execution as RLP import; VALID / INVALID (state rolled back) / -32602 / -38005.
   ✅ **Engine API server** (`src/rpc/`, `zest-engine`): HTTP/1.1 JSON-RPC (single + batch) with JWT HS256
   auth (±60 s `iat`, 401 otherwise), loopback-only by default; `engine_newPayloadV4`, `engine_forkchoiceUpdatedV3`
   (head/safe/finalized on the block tree), `engine_getBlobsV1/V2/V3` (from the blob pool), `engine_exchangeCapabilities`,
   `engine_getClientVersionV1`, `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber/Hash`. Starts from an EEST
   fixture's genesis + pre-state. `zest-rpcreplay` replays the engine fixtures over HTTP against it (see Build / test).
   ✅ **Block building** (`src/chain/builder.zig`, `src/chain/pool.zig`): `engine_forkchoiceUpdatedV3` with
   payloadAttributes builds on the head (Prague/Osaka/BPO header rules, geth `CalcGasLimit` toward 60M, system
   calls, txs by tip while they fit, EIP-7934 size cap, withdrawals, EIP-7685 requests) and returns a deterministic
   `payloadId`; `engine_getPayloadV4/V5` (`blockValue` = priority fees, `executionRequests`, `blobsBundle` V1 / V2
   with the block's sidecars); `eth_sendRawTransaction` into an in-memory pool (blob txs in network form).
   ✅ **Blob pool core** (`src/chain/blobtx.zig`, `src/chain/blobpool.zig`, KZG via `src/crypto/kzg.zig`): network-form
   blob txs (EIP-4844 `[tx, blobs, commitments, proofs]`; Osaka EIP-7594 `[tx, 1, blobs, commitments, cell_proofs]`)
   decoded, versioned hashes + counts + every KZG blob / cell proof verified (c-kzg `verify_blob_kzg_proof_batch`,
   `compute_cells` + `verify_cell_kzg_proof_batch`); geth-style blob pool (gapless nonces, +100 % bump, cumulative
   balance, 16 per account, 2 GiB byte cap with fee-ranked eviction, limbo for included txs, reorg re-injection,
   v0→v1 sidecar conversion at Osaka); lookups for `getBlobsV1/V2`; the builder includes blob txs up to the fork's
   blob limit and returns `blobsBundle` V1 (Prague) / V2 (Osaka). `zest-kzgtest` runs the c-kzg / consensus-spec KZG
   vectors (255 / 255). Wired (11-08, agent 38): `engine_getBlobsV1/V2/V3`, the payload's `blobsBundle`, the pool
   follows forkchoiceUpdated (`onNewHead` when the head moves, `finalize` on a new finalized block); end to end over
   HTTP in the unit test "engine: blob txs end to end …" (both wrapper versions, Osaka and Prague).
   `zest-buildtest` rebuilds every valid EEST engine-fixture block from its txs and attributes: all 22,889 Osaka
   built blocks are VALID on a fresh node, 22,586 are byte-identical to the fixture block (the rest: same-block
   pre-funding the pool cannot see, and fixture tx order not by tip).
   ✅ **User JSON-RPC** (`src/rpc/eth.zig`, `call.zig`, `chaindata.zig`; `zest-engine --http`): a separate plain-HTTP
   port (no JWT, 127.0.0.1 by default) sharing the node and its lock with the Engine API — `eth_chainId`,
   `net_version`, `web3_clientVersion`, `eth_blockNumber`, `eth_syncing`, `eth_getBalance` / `TransactionCount` /
   `Code` / `StorageAt` (block tags, numbers, hashes, EIP-1898 objects; historical state for every block in the
   tree), `eth_call` (state overrides, revert → error 3 with the revert data), `eth_estimateGas` (geth's search,
   exact), `eth_createAccessList`, `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory`, `eth_blobBaseFee`,
   blocks / headers / txs / receipts by hash, number and index, `eth_getBlockReceipts`, `eth_getLogs` (address +
   topic filters, range limit, header-bloom prefilter), `eth_sendRawTransaction`. Receipts and the tx index sit
   behind `chaindata.ChainData` (in memory now; a `chaindb.Reader` adapter exists for the disk node).
   `zest-rpctest` checks it over HTTP on every EEST engine chain (see Build / test). Plus `engine_newPayloadV2/V3`
   (Shanghai / Cancun) and fork-correct header JSON.
   ✅ **WebSocket, subscriptions, filters, `eth_simulateV1`** (11-09, agent 40; `src/rpc/ws.zig`, `subs.zig`,
   `simulate.zig`; HANDOFF 5h): `zest --ws`, `eth_subscribe` (newHeads, logs with `removed: true` on reorgs,
   newPendingTransactions, syncing), `eth_newFilter` / `eth_newBlockFilter` / `eth_newPendingTransactionFilter` /
   `eth_getFilterChanges` / `eth_getFilterLogs` / `eth_uninstallFilter`, `eth_simulateV1` (chained blocks, block and
   state overrides, validation, traceTransfers, full txs). `zest-subtest` checks the events end to end over real
   sockets on every side-chain pair of the EEST engine fixtures (see Build / test).
   ✅ **`eth_getProof` / `debug_trace*`** (routed 11-08, agent 38: `eth_getProof` on both ports, `debug_traceTransaction`,
   `debug_traceBlockByNumber/Hash`, `debug_traceCall` on the user port with `--http.api …,debug`, `src/rpc/debug.zig`;
   HANDOFF 5f): EIP-1186 proofs from the in-memory tries
   and from the disk store (nodes rebuilt from branch records + flat state), an independent verifier and geth's JSON
   (`src/proof.zig`); comptime-gated tracer hooks in the interpreter (+0.013 % instructions when off) with geth's
   struct logger, `callTracer` and `prestateTracer` (+ diffMode) (`src/evm/tracer.zig`), historical replay
   (`src/chain/trace.zig`); go-ethereum's tracer goldens: 7 / 7 applicable (Shanghai+) cases exact (`zest-tracetest`),
   also through `debug_traceTransaction` over HTTP (`zest-tracetest --rpc`, 7 / 7).
   ✅ **Chain spec** (`src/chain/spec.zig`): fork schedule by timestamp, built-in mainnet (Cancun, Prague, Osaka,
   BPO1, BPO2; checked against reth's `eth_config` fork id) and Hoodi (checked against go-ethereum's fork-id table),
   EIP-2124 fork id, geth `genesis.json` configs; all runners and `zest-import` choose each block's rules from it.
   ✅ **Cancun rules** (Prague minus EIP-7702/7623/2537/2935/6110/7002/7251/7685, 20-field header, blob schedule
   3/6/3338477, `engine_newPayloadV3`). ✅ **Shanghai rules** (Cancun minus EIP-1153/4788/4844/5656/6780/7516,
   17-field header, no blobs, `engine_newPayloadV2`; HANDOFF item 9). ✅ **Genesis loader** (`src/chain/genesis.zig`: alloc → state, genesis header
   per go-ethereum `toBlock`). ✅ **Hoodi from genesis** (`zest-sync-rpc`): blocks from a public JSON-RPC endpoint,
   rebuilt to RLP (every tx hash and the block hash checked), executed on the disk store — see HANDOFF item 8.
   ✅ **Block tree** (`src/chain/tree.zig`): side chains and reorgs in memory (snapshots +
   re-execution) and on disk (unwind to the fork point from the per-block changesets, re-execute the other
   branch; fork point at most 128 blocks below the store head, else `error.ReorgTooDeep` with nothing changed).
   `zest-blocktest --db` and `zest-enginetest --db` run every chain on disk this way.
   ✅ **Chain database + restart recovery** (`src/db/chaindb.zig`, format v4): headers, bodies, receipts (compact:
   the eth/69 form without blooms, recomputed on read), number → canonical hash, tx hash → (block, index), head/safe/finalized — in the state store's LMDB
   environment, a block's chain data committed in the *same* transaction as its state. The tree is persisted
   (side chains included) and `Tree.open` restores it after a restart or crash (state moved to the fork-choice head
   if needed); finalization prunes changesets and dead side blocks and runs one bounded history-expiry batch
   (bodies, receipts, tx index of canonical blocks below the policy's cutoff; headers + canonical index kept; reads
   answer `error.HistoryExpired`). `zest-crashtest` SIGKILLs a disk node at random
   points and requires every reopen to be consistent and to finish the chain correctly (HANDOFF item 2b).
   Next: 5b full-state import into the disk store (needs a state bootstrap: snap or a reth export).
6. 🚧 **devp2p / snap** — ✅ **RLPx groundwork** (`src/p2p/`): secp256k1 node keys, ECDH and recoverable
   signatures (libsecp256k1 `ecdh` + `recovery`), RLPx ECIES (concat KDF/SHA-256, AES-128-CTR,
   HMAC-SHA256), the EIP-8 auth/ack handshake (pre-EIP-8 packets decoded too), the frame codec
   (AES-256-CTR, keccak MAC states), Snappy block (de)compression (own code), p2p Hello / Disconnect /
   Ping-Pong, eth/68 + eth/69 Status, EIP-2124 ForkID (creation + validation). Tested against the
   EIP-8 handshake vectors (Auth₁₋₃, Ack₁₋₃, derived aes/mac secrets, ingress-MAC("foo")), the EIP-8
   Hello vector, go-ethereum's frame golden vector and fork-id tables, and libsnappy-made Snappy data.
   `zest-p2p-probe` completes RLPx + Hello + eth/69 Status + Disconnect against an independent Python
   peer (`tools/rlpx-testpeer.py`, loopback). Against the local reth it has **not** got past TCP accept
   yet: reth sits at 99–100 of `--max-peers 100` and closes inbound connections before the auth is
   answered (ExceedsCapacity, presumably). The mainnet ForkID zest computes (`0x07c9462e`) equals reth's
   `eth_config`.
   ✅ **discv4 + ENR** (`discv4.zig`, `disc.zig`, `enr.zig`): packet codec (hash ‖ sig ‖ type ‖ RLP, EIP-8
   extras ignored, expiry), Ping/Pong with ENR seq, FindNode/Neighbors, ENRRequest/Response (EIP-868),
   EIP-778 records (v4 scheme, sorted keys, `eth` fork-id entry), bonding, a Kademlia table (k = 16, 256
   buckets), iterative lookup (α = 3); outbound-only contact policy (public IPv4 only, never our own
   address, unsolicited packets ignored). Tested on the five EIP-8 discovery packets and the EIP-778 record
   (decoded and re-encoded byte for byte), plus a three-node loopback test.
   ✅ **eth/68+69 header/body download** (`eth.zig`, `session.zig`): GetBlockHeaders (number / hash, skip,
   reverse) / BlockHeaders, GetBlockBodies / BlockBodies with request ids; every header is checked (count,
   numbers, by-hash origin, parent links) and every body against its header (tx root, ommers hash,
   withdrawals root). A session answers Ping and requests it cannot serve while waiting, and every read
   has a deadline (`std.Io.operateTimeout`).
   ✅ **Hoodi parameters** (`hoodi.zig`): genesis hash re-derived from eth-clients/hoodi `genesis.json`
   (335-account state root `0xda87d7f5…`, header hash `0xbbe31286…`); current ForkID `0x23aa1351` (BPO2,
   next 0) equals the `eth` entry of the EF bootnode and of 5–20 ENRs per live run.
   **Live Hoodi (11-08, `zest-p2p-crawl`, 4 runs):** discovery works (200 nodes seen in 34–51 s, 98–181
   bonded, 47–165 ENRs verified). Download **not** done live: all 18 dialled Hoodi peers completed
   RLPx and sent `Disconnect(too_many_peers)` before Hello (one more bootnode closed TCP).
   ✅ **Peer manager + downloader** (`peers.zig`, `src/sync/`): continuous discv4 discovery (plus the
   EIP-1459 DNS list, `tools/enrtree-fetch.py`) feeds a candidate pool; ≤ 8 concurrent dials, ≤ 10 sessions,
   a dial budget, 2-min redial floor, exponential backoff after `too_many_peers`, bans for wrong network /
   useless block range / bad data; one thread per session (Ping keepalive, empty answers to requests, one
   request at a time with timeouts); scoring + eviction. The downloader fetches 192-header batches and
   bodies from every peer in parallel, verifies everything from the genesis hash, commits a block only once
   two peers agree on it (fork → rollback + ban), and appends `geth export`-style block RLP to an
   append-only store (`zest-p2p-sync`). Tested against in-process scripted peers (timeouts, bad links, bad
   bodies, empty / truncated answers, a consistent fork, resume).
   **Live Hoodi (11-08, `zest-p2p-sync`, 3 runs, ~12.5 min live):** blocks **0..20,000 downloaded and
   verified** (144,070 txs, 315,231 withdrawals, 88 MB of block RLP) twice, from different peers
   (2 Geth; Nethermind + Geth), byte-identical; the second time in 37 s, 13 s from the first committed block
   to the last (~1,500 blocks/s). All 20,000 then **execute from genesis with every state root exact**
   (`zest-p2p-sync --execute`, 1,147 Mgas/s). About 1 % of dials end in a serving session (Geth, Nethermind, reth); the
   rest mostly `too_many_peers`. Hoodi nodes are found via the EIP-1459 DNS list; plain discv4 yields ~5
   Hoodi nodes per minute. See HANDOFF 7c.
   ✅ **One sync pipeline + serving** (`src/sync/pipeline.zig`, `src/p2p/serve.zig`, `zest-p2p-sync --db DIR`): download
   → verify → execute → `Tree.commitBlock` in one process — the chain DB is the downloader's store, a bounded queue
   (1,024 blocks / 128 MB) with backpressure feeds one executor thread, header + body + receipts + state commit in one
   LMDB transaction, a restart (or SIGKILL) resumes at the stored head. Peers are answered from the chain DB
   (GetBlockHeaders / GetBlockBodies / GetReceipts, eth/69 receipts, ≤ 1,024 items, 2 MiB soft limit), our Status
   announces the executed head, eth/69 BlockRangeUpdate follows it. **Live Hoodi (11-08, 2 runs, 65.5 min live):** blocks **1..102,800 downloaded from live peers, executed and committed
   from genesis in one process, every block's state root / receipts root / gas exact** (crossing Prague at block 60,412,
   timestamp 1742999832: EIP-2935, 6110/7002/7251 requests from then on), 903k txs, 1.66 Tgas; run 1 (serving off) was
   killed by a SIGKILL at ~330 s (block ~12,168) and run 2 resumed from the stored head. 25 blocks/s, 460 Mgas/s over
   the hour (exec 522 Mgas/s on 2 shared cores; execution is the bottleneck, the downloader was held back by the full
   queue 36,585 times). Peers: Geth (8 sessions, served everything), Nethermind (3, `too_many_peers` after 6–118 s);
   8 of 11 sessions lasted ≥ 5 min (longest 3,583 s). No peer asked us for data (we are ~3.9 M blocks behind them), so
   serving did not measurably change retention here — see HANDOFF 7d. Chain DB at block 102,800: 2.2 GB.
   ✅ **snap/1 state sync** (`src/p2p/snap.zig`, `src/sync/rangeproof.zig`, `src/db/snapshot.zig`, `src/sync/snap.zig`,
   `zest-snap-sync --db DIR --enrs FILE`): snap/1 offered next to eth/68/69 (ids after eth's), account / storage /
   bytecode ranges from all snap peers in parallel, every range checked with a Merkle range proof (go-ethereum
   `VerifyRangeProof` semantics, ported `proof_test.go` cases + a differential test against zest's own tries), written
   straight into the flat tables, branch records built in one streaming pass, root compared with the pivot header;
   a moving pivot + GetTrieNodes healing until the root matches; progress persisted for resume.
   **Live Hoodi (11-08): the full state — 52.5 M accounts, 283 M storage slots in 4.26 M tries, ~5 M bytecodes —
   downloaded from Geth/Nethermind peers over three resumed runs (117 min live), records built (822 s), one heal round
   (19,896 trie nodes) and the state root equals pivot block 3,974,049's** (`0x43f859ad…3ee5`); 0 bad answers. 35 GB on
   disk. The last third was disk-bound (LMDB writeback), not peer-bound — HANDOFF 7e.
   ✅ **Snap → full-sync hand-off + following the head** (`src/sync/handoff.zig`, `zest-p2p-sync --db DIR --follow 1`):
   on a snapped store the pivot header + the 256 headers below it (one reverse GetBlockHeaders from the pivot hash,
   hash-linked: BLOCKHASH) and the pivot's body + receipts (checked against its roots) are fetched, the stored state's
   root is checked against the pivot header, and the chain base = the pivot is committed in one transaction (history
   range pivot..head, nothing below); then the same pipeline executes pivot + 1 → the network head and keeps
   following it — polled (GetBlockHeaders from our last block every second; no block gossip post-merge), two-peer
   confirmed. **Live Hoodi (11-08): from agent 30's snapped state at pivot 3,974,049, hand-off in 15.7 s, blocks
   3,974,050..3,975,793 executed with every state root exact (caught up 1,606 blocks in 108 s), then the head followed
   for 30 min: 138 blocks, lag commit − block timestamp mean 2.6 s, p99 7.0 s, max 10.9 s, never a slot behind** —
   until a real 1-block reorg on Hoodi orphaned our head block. Reorgs below the executed head are now followed
   (fork point from a reverse header request once two peers disagree with our chain, changeset unwind,
   `Pipeline.rewind`): the second run resumed on that orphan, found the fork point, undid it and was back at the
   head in ~20 s (HANDOFF 7e).
   ✅ **Mainnet as a chain parameter** (`src/p2p/mainnet.zig`, `src/p2p/chains.zig`; `--chain hoodi|mainnet` on
   `zest-snap-sync` and `zest-p2p-sync`): mainnet network id / genesis / fork schedule (ForkID `0x07c9462e`), geth's
   mainnet bootnodes and DNS list (`all.mainnet.ethdisco.net`), the ENR filter, Status and genesis check per chain; a
   store is bound to its chain (meta `net/genesis`). Mainnet-scale fixes: pivot = second-highest announced head with a
   header ≤ 15 min old (stuck nodes 18 days behind agreed on an old pivot), stuck peers dismissed, only empty account
   answers move the pivot, 2 pipelined requests per peer, a distinct-node dial budget with redials, heal rounds
   bounded + committed. **Live mainnet (11-08): the full state downloaded from mainnet peers in 3.8 h (431 M accounts,
   1.58 B storage slots, 2.88 M codes; 182 GB), records built offline (77 min); healing resumable but not converged
   within the 10 h budget — no root check / hand-off / following yet (HANDOFF 7f).**
   ✅ **Mainnet node driven by its own Lighthouse (11-09, HANDOFF 7h)**: the `zest` node on the snapped + handed-off
   store, Lighthouse v8.3.3 (checkpoint-synced, no validator) driving it: 978 blocks VALID in 3 h 20 min, head = the
   CL's at every sample, reth cross-checks all matching — then a bytecode the snapped store lacked crashed it. Fixed:
   a missing code is a recoverable read (SYNCING, GetByteCodes from peers, retried; never INVALID), two snap bugs that
   lost codes (resume skipped saved code tasks; heal codes not persisted), `zest-snap-sync --check-codes 1 [--repair 1]`
   (mainnet store: 131 of 2.97 M code hashes had no body).
   ✅ **A devp2p citizen (11-09, HANDOFF 7g)**: an inbound listener (`--p2p.listen`, off by default; inbound slot cap,
   per-IP / pending / throttle limits, handshake timeout, bans; discv4 advertises tcp/udp only when listening),
   eth/68 tx gossip (announce → fetch → `Pool.add` → re-announce / √n broadcast, never back to the source, blob txs
   fetched in network form and KZG-checked, penalties for bad txs), snap/1 serving from the disk store (head state;
   zest's own snap syncer syncs a zest-served state root-exact over loopback).
   Next: fork choice from a consensus client (engine API) instead of "what two peers serve", header skeleton, snap
   serving of the last ~128 states, a real inbound port (Sam's call).
7. **Consensus** — SSZ, beacon state transition, fork choice, libp2p + gossipsub (no Zig libp2p exists: largest risk).
8. **Combined node** — in-process EL⇄CL, checkpoint sync, Hoodi testnet first. Until zest's own CL exists, the
   Engine API server (milestone 5) is the EL⇄CL path: an external CL could drive zest on a testnet once state
   bootstrap, block building and SYNCING-with-download exist (HANDOFF item 5).

Mainnet validators **never** point at zest until it has run on Hoodi for an extended period.

## Benchmarks

**Live mainnet node: Engine API latency** (2026-11-09, HANDOFF 7h): `zest` on the snap-synced
198 GB LMDB store (Samsung 980, host page cache shared with a validator ensemble, zest on 2 cores
with CPUQuota 200 %), driven by its own Lighthouse on the same 2 cores. Lighthouse's
`execution_layer_request_times` (bucket-interpolated) and zest's own per-call phase log
(`engine phases …` lines; exact), each over the windows named:

| | before (a43, 15:05–15:43 / zest log 15:43–15:52) | after (a44, Lighthouse 16:57–17:57 / zest log 16:25–16:57) |
|---|---|---|
| newPayload, Lighthouse p50 / p90 / p99 | 735 / 1,452 / 3,110 ms (n 189) | 409 / 886 / 1,725 ms (n 302) |
| newPayload, zest p50 / p90 / p99 | 755 / 1,247 / 1,635 ms (n 41) | 295 / 525 / 758 ms (n 159) |
| forkchoiceUpdated, Lighthouse p50 / p90 / p99 | 712 / 1,250 / 3,050 ms | 63 / 110 / 267 ms (n 311) |
| forkchoiceUpdated, zest p50 / p90 / p99 | 656 / 962 / 1,348 ms | 22 / 37 / 92 ms |

Where newPayload's time went (zest, p50, before → after): transaction execution 473 → 149 ms
(of which store point reads that missed every cache 368 → 54 ms: 2,293 → 800 reads, 0.16 →
0.07 ms each), state root 244 → 110 ms, tx decode + sender recovery 18 → 19 ms, commit 7 → 5 ms.
forkchoiceUpdated: 319 ms re-executing the block it confirms (see below) → 0, 208 ms persisting
the fork choice (of which 155 ms waiting for the payload's overlapped fsync) → 18 ms, lock wait
84 → 0 ms. The levers, each measured on its own phase:

| lever | phase it moves | effect |
|---|---|---|
| tx pool validates on the pending payload's state (`Node.poolState`): before, every gossiped tx between newPayload(N) and fcU(N) moved the state back to N−1 (unwinding N) and the fcU re-executed N | fcU checkout, fcU/np lock wait, fcU persist (the replay's commit started a sync the persist then waited for) | fcU p50 656 → 22 ms almost entirely |
| deferred fork-choice persistence while a commit's sync runs (`Tree.setForkChoiceLazy`, flushed by the main loop) | fcU persist | rarely needed once the replays were gone: 9 of the first 60 fcUs deferred |
| prefetch workers (`chain/prefetch.zig`, `--prefetch 8`): the block's txs executed speculatively in 8 SCHED_IDLE threads on read snapshots, then the record paths of what they touched | exec, root | same binary with `--prefetch 0` (18:05–18:29, n 123): newPayload zest p50 / p90 / p99 593 / 969 / 1,290 ms (Lighthouse 609 / 984 / 1,978), exec p50 350 ms (cold reads 262 ms), root 193 ms; on: 295 / 525 / 758, exec 149 (54), root 110. **Prefetch halves newPayload** |
| state-root threads 2 → 8 (`--db.threads`; the walks are fault-bound) | root | not isolated on its own: with prefetch off the root p50 was 193 ms vs 244 ms before (different hour, 2 → 8 threads *and* no replays competing for the disk); assume part of that, not all |

Caveats: the windows are different hours of mainnet (block mix, host load); the "before" zest-log
window is only 41 blocks (the soak monitor stopped both processes at 15:52 on its host-swap guard);
the Lighthouse "after" hour includes 38 min of gate runs on other cores of the same host; Lighthouse
reads ~100 ms above zest's own timing (its HTTP/JSON side, both processes on the same 2 cores, and
0.2–0.5 s bucket interpolation). `zest-import` (stateless, CPU only) is unchanged: 295 Mgas/s on
mainnet-50. The p99 target (well under 1 s) is met by zest's own timing (758 ms) but not yet as
Lighthouse sees it (1.7 s).

**Mainnet import (stateless, from reth witnesses), 50 consecutive blocks 26,359,721–26,359,770,
1,517 Mgas**, `taskset -c 42 zest-import --repeat 3`, best of 3 executions per block, original and
current binaries run alternately (2026-11-07):

| | 84963f4 (M5a) | b59795b (preloaded) | |
|---|---|---|---|
| exec + state root | 10.3–10.8 s (140–147 Mgas/s) | 3.4–3.9 s (386–451 Mgas/s) | **2.8×** |
| whole run (decode, witness load, 3× exec) | 66–69 s | 16–19 s | 3.6–4.2× |
| peak RSS | 176 MB | 67 MB | |

Where it came from (each measured by its own A/B; instruction counts where wall time was noisy):
jumpdest analysis cached by code hash, one stack check per op, Knuth-D u256 division (MULMOD/DIV
had compiled to 256–512-step bit loops) — interpreter −41% instructions; pooled trie nodes with
40-byte unexpanded nodes (was up to 16 × 264-byte heap nodes per expanded branch); skipping trie
updates for keys back at their block-start value (+11%); own Keccak (−11–16%); KZG point
evaluation without loading the full trusted setup (5.8 G → 0.16 G cycles); guided storage-trie
walk in the witness loader; libsecp256k1 for sender recovery (~4×). Not comparable with reth
(185–300 Mgas/s on these blocks): zest's state here comes from the in-RAM witness, reth
reads from disk and persists.

Lazy proof-checked reads (later on 11-07, `taskset -c 2 zest-import --verbose`, old/new alternated,
host shared): exec+root now *includes* every account/slot proof (it used to be a separate preload),
so it rose from 3.4–4.2 s to 5.0–5.5 s (one 6.4 s outlier); the preload phase (2.6–3.9 s, of
which 1.1–1.8 s account proofs + storage walks) shrank to a 1.8–2.3 s witness index (hashing
nodes/codes). Whole run 8.6–10.8 s vs 7.8–10.2 s before (5–8 runs each): no measurable net
change. reth's witnesses are tight — the lazy run proves about as many accounts/slots as the
witness lists (e.g. block 26,359,721: 642 account / 1,676 slot reads vs
627 accounts / 1,281 non-zero slots listed) — so laziness saves almost no loading; the gain is
correctness (unprovable reads are hard errors). Peak RSS 62 → 74 MB (proof paths stay expanded).

Interpreter round 2 (11-07, 09294e0 → 8746656): `sudo perf stat -e instructions:u` of
`zest-import --repeat 4` minus `--repeat 1` (= 3 executions of the 50 blocks) 65.81 G → 60.90 G
(−7.5%); cycles in `evm.interpreter.*` (perf record, 2–3 alternated runs) 16.4–16.8 G → 14.3–14.7 G
(−13%); `taskset -c 36 zest-import --repeat 3` exec+root, old/new alternated 4×: 5.14–5.44 s →
4.85–5.22 s (279–295 → 291–313 Mgas/s, every pair faster, mean −4.3%). From: padded code + an
instruction pointer (no end-of-code checks), sp/gas/ip kept in registers (`run` specialised per fork,
not inlined), inline in-bounds MLOAD/MSTORE, zero-value CALL/STATICCALL touching only empty targets,
8-byte op-table entries, and 2-by-1 limb division by reciprocal in `bigint` (MULMOD −29–40%,
DIV u256/u64 −45% in a microbenchmark).


`zig build -Doptimize=ReleaseFast && taskset -c 6 zig-out/bin/zest-bench` (Xeon Gold 6246, one core,
median of 7 batches). BN254 history:

| op | reference (u512 `%`) | Montgomery + projective + CIOS |
|---|---|---|
| ecAdd | 1,041 µs | 0.84 µs |
| ecMul (254-bit k) | 10,211 µs | 78 µs |
| pairing, 2 pairs | 355,880 µs | 1,702 µs |

Incremental state root (200k accounts + one contract with 200k slots; block touching 1k
accounts + 2k slots): **43.8 ms incremental vs 1,503 ms from scratch** (34×); one-off trie build
2.2 s; peak RSS 381 MB.

Disk store (`zest-bench --disk <dir>`; 1M EOAs + 10k contracts × 10 slots + one contract × 1M
slots; NVMe; host also runs a validator stack, so timings are ±40 ms noisy):

| record_min | compacted file | account | slot | branch records |
|---|---|---|---|---|
| 16 | 178 MB | 83 B | 53 B | 16.6 B/leaf |
| **64** (default) | **150 MB** | 83 B | 53 B | **3.5 B/leaf** |

Block of 1k account + ~2.3k slot changes: **~52–55 ms apply + roots on 2 threads** (`taskset -c
12,14`; the previous single-threaded code measured 125–144 ms median in the same session,
binaries alternated, 3 runs each), 20–35 ms commit + fsync on NVMe (<1 ms on tmpfs), 0.6 ms
reopen. Initial load of the 2.1M entries: 6.9–7.8 s vs 14.2–15.3 s. Single-CPU time is unchanged
within noise: the gain is the threads. The bench prints the split: storage roots ~30 ms (the
flat writes, ~11 ms, run alongside on the calling thread), account root ~20 ms (account and
storage-record writes alongside, ~8 ms), the rest ~6–9 ms (account-trie records, setup).

Changesets (2026-11-07, format v2; `taskset -c 26,34`, base and new binaries alternated, 2 runs
each, host noisy): **145.5 kB per bench block** (1k accounts + ~2.3k slots: ~47 B per changed
account, ~41 B per changed slot; 147.7 kB in B-tree pages) → ~19 MB for the 128 kept blocks (the
initial load uses `commitBase`: no changesets). Apply + roots 60–69 ms new vs 69–104 ms base, commit +
fsync 17–20 ms vs 19–21 ms: no measurable cost (the pre-values are read where `writeFlat` already
reads; the changeset is encoded at commit). Undo: 1 block 50–98 ms, 5 blocks 286–482 ms (each step
is an `apply` of the inverse changes plus a commit).

Overlapped commit (`Options.overlap_sync`, bench `--overlap`): commit 1.1–1.3 ms (the fsync runs on a
thread; the next block's first write waits for it). With a 30 ms gap between blocks standing in for
execution (`--exec-ms 30`): **wait 0.0 ms/block, apply 60.8 ms + commit 1.1 ms** vs 70.4 + 19.2 ms with
the synchronous fsync — the ~19 ms fsync is fully hidden. Without a gap there is nothing to overlap
with (the wait moves into `apply`: 19.7 ms/block; one noisy run measured 112.6 ms apply), so it is
off by default; a node always executes between commits. Crash guarantee: some committed block ≤ 2
behind the last commit (statedb header).

How: roots are computed from the pre-block state (a read snapshot = the last commit) with the
block's changes as an in-memory overlay, so walks never read the transaction's own writes and can
run on worker threads with their own LMDB read transactions while the caller writes; storage tries
are independent tasks and tries with ≥ 128 changed keys split into their 16 top-level subtrees.
Blocks under 256 changed keys stay on the calling thread (EEST disk gates: same wall time).
In the profile Keccak is now ~23% of block CPU (mostly unchanged leaf
siblings, re-hashed as in reth), the rest spread over LMDB lookups/COW, walk and builder.
Levers left: a multi-lane Keccak over each branch's leaf children, leaf refs in records
(`ref_min` 1: no leaf re-hashing, ~+30 B/leaf), more cores (threads default
to the affinity mask, ≤ 8).

**4-way Keccak for trie hashing (11-07).** `src/keccak_simd.zig` runs four Keccak-f[1600] states
in `@Vector(4, u64)` (AVX2). It is its own build module compiled for the host CPU *minus every
AVX-512 feature* (`noAvx512` in build.zig; a `@compileError` guards it): 0 zmm / EVEX instructions
in the kernel (`objdump -d zest-import`: 593 ymm, no ymm16+, no `vprolq`/`vpternlogq`).
**Since 11-07 the whole build uses `noAvx512`** (`const target = noAvx512(b, standardTargetOptions)`):
before that, every binary was native-with-AVX-512 (1,489 zmm in zest-import); now
`objdump -d --no-show-raw-insn zig-out/bin/* | grep -c zmm` is 0 for every binary, including zest-fuzz.
`keccak.keccakMany` sorts a batch by block count and hashes four at a time (leftover singletons
scalar). `mpt.Trie` re-hashes dirty nodes level by level (height above the dirty leaves) so
siblings and cousins share 4-way groups, and `State.syncTries` hashes all changed storage tries in
one pass (`mpt.Trie.hashRoots`): on mainnet-50, 94.6k full 4-lane groups vs 514 partial ones,
97.5% of lane-blocks useful. Measured (host shared with other agents; `taskset -c 18`):
* `zest-bench keccak`: keccakMany 2.4–2.6× per message at ≥ 4 messages (32–532 B), 1.25× at 2,
  1.8–2.0× at 3 (2.9–3.1× when the host was loaded and the scalar path ran at half speed).
* `zest-bench rootab` (same process, blocks alternate batched/scalar node hashing; 600 accounts +
  1.6k slots in 151 storage tries per block): median 22.6 / 24.3 ms vs 27.5 / 29.4 ms (−18%).
* `zest-bench stateroot` incremental block: 26–40 ms vs 52–53 ms before. The one-off full build
  (400k dirty leaves) is not faster (1.6–1.9 s vs 1.5–1.7 s): the level order loses the DFS's locality.
* mainnet-50 import: `instructions:u` per exec+root pass 21.94 G → 18.37 G (−16.3%, exact
  across runs); `cycles:u` of `--repeat 4` 106.4/121.1/123.9 G (old) vs 105.9/121.1/112.8 G (new),
  i.e. inside the ±8% run-to-run noise of the loaded host; TOTAL 228–254 vs 245–263 Mgas/s
  alternated. In the profile the 4-way kernel costs ~2,970 cycles per 4-lane permutation in situ
  (~1,900 in the microbenchmark), so the end-to-end win is smaller than the instruction drop.

**Hoodi import through the sync pipeline (11-08, agent 29).** Offline, no network: Hoodi blocks exported from
the live chain DB (`zest-p2p-sync --export`), fed through the same pipeline from genesis with `--source`
(`--sync overlap`, `taskset -c 26,34`; the HT siblings 2 and 10 were busy with other agents' builds, so wall time
swings ±15%; base = bb997d2, new = a2e9770 (both before the chain DB v4 merge), alternated). Every run ends at the header's state root =
the from-scratch root of the flat state.

| range | base | new | |
|---|---|---|---|
| 0..8,000 (gas-burner contract, 6.5 tx / 14.4 Mgas per block) | 45.8 / 49.3 blocks/s, 660 / 711 Mgas/s (exec 748 / 792) | **75.4 / 77.6 blocks/s, 1,087 / 1,119 Mgas/s** (exec 1,231 / 1,270) | **+57–65%** |
| **0..30,000 from genesis** (fixed range; 251k txs, 535.5 Ggas), one run each, alternated | 26.8 blocks/s, 478.5 Mgas/s, 1,119 s (exec 944 s, commit 148 s) | **42.2 blocks/s, 752.9 Mgas/s, 711 s** (exec 657 s, commit 36 s) | **+57%**; head 30,000 `0xee7fc696…`, state root `0x29132a31…d8fea2` both |
| 60,001..62,000 (post-Prague, from a 60k snapshot) | 20.0 / 21.3 blocks/s, 382 / 406 Mgas/s | 19.8 / 20.1 blocks/s, 377 / 383 Mgas/s | **no wall gain**; `instructions:u` 442.9 → 327.6 G (−26%), `cycles:u` 253 / 239 → 184 / 175 G |
| mainnet-50 `zest-import`, `instructions:u` (`--repeat 4` − `--repeat 1`) | 50.47 G | 48.19 G (−4.5%) | cycles 53.0 → 47.1 G |

Per lever, 0..8,000, same session: threaded dispatch alone 68.7 / 72.4 blocks/s (exec 1,165 / 1,215 Mgas/s, +45–50%
over base); + decoder thread 75.4 / 77.6 (+7–10% over threaded dispatch alone: decode + sender recovery, 6–7 s of
a 100–170 s run, now overlaps on the second core). Batched leaf hashing and the storage-root reuse are not separately
visible on the gas-burner ranges (`instructions:u` on 60,001..61,000: 222.72 G with the decoder thread, 222.15 G with batched hashing (−0.25%), 222.12 G with the root reuse; that window does little trie work. In the ~33k profile the removed storage-root read-back was 3.2% of cycles; a state-heavy window could not be benchmarked from a snapshot, see HANDOFF 7e). In the 0..30,000 run the pipeline's
"commit" (which includes `State.finalizeWith`, where the read-back was) fell from 148 s to 36 s, most of it in the
state-heavy 24k..30k stretch — consistent with that, but one run each.

Where the time goes depends on the range (`perf record`; 0..8,000 user cycles, ~33,000 all cycles of the live process for 60 s):
* 0..8,000: interpreter 60% (`Frame.run`, mostly dispatch + stack traffic), Keccak 9%, LMDB 7%, memcpy 4%. Threaded
  dispatch (`continue :dispatch` over `inline else`: 164 dispatch sites instead of one shared `jmp *%rax`, stack
  bounds + static gas as constants) is the big win here.
* ~33,000 (a state-bloat contract, ~11 tx / 20 Mgas per block): interpreter 0.8%; LMDB 26% (`mdb_node_search` 15%:
  account reads in `CALL`/`isDead`, the changeset's pre-value reads, and — removed now — the post-commit read-back of
  every block account's storage root), kernel 23% (writeback of the WRITEMAP map, write-protect faults, TLB
  shootdowns: one msync per block), Keccak 11% (disk root builder), memcpy 9% (LMDB copy-on-write of every touched
  page, once per block). This range is I/O + commit bound; the next lever is fewer, larger transactions (see HANDOFF 7e).
* 60,001..62,000: user cycles fell 27% but wall time did not move, so this window is bound outside user code
  (kernel / I/O; not profiled further). 60,001..61,000 alone ran at 48–55 blocks/s even beside a build: the slow part is 61k..62k.

Still open: cyclotomic squaring in the final exponentiation (~470 µs), endomorphism-based G2
subgroup check (~235 µs/pair). ecrecover: libsecp256k1 is ~3.8× faster than the old pure-Zig path
(58 vs 220 µs/op in the same loaded-host session, where the README's 134 µs figure measured ~220).

## Running a node

`zig build -Doptimize=ReleaseFast` (or `zig build node` for just `zest` + `zest-nodetest`) → `zig-out/bin/zest`,
one process: persistent chain (`--datadir`: LMDB state + chain DB), Engine API (HTTP + JWT), user JSON-RPC,
devp2p (discovery, peer manager, serving headers/bodies/receipts), the sync pipeline and a Prometheus endpoint.

```sh
# Hoodi, driven by a consensus client (its --execution-endpoint = http://127.0.0.1:8551, same JWT file)
zest --network hoodi --datadir /data/zest-hoodi --authrpc.jwtsecret /data/jwt.hex
# mainnet on a snapped + handed-off store (HANDOFF 7f, 7h), driven by its own Lighthouse (no validator client)
zest --network mainnet --datadir /data/zest-mainnet --db.map-gb 1024 --authrpc.port 18551 --authrpc.jwtsecret jwt.hex \
     --http --metrics --history postmerge
lighthouse bn --network mainnet --checkpoint-sync-url https://mainnet.checkpoint.sigp.io \
     --execution-endpoint http://127.0.0.1:18551 --execution-jwt jwt.hex
# Hoodi without a CL: follow the peers' best block
zest --network hoodi --datadir /data/zest-hoodi --sync-target latest --enrs enrs.txt --http --metrics
# a geth-style genesis.json, or (tests) an EEST engine fixture's genesis + pre-state
zest --genesis genesis.json --datadir DIR …        zest --fixture case.json [--case NAME] --datadir DIR --p2p off
# import RLP blocks (chain.rlp: concatenated blocks; each becomes the head) into DIR, then exit
zest import --datadir DIR --genesis genesis.json chain.rlp blocks/0001.rlp …
```

| flag | default | |
|---|---|---|
| `--network hoodi\|mainnet`, `--genesis FILE`, `--fixture FILE [--case N]` | (one required) | Hoodi's genesis.json is built in; mainnet opens only an existing datadir (the mainnet state comes from `zest-snap-sync --chain mainnet` + `zest-p2p-sync --chain mainnet --follow 1`, HANDOFF 7f) |
| `--datadir DIR` | (required) | created if missing; restart = same head, safe, finalized |
| `--authrpc.addr / .port / .jwtsecret` | 127.0.0.1:8551, `DIR/jwt.hex` (created 0600) | Engine API |
| `--http`, `--http.addr / .port` | off; 127.0.0.1:8545 | user JSON-RPC (`eth_`/`net_`/`web3_`, no JWT; incl. `eth_getProof`) |
| `--ws`, `--ws.addr / .port` | off; 127.0.0.1:8546 | WebSocket JSON-RPC (RFC 6455; the user RPC + `eth_subscribe` newHeads / logs / newPendingTransactions / syncing; 5 MiB messages, 256 connections, bounded queues: a slow consumer is closed with 1008) |
| `--ws.api eth,net,web3[,debug]` | eth,net,web3 | namespaces of the WebSocket port |
| `--http.api eth,net,web3[,debug]` | eth,net,web3 | namespaces of the user port; `debug` adds `debug_traceTransaction`, `debug_traceBlockByNumber/Hash`, `debug_traceCall` (struct logger, callTracer, prestateTracer; 5 s / 1 M entries / 128 MiB per request; never on the Engine API port). Disk mode: proofs and traces at the head's state only (`traceCall`, `getProof` at latest); historical → -32000 "historical state not available" |
| `--metrics`, `--metrics.addr / .port` | off; 127.0.0.1:6060 | `GET /metrics`, loopback only |
| `--p2p on\|off`, `--maxpeers`, `--maxdialing`, `--maxdials` | on, 10, 8, 600 | discv4 (`--discovery on\|off`) + `--enrs FILE` (EIP-1459 list from `tools/enrtree-fetch.py`), `--bootnodes enode://…`; outbound only unless `--p2p.listen` |
| `--p2p.listen IP:PORT`, `--p2p.enode-file FILE` | off | devp2p TCP listener (inbound sessions: same Status checks as dialled peers) + discv4 on the same UDP port (ENR then advertises tcp/udp); inbound ≤ ⌊2·maxpeers/3⌋, ≤ 2 per IP, 16 handshakes at once, 5 s handshake reads, 30 s per-IP throttle; non-loopback needs `--allow-non-loopback` (and an opened port: HANDOFF 7g); the file gets `enode://…@IP:PORT` |
| `--networkid N` | — | a `--genesis` chain has no devp2p network otherwise; with it: fork id from the genesis config + genesis hash |
| `--p2p.allow-private-inbound`, `--p2p.max-per-ip N`, `--txpool.accountslots N` | off, 2, 64 | inbound from private / loopback sources (Hive's docker network; they skip the per-IP throttle); connections per source IP; pooled txs per sender |
| `--txgossip on\|off` | on | eth/68 tx gossip: announcements / fetches / broadcasts in and out of the pool (every tx validated by the pool first), GetPooledTransactions served; gossiped txs reach `newPendingTransactions` |
| `--serve on\|off` | on | serve headers / bodies / receipts and snap/1 (head state) |
| `--sync-target cl\|latest`, `--sync-max-block N` | cl | `cl`: the CL's forkchoiceUpdated / newPayload set the target (SYNCING + backfill from peers); `latest`: the peers' best. A CL *behind* us (fresh checkpoint sync, restart): its newPayloads for blocks we have are VALID, a forkchoiceUpdated to a canonical ancestor of our head (no attributes) is VALID and changes nothing (as geth) |
| `--db.sync overlap\|full\|none`, `--db.map-gb` | overlap, 64 | overlap = fsync in the background (a crash may lose the last commit, never more) |
| `--log.level`, `--cores 18,22`, `--status-secs` | info, all, 30 | `key=value` lines on stderr; `--cores` pins every thread |

Every listener is loopback-only unless `--allow-non-loopback`. SIGINT / SIGTERM: graceful shutdown (RPC servers stop,
the block in execution is committed, p2p disconnects, the store is closed so the next start needs no repair; a second
signal exits at once). Sync state machine: `src/node/sync.zig`; wiring and shutdown order: `src/node/node.zig`; tests:
`zest-nodetest` (the binary over HTTP + JWT with SIGTERM / SIGKILL restarts) and the unit test "sync: CL targets …"
(scripted peers). HANDOFF item 5e has the details and measurements.

### Hive

`hive/clients/zest/` is an [ethereum/hive](https://github.com/ethereum/hive) client definition (copy it to
`<hive>/clients/zest/`): `zest.sh` maps the `HIVE_*` variables to a geth-style genesis config (`mapper.jq`, the
reth/ethrex mapper), imports `/chain.rlp` and `/blocks/*.rlp` with `zest import`, then starts the node with the
Engine API (8551, hive's JWT secret) and user RPC (8545) on 0.0.0.0 *inside the container* (`--allow-non-loopback`);
with `HIVE_NETWORK_ID` set (devp2p / sync simulators) also `--networkid` + `--p2p.listen 0.0.0.0:30303`
(`enode.sh` reads `--p2p.enode-file`). `Dockerfile.local` copies a prebuilt `zig-out/bin/zest` (built for the host CPU,
needs glibc ≥ 2.38: Ubuntu 26.04 base); `Dockerfile` builds from a local source copy. Select it with a hive
`--config` file (`- client: zest` / `dockerfile: local`). Results and how to run each simulator: HANDOFF "Hive (P7)".

## Build / test

```sh
zig build                 # → zig-out/bin/zest (the node) + the tools   (Zig 0.17.1)
zig build test            # unit + official vectors + fuzz-target regression inputs
zig build test -Dvectors=/path/to/ethereum-tests
zig build fuzz            # → zig-out/bin/zest-fuzz (ReleaseSafe differential fuzzer, see HANDOFF.md)
```

Vectors: sparse checkout of `ethereum/tests` (`RLPTests`, `TrieTests`) at `../zest-vectors/ethereum-tests`.

State tests (EEST v5.4.0 `fixtures_stable`, extracted to `../zest-vectors/eest/fixtures`):

```sh
zig build -Doptimize=ReleaseFast
cd ../zest-vectors/eest/fixtures/state_tests
../../../../zest/zig-out/bin/zest-statetest .            # summary per directory
../../../../zest/zig-out/bin/zest-statetest --diff FILE  # account-level diff on mismatch
```

Blockchain tests: `zest-blocktest --fork Osaka|Prague|Cancun|Shanghai [--verify-root] [--db <scratch> [--cold] [--record-min N]] <dir>`
(`--db` runs on a fresh LMDB store per test; `--cold` drops the cache after every block; `--unwind`
then undoes the chain block by block from its changesets, checking every earlier header state root).
`zig build test -Dtest-filter=changesets` runs a subset of the unit tests. With `--db` every case ends with a
check of the chain store through its read APIs (canonical index, blocks by number/hash, receipts + their root,
receipt by tx hash).

Crash recovery: `zest-crashtest --scratch <dir> [--fork Osaka] [--iters N] [--overlap] [--finalize-lag K] [--history keep_last:N|since:N] [--expire-batch B] [--expire-step S] <dir>`
(per multi-block case: N forked child nodes importing the chain on disk, SIGKILLed after a random delay; each reopen
must land on a commit the child made, pass `chaindb.verify` + `checkRecords` before and after `Tree.open`, and
then finish the chain with the fixture's final head and state; `--history` adds an expiry policy, see HANDOFF 2b).

Engine tests (`blockchain_tests_engine`): `zest-enginetest --fork Osaka|Prague|Cancun|Shanghai [--verify-root] [--negative] [--db <scratch> [--cold] [--record-min N]] <dir>`
(`--negative` also submits corrupted copies of every valid payload — flipped `blockHash`, dropped / extra /
reordered blob versioned hashes — which must all be INVALID with the state untouched; `--db` as for blocktest).

Side chains: EEST has none for Prague/Osaka, so `python3 -I tools/sidechain-fixtures.py blockchain_tests|blockchain_tests_engine
<fixtures dir> <scratch out> --network Osaka` pairs real tests that share a genesis into forked chains (A's blocks,
then B's, head on either tip); run the runners (in memory and `--db`) over the output directory.

Engine API server: `zest-engine --jwt-secret <hex file> --fixture <engine fixture.json> [--case <name>] [--port 8551]`
(127.0.0.1 unless `--addr` + `--allow-non-loopback`; `--exit-on-stdin-eof` for test drivers). Over HTTP:
`zest-rpcreplay --fork Osaka [--node zig-out/bin/zest-engine --node-cases N --scratch <dir>] <dir>` replays the
engine fixtures as `engine_newPayloadV4` + `engine_forkchoiceUpdatedV3` calls with JWT against a fresh server per case
(127.0.0.1, ephemeral ports by default — `--port-base 48600` for the old fixed range; `--node` also drives the real
binary, which binds `--port 0` and logs the port) and checks every status, error code,
`latestValidHash`, the final head (`eth_getBlockByNumber`), forkchoice edge cases and the state at the head.
Osaka 21,686 / 21,686 and Prague 20,878 / 20,878 pass over HTTP (98 Cancun-transition cases unsupported: the server
has no `engine_newPayloadV3` route yet, although `chain.payload` handles V3).

Transaction tests (ethereum/tests `TransactionTests`, EEST `transaction_tests`): `zest-txtest --fork
Shanghai|Cancun|Prague|Osaka <dir>` — decode (strict RLP, chain id 1, sender) + the fork's state-free validity checks
(`evm.transaction.staticCheck`, the same code block import runs); valid cases must match hash, sender, intrinsic gas.

Hoodi from genesis: `zest-sync-rpc --db <scratch dir> [--to N] [--rate R] [--offline]` (defaults: genesis
`/home/eth/zest-vectors/hoodi/genesis.json` — `tools/fetch-hoodi-genesis.sh` fetches it and checks the pinned sha256 —,
block cache `/home/eth/zest-vectors/hoodi/blocks/<n>.json`, endpoint `https://rpc.hoodi.ethpandaops.io`, ≤ 5 requests/s
on one keep-alive connection; cached blocks are never refetched).

Block building: `zest-buildtest --fork Osaka|Prague [--verbose] [--http [--port-base 48700]] <engine fixture dir>`.
Per case two nodes start from the genesis; for every valid fixture payload its txs go to node A's pool
(`eth_sendRawTransaction`), A builds with the payload's attributes (fcU → getPayload; gas-limit target and extra
data set to the fixture's), the result is compared with the fixture block (byte-identical = same blockHash, else the
first differing item is counted), the built payload must be VALID on node B (round trip), then the fixture block is
imported into both. `--http`: both nodes behind real servers on 127.0.0.1:48700–48799. `--verbose` lists each
differing block. `--synthetic-blobs`: once per case, two synthetic blob txs from a funded EEST test key (real
blobs/commitments/proofs, cell proofs from Osaka) go through a fresh pool in network form, a side block is built
on the fixture parent (Osaka: 240 blocks / 1,680 blobs; Prague: 251 / 2,259), its `blobsBundle` must verify and be served by getBlobs, and node B must answer
it VALID with the bundle's versioned hashes (INVALID with one hash flipped / missing).

KZG vectors: `zest-kzgtest /home/eth/zest-vectors/kzg/tests` (c-kzg-4844 v2.1.8 `tests/`, = consensus-specs
`general/{deneb,fulu}/kzg`): verify_blob_kzg_proof(_batch), verify_cell_kzg_proof_batch, compute_cells(_and_kzg_proofs),
blob_to_kzg_commitment, compute_blob_kzg_proof, verify_kzg_proof (the precompile's verifier-only settings).

User JSON-RPC: `zest-engine … --http [--http-addr 127.0.0.1] [--http-port 8545]`. End to end:
`zest-rpctest --fork Osaka [--threads N] [--port-base 48800] [--estimates 4] [--no-debug] <engine fixture dir>` imports each
case into a node, starts the user port on 127.0.0.1:port-base…+99 and checks over HTTP: every `postState` account
(balance, nonce, code, every slot) at `latest`, removed `pre` accounts empty, every `pre` account at `earliest`;
every canonical block's txs and receipts (receipts root re-derived from the RPC receipts = header, blooms, gas,
and status / gas / logs vs an independent re-execution), by-hash lookups, `eth_getLogs` over the chain, and
`eth_estimateGas` → `eth_call` at the estimate succeeds / at estimate − 1 fails for the first txs; `eth_getProof` for
every account (verified against the head root, values = `postState`); every tx's `debug_traceTransaction` (callTracer)
= the in-process `traceTx` replay and its receipt, every block's `debug_traceBlockByNumber` = the per-tx traces, the
struct logger / prestateTracer / `debug_traceCall` on samples (`--no-debug` skips proofs and traces); finally the node's
state must still be the head's.

Subscriptions and filters: `python3 -I tools/sidechain-fixtures.py blockchain_tests_engine <fixtures> <out> --network Osaka`,
then `zest-subtest --fork Osaka [--threads N] <out>`: per pair a node + WebSocket/HTTP server on 127.0.0.1 port 0,
newHeads + logs subscriptions and block + log filters while the chain (with its reorgs) is imported; the events must
be exactly what the fixture's parent links imply (removed logs with `removed: true`) and the filters' changes the
subscriptions' events.

Proofs and traces: `zest-blocktest --fork Osaka [--db DIR [--record-min 2]] --prove .` proves every pre/post account
and slot of each chain at its head and verifies them against the head's state root (338,242 accounts + 2,304,843
slots, memory and disk); `zest-blocktest --fork Osaka --trace .` replays every tx from its parent state under the
callTracer and checks gas used + status against the receipts. `zest-tracetest [--all [--ignore-gas]] [--verbose]
/home/eth/zest-vectors/tracetest/{call_tracer,call_tracer_withLog,prestate_tracer,prestate_tracer_with_diff_mode}`
runs go-ethereum's tracer fixtures (native = Shanghai+ configs, exact).

Osaka cases ship only in `fixtures_develop` (extracted to `../zest-vectors/eest-develop/fixtures`):
`zest-statetest --fork Osaka .`
