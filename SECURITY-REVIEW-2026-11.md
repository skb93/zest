# zest — external-style security review (2026-11-08)

Reviewer: Claude (agent 33), worktree branch `worktree-agent-a9c8742a643626279`; reviewed on `main`
c981824, then main e12482c merged in (node binary, blob pool, snap/1) and its new surface added
(S18–S20, S6 update).
Method: read the network-facing code as an attacker would, then **confirm every finding with a
proof-of-concept** (unit test or loopback scripted peer / local HTTP on 127.0.0.1:49100–49199; no
traffic left the host). A finding without a PoC is labelled *suspected*. Fixes were made where they
are local and clear, each with its PoC as a regression test; the rest are precise recommendations for
the owners (pool/builder, sync, node wiring, EVM state).

PoCs of the **open** findings: `zig build secpoc [-Doptimize=ReleaseFast] [-Dtest-filter=S6]`
(`test/security.zig`; not part of `zig build test`: some open hundreds of sockets or allocate ~1 GiB).
Each one asserts the weakness, so it starts failing when its finding is fixed — then move it into the
module as a regression test (as done for the fixed ones, whose `secpoc` entries now check the fixed
behaviour and keep the pre-fix numbers in a comment). Numbers below: ReleaseFast, `taskset -c 12,14`,
shared host.

## Scope

Everything reachable from the network on `main` c981824:
* devp2p: `src/p2p/` — discv4 + ENR (`disc.zig`, `discv4.zig`, `enr.zig`), RLPx (`rlpx.zig`, `ecies.zig`,
  `conn.zig`), Snappy, Hello/Status/eth (`proto.zig`, `eth.zig`, `session.zig`), serving (`serve.zig`),
  peer manager (`peers.zig`); after the merge of e12482c: snap/1 (`p2p/snap.zig`, `sync/snap.zig`,
  `sync/rangeproof.zig`, read for pivot choice, size limits and loop bounds).
* Node binary (`src/node/`, `tools/zest.zig`): CLI defaults, JWT file creation, metrics listener, the
  CL-driven sync driver (`node/sync.zig`).
* Blob pool (`src/chain/blobpool.zig`, `blobtx.zig`) as reached by `eth_sendRawTransaction`.
* Sync: `src/sync/download.zig`, `pipeline.zig`, `store.zig`.
* Engine API: `src/rpc/server.zig`, `jwt.zig`, `jsonrpc.zig`, `engine.zig`.
* User JSON-RPC: `src/rpc/eth.zig`, `call.zig`, `chaindata.zig`.
* Tx pool / builder: `src/chain/pool.zig`, `builder.zig` (as reached by `eth_sendRawTransaction`).
* Disk: `src/db/` as far as network data reaches it (sizes, map size, keys).
Also swept: `unreachable` / `.?` / `@intCast` on attacker values in those files, unbounded
`ArrayList` growth from network counts, threads/sockets on error paths.

Not in scope / not found: consensus bugs (covered by the EEST/fuzz campaigns), the 12 fuzzed decoders
(re-read only where a resource limit mattered; no new decoder bug found), LMDB crash consistency
beyond what the crash test covers.

## Attacker models

| model | reach | trusted? |
|---|---|---|
| **A1 remote peer** | any devp2p node we dial (zest dials out only: discovery, DNS lists) and any UDP sender (discv4 socket) | no |
| **A2 local / exposed RPC caller** | the user JSON-RPC port (`--http`, no auth; loopback unless `--allow-non-loopback`) and the *pre-auth* part of the Engine API port | no |
| **A3 JWT holder** | the Engine API (the CL) | yes — resource use by A3 is noted, not rated |

Severity is for the stated model; "if exposed" = the user port bound beyond loopback (or any local
process, which can reach loopback).

## Findings

| id | severity | component | status | PoC / regression test |
|---|---|---|---|---|
| S1 | **high** (pre-auth; medium while loopback-only) | `rpc/server.zig` HTTP: no connection cap, no read timeouts — each idle socket pins a thread forever | **fixed** | `server: idle / slow pre-auth connections are capped and timed out (security review S1)`; secpoc `S1 (fixed)` |
| S2a | **high** (A2 if exposed) | `chain/pool.zig`: no eviction + per-tx balance check + nonce gaps → pool filled with never-minable txs for ~0 cost; honest txs `PoolFull`, built blocks empty | recommended (pool owner) | secpoc `poc S2a` |
| S2b | **high** (A2 if exposed) | `chain/pool.zig`: tx size bounded only by gas (~1.6 MB calldata under the Osaka 2^24 cap) → ~9.6 MB held per pooled tx, ~36 GiB at the 4,096 cap | recommended (pool owner) | secpoc `poc S2b` |
| S3 | **high** (A2 if exposed) | `rpc/eth.zig` + `evm/state.zig`: every `eth_call`/`estimateGas` code override and every contract it creates is copied into the node's `State.arena` and never freed | recommended (EVM state owner) | secpoc `poc S3` |
| S4 | medium (high for a validator if exposed) | `rpc/engine.zig`/`eth.zig`: user calls take the Engine API mutex; the CL waits behind every queued user call | recommended | secpoc `poc S4` |
| S5 | medium (A1) | `p2p/disc.zig`: one bonded node answers one FindNode with unlimited Neighbors packets → fills `max_nodes` with its own (fake) nodes (eclipse of discovery) | **fixed** | `Neighbors flood: one bonded peer cannot fill the node set (security review S5)` |
| S6 | **critical** for any non-test use of p2p sync (A1, design) | `sync/download.zig`: two colluding peers get the honest tail peer banned and their fork committed; the pipeline then executes/commits it (or halts for good on an invalid block). `peers.zig`: no per-IP/subnet limit, bans by node key only | partly fixed (per-IP / per-/24 dial limits); **anchoring recommended** (sync owner) | secpoc `poc S6`; `manager: at most max_per_ip / max_per_subnet dials + sessions per address (security review S6)` |
| S7 | **high** (A1) | `sync/download.zig`: bodies for the unconfirmed tail are fetched with no byte budget (≤ `lookahead` 8,192 blocks × ≤ 16 MiB message) | recommended (sync owner) | secpoc `poc S7` |
| S8 | **high** (A2 if exposed) | `rpc/eth.zig` `eth_getLogs`: filter size unbounded, one keccak per address per block → ~12 min under the node mutex from one request | **fixed** | `eth: getLogs filter size capped, bloom probes match bloomHas (security review S8)`; secpoc `S8 (fixed)` |
| S9 | **high** (A2 if exposed) | `rpc/eth.zig` `eth_feeHistory`: reward-percentile count unbounded → ~1.5 GiB for 8 blocks, ~190 GiB for 1,024 from one request | **fixed** | `eth: feeHistory percentile count capped (security review S9)`; secpoc `S9 (fixed)` |
| S10 | **high** (A2 pre-method; user port pre-everything) | `rpc/jsonrpc.zig`: std.json inflates a 5 MiB body of small values to ~1 GiB before any check | **fixed** (user port) | `jsonrpc: value-count limit before parsing (security review S10)`; secpoc `S10 (fixed)` |
| S17 | medium (local same-uid process) | `rpc/server.zig`: std's `listen(.reuse_address = true)` also sets **SO_REUSEPORT** — a second process of the same user can bind the Engine API / user port and the kernel hands it a share of the CL's connections (fresh JWTs, forged answers) | **fixed** | `server: a second listener cannot share the port (no SO_REUSEPORT, security review S17)` |
| S11 | low (A1) | `p2p/serve.zig` + `peers.zig`: no per-peer request rate limit; one 40-byte GetBlockBodies → up to the largest body (≥ 2 MiB soft cap per answer) | recommended | secpoc `poc S11` |
| S12 | info | `rpc/engine.zig` fcU: `n.tree.setHead(head) catch unreachable` — would be UB on a disk-tree error | resolved on main (e12482c: disk mode goes through `setForkChoice` with errors mapped; the `catch unreachable` is now in the in-memory branch only, where it cannot fail) | code reading |
| S13 | low / info | JWT secret: `zest` creates `jwt.hex` 0600 (good) but drew it from `io.random` (CSPRNG *with a weaker fallback*); an existing file's mode is not checked, all-zero secrets accepted (also `zest-engine`); tokens replayable for ±60 s (spec) | partly fixed (`io.randomSecure`), rest recommended | code reading |
| S14 | low | `rpc/server.zig`: responses are written without a deadline: a client that never reads a large answer keeps its slot (bounded by S1's cap) | recommended | suspected |
| S18 | **critical** for snap use (A1, design) | `sync/snap.zig` pivot: the highest head any snap peer *announces* − 8, header from two agreeing peers → two Sybils choose the state root zest downloads, verifies against and commits as its base; one peer announcing `latest = 2^64−2` stalls pivot choice (30 s rounds until `max_ms`, 1 h) | recommended (snap owner: take the pivot from the CL via `pivot_fn`) | code reading (same mechanism as the S6 PoC) |
| S19 | **high** (A2 if exposed; A1 once blob gossip exists) | `chain/blobpool.zig` `add`: sidecar KZG verification and the version-0 → cell-proof conversion run **before** the nonce / gap / sender-cap / cumulative-balance / capacity checks — an unfunded key buys full KZG work per request, under the node mutex | recommended (blob pool owner: reorder) | secpoc `poc S19` |
| S20 | medium (local) | `node/metrics.zig`: one accept thread, no read deadline → one idle connection stops `/metrics` for good; listener shared via SO_REUSEPORT (S17) | **fixed** | `metrics: an idle connection no longer stops the endpoint (security review S20)` |
| S15 | info | `p2p/disc.zig`: nodes from Neighbors enter the Kademlia table without an endpoint proof (geth adds them only after bonding); `max_nodes` stops all learning once reached | recommended | (S5 test covers the flood) |
| S16 | info | in memory, a historical state read (`eth_getBalance` at an old block, …) re-executes up to ~2×31 blocks under the node mutex (snapshot every 32) | note | — |

Checked and **not** a finding (with the reason):
* RLPx: header MAC checked (constant time) before the 24-bit size is trusted; body MAC before decrypt;
  ECIES MAC compared in constant time; remote ephemeral key recovered from a signature or validated;
  handshake packets ≤ 2,048 B; per-direction CTR streams; Snappy refuses `len > 22·body` before
  allocating (fuzz fix). A peer can make us allocate ≤ 16 MiB frame + 16 MiB payload per session (kept
  as capacity for the session's life): 10 sessions ≈ 320 MiB worst case — acceptable, noted.
* discv4 reflection/amplification: we answer only endpoints we pinged ourselves (exact ip:port), FindNode
  / ENRRequest only from bonded nodes, public unicast IPv4 only, never our own external address: no
  spoofed-source amplification found. Pong / ENR responses are matched by request hash.
* JWT: HS256 only, `alg` checked first, HMAC in constant time before claims, `iat` ±60 s with overflow-safe
  subtraction, fixed buffers for header/payload JSON (≤ 384 / 1,536 B decoded, 8 KiB FBA): no pre-auth
  allocation. Body read only after JWT (Engine port).
* eth Status: network id, genesis, EIP-2124 validated; Hello caps ≤ `max_caps`, client id copied ≤ 256 B.
* Serving: ≤ 1,024 items, 2 MiB soft cap, ≤ 4,096 hashes looked at (on the stack, 128 KiB), header
  walk stops on overflow / unknown number; a store error answers empty instead of banning.
* `@intCast` / `unreachable` sweep: `authority` (7702 in `eth_call`) checks `y_parity ≤ 1` before
  `@intCast(u1)`; `revertMessage` bounds `off`/`len` against the data first; `feeHistory` counts are
  `min`ed before the cast; `bufPrint … catch unreachable` only on fixed-size outputs. Only S12 remains.
* LMDB: keys are fixed-size hashes/addresses (< 511 B); values unbounded but from verified blocks; map
  1 TiB sparse; `LmdbMapFull` is an error, not a crash.

## Details

### S1 — HTTP: unbounded pre-auth connections, no read deadline (fixed)
**Before:** `acceptLoop` spawned a thread (256 MiB stack reservation, 128 KiB of buffers) per accepted
socket with no limit, and `connLoop` blocked in `receiveHead` with no deadline — before the JWT is even
looked at. PoC (pre-fix run of secpoc `S1`): **400 idle sockets → server threads 2 → 402**; a
request line sent byte by byte would hold a thread forever as well. With a few thousand sockets the
process hits thread/map limits and the CL's own connection is refused.
**Fix (`src/rpc/server.zig`):** `Options.max_connections` (64; one more is accepted and closed at once,
`Stats.refused`), `request_timeout_ms` (30 s for head + body after the first byte) and
`idle_timeout_ms` (120 s between keep-alive requests); reads go through `p2p/session.zig`'s
`TimedReader` (`std.Io.operateTimeout`, so no `SO_RCVTIMEO`: std 0.17 treats `EAGAIN` from a socket
read as a bug). After: 400 idle sockets → +64 threads, 336 refused; idle ones closed after the timeout;
the regression test also checks a well-behaved client is still served.
Residual: S14 (writes), and a reconnecting attacker can still keep all 64 slots busy (no per-client
limit is meaningful on loopback) — keep the Engine port on loopback; expose the user port only behind
a proxy with per-client limits.

### S2 — tx pool flooding (recommended, pool owner)
`Pool.add` checks `balance ≥ gas·feeCap + value` **per tx** against the head, accepts any nonce ≥ the
account nonce (gaps wait forever), and never evicts (`max_total` 4,096 → `PoolFull`).
* **S2a PoC:** 64 accounts holding 21,000,001 wei each (the cost of *one* 21,000-gas tx at the
  minimum fee cap) submit nonces 1..64 (gap at 0): `pool count 4096`, an honest well-paying tx →
  `error.PoolFull`, the builder's iterator finds **no executable tx**. The attacker never pays (nothing
  is minable) and the state persists until restart (txs leave only on inclusion). On a proposer this
  means empty blocks (lost tips) and censorship of every tx sent to this node.
* **S2b PoC:** under Osaka the only size bound is gas: 2^24 gas allows ~1.67 MB of zero calldata
  (EIP-7623 floor 10/byte). 8 such txs → **73 MiB held (9.6 MB per tx)**; at the 4,096 cap ≈ 36 GiB.
  Needs gas·feeCap of balance per tx, again not cumulative.
**Recommendation:** (1) `max_tx_size` 128 KiB (geth `txMaxSize`) checked on `raw.len` before decoding;
(2) cumulative balance per sender (Σ cost of the sender's pooled txs ≤ balance); (3) split pending
(contiguous from the account nonce) and queued (gapped) with a small queued cap per sender (geth: 64
slots account-wide, queue lifetime 3 h) and a global queued cap; (4) eviction of the lowest-priced
(and of queued before pending) when full, instead of refusing; (5) a byte budget for the pool, not
only a count; (6) re-validate / drop on new heads (balance and nonce moved). Test with S2a/S2b turned
into regressions.

### S3 — State arena growth from `eth_call` (recommended, `evm/state.zig` owner)
`applyOverrides` → `State.setCode` dupes the code into `s.arena`; contract creation inside the call
does the same; `rollbackBlock` restores the old pointer but cannot free arena memory. PoC: **20 calls
with a 1 MiB code override → +25 MiB; 200 creating calls (24 KiB each, no override at all) → +18.7
MiB; never freed.** Every user can do this; batches of 100 make it ~100× faster; estimateGas repeats
each execution ~20×. HANDOFF 5d noted the override case; the CREATE case is new.
**Recommendation:** allocate code written during a call/build in a per-transaction (or per-"block")
scratch arena that `rollbackBlock` resets and `finalizeBlock` copies into the permanent arena (only
committed code survives); until then, bound override code to 24 KiB / EIP-7907 size and cap the number
of override accounts per request.

### S4 — user RPC shares the Engine mutex (recommended)
Every user call (and every batch element) takes `Node.mutex`. The lock is roughly FIFO, so the CL
waits behind every user call queued before it. PoC (ReleaseFast): one `eth_call` looping to the 2^24
gas cap holds the mutex **17 ms**; with 8 connections sending batches of 10, an
`engine_exchangeCapabilities` waited **111 ms**. Bound today: (connections ≤ 64 after S1) × (one
element: up to `call_timeout_ms` 5 s + one run for estimateGas/createAccessList) → minutes, while the
CL gives newPayload 8 s. **Recommendation:** at minimum a separate semaphore so at most one user call
is in flight or waiting, plus an "engine waiting" flag that user calls check before taking the lock
(engine priority); properly: user reads on their own state view (LMDB read txn in disk mode, a
`State` snapshot of the head in memory) so they never take the engine lock.

### S5 — Neighbors flood (fixed)
**Before:** after one FindNode, every Neighbors packet from that peer within 10 s was taken, each node
recorded in `peers` and put in the table unverified, until `max_nodes` (200); after that discovery
learns nothing. PoC: bonded node B answers one FindNode with 20 × 12 fake public nodes → A's node set is
full (200), all B's. **Fix (`src/p2p/disc.zig`):** `Peer.findnode_got`, reset by `findNode`; at most
`k_nodes_per_findnode` (16, a bucket, as geth) nodes per FindNode. Test: ≤ 17 known after the same
flood. See S15 for the remaining table-poisoning surface.

### S6 — sync is not anchored: two Sybils win (critical for real use; partly mitigated)
The downloader's only defence is "a second peer agrees". The attacker needs **two node keys** (one
host was enough: no per-IP limit) and any consistent chain — post-merge headers carry no PoW, so a
chain that *executes validly* on top of real state is cheap to make. Mechanics (`link`/`disagreement`/
`rollback`): when an honest peer's segment is the unconfirmed tail, two dissenting peers make
`rollback(tail_peer)` **ban the honest peer** and refetch avoiding it forever; the two attackers then
confirm each other. PoC (`poc S6`, real RLPx over loopback, testpeer chains): honest peer links blocks
0..799 alone, two peers serving a fork from 50 join → `committed head = the attackers' chain;
rollbacks 1, bans 1`. With the pipeline, the fork is executed and committed with `.make_head`, then
finalized every 2,048 blocks (`head − 64`), pruning the changesets needed to undo it; a fork with an
invalid block instead stops the pipeline for good (`failure()`, every later `put` fails).
**Fix made (mitigation only, `src/p2p/peers.zig`):** `Config.max_per_ip` (1) and `max_per_subnet` (2,
per /24) over dials + sessions, enforced in `pickCandidate` (lifted with `allow_private`, i.e. in the
loopback tests). This raises the cost to several /24s; it does not fix the design.
**Recommendation (sync owner):** anchor to the CL: sync *backwards* from a head hash received over
the Engine API (forkchoiceUpdated / newPayload SYNCING), following parent hashes (a header skeleton),
so any peer's data is checked against a trusted hash and "confirmation" is not needed; never finalize
(prune changesets) beyond what the CL finalized; ban by (IP, key) and do not ban a peer for being the
minority until its chain is shown wrong against the anchor. Until then, treat `zest-p2p-sync` as a
test tool only.
**Update after merging main e12482c (node binary):** the node's default `--sync-target cl` walks
headers *backwards by hash* from the CL's head (`node/sync.zig`), so for gaps up to `skeleton_max`
(65,536 blocks) peer data is checked against the CL anchor before execution — the fix recommended
above, for short gaps. For longer gaps (any initial sync of Hoodi/mainnet from genesis) it switches
to the forward downloader **with two-peer confirmation**, executes and commits everything up to the
walked headers, and only then compares the tip with the lowest walked header's parent
(`forwardStep`: `PeersChainDiffersFromCl`). By then a Sybil pair's chain has been executed, made the
head and (pipeline `finalize_every`/`finalize_lag`) finalized below the reorg window, so the job fails
and the node cannot reorg back: S6 still applies to every long sync. Recommendation: keep walking
backwards by hash to the local head (headers to disk if they do not fit in memory, geth's skeleton),
or at least check each forward segment against sparse anchored checkpoints (the walked headers' hashes
are known) before it is queued for execution; never finalize above what the CL finalized.

### S7 — unconfirmed bodies have no byte budget (recommended, sync owner)
`makeBodyTasks` fetches bodies for every linked header (up to `lookahead` = 8,192 above the commit
point) and keeps them in `bodies` until commit; the pipeline's `queue_bytes` only bounds what is
queued for execution. A single peer serving its own (unconfirmed) chain decides the body sizes
(`verifyBody` checks the tx root and a tx count ≤ gas_limit/21,000, not sizes). PoC: one peer, 150
blocks with one 1 MiB tx each → **150 MiB of bodies held, 0 blocks committed**; the bound is
`lookahead` × 16 MiB: ≈ 128 GiB at the default 8,192, 64 GiB in `zest-p2p-sync`'s pipeline mode
(4,096) and 512 GiB in its `--out` mode (32,768), and Snappy makes zero-filled bodies ~20× cheaper on the wire. Honest mainnet
blocks alone (100–200 KB) can reach ~1–1.6 GB at that lookahead. **Recommendation:** a byte budget for
`bodies` + in-flight body requests (e.g. 256 MiB), fetching bodies only up to `confirmed_end` +
a small window, and the anchoring of S6 (then header gas limits can be checked against the chain).

### S8 — eth_getLogs filter size (fixed)
**Before:** `address` / topic alternatives were bounded only by the 5 MiB body, and `mayMatch` called
`bloomHas` (one keccak) per address per block. PoC (pre-fix): **116,502 addresses over 64 blocks:
4,659 ms (72.8 ms/block) → 727 s for the 10,000-block range, all under the node mutex.** **Fix
(`src/rpc/eth.zig`):** `max_filter_addresses` / `max_filter_alternatives` = 1,000 (go-ethereum's
limits; more → -32602), and per-filter `BloomProbe`s (the ≤ 3 bloom bytes of each value, computed once)
so a block costs a few byte tests per value. After: 1,000 addresses + 4 × 1,000 topics over 64 blocks:
**5.0 ms total (78 µs/block incl. parsing)**; the old request is refused. Remaining linear part:
`matches` over ≤ 1,000 addresses per log of a block whose bloom passes (geth parity).

### S9 — eth_feeHistory percentiles (fixed)
**Before:** `rewardPercentiles` length was unbounded (only ascending, so `[100,100,…]` is valid);
`blockRewards` allocates 32 B per percentile per block and the answer prints each. PoC (pre-fix):
**1,310,697 percentiles × 8 blocks: 1,555 MiB allocated, 67 MiB answer; ≈ 194 GiB at the 1,024-block
limit** — one unauthenticated request OOM-kills the node. **Fix:** `max_reward_percentiles` = 100
(go-ethereum `maxQueryLimit`) → -32602 "invalid reward percentile: over the query limit 100".

### S10 — JSON parse amplification (fixed for the user port)
**Before:** `handleLimited` checked depth, then let std.json build a `Value` tree of the whole body;
batch size was checked only afterwards. PoC (pre-fix): a 5 MiB body `[0,0,…]` (2.6M values) →
**1,012 MiB allocated before the -32600 answer; × 64 connections = 63 GiB**. **Fix
(`src/rpc/jsonrpc.zig`):** `Limits.max_values` counted in the same pre-scan as the depth
(`shapeWithin`: commas + containers + 1, strings skipped); `eth.user_limits.max_values = 50_000`
(a maximal getLogs filter is ~5k values; a batch of 100 ordinary calls < 2k). After: refused with
-32600 "too many values" with < 1 MiB allocated. The Engine port keeps no value cap (body read after
JWT; a CL payload is one value per tx). Worst case left on the user port ≈ 50k values ≈ 20 MiB per
request.

### S17 — listeners share their port with any same-user process (fixed)
Found while running the gates: the first full `zest-rpctest` run of this branch reported 5,510
"wrong value" failures (`slot 0x00 of 0x…2935 at latest`, the same wrong value across different
fixtures) while another agent's gate run used the same 48800–48899 range; single-file reruns passed.
Cause: `std.Io.Threaded` `listen` with `reuse_address` sets SO_REUSEADDR **and SO_REUSEPORT**, so two
processes of one uid can listen on one port and the kernel load-balances new connections between
them — the test clients were talking to the other run's nodes. For a node this means any process
running as the same user (a compromised tool, another client in the same account) can bind
127.0.0.1:8551 next to zest and receive part of the CL's connections: fresh JWTs (replayable for
±60 s, S13) and the power to answer newPayload/fcU itself. **Fix (`Server.start`):** clear
SO_REUSEPORT on the listener right after `listen` (SO_REUSEADDR stays, for the TIME_WAIT re-binds
HANDOFF 5c describes). Regression test: a second `Server.start` on the bound port is
`AddressInUse` (it succeeded before). Other listeners built on `listen(.reuse_address = true)` (the
devp2p listener when one is added, `testpeer.zig`) should do the same.

### S11 — serving without a rate limit (recommended)
`sessionLoop` answers every GetBlockHeaders/Bodies/Receipts synchronously, as fast as the peer sends
them. PoC: a GetBlockBodies naming one 1 MiB block 1,024 times = 33,799 B → 2,097,187 B (×62, the
2 MiB soft cap); one hash (~40 B) → the whole largest body (×25,000 for a 1 MiB block). Only peers we
dialled can do it (TCP, no spoofing), so it is bandwidth/disk-read exhaustion, not reflection.
**Recommendation:** a per-peer token bucket on served bytes/requests (e.g. 2 MiB/s, burst 8 MiB) and
de-duplicated hashes per request; disconnect peers that exceed it persistently.

### S12 — `catch unreachable` on setHead (resolved on main)
(Original note, for the record; main e12482c now persists disk-mode fork choice through
`setForkChoice` with its errors mapped, leaving the `catch unreachable` only in the in-memory branch.)
`engine.zig` forkchoiceUpdated: `n.tree.setHead(head) catch unreachable`. `Tree.setHead` =
`setForkChoice(head, t.safe, t.finalized)`: in memory only `UnknownBlock` (checked just before), but in
disk mode it persists the fork choice (LMDB errors incl. `LmdbMapFull`) and checks the *tree's* safe/
finalized ancestry — unreachable becomes reachable (UB in ReleaseFast) once `Node` gets `--db`. Map
the error to -32603 (and keep `n.safe/finalized` unchanged) when wiring the disk tree.

### S13 — JWT secret handling (partly fixed)
Node binary (`src/node/node.zig` `readOrCreateJwt`): the file is created 0600 — good — but the 32
bytes came from `io.random`, which std documents as a CSPRNG seeded by `randomSecure` "or a less
secure mechanism upon failure"; now `io.randomSecure` (fails instead of falling back). Rest below.
`zest-engine` reads the secret file without checking its mode (a 0644 `jwt.hex` is accepted), accepts
an all-zero secret, and the ±60 s `iat` window allows replay of a captured token for up to 2 minutes
(spec-conformant; geth/reth behave the same). Recommend: warn (or refuse) when the file is group/world
readable or the secret is all zeros / low-entropy; generate a secret (0600) when the file is missing,
as other clients do.

### S14 — no write deadline (recommended)
`req.respond` writes with no timeout; a client that sends a request with a large answer
(`eth_getLogs` up to 20,000 logs, a batch of blocks) and never reads blocks its thread once the socket
buffers fill. Bounded by S1's cap. Use `operateTimeout(.net_write)` (or poll + nonblocking) with the
request deadline.

### S18 — snap pivot chosen by peers (recommended, snap owner)
`Syncer.choosePivot` (without `pivot_fn`): `best = max(latest)` over the snap sessions' announced
heads (Status / BlockRangeUpdate, any value but exactly 2^64−1), pivot = best − 8, then the header of
that number from **two peers that must agree**. Everything after (ranges, proofs, healing) is verified
against that header's state root, so a Sybil pair that announces a head and answers the header
request decides the whole state zest commits as its base (`snapCommitBase`). A single peer announcing
`latest = 2^64−2` makes every round ask for a block nobody has (30 s per round, until `max_ms`). The
range proofs themselves looked sound (`rangeproof.zig`: strictly increasing keys, no empty values,
proof nodes by hash, 64-nibble paths, rebuild-and-compare; bloated proofs allowed as geth); response
sizes are bounded by the 16 MiB message cap and `*_bytes` asks; healing is bounded by
`max_heal_rounds` (12) and `max_ms`. **Recommendation:** in the node, set `pivot_fn` from the CL
(the finalized or a recent safe block hash from forkchoiceUpdated, header fetched by hash and checked
against it), and ignore announced heads beyond what the CL has seen.

### S19 — blob pool does the expensive work first (recommended, blob pool owner)
`Pool.add` → `BlobPool.add`: versioned-hash checks, then `blobtx.verify` (all blob / cell proofs) and,
under Osaka with `convert_legacy` (default on), `toCellProofs` (128 cell proofs per blob), and only
then nonce, gap, sender cap, cumulative balance and capacity. `Pool.add` does not check the balance
before handing over. PoC (`poc S19`): an unfunded key's 6-blob version-0 network tx (~800 KB, fits the
user port's 5 MiB as hex) → `error.InsufficientFunds` after **S19_MS ms** of KZG work per request,
repeatable with the same bytes (nothing is remembered on rejection), under the node mutex on the RPC
path. **Recommendation:** run every stateless-cheap and state check (nonce window, gap, sender cap,
cumulative balance, replacement bump, capacity/priority) before `blobtx.verify` / `toCellProofs`;
cache the hashes of recently rejected sidecars; consider refusing version-0 sidecars under Osaka on
the RPC (geth accepts conversion only for local submissions); rate-limit per connection.

### S20 — metrics endpoint (fixed)
`node/metrics.zig` served scrapes on its single accept thread with no read deadline: a client that
connects and sends nothing stops the endpoint until it disconnects (any local process; loopback
only). Fix: reads through `TimedReader` with `read_timeout_ms` (5 s), listener via
`server.listenExclusive` (no SO_REUSEPORT, S17). Regression test: an idle connection is open while a
scrape is served within the timeout; a second listener on the port is `AddressInUse`.

### S15 / S16 — notes
S15: geth only inserts nodes into its table after an endpoint proof (ping/pong); zest inserts
Neighbors results directly and stops learning at `max_nodes`. With S5 a peer contributes ≤ 16 per
FindNode, but inserting only bonded nodes (and replacing, not stopping, at the cap) would make the table
far harder to poison. S16: in memory a historical read checks out an old block (re-executing from the
nearest of the every-32-block snapshots) and back, under the mutex; disk mode refuses non-head state.

### Notes on A3 (the CL, trusted)
Not rated: the in-memory `Node` keeps every imported block's arena and every INVALID payload hash
(`Node.invalid`) for its lifetime; forkchoiceUpdated has no reorg-depth limit (-38006 is never sent;
in memory a deep reorg re-executes from the nearest snapshot under the mutex); payload bodies up to
64 MiB and 1,024-element batches are accepted after JWT. These matter for operations (bounded memory,
P6) rather than security, as long as the JWT secret stays secret (S13).

## Fixes made (every edit)

| file | change |
|---|---|
| `src/rpc/server.zig` (S17) | `pub fn listenExclusive` (listen with SO_REUSEADDR, then clear SO_REUSEPORT), used by `Server.start`; regression test (ports 49120–49129) |
| `src/node/metrics.zig` (S20) | listener via `listenExclusive`; requests read through `TimedReader` with `read_timeout_ms` = 5 s; regression test |
| `src/node/node.zig` (S13) | `readOrCreateJwt`: `io.randomSecure` instead of `io.random` |
| `src/rpc/server.zig` | `Options.max_connections` (64), `request_timeout_ms` (30 s), `idle_timeout_ms` (120 s); `Stats.refused`; `acceptLoop` closes connections over the cap; `connLoop` reads through `session.TimedReader` with an idle deadline then a per-request deadline; regression test (S1, ports 49100–49109) |
| `src/p2p/disc.zig` | `k_nodes_per_findnode` (16), `Peer.findnode_got` reset in `findNode`, Neighbors handling stops at the cap; regression test (S5) |
| `src/p2p/peers.zig` | `Config.max_per_ip` (1) / `max_per_subnet` (2, /24), `Manager.ipRoom`, checked in `pickCandidate` (off with `allow_private`); regression test (S6 mitigation) |
| `src/rpc/eth.zig` | `max_filter_addresses` / `max_filter_alternatives` (1,000) in `parseFilter`; `BloomProbe` + `Filter.address_probes/topic_probes` used by `mayMatch` (`bloomHas` unchanged, still pub); `max_reward_percentiles` (100) in `feeHistory`; `user_limits.max_values = 50_000`; regression tests (S8, S9) |
| `src/rpc/jsonrpc.zig` | `Limits.max_values`, `shapeWithin` (depth + value count in one scan; `depthWithin` now calls it), checked in `handleLimited` → -32600 "too many values"; regression test (S10) |
| `build.zig` | `zig build secpoc` step (`test/security.zig`), not part of `test` |
| `test/security.zig` | PoCs S2a, S2b, S3, S4, S6, S7, S11, S19 (assert the weakness) + post-fix checks S1, S8, S9, S10 |

## Recommendations for other owners (summary)
* **Blob pool:** S19 (cheap checks before KZG; rejected-sidecar cache; no v0 conversion for remote
  submissions).
* **Snap:** S18 (pivot from the CL via `pivot_fn`; ignore implausible announced heads).
* **Pool / builder:** S2 (size cap, cumulative balance, pending/queued split with caps, eviction, byte
  budget, revalidation on new heads).
* **Sync / node sync driver:** S6 (the node's CL mode anchors gaps ≤ 65,536 blocks; extend the backward
  walk to the local head instead of the two-peer forward downloader for long gaps; no local finalization beyond the CL's; ban
  logic that cannot be turned on honest peers), S7 (body byte budget / window).
* **EVM state:** S3 (scratch arena for code written by calls and rolled-back blocks).
* **RPC / node wiring:** S4 (user reads off the engine lock, or engine priority + user concurrency 1),
  S12 (`catch unreachable` → error answer in disk mode), S13 (secret file mode / generation), S14
  (write deadline), and keep `--http` on loopback until S2–S4 are fixed.
* **p2p:** S11 (per-peer serving rate limit), S15 (table insert only after endpoint proof).

## Top 5 before any public exposure
1. **Sync and snap anchoring (S6, S7, S18):** the node's CL mode is anchored only for gaps ≤ 65,536
   blocks; initial sync (forward downloader) and snap's pivot are still decided by two peer keys.
   Until both follow CL-provided hashes, no p2p / snap sync outside test networks.
2. **Do not expose `--http`** until S2 (pool flooding / size), S19 (blob KZG before cheap checks), S3
   (arena growth) and S4 (engine lock sharing) are fixed; S8–S10 are fixed but those three alone let one unauthenticated client fill
   memory or stall the CL.
3. **User RPC off the engine mutex (S4):** a validator's newPayload must never wait on a user call.
4. **Pool hardening (S2)** before any tx gossip is added: with eth/68 tx announcements the pool becomes
   reachable by every peer (A1), not just RPC callers.
5. **HTTP residuals (S14, S1 per-client limits) and S12:** write deadlines, keep the Engine port on
   loopback (or behind a JWT-checking proxy), and remove the `catch unreachable` before `--db` wiring.

## Gates (this branch)
See the end of the commit message / the report to the caller for the exact TOTAL lines of
`zig build test`, `zest-blocktest`, `zest-enginetest`, `zest-rpctest` and `zest-import` on this commit.
