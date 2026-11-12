Here is the independent code review of `zest`, ranked from most severe to least severe across consensus, memory safety / `ReleaseFast` undefined behaviour, crash consistency / persistence, denial of service, sync / Engine API state machines, and documentation accuracy.

---

### 1. [Memory Safety / Remote Crash (DoS)] Single Reflected UDP `Ping` Packet Crashes a Listening Node via `null.?` Undefined Behaviour in `disc.Service.handle`

- **Location**: [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L234-L243), [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L313-L345)
- **Failure Scenario**:
  When `--p2p.listen` is enabled (`self.listening() == true`), `disc.Service` sends outbound discv4 `Ping` packets signed by its own private key (`d.sender == self.pubkey`, valid for `expiration_s = 20` seconds). If any remote host captures one of our outbound `Ping` UDP datagrams (or if a packet is looped back / reflected by NAT or a remote peer) and sends those exact bytes to our UDP listen port from any public IPv4 address:
  1. `v4.decode(buf, now)` succeeds with `d.sender == self.pubkey`, so `id = keccak(&d.sender) == self.table.self_id` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L313)).
  2. `var p = self.peers.getPtr(id);` returns `null` because `self_id` is never inserted into `self.peers` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L314)).
  3. In the `.ping` branch ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L329-L336)), `p == null`, `self.listening()` is `true`, and `self.contactable(&from_node)` is `true` (because `from_ip` and `from_port` come from the UDP socket sender address, not the signed payload).
  4. Line 334 calls `_ = try self.addNode(.{ .ip = from_ip, .udp = from_port, .tcp = d.packet.ping.from.tcp, .id = d.sender }, false);`.
  5. Inside `addNode` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L236)), `if (std.mem.eql(u8, &id, &self.table.self_id)) return null;` returns `null` without inserting into `self.peers`.
  6. Back in `handle` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L335-L344)):
     ```zig
     p = self.peers.getPtr(id);
     ...
     const peer = p.?;
     ...
     peer.they_pinged_at = now;
     ```
     `p` is still `null`. In `ReleaseFast`, `p.?` is undefined behaviour and `peer.they_pinged_at = now` dereferences a null pointer (`SIGSEGV`), crashing the entire `zest` process from a single UDP packet.
- **Suggested Fix**:
  Reject self-signed packets at the top of `Service.handle` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L313)):
  ```zig
  const id = keccak(&d.sender);
  if (std.mem.eql(u8, &id, &self.table.self_id)) return error.SelfPacket;
  ```
  And in `.ping`, replace `const peer = p.?;` with `const peer = p orelse return;`.
- **How to Verify**:
  Add a unit test in [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L540) where a listening `Service` `a` encodes a `Ping` signed with `a.sk` and a second socket `b.sock` sends that datagram to `a`'s UDP port, then call `a.pollUntil(...)`.

---

### 2. [Memory Safety / Data Race / Canonical Head Regression] Unsynchronized Cross-Thread Arena Allocation, Premature Chunk Deallocation, and Backward `setHead` in `sync.Pipeline`

- **Location**: [pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L503-L530), [pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L563-L570), [pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L613-L637)
- **Failure Scenario**:
  `sync.Pipeline` runs a background decoder thread (`decodeLoop`) alongside the executor thread (`execOne` / `finalize`) and, in `cl` / `follow` mode, shares `self.tree` with the Engine API thread under `node.mutex`:
  1. **Unsynchronized `ArenaAllocator` access & use-after-free ([pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L503-L530), [pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L619-L633))**:
     In `decodeOne`, the decoder thread calls `self.chunkFor(it.number)`, which locks `self.chunk_mu`, updates `c.last`, and **unlocks `self.chunk_mu`** before returning `c.arena.allocator()`. `decodeOne` then performs `ba.dupe`, `ba.create`, and `blk.decodeBlock` on `c.arena` **without holding `chunk_mu`**.
     If `self.tree.base` has advanced past `c.last` (for example, when `engine_forkchoiceUpdated` advances finality on `self.tree` while the pipeline still has blocks queued or decoding from an overlapping batch), `Pipeline.finalize` ([pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L623-L627)) sees `c.last < root_n` (`root_n = t.header(t.base).?.number`) and calls `c.arena.deinit(); self.gpa.destroy(c.arena);` **while `decodeOne` is concurrently allocating from `c.arena` or while `self.queue` still holds `it.block` pointers into `c.arena`**.
  2. **Backward canonical head regression when a block was already imported via the Engine API ([pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L563-L570))**:
     In `execOne`:
     ```zig
     if (t.get(block.header.hash) != null) {
         // Imported meanwhile through the shared tree (the Engine API): make it the head.
         if (!std.mem.eql(u8, &t.head, &block.header.hash)) try t.setHead(block.header.hash);
     ```
     If the Engine API has already imported and canonicalized block `N + 1` (or `N + 5`) via `newPayload` + `forkchoiceUpdated` while the pipeline is still draining blocks `<= N`, `t.get(block.header.hash) != null` is true for block `N`, and `execOne` calls `t.setHead(block.header.hash)`, **moving `t.head` backwards** from `N + 5` to `N`.
- **Suggested Fix**:
  1. Hold `self.chunk_mu` for the duration of `decodeOne` (or give each `Chunk` a reference count of unexecuted items and cap the free threshold in `finalize` to `@min(root_n, earliest_queued_block_number)`).
  2. In `execOne` ([pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig#L565)), only call `t.setHead(block.header.hash)` when `block.header.number > t.header(t.head).?.number`.
- **How to Verify**:
  Write a test in [pipeline.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/pipeline.zig) where blocks `1..10` are pushed to `Pipeline`, blocks `1..10` are concurrently imported and finalized (`setForkChoice(h10, h8, h8)`) on the shared `Tree`, and `pl.step()` runs for blocks `1..10`; assert `t.head == h10` after each step and no freed chunk arena is accessed.

---

### 3. [Consensus / Stateless Witness & State Rollback] `State.rollbackBlock` Corrupts Account Storage in Witness Mode After Intra-Block `SSTORE` + Account Deletion, and `recordSlot` Loses Pre-Block Slot Values After Delete + `CREATE2` Recreate

- **Location**: [state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L670-L683), [state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L706-L717), [state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L1058-L1082)
- **Failure Scenario**:
  - **Bug A — Witness-mode `rollbackBlock` leaves mutated slots in `a.storage` ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L1058-L1082))**:
    Suppose an existing account `A` (`pre.existed == true`) starts a block with storage slot `K = 1`. During the block:
    1. `A` executes `SSTORE(K, 99)`. `recordSlot` records `block_slots[(A, K)] = 1`, and `a.storage` is mutated to `K = 99`.
    2. Later in the same tx (or a subsequent tx in the same block, e.g., pre-Cancun `SELFDESTRUCT` or intra-block deletion), `deleteAccount` ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L670-L683)) moves the **already-mutated** `a.storage` (`K = 99`) into `pre.moved_storage` and sets `pre.deleted_in_block = true`.
    3. `rollbackBlock()` is then called in witness mode (`s.witness_nodes != null`, e.g., when a block fails validation or after `eth_call` / `debug_trace*` / `eth_simulateV1`).
    4. Lines 1062–1076 restore `a.storage` from `pre.moved_storage` (which contains the mutated value `K = 99`!), rebuild `s.storage_tries` from `s.witness_nodes` (where `K = 1`), and set **`pre.storage_reset = true`** and `pre.deleted_in_block = false`.
    5. Lines 1078–1082 iterate `s.block_slots` to restore pre-block slot values into `a.storage`, but line 1080 checks:
       ```zig
       if (!pre.existed or pre.storage_reset) continue;
       ```
       Because line 1075 just set `pre.storage_reset = true`, `rollbackBlock` **skips restoring `block_slots[(A, K)] = 1` into `a.storage`**! After `rollbackBlock()`, `a.storage[K]` is `99` while `storage_tries` has `K = 1`.
  - **Bug B — `recordSlot` records `0` instead of the pre-block value after delete + `CREATE2` recreate in the same block ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L706-L717))**:
    Suppose an existing account `A` has slot `K = 42` in the backing `statedb.Db` or `witness_nodes` (never read in tx 1). In tx 1, `A` is deleted (`pre.moved_storage` is populated with `a.storage`, which does *not* have `K` cached yet). In tx 2 of the same block, `A` is re-created via `CREATE2` and executes `SSTORE(K, 7)`.
    In `recordSlot` ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L710)):
    ```zig
    const orig: u256 = if (pre.moved_storage) |*ms| ms.get(key) orelse 0 else if (s.accounts.getPtr(addr)) |a| if (a.storage.get(key)) |v| v else if (s.backend) |db| ...
    ```
    Because `pre.moved_storage != null`, `recordSlot` evaluates `ms.get(K) orelse 0` -> `0` without falling back to `s.backend` (`db.getStorage`) or `s.witness_nodes` (`mpt.lookup`). If `rollbackBlock()` is subsequently called in in-memory or witness mode, slot `K` is deleted (`0`) instead of restored to `42`.
- **Suggested Fix**:
  1. In `rollbackBlock` ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L1062-L1076)), only set `pre.storage_reset = true` when `a.storage` itself was cleared (`s.backend != null`), **not** when `a.storage` was restored from `pre.moved_storage` in witness mode.
  2. In `recordSlot` ([state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L710)), if `pre.moved_storage` does not contain `key`, fall back to `s.backend` (`db.getStorage`) or `s.witness_nodes` (`mpt.lookup` against `pre.storage_root`).
- **How to Verify**:
  Write a unit test in [state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig) with `witness_nodes != null` where account `A` has slot `0 = 1`, executes `setStorage(A, 0, 99)`, `deleteAccount(A)`, `endTx()`, and `rollbackBlock()`, and assert `try s.getStorage(A, 0) == 1`.

---

### 4. [Sync Deadlock / Lost Job Completion] Failed Socket Write in `peers.Manager.sessionLoop` Drops In-Flight Job Without Emitting `.gone`, Permanently Stalling Block / Snap / Receipt / Code Sync

- **Location**: [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1009-L1039), [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1283-L1298)
- **Failure Scenario**:
  1. In `Manager.sessionLoop` ([peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1009-L1013)), when a session thread picks up a queued `Job` from `s.jobs`, it sets `j.sent = true` and copies `send = j.*` while holding `self.lock()`.
  2. After unlocking ([peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1018-L1034)), it encodes the wire message and calls `peer.sendEth(code_req, q)`. If `peer.sendEth` (or `encode*`) fails (e.g., `ECONNRESET` / `EPIPE` / write timeout because the remote peer disconnected), line 1033 executes `break :loop;` **before** adding `j.tag` to `outs` (which happens at lines 1036–1039).
  3. In the session cleanup after `:loop` exits ([peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1283-L1298)):
     - `for (outs) |oo| if (oo) |o| self.complete(s, gen, o.tag, .gone);` does not contain `j.tag` because `j.tag` was never placed in `outs`.
     - `for (s.jobs) |jj| if (jj) |j| if (!j.sent) self.pushCompletion(...)` skips `j` because `j.sent` was already set to `true` at line 1010.
     - `self.freeJobs(s)` frees `j`.
  4. **No `Completion` is ever emitted for `j.tag`**. Every caller of `mgr.submit` relies on receiving a completion for every accepted submission:
     - `sync.Downloader` ([download.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/download.zig)): the header/body batch remains in `.fetching` forever (`in_flight` never reaches 0, `dl.done()` is never true), permanently wedging block sync.
     - `sync.snap.Syncer` ([snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/snap.zig)): `acct_in_flight` / `stor_in_flight` / `code_in_flight` / `heal_in_flight` never decrements and the range/task is lost.
     - `handoff.fetchReceipts` ([handoff.zig](file:///home/eth/agy/zest-review-2026-11-12/src/sync/handoff.zig#L244)): `in_flight` never decrements.
- **Suggested Fix**:
  Record `outs` **before** attempting `encode*` / `peer.sendEth` in [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1018-L1039), or only set `j.sent = true` after `peer.sendEth` succeeds (or call `self.complete(s, gen, j.tag, .gone)` in the `catch` block before `break :loop`).
- **How to Verify**:
  In [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig), write a test where a connected `testpeer` closes its TCP socket right before `mgr.submit` is sent by `sessionLoop`, and assert `mgr.waitCompletions` still yields a `.gone` completion for the submitted `tag`.

---

### 5. [Data Race / Memory Safety] Prometheus `/metrics` Server Thread Reads `Node.missing_codes` HashMap, `Node` Stats, `Driver` Stats, `Manager` Stats, and `db.env.info()` Without Any Lock

- **Location**: [node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L469-L565), [metrics.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/metrics.zig#L44-L89)
- **Failure Scenario**:
  `MetricsCtx.write` runs on the dedicated `metrics.Server` thread ([metrics.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/metrics.zig#L51)) without acquiring `m.o.node.mutex`, `m.mgr.mu`, or `m.drv.mu`:
  1. `m.o.node.missing_codes.count()` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L525)) reads a non-thread-safe `std.AutoArrayHashMapUnmanaged` while the Engine API / sync threads mutate and clear `missing_codes` under `node.mutex` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L774-L815)).
  2. `m.o.node.stats.*`, `m.o.node.prof_sums`, and `m.o.node.prof_calls` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L521-L539)) are plain non-atomic structs mutated under `node.mutex`.
  3. `m.drv.stats` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L492-L494)) is mutated by the sync driver thread without synchronization.
  4. `m.mgr.stats` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L500-L508)) is read directly without `m.mgr.mu` instead of calling the thread-safe `m.mgr.statsCopy()` helper ([peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L351)).
  5. `m.o.db.env.info()` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L559)) reads `MDB_env` internals concurrently with write transactions on the executor thread.
- **Suggested Fix**:
  In `MetricsCtx.write` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L473)), use `m.mgr.statsCopy()` for peer manager stats, read `drv.stats` under `drv.mu` (or atomic loads), and acquire `m.o.node.enter()` / `defer m.o.node.leave()` around reading `m.o.node.*` and `m.o.db.env.info()` (or snapshot those fields into atomics inside `Node.leave()`).
- **How to Verify**:
  Run a test that scrapes `/metrics` in a tight loop while another thread calls `node.wantCode`, `node.codesArrived`, and `engine_newPayload` under ThreadSanitizer.

---

### 6. [Memory Safety / Double-Free] `OutOfMemory` Inside `eth_getFilterChanges` Leaves Freed Pointers in `f.items`, Causing a Double-Free

- **Location**: [subs.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/subs.zig#L633-L640)
- **Failure Scenario**:
  In `Hub.filterMethod` for `.eth_getFilterChanges` ([subs.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/subs.zig#L633-L640)):
  ```zig
  try w.writeByte('[');
  for (f.items.items, 0..) |x, k| {
      if (k > 0) try w.writeByte(',');
      try w.writeAll(x);
      h.gpa.free(x);
  }
  f.items.clearRetainingCapacity();
  try w.writeByte(']');
  ```
  `w` is an `Allocating` writer backed by the per-request arena (`ar`). Inside the loop, each `x` (allocated from `h.gpa`) is freed immediately via `h.gpa.free(x)` **before** `f.items.clearRetainingCapacity()` is called after the loop. If `w.writeByte(',')` or `w.writeAll(x)` returns `error.OutOfMemory` at index `k > 0`, `filterMethod` returns early while `f.items.items[0..k]` still holds the already-freed slices. When the filter is later polled again, uninstalled (`eth_uninstallFilter`), or expired (`expireFiltersLocked` -> `freeFilter`), `freeFilter` calls `h.gpa.free(x)` on those same pointers a second time, corrupting the heap.
- **Suggested Fix**:
  Ensure `f.items` is always cleaned up atomically regardless of writer errors:
  ```zig
  defer {
      for (f.items.items) |x| h.gpa.free(x);
      f.items.clearRetainingCapacity();
  }
  try w.writeByte('[');
  for (f.items.items, 0..) |x, k| {
      if (k > 0) try w.writeByte(',');
      try w.writeAll(x);
  }
  try w.writeByte(']');
  ```
- **How to Verify**:
  Write a unit test in [subs.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/subs.zig) that pushes 2 items into a filter, calls `filterMethod` (`eth_getFilterChanges`) with a `std.testing.FailingAllocator` for `ar` that fails on the second item, and then calls `eth_uninstallFilter` (or `deinit`) under `std.testing.allocator`.

---

### 7. [RPC / Persistence Consistency Bug] `Tree.setForkChoiceLazy` Leaves `txidx` Unupdated in LMDB While Overlapped Sync Is In Flight, Causing Newly Mined Transactions to Disappear from `eth_getTransactionByHash`, `eth_getTransactionReceipt`, and `debug_traceTransaction`

- **Location**: [tree.zig](file:///home/eth/agy/zest-review-2026-11-12/src/chain/tree.zig#L435-L465), [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L409-L417), [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1192-L1206), [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L948-L969), [chaindata.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/chaindata.zig#L160-L194)
- **Failure Scenario**:
  On every normal slot in `--db.sync overlap` mode (the default):
  1. `engine_newPayloadV4` executes block `N` and calls `n.tree.commitBlock(b, ...)` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L751)), which writes `hdr`, `body`, `rcpt`, and `blocks` to LMDB and starts the background `mdb_env_sync` thread (`db.syncInFlight() == true`). Because `opts.make_head` is `false` on `newPayload`, `commitBlock` does **not** write `canon` or `txidx` ([tree.zig](file:///home/eth/agy/zest-review-2026-11-12/src/chain/tree.zig#L343)).
  2. Milliseconds later, `engine_forkchoiceUpdatedV3` arrives to make block `N` the canonical head while `db.syncInFlight()` is still `true`.
  3. `fcu` calls `n.tree.setForkChoiceLazy(head, fc[0], fc[1])` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1193)), which updates `t.head` in memory and sets `t.fc_dirty = true` / `n.fc_flush = true`, **deferring `persistForkChoice()` (`chaindb.setCanonical`, which populates `canon` and `txidx`)** until `flushForkChoice` runs after `mdb_env_sync` completes.
  4. Immediately after `setForkChoiceLazy`, `fcu` calls `n.poolForkchoice(...)` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1206)), which evicts block `N`'s mined transactions from `n.pool` (`n.pool.onNewHead`), and `leave()` publishes the new block `N` to `eth_blockNumber` and `newHeads` WebSocket subscribers!
  5. When an RPC client (receiving the `newHeads` notification for block `N`) immediately queries `eth_getTransactionReceipt`, `eth_getTransactionByHash`, or `debug_traceTransaction` for a transaction in block `N`, `canonicalTx` ([eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L948-L969)) calls `n.chain.?.txLocations` ([chaindata.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/chaindata.zig#L160-L194)), which queries the LMDB `txidx` table.
  6. Because `txidx` in LMDB has not been updated yet **and** the transactions were already removed from `n.pool`, all three RPC methods return **`null` (as if the transaction never existed)** until `mdb_env_sync` finishes and the main loop's 200 ms poll calls `flushForkChoice`. (In standalone tests/consumers using `Node.openDisk` without `node.zig`'s main loop, `flushForkChoice` is never called unless another FCU arrives when `syncInFlight()` is false.)
- **Suggested Fix**:
  In `canonicalTx` ([eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L948)), when `n.disk and n.tree.fc_dirty` (or for all unfinalized blocks in `n.tree.nodes` from `n.tree.head` down to `n.tree.base`, where `node.block` is already in memory), scan the in-memory unfinalized canonical blocks in `n.tree` before/alongside `n.chain.?.txLocations`. Note that `eth_getBlockByNumber` already works during `fc_dirty` because `refreshCanon` ([eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L446)) walks `n.tree.head` in memory; `canonicalTx` should do the same.
- **How to Verify**:
  In disk mode with `overlap_sync = true`, import a block with 1 transaction via `engine_newPayloadV4`, immediately call `engine_forkchoiceUpdatedV3` while `db.syncInFlight()` is true (or before calling `flushForkChoice`), and assert `eth_getTransactionReceipt` and `eth_getTransactionByHash` return the receipt and transaction rather than `null`.

---

### 8. [Engine API Spec Violation] `engine_forkchoiceUpdated` Skips `safe`/`finalized` Validation on Ancestor Heads and Fails to Enforce `finalized <= safe` in In-Memory Mode and Below Tree Base

- **Location**: [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1154-L1160), [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1171-L1180), [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1208-L1218)
- **Failure Scenario**:
  Three distinct cases in `Node.fcu` violate the Engine API specification for `-38002` (`Invalid forkchoice state`):
  1. **Early return on ancestor `headBlockHash` in disk mode ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1154-L1160))**:
     When `n.disk and attrs == null and !std.mem.eql(u8, &head, &old_head)` and `head` is an ancestor of `old_head`, `fcu` returns `VALID` at line 1158 **before** checking `safeBlockHash` or `finalizedBlockHash`. If `safeBlockHash` or `finalizedBlockHash` is unknown, on a non-canonical branch, or a descendant of `headBlockHash` (`safe.number > head.number`), `zest` returns `VALID` instead of `-38002` (`invalid_forkchoice_state`). It also silently drops valid finality/safe advances when `head` is an ancestor of `old_head`.
  2. **In-memory mode (`!n.disk`) never checks that `finalizedBlockHash` is an ancestor of `safeBlockHash` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1209-L1212))**:
     Lines 1209–1212 only check `n.isAncestor(safe, head)` and `n.isAncestor(fin, head)` and then call `n.tree.setHead(head)` (unlike disk mode, which calls `setForkChoice` -> `if (!self.isAncestor(finalized, safe)) return error.InvalidForkChoice;` at [tree.zig](file:///home/eth/agy/zest-review-2026-11-12/src/chain/tree.zig#L419)). If both `safe` and `fin` are ancestors of `head`, but `safe` is an ancestor of `fin` (`safe.number < fin.number`), in-memory mode returns `VALID` instead of `-38002`.
  3. **Disk mode clamps below-root `safe` and `fin` to `n.tree.base` before comparing their relative order ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1174-L1179))**:
     If `safe` and `fin` are both canonical below `n.tree.base`, with `safe.number < fin.number`, lines 1178 rewrite both `fc[0]` and `fc[1]` to `n.tree.base`. `setForkChoiceLazy` then sees `isAncestor(base, base) == true` and succeeds, and lines 1201–1202 set `n.safe = safe` and `n.finalized = fin` with `n.safe` older than `n.finalized`.
- **Suggested Fix**:
  1. In in-memory mode ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1209-L1212)), add:
     ```zig
     if (!std.mem.eql(u8, &fin, &zero_hash) and !std.mem.eql(u8, &safe, &zero_hash) and !n.isAncestor(fin, safe))
         return .fail(rpc.invalid_forkchoice_state);
     ```
  2. In disk mode ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L1154-L1180)), validate `safe` and `fin` (including `headerOf(fin).?.number <= headerOf(safe).?.number` when either is below `n.tree.base`) **before** the ancestor `old_head` short-circuit.
- **How to Verify**:
  Call `engine_forkchoiceUpdatedV3` with `head = b2`, `safe = b1`, `finalized = b2` in both in-memory and disk modes (and with `head = b1, safe = b2, finalized = 0` when `old_head = b2` in disk mode), and assert `-38002` (`Invalid forkchoice state`).

---

### 9. [Denial of Service] Missing Socket Write Timeouts on HTTP RPC (`--http`, `--authrpc`), WebSocket (`--ws`), and Prometheus (`/metrics`) Allow Trivial Thread Pool / Server Exhaustion

- **Location**: [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L282-L284), [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L329-L334), [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L348-L363), [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L437-L445), [metrics.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/metrics.zig#L70-L87)
- **Failure Scenario**:
  `rpc.server.Server` enforces read timeouts via `TimedReader` (`operateTimeout(.{ .net_read = ... })`), but writes responses using a raw blocking `c.stream.writer(s.io, out_buf)` with **no write timeout (`SO_SNDTIMEO` or `operateTimeout`)**:
  1. On `--http` or `--ws` (`max_conns = 64` or `256`), a client can set a tiny TCP receive window (`SO_RCVBUF`), send pipelined requests (or subscribe to `newHeads`/`logs` over WebSocket), and never read from the socket. Once the kernel send buffer fills, `w.interface.flush()` blocks the connection thread (or `WsWriter.run`, which keeps the connection slot alive while `connLoop` waits on `writer_th.join()` at [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L362)) **forever**. Opening `max_conns` such sockets permanently exhausts all connection slots; every subsequent connection is immediately closed at `accept` ([server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L254)).
  2. On `--metrics` ([metrics.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/metrics.zig#L44-L89)), the server is single-threaded: a single slow/stalled reader that blocks `w.interface.flush()` wedges the `/metrics` endpoint forever.
- **Suggested Fix**:
  Configure `SO_SNDTIMEO` on accepted sockets in [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L250) and [metrics.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/metrics.zig#L48) (or replace `c.stream.writer` with a `TimedWriter` using `s.io.operateTimeout` with a 10–30 s write deadline, matching `TimedReader`).
- **How to Verify**:
  In [test/security.zig](file:///home/eth/agy/zest-review-2026-11-12/test/security.zig), open a loopback connection to `Server` with a small `SO_RCVBUF`, pipeline large RPC responses without reading from the client socket, and verify the server times out and closes the connection rather than hanging forever.

---

### 10. [Denial of Service / Discovery Poisoning] Unbounded `svc.peers` Growth on Inbound UDP `Ping` Packets Permanently Disables Outbound Kademlia Lookups (`svc.peers.count() >= max_nodes`)

- **Location**: [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L329-L336), [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L384), [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L499), [discovery.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/discovery.zig#L87-L120)
- **Failure Scenario**:
  In `Discovery.loop` ([discovery.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/discovery.zig#L87)), a single `disc.Service` instance is created with `max_nodes = 3000` for the entire lifetime of the node, and `svc.peers` never evicts or prunes entries. When `--p2p.listen` is enabled (`self.listening() == true`):
  1. `Service.handle` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L329-L336)) accepts any unsolicited UDP `Ping` from a public IP and immediately calls `self.addNode(...)` **without checking `self.peers.count() >= self.opts.max_nodes`**.
  2. Any remote host can send 3,000 UDP `Ping` packets with random 65-byte ECDSA signatures (each recovering to a distinct `secp.PublicKey` `d.sender`) in under a second.
  3. Once `svc.peers.count() >= 3000` (`max_nodes`):
     - `Discovery.loop` ([discovery.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/discovery.zig#L115): `if (want_more and svc.peers.count() < self.max_nodes and ...)`) **permanently stops running Kademlia lookups for the rest of the node's lifetime**.
     - `Service.lookup` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L499)) and `.neighbors` ([disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L384)) refuse to accept any new `Neighbors` responses because `self.peers.count() >= self.opts.max_nodes`.
  4. Furthermore, because the `.ping` handler at [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L334) does not check `max_nodes`, continuing to send forged `Ping` packets grows `svc.peers` (`AutoArrayHashMapUnmanaged`) without bound until OOM.
- **Suggested Fix**:
  1. In `Service.handle` (`.ping`, [disc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/disc.zig#L330)), enforce `self.peers.count() < self.opts.max_nodes` (or reply with `Pong` without inserting into `self.peers` / `self.table` until a bond completes, or cap unbonded entries).
  2. In `Discovery.loop` ([discovery.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/discovery.zig#L108-L153)), periodically prune unbonded/stale entries from `svc.peers` and `asked` so a long-running node does not permanently stop discovering peers once it has seen 3,000 node IDs over days of uptime.
- **How to Verify**:
  Send `max_nodes` unsolicited `Ping` packets with distinct keys to a listening `disc.Service`, verify `svc.peers.count()` is bounded, and verify `svc.lookup` can still discover honest peers.

---

### 11. [Denial of Service / Memory Amplification] Unbounded Pre-Validation Slice Allocations in `snap/1` Decoders (`GetTrieNodes`, `StorageRanges`, `ByteCodes`, `TrieNodes`) Allow 268–536 MiB Allocations Per 16 MiB Frame

- **Location**: [snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L215-L222), [snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L249-L256), [snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L349-L377), [snapserve.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snapserve.zig#L97-L133)
- **Failure Scenario**:
  RLPx permits Snappy-decompressed payloads up to `max_payload = 16 MiB` ([conn.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/conn.zig#L14)); 16 MiB of repeated `0x80` (empty RLP bytes) or `0xc0` (empty RLP list) compresses to `< 1 KiB` on the wire.
  1. **Server side (`snapserve.answer`, [snapserve.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snapserve.zig#L100))**:
     `snap.decodeRequest` is called *before* checking whether `r.root` matches `head.state_root` and without capping `n` at `snap.max_trie_node_lookups` (1,024) or `snap.max_code_lookups` (1,024). In `decodeRequest` ([snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L219), [snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L249-L256)), a 16 MiB `GetTrieNodes` payload of 1-byte `0x80` items (`n ≈ 16,777,200`) causes `bytesList` to allocate `16.7M * @sizeOf([]const u8) = 268 MiB` in the session scratch arena (`scratch.reset(.retain_capacity)` in [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1121), which **retains the capacity for the life of the peer session**!). Across 32 peers, `< 32 KiB` of compressed network traffic permanently pins **~8.5 GiB** of heap memory.
  2. **Client side (`decodeStorageRanges` / `decodeBytesResponse`, [snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L349-L377))**:
     `decodeStorageRanges` allocates `ar.alloc(SlotList, n)` where `n` can be `16.7M` (`0xc0` empty lists, `16.7M * 32 B = 536 MiB`) before `Syncer` checks `d.slots.len > task.accounts.len` (16). Similarly, `decodeBytesResponse` allocates `268 MiB` for `16.7M` `0x80` items before `Syncer` checks `d.items.len > batch.len`.
- **Suggested Fix**:
  1. In `snap.decodeRequest` ([snap.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/snap.zig#L238-L256)), cap or stop decoding at `max_code_lookups` / `max_trie_node_lookups` (and in [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1121) use `.{ .retain_with_limit = 4 << 20 }` instead of `.retain_capacity`).
  2. Pass `max_items: usize` into `decodeStorageRanges`, `decodeAccountRange`, and `decodeBytesResponse` and reject `n > max_items` before calling `ar.alloc`.
- **How to Verify**:
  Pass a 16 MiB RLP list of `0xc0` / `0x80` elements to `snap.decodeRequest` and `snap.decodeStorageRanges` with a bounded allocator and verify they reject or cap allocations under a few megabytes.

---

### 12. [Audit of `SECURITY-REVIEW-2026-11.md` "Fixed" Items & Open Items] S12 (`eth_sendRawTransaction` on Engine API Port) Is Marked Fixed in `SECURITY-REVIEW-2026-11.md` Reference Summary, Despite Still Being Dispatched

- **Location**: [SECURITY-REVIEW-2026-11.md](file:///home/eth/agy/zest-review-2026-11-12/SECURITY-REVIEW-2026-11.md#L334-L343), [engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L570-L572), [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L315-L371)
- **Failure Scenario**:
  Let's check the status of all items in [SECURITY-REVIEW-2026-11.md](file:///home/eth/agy/zest-review-2026-11-12/SECURITY-REVIEW-2026-11.md):
  - **Really Fixed (Verified)**:
    - **S1** (Pre-auth idle connections on `--authrpc` / `--http` / `--ws`): Fixed in [server.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/server.zig#L251-L263) via `s.active` cap (`max_conns = 64` / `256`) enforced before spawning `connMain` (though see Finding #9 above regarding missing *write* timeouts).
    - **S8** (`eth_getLogs` filter size): Fixed in [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L1562-L1630) via `max_filter_addrs = 1000`, `max_filter_topics = 1000`, and hash-set lookup for `> 16` items.
    - **S9** (`eth_feeHistory` reward percentiles): Fixed in [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L1217-L1228) via `max_reward_percentiles = 100`.
    - **S10** (JSON parse amplification on user port): Fixed in [jsonrpc.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/jsonrpc.zig#L244-L282) via `checkLimits` (`max_values = 65_536`, `max_depth = 32`, `max_batch = 100`) prior to `json.parseFromSliceLeaky`.
    - **S13** (`eth_getProof` keys cap): Fixed in [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L1712) via `max_proof_keys = 1000`.
    - **S15 / S16 / S17** (Inbound IP filter, per-IP peer cap, `GetBlockHeaders` step multiplication overflow): Fixed in [peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L540-L560) and [serve.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/serve.zig#L228).
  - **Open Items (Confirmed Still Open in Code & Reproduced by `test/security.zig`)**:
    - **S2a / S2b** ([pool.zig](file:///home/eth/agy/zest-review-2026-11-12/src/chain/pool.zig#L130-L245)): TxPool still has no price-based eviction when `count == max_txs` (4,096), checks per-tx balance rather than cumulative sender balance, accepts future-nonce gaps without a可执行 nonce, and allows up to ~1.67 MB calldata per transaction without a 128 KB pool policy cap.
    - **S3** ([call.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/call.zig#L202), [state.zig](file:///home/eth/agy/zest-review-2026-11-12/src/evm/state.zig#L569)): `State.setCode` during `eth_call`, `eth_estimateGas`, `eth_createAccessList`, `debug_traceCall`, and `eth_simulateV1` still allocates bytecode into the persistent `n.st.arena` (`s.arena.allocator().dupe(u8, code)`), which `rollbackBlock()` never frees, allowing unauthenticated RPC callers to grow `n.st.arena` without bound.
    - **S4** ([eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L229)): User RPC methods still acquire the global `n.mutex`, so batches of `eth_call` / `debug_trace*` / `eth_simulateV1` queue `engine_newPayload` and `engine_forkchoiceUpdated` behind them.
    - **S6 / S7 / S11 / S19**: Confirmed still open as documented in [SECURITY-REVIEW-2026-11.md](file:///home/eth/agy/zest-review-2026-11-12/SECURITY-REVIEW-2026-11.md).
  - **Additional Related Gap (`eth_sendRawTransaction` on Engine API port, S12)**:
    `Node.dispatch` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L570-L572)) forwards all `eth_*` calls on the Engine API port (`--authrpc`, which has `max_body = 128 MiB` and no JSON value limit) to `eth.dispatch` ([eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L318-L378)), which includes `.eth_sendRawTransaction`, `.eth_newFilter`, `.eth_simulateV1`, etc., bypassing `user_limits`.

---

### 13. [Logic Bug / P2P Bandwidth Waste] `txgossip.Gossip` Never Untracks Announced Transactions That Arrive via Direct `Transactions` Broadcast or Local RPC

- **Location**: [txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L16-L20), [txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L605-L629), [txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L743-L795), [txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L919-L942)
- **Failure Scenario**:
  The design of `txgossip.zig` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L16-L18)) delays `GetPooledTransactions` by `arrive_ms = 500` ms after receiving `NewPooledTransactionHashes` so that direct `Transactions` broadcasts have time to arrive first. However:
  1. Peer A announces tx hash `H` via `NewPooledTransactionHashes`; `onAnnounce` inserts `H` into `g.tracked`.
  2. Within the 500 ms window, Peer B sends the full transaction `H` in a `Transactions` broadcast (`onTransactions` -> `addAndPropagate`), or `H` is submitted locally (`propagate` -> `propagateLocked`).
  3. Neither `addAndPropagate` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L743-L776)) nor `propagateLocked` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L778-L795)) removes `H` from `g.tracked`, and `outbound` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L923-L929)) does not check `g.recent.contains(h)` or `g.pool.has(h)`.
  4. Once 500 ms elapses, `outbound` sends a redundant `GetPooledTransactions` request for `H` to Peer A anyway, downloading every broadcast transaction a second time.
- **Suggested Fix**:
  In `addAndPropagate` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L755)) and `propagateLocked` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L780)), if `g.tracked.getPtr(hash)` exists with `t.fetching == null`, call `g.untrack(&hash)`, and in `outbound` ([txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig#L924)), untrack any entry where `t.fetching == null and (g.recent.contains(h) or g.pool.has(h))`.
- **How to Verify**:
  In [txgossip.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/txgossip.zig), write a test that announces `H` from peer 1 at `t = 0` (`arrive_ms = 500`), delivers `H` via `onTransactions` from peer 2 at `t = 50`, advances to `t = 600`, calls `g.outbound(0, 1, 600)`, and asserts `o.request == null` and `g.trackedCount() == 0`.

---

### 14. [Documentation vs. Code Mismatches] Outdated Flag Names, Defaults, and Status Claims in `README.md`, `PRODUCTION.md`, and `HANDOFF.md`

- **Location**: [README.md](file:///home/eth/agy/zest-review-2026-11-12/README.md#L51-L65), [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L102-L106), [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L124), [node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L77-L85), [zest.zig](file:///home/eth/agy/zest-review-2026-11-12/tools/zest.zig#L10-L25)
- **Concrete Discrepancies**:
  1. [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L102-L106) and [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L124) state: *"Open: simulateV1 in disk mode … pending-tx notifications from p2p gossip (no gossip yet), `--db` node wiring of `chaindata.ChainDb`"* and *"Open: … devp2p tx/blob gossip, snap/1 serving"*. In the current code:
     - `eth/68` transaction gossip (`src/p2p/txgossip.zig`) **is** implemented and enabled by default (`--txgossip on`, [node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L82)), and it wires `node.subs.onPendingTx(hash)` ([node.zig](file:///home/eth/agy/zest-review-2026-11-12/src/node/node.zig#L214)).
     - `snap/1` serving (`src/p2p/snapserve.zig`) **is** implemented and wired into `peers.Manager` ([peers.zig](file:///home/eth/agy/zest-review-2026-11-12/src/p2p/peers.zig#L1123)).
     - `chaindata.ChainDb` **is** wired into disk mode in `Node.openDisk` ([engine.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/engine.zig#L376-L377)).
     - `eth_simulateV1` **does** run in disk mode ([simulate.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/simulate.zig#L254-L266), using `n.tree.checkout` / `n.tree.unwindTo`).
  2. [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L93) states: *"Open: historical traces/proofs in disk mode (head only today)"*, whereas [eth.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/eth.zig#L549-L561) (`withStateAt`) and [debug.zig](file:///home/eth/agy/zest-review-2026-11-12/src/rpc/debug.zig#L170-L230) now support historical state reads, proofs, and traces in disk mode across the entire retained changeset window (default 128 blocks).
- **Suggested Fix**:
  Update [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md#L82-L126) to reflect the landed implementations of `txgossip`, `snapserve`, disk-mode `ChainDb`, `eth_simulateV1`, and changeset-window historical proofs/traces.
- **How to Verify**:
  Compare the open items list in [PRODUCTION.md](file:///home/eth/agy/zest-review-2026-11-12/PRODUCTION.md) against [RECENT-COMMITS.txt](file:///home/eth/agy/zest-review-2026-11-12/RECENT-COMMITS.txt) and [tools/zest.zig](file:///home/eth/agy/zest-review-2026-11-12/tools/zest.zig).

---

### Areas I Did Not Get To

All core modules under `src/`, `tools/zest.zig`, `tools/crashtest.zig`, and `test/security.zig` were read and reviewed. The only areas not inspected in full detail were:
1. Auxiliary offline benchmark/test-runner CLI tools under `tools/` (`tools/bench.zig`, `tools/blocktest.zig`, `tools/statetest.zig`, `tools/tracetest.zig`, `tools/subtest.zig`, `tools/fuzz.zig`) and `hive/clients/zest/`.
2. The vendored C library sources compiled by `build.zig` (LMDB 0.9.33 `mdb.c`/`midl.c`, `libsecp256k1`, and `blst`), beyond verifying their Zig FFI bindings and memory/lifetime contracts in `src/db/lmdb.zig`, `src/secp256k1.zig`, `src/p2p/secp.zig`, `src/crypto/bls12_381.zig`, and `src/crypto/kzg.zig`.
