//! Re-execute a historical transaction under a tracer (`debug_traceTransaction`;
//! `debug_traceBlockByNumber/Hash` = every index in turn on a fresh parent state).
//!
//! The caller moves the state to the block's *parent* first (`Tree.checkout(
//! parent)`, as for `eth_call` at a historical block) and undoes the replay
//! afterwards with `State.rollbackBlock` (the state then equals the parent's
//! again; check out the head before going on). This runs what
//! `block.execute` runs before transaction `index`: the block-start system
//! calls (EIP-4788 beacon root since Cancun, EIP-2935 history since Prague) and
//! transactions 0 … index-1 untraced, then transaction `index` under `tracer`.
//! Withdrawals and the end-of-block system calls come after every transaction
//! and never affect one.

const std = @import("std");
const Allocator = std.mem.Allocator;
const blk = @import("block.zig");
const interp = @import("../evm/interpreter.zig");
const state_mod = @import("../evm/state.zig");
const txm = @import("../evm/transaction.zig");
const State = state_mod.State;
const Hash = @import("../primitives.zig").Hash;

/// `log_base` (optional): set, before the traced transaction runs, to the
/// number of logs of transactions 0 … index-1 — pass `&call_tracer.log_base`
/// (geth's log `index` is block-wide).
pub fn traceTx(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, block: *const blk.Block, hashes: []const Hash, hashes_base: u64, index: usize, tracer: *const interp.Tracer, log_base: ?*usize) !txm.Outcome {
    if (index >= block.txs.len) return error.TxIndexOutOfRange;
    const env = try blockStart(gpa, ar, cfg, st, block, hashes, hashes_base);
    var logs: std.ArrayList(state_mod.Log) = .empty;
    for (block.txs[0..index]) |*d| {
        switch (try txm.applyWithLogs(gpa, st, env, &d.tx, &logs, ar)) {
            .ok => {},
            .invalid => return error.InvalidTransaction, // the block was accepted: cannot happen
        }
    }
    if (log_base) |p| p.* = logs.items.len;
    return txm.applyTraced(gpa, st, env, &block.txs[index].tx, tracer);
}

/// The block-start part of `block.execute` on the parent state (EIP-4788 since
/// Cancun, EIP-2935 since Prague): returns the block's environment. Tracing a
/// whole block = this, then `transaction.applyTraced` for every transaction in
/// order (`debug_traceBlockBy*`: one pass instead of `traceTx` per index).
pub fn blockStart(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, block: *const blk.Block, hashes: []const Hash, hashes_base: u64) !interp.BlockEnv {
    const h = &block.header;
    const env = blk.blockEnv(cfg, h, hashes, hashes_base);
    if (cfg.fork.atLeast(.cancun)) _ = try blk.systemCall(gpa, ar, st, env, blk.beacon_roots_address, &h.parent_beacon_block_root);
    if (cfg.fork.atLeast(.prague)) _ = try blk.systemCall(gpa, ar, st, env, blk.history_storage_address, &h.parent_hash);
    return env;
}
