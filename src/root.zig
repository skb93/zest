//! zest — a combined Ethereum execution + consensus client written in Zig.
//! Goals: lowest possible block-processing latency, smallest possible disk footprint.

pub const primitives = @import("primitives.zig");
pub const keccak = @import("keccak.zig");
pub const rlp = @import("rlp.zig");
pub const trie = @import("trie.zig");
pub const mpt = @import("mpt.zig");
pub const proof = @import("proof.zig");
pub const secp256k1 = @import("secp256k1.zig");
pub const ripemd160 = @import("ripemd160.zig");
pub const chain = struct {
    pub const tx = @import("chain/tx.zig");
    pub const block = @import("chain/block.zig");
    pub const payload = @import("chain/payload.zig");
    pub const spec = @import("chain/spec.zig");
    pub const genesis = @import("chain/genesis.zig");
    pub const tree = @import("chain/tree.zig");
    pub const prefetch = @import("chain/prefetch.zig");
    pub const pool = @import("chain/pool.zig");
    pub const builder = @import("chain/builder.zig");
    pub const blobtx = @import("chain/blobtx.zig");
    pub const blobpool = @import("chain/blobpool.zig");
    pub const trace = @import("chain/trace.zig");
};
pub const crypto = struct {
    pub const bn254 = @import("crypto/bn254.zig");
    pub const bls12_381 = @import("crypto/bls12_381.zig");
    pub const kzg = @import("crypto/kzg.zig");
    pub const p256 = @import("crypto/p256.zig");
};
pub const db = struct {
    pub const lmdb = @import("db/lmdb.zig");
    pub const builder = @import("db/builder.zig");
    pub const statedb = @import("db/statedb.zig");
    pub const snapshot = @import("db/snapshot.zig");
    pub const chaindb = @import("db/chaindb.zig");
};
pub const p2p = @import("p2p/p2p.zig");
pub const sync = struct {
    pub const store = @import("sync/store.zig");
    pub const download = @import("sync/download.zig");
    pub const pipeline = @import("sync/pipeline.zig");
    pub const rangeproof = @import("sync/rangeproof.zig");
    pub const snap = @import("sync/snap.zig");
    pub const handoff = @import("sync/handoff.zig");
};
pub const rpc = struct {
    pub const jwt = @import("rpc/jwt.zig");
    pub const jsonrpc = @import("rpc/jsonrpc.zig");
    pub const engine = @import("rpc/engine.zig");
    pub const server = @import("rpc/server.zig");
    pub const eth = @import("rpc/eth.zig");
    pub const call = @import("rpc/call.zig");
    pub const debug = @import("rpc/debug.zig");
    pub const chaindata = @import("rpc/chaindata.zig");
    pub const ws = @import("rpc/ws.zig");
    pub const subs = @import("rpc/subs.zig");
    pub const simulate = @import("rpc/simulate.zig");
};
pub const node = struct {
    pub const log = @import("node/log.zig");
    pub const alloc = @import("node/alloc.zig");
    pub const metrics = @import("node/metrics.zig");
    pub const discovery = @import("node/discovery.zig");
    pub const sync = @import("node/sync.zig");
    pub const node = @import("node/node.zig");
};
pub const evm = struct {
    pub const state = @import("evm/state.zig");
    pub const State = state.State;
    pub const interpreter = @import("evm/interpreter.zig");
    pub const bigint = @import("evm/bigint.zig");
    pub const precompiles = @import("evm/precompiles.zig");
    pub const transaction = @import("evm/transaction.zig");
    pub const tracer = @import("evm/tracer.zig");
};

test {
    const std = @import("std");
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(evm);
    std.testing.refAllDecls(crypto);
    std.testing.refAllDecls(chain);
    std.testing.refAllDecls(db);
    std.testing.refAllDecls(p2p);
    std.testing.refAllDecls(sync);
    std.testing.refAllDecls(rpc);
    std.testing.refAllDecls(node);
}
