//! zest — a combined Ethereum execution + consensus client written in Zig.
//! Goals: lowest possible block-processing latency, smallest possible disk footprint.

pub const primitives = @import("primitives.zig");
pub const rlp = @import("rlp.zig");
pub const trie = @import("trie.zig");
pub const secp256k1 = @import("secp256k1.zig");
pub const ripemd160 = @import("ripemd160.zig");
pub const evm = struct {
    pub const state = @import("evm/state.zig");
    pub const State = state.State;
    pub const interpreter = @import("evm/interpreter.zig");
    pub const precompiles = @import("evm/precompiles.zig");
    pub const transaction = @import("evm/transaction.zig");
};

test {
    const std = @import("std");
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(evm);
}
