//! zest — a combined Ethereum execution + consensus client written in Zig.
//! Goals: lowest possible block-processing latency, smallest possible disk footprint.

pub const rlp = @import("rlp.zig");
pub const trie = @import("trie.zig");

test {
    @import("std").testing.refAllDecls(@This());
}
