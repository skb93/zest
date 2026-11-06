# zest — handoff notes

State as of 2026-11-06 (commit after this file lands). Read `README.md` first.

## Where things are
| path | what |
|---|---|
| `src/rlp.zig`, `src/trie.zig` | strict RLP, MPT root builder |
| `src/evm/` | interpreter (`interpreter.zig`), journaled state (`state.zig`), tx processing (`transaction.zig`), precompiles |
| `src/crypto/` | BN254 (generic tower; `reference` oracle + `fast`), BLS12-381 (blst), KZG (c-kzg shim), P-256 |
| `src/chain/` | tx decoding + sender recovery (`tx.zig`), header/body decode, validation, block execution (`block.zig`) |
| `tools/` | `zest-statetest`, `zest-blocktest`, `zest-bench` |
| `vendor/` | c-kzg-4844 v2.1.8 sources + blst v0.3.17 headers (see VENDORED.md in each) |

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
```
Fixtures: EEST v5.4.0 `fixtures_stable` / `fixtures_develop` release tarballs (state + blockchain tests only).

## Known gaps / next steps (in order)
1. **Fork transitions** (`*ToOsakaAtTime15k`): pick `Fork` per block by timestamp — runner reports them unsupported.
2. **Side chains / reorgs**: the block runner requires each block to extend the head.
3. **Persistence (milestone 4b)**: incremental root + block undo log are DONE (`src/mpt.zig`,
   `State.enableTracking/commitRoot/finalizeBlock/rollbackBlock`; blocktest runner uses them and
   `--verify-root` cross-checks every block against the from-scratch root). Remaining: disk-backed flat
   account/storage store and persisted branch-node hashes — in-memory nodes are ~260 B each
   (~600–900 B/leaf with the state maps), so mainnet cannot live in RAM.
4. **Engine API payload import** (`blockchain_tests_engine` fixtures) as the CL-facing path.
5. Perf: interpreter dispatch, cyclotomic squaring + endomorphism subgroup check in BN254, faster ecrecover.

## Runner invariants (don't weaken)
* Every block test ends with: head == `lastblockhash` AND from-scratch root of the final state == head
  state root. The second check caught a deliberately broken rollback (1,190 failures) that the first missed.

## Gotchas
* Zig 0.17.1: `zig init` hangs on this host; std APIs differ from older docs (`std.Io`, `@Int`, unmanaged containers).
* blst `assembly.S` must go through `addCSourceFiles` (needs the C preprocessor).
* `perf` is blocked (`perf_event_paranoid=4`); use `zest-bench` component timings.
* Never point the live validator ensemble on this host at zest.
