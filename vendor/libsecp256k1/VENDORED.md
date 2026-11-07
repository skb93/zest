# libsecp256k1 (vendored)

* Upstream: https://github.com/bitcoin-core/secp256k1
* Version: **v0.6.0** (tarball `archive/refs/tags/v0.6.0.tar.gz`,
  sha256 `785bb98e7d6705c51c8dfa8ac3af6aa2ccfa3774714d51c0b9e28fac1146e9f1`)
* License: MIT (`COPYING`).
* Contents: `src/secp256k1.c`, `src/precomputed_ecmult{,_gen}.c`, the internal headers they include,
  `src/modules/recovery/main_impl.h`, and `include/secp256k1{,_recovery,_preallocated}.h`.
  No tests, benchmarks, table generators, other modules or asm. Unmodified.
* Build (`build.zig`): `ENABLE_MODULE_RECOVERY=1`, default `ECMULT_WINDOW_SIZE` (15, matches the shipped
  table), portable C (5x52 field with native `__int128`, no `USE_ASM_X86_64`), `-mno-avx512f`.
* Used only for ecrecover (`src/secp256k1.zig`, via `secp256k1_context_static`); the pure-Zig
  implementation is kept there as a differential test oracle.
