# c-kzg-4844 (vendored)

* Upstream: https://github.com/ethereum/c-kzg-4844
* Version: **v2.1.8** (tarball `archive/refs/tags/v2.1.8.tar.gz`, Zig package hash
  `ckzg_4844-0.0.0-I7LPWMw0EQBnqYagHE3VRwTrTAYpH0u6ZBPtfAeJsuDa`)
* Contents: `src/` minus tests, plus `LICENSE` (Apache-2.0). Unmodified.
* Why vendored: upstream `build.zig` targets Zig 0.16 and fails to compile under 0.17,
  which breaks `b.dependency`. zest compiles `src/ckzg.c` itself against blst v0.3.17.
