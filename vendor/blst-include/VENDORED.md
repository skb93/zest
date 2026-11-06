# blst public headers (vendored)

`blst.h` and `blst_aux.h` from https://github.com/supranational/blst tag **v0.3.17**
(`bindings/`), unmodified, Apache-2.0. The blst Zig package (hash-pinned in build.zig.zon)
excludes `bindings/*.h` from its package paths, but c-kzg-4844 needs them.
