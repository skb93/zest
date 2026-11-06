/* Thin C shim over c-kzg-4844 so Zig never mirrors the KZGSettings layout. */
#include "ckzg.h"

static KZGSettings zest_settings;

int zest_kzg_load(const uint8_t *g1_monomial, uint64_t g1_monomial_len,
                  const uint8_t *g1_lagrange, uint64_t g1_lagrange_len,
                  const uint8_t *g2_monomial, uint64_t g2_monomial_len) {
    return load_trusted_setup(&zest_settings, g1_monomial, g1_monomial_len, g1_lagrange,
                              g1_lagrange_len, g2_monomial, g2_monomial_len, 0) == C_KZG_OK ? 0 : -1;
}

/* 1 = valid proof, 0 = invalid proof, -1 = malformed input. */
int zest_kzg_verify_proof(const uint8_t commitment[48], const uint8_t z[32],
                          const uint8_t y[32], const uint8_t proof[48]) {
    bool ok = false;
    C_KZG_RET r = verify_kzg_proof(&ok, (const Bytes48 *)commitment, (const Bytes32 *)z,
                                   (const Bytes32 *)y, (const Bytes48 *)proof, &zest_settings);
    if (r != C_KZG_OK) return -1;
    return ok ? 1 : 0;
}
