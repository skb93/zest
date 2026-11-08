/* Thin C shim over c-kzg-4844 so Zig never mirrors the KZGSettings layout. */
#include "ckzg.h"
#include "common/utils.h" /* pairings_verify */

#define ZEST_NUM_G2_POINTS 65
#define ZEST_BYTES_PER_G1 48
#define ZEST_BYTES_PER_G2 96

/* Full c-kzg settings (all tables, incl. the EIP-7594 FK20 precomputation). Only the
 * unit tests use it: as the reference verifier and to compute proofs. */
static KZGSettings zest_full_settings;

/* Verifier-only settings for the 0x0a precompile. verify_kzg_proof() reads exactly one
 * table entry, g2_values_monomial[1] = [tau]G2. Loading the full setup decompresses
 * 8,192 G1 points and runs the FK20 precomputation (~1.7 s on this host, paid inside the
 * first block that calls 0x0a); this loads 65 G2 points (a few ms). Every other table
 * stays NULL: only verify_kzg_proof may be called with these settings. */
static KZGSettings zest_settings;
static g2_t zest_g2_monomial[ZEST_NUM_G2_POINTS];

int zest_kzg_load_full(const uint8_t *g1_monomial, uint64_t g1_monomial_len,
                       const uint8_t *g1_lagrange, uint64_t g1_lagrange_len,
                       const uint8_t *g2_monomial, uint64_t g2_monomial_len) {
    return load_trusted_setup(&zest_full_settings, g1_monomial, g1_monomial_len, g1_lagrange,
                              g1_lagrange_len, g2_monomial, g2_monomial_len, 0) == C_KZG_OK ? 0 : -1;
}

int zest_kzg_load(const uint8_t *g1_monomial, uint64_t g1_monomial_len,
                  const uint8_t *g2_monomial, uint64_t g2_monomial_len) {
    if (g2_monomial_len != ZEST_NUM_G2_POINTS * ZEST_BYTES_PER_G2 || g1_monomial_len < 2 * ZEST_BYTES_PER_G1)
        return -1;
    for (size_t i = 0; i < ZEST_NUM_G2_POINTS; i++) {
        blst_p2_affine a;
        if (blst_p2_uncompress(&a, &g2_monomial[ZEST_BYTES_PER_G2 * i]) != BLST_SUCCESS) return -1;
        if (!blst_p2_affine_in_g2(&a)) return -1;
        blst_p2_from_affine(&zest_g2_monomial[i], &a);
    }
    /* Integrity: monomial form starts with [1]G2, and [tau]G1 / [tau]G2 are consistent:
     * e([tau]G1, G2) == e(G1, [tau]G2). */
    if (!blst_p2_is_equal(&zest_g2_monomial[0], blst_p2_generator())) return -1;
    blst_p1_affine g1a;
    if (blst_p1_uncompress(&g1a, &g1_monomial[ZEST_BYTES_PER_G1]) != BLST_SUCCESS) return -1;
    if (!blst_p1_affine_in_g1(&g1a)) return -1;
    g1_t tau_g1;
    blst_p1_from_affine(&tau_g1, &g1a);
    if (!pairings_verify(&tau_g1, blst_p2_generator(), blst_p1_generator(), &zest_g2_monomial[1]))
        return -1;

    zest_settings.roots_of_unity = NULL;
    zest_settings.brp_roots_of_unity = NULL;
    zest_settings.reverse_roots_of_unity = NULL;
    zest_settings.g1_values_monomial = NULL;
    zest_settings.g1_values_lagrange_brp = NULL;
    zest_settings.g2_values_monomial = zest_g2_monomial;
    zest_settings.x_ext_fft_columns = NULL;
    zest_settings.tables = NULL;
    zest_settings.wbits = 0;
    zest_settings.scratch_size = 0;
    return 0;
}

static int verify_with(const KZGSettings *s, const uint8_t commitment[48], const uint8_t z[32],
                       const uint8_t y[32], const uint8_t proof[48]) {
    bool ok = false;
    C_KZG_RET r = verify_kzg_proof(&ok, (const Bytes48 *)commitment, (const Bytes32 *)z,
                                   (const Bytes32 *)y, (const Bytes48 *)proof, s);
    if (r != C_KZG_OK) return -1;
    return ok ? 1 : 0;
}

/* 1 = valid proof, 0 = invalid proof, -1 = malformed input. */
int zest_kzg_verify_proof(const uint8_t commitment[48], const uint8_t z[32],
                          const uint8_t y[32], const uint8_t proof[48]) {
    return verify_with(&zest_settings, commitment, z, y, proof);
}

/* Tests only (full settings): reference verification and proof generation. */
int zest_kzg_full_verify_proof(const uint8_t commitment[48], const uint8_t z[32],
                               const uint8_t y[32], const uint8_t proof[48]) {
    return verify_with(&zest_full_settings, commitment, z, y, proof);
}

int zest_kzg_full_prove(const uint8_t *blob, const uint8_t z[32], uint8_t commitment[48],
                        uint8_t proof[48], uint8_t y[32]) {
    if (blob_to_kzg_commitment((KZGCommitment *)commitment, (const Blob *)blob, &zest_full_settings) != C_KZG_OK)
        return -1;
    if (compute_kzg_proof((KZGProof *)proof, (Bytes32 *)y, (const Blob *)blob, (const Bytes32 *)z,
                          &zest_full_settings) != C_KZG_OK)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------------------------------
 * Blob pool (EIP-4844 blob proofs, EIP-7594 cell proofs). These need the full settings:
 * roots of unity, the Lagrange G1 table, and the FK20 tables for computing cell proofs.
 * The caller (src/crypto/kzg.zig `ensureFull`) loads them once, before any of these runs.
 * Return codes: verify → 1 valid, 0 invalid, -1 malformed input (bad point / field element /
 * cell index); compute → 0 ok, -1 malformed input.
 * ------------------------------------------------------------------------------------------ */

int zest_kzg_verify_blob_proof_batch(const uint8_t *blobs, const uint8_t *commitments,
                                     const uint8_t *proofs, uint64_t n) {
    bool ok = false;
    C_KZG_RET r = verify_blob_kzg_proof_batch(&ok, (const Blob *)blobs, (const Bytes48 *)commitments,
                                              (const Bytes48 *)proofs, n, &zest_full_settings);
    if (r != C_KZG_OK) return -1;
    return ok ? 1 : 0;
}

int zest_kzg_verify_blob_proof(const uint8_t *blob, const uint8_t commitment[48], const uint8_t proof[48]) {
    bool ok = false;
    C_KZG_RET r = verify_blob_kzg_proof(&ok, (const Blob *)blob, (const Bytes48 *)commitment,
                                        (const Bytes48 *)proof, &zest_full_settings);
    if (r != C_KZG_OK) return -1;
    return ok ? 1 : 0;
}

/* commitments: one per cell (n), cell_indices: n, cells: n × 2048 bytes, proofs: n × 48. */
int zest_kzg_verify_cell_proof_batch(const uint8_t *commitments, const uint64_t *cell_indices,
                                     const uint8_t *cells, const uint8_t *proofs, uint64_t n) {
    bool ok = false;
    C_KZG_RET r = verify_cell_kzg_proof_batch(&ok, (const Bytes48 *)commitments, cell_indices,
                                              (const Cell *)cells, (const Bytes48 *)proofs, n,
                                              &zest_full_settings);
    if (r != C_KZG_OK) return -1;
    return ok ? 1 : 0;
}

/* cells: NULL or 128 × 2048 bytes out; proofs: NULL or 128 × 48 bytes out (not both NULL). */
int zest_kzg_compute_cells_and_proofs(const uint8_t *blob, uint8_t *cells, uint8_t *proofs) {
    return compute_cells_and_kzg_proofs((Cell *)cells, (KZGProof *)proofs, (const Blob *)blob,
                                        &zest_full_settings) == C_KZG_OK ? 0 : -1;
}

int zest_kzg_blob_to_commitment(const uint8_t *blob, uint8_t commitment[48]) {
    return blob_to_kzg_commitment((KZGCommitment *)commitment, (const Blob *)blob, &zest_full_settings) == C_KZG_OK
               ? 0 : -1;
}

int zest_kzg_compute_blob_proof(const uint8_t *blob, const uint8_t commitment[48], uint8_t proof[48]) {
    return compute_blob_kzg_proof((KZGProof *)proof, (const Blob *)blob, (const Bytes48 *)commitment,
                                  &zest_full_settings) == C_KZG_OK ? 0 : -1;
}
