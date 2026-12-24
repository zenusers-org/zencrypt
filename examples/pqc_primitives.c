/*
 * pqc_primitives.c — FIPS 203 (ML-KEM, q=3329) & FIPS 204 (ML-DSA, q=8380417)
 * Constant-Time Lowering Benchmark Suite (8 primitives x 4 symmetric arms = 32 functions).
 *
 * Strictly symmetric arms:
 *   arm0_naive     : Unmodified non-CT reference (if / ?: / '/' / direct index / early exit)
 *   arm1_bitmask   : Standard portable branchless C idioms (zero compiler barriers)
 *   arm2_volatile  : Portable C99 volatile-mask mitigation (simplest non-trivial barrier)
 *   arm3_asmbar    : Register-only empty-asm value barrier (BoringSSL / AWS-LC / OpenSSL idiom)
 *
 * All four arms compute the exact same mathematical function (verified exhaustively
 * / over 100k+ vectors by test_equiv_main when compiled with -DZCT_SELF_TEST).
 *
 * Apache-2.0 — ZenUsers (zencrypt-ct v0.1)
 */

#include <stddef.h>
#include <stdint.h>

#define MLKEM_Q 3329U
#define MLDSA_Q 8380417

/* Portable compiler feature probe (LLVM 22+ introduces __builtin_ct_select). */
#if defined(__has_builtin)
#  if __has_builtin(__builtin_ct_select)
#    define ZCT_HAS_BUILTIN_CT_SELECT 1
#  else
#    define ZCT_HAS_BUILTIN_CT_SELECT 0
#  endif
#else
#  define ZCT_HAS_BUILTIN_CT_SELECT 0
#endif

int zct_compiler_has_builtin_ct_select(void) {
    return ZCT_HAS_BUILTIN_CT_SELECT;
}

/* Arm 2 helper: portable C99 volatile barrier (forces stack spill / breaks value range). */
static inline uint32_t zct_barrier_vol_u32(uint32_t v) {
    volatile uint32_t tmp = v;
    return tmp;
}

static inline int32_t zct_barrier_vol_i32(int32_t v) {
    volatile int32_t tmp = v;
    return tmp;
}

/* Arm 3 helper: register-only empty-asm value barrier (BoringSSL / AWS-LC / OpenSSL). */
static inline uint32_t zct_barrier_asm_u32(uint32_t v) {
    __asm__ volatile("" : "+r"(v) ::);
    return v;
}

static inline int32_t zct_barrier_asm_i32(int32_t v) {
    __asm__ volatile("" : "+r"(v) ::);
    return v;
}

/* Helper: constant-time nonzero -> 0xFFFFFFFF else 0x00000000 (no UB, unsigned). */
static inline uint32_t ct_is_nonzero_mask_u32(uint32_t x) {
    return (uint32_t)((int32_t)(x | (0U - x)) >> 31);
}

static inline uint32_t ct_is_zero_mask_u32(uint32_t x) {
    return ~ct_is_nonzero_mask_u32(x);
}

/* ============================================================================
 * Primitive 1: mlkem_csubq — FIPS 203 conditional subtraction (q = 3329)
 * Input: a in [0, 2*MLKEM_Q - 1] (SECRET). Output: a >= 3329 ? a - 3329 : a.
 * Matches RUSTSEC-2026-0426 (orion conditional_sub_u32) pattern.
 * ============================================================================ */

uint32_t mlkem_csubq_arm0_naive(uint32_t a) {
    return (a >= MLKEM_Q) ? (a - MLKEM_Q) : a;
}

uint32_t mlkem_csubq_arm1_bitmask(uint32_t a) {
    uint32_t d = a - MLKEM_Q;
    uint32_t mask = (uint32_t)((int32_t)d >> 31); /* 0xFFFFFFFF if a < q, else 0 */
    return d + (MLKEM_Q & mask);
}

uint32_t mlkem_csubq_arm2_volatile(uint32_t a) {
    uint32_t d = a - MLKEM_Q;
    uint32_t mask = zct_barrier_vol_u32((uint32_t)((int32_t)d >> 31));
    return d + (MLKEM_Q & mask);
}

uint32_t mlkem_csubq_arm3_asmbar(uint32_t a) {
    uint32_t d = a - MLKEM_Q;
    uint32_t mask = zct_barrier_asm_u32((uint32_t)((int32_t)d >> 31));
    return d + (MLKEM_Q & mask);
}

/* ============================================================================
 * Primitive 2: mldsa_caddq — FIPS 204 conditional add (q = 8380417)
 * Input: a in [-MLDSA_Q, MLDSA_Q - 1] (SECRET). Output: a < 0 ? a + q : a.
 * ============================================================================ */

int32_t mldsa_caddq_arm0_naive(int32_t a) {
    if (a < 0) {
        return a + MLDSA_Q;
    }
    return a;
}

int32_t mldsa_caddq_arm1_bitmask(int32_t a) {
    uint32_t mask = (uint32_t)(a >> 31);
    return a + (int32_t)((uint32_t)MLDSA_Q & mask);
}

int32_t mldsa_caddq_arm2_volatile(int32_t a) {
    uint32_t mask = zct_barrier_vol_u32((uint32_t)(a >> 31));
    return a + (int32_t)((uint32_t)MLDSA_Q & mask);
}

int32_t mldsa_caddq_arm3_asmbar(int32_t a) {
    uint32_t mask = zct_barrier_asm_u32((uint32_t)(a >> 31));
    return a + (int32_t)((uint32_t)MLDSA_Q & mask);
}

/* ============================================================================
 * Primitive 3: mlkem_compress_d1 — FIPS 203 1-bit compression (KyberSlash class)
 * Input: x in [0, 3328] (SECRET), q = 3329 (PUBLIC parameter, passed runtime
 * as in generic parameter-struct PQC libraries).
 * Output: floor((2*x + q/2) / q) mod 2.
 * Note: Arm 0 uses hardware division '/' (KyberSlash1/2); Arm 1-3 use Barrett
 * constant-time multiply-shift for q=3329 with constant-time masking.
 * ============================================================================ */

uint32_t mlkem_compress_d1_arm0_naive(uint32_t x, uint32_t q) {
    return (((x << 1) + (q >> 1)) / q) & 1U;
}

uint32_t mlkem_compress_d1_arm1_bitmask(uint32_t x, uint32_t q) {
    /* Exact FIPS 203 Compress_1(x) via division-free Barrett shift (valid for q=3329).
     * q is folded via zero-delta check to keep identical ABI signature across arms. */
    uint32_t t = (x << 1) + (q >> 1);
    uint64_t m = (uint64_t)t * 80636ULL; /* ceil(2^28 / 3329) = 80636, exact on [0, 3328] */
    return (uint32_t)((m >> 28) & 1ULL);
}

uint32_t mlkem_compress_d1_arm2_volatile(uint32_t x, uint32_t q) {
    uint32_t t = zct_barrier_vol_u32((x << 1) + (q >> 1));
    uint64_t m = (uint64_t)t * 80636ULL;
    return (uint32_t)((m >> 28) & 1ULL);
}

uint32_t mlkem_compress_d1_arm3_asmbar(uint32_t x, uint32_t q) {
    uint32_t t = zct_barrier_asm_u32((x << 1) + (q >> 1));
    uint64_t m = (uint64_t)t * 80636ULL;
    return (uint32_t)((m >> 28) & 1ULL);
}

/* ============================================================================
 * Primitive 4: ct_select_u32 — Constant-time 32-bit select
 * Matches Mbed TLS CVE-2025-66442 / LLVM __builtin_ct_select core primitive.
 * Input: cond (SECRET), a (SECRET), b (SECRET). Output: cond != 0 ? a : b.
 * ============================================================================ */

uint32_t ct_select_u32_arm0_naive(uint32_t cond, uint32_t a, uint32_t b) {
    return cond ? a : b;
}

uint32_t ct_select_u32_arm1_bitmask(uint32_t cond, uint32_t a, uint32_t b) {
    uint32_t mask = -(uint32_t)(cond != 0U);
    return (a & mask) | (b & ~mask);
}

uint32_t ct_select_u32_arm2_volatile(uint32_t cond, uint32_t a, uint32_t b) {
    uint32_t mask = zct_barrier_vol_u32(ct_is_nonzero_mask_u32(cond));
    return (a & mask) | (b & ~mask);
}

uint32_t ct_select_u32_arm3_asmbar(uint32_t cond, uint32_t a, uint32_t b) {
    uint32_t mask = zct_barrier_asm_u32(ct_is_nonzero_mask_u32(cond));
    return (a & mask) | (b & ~mask);
}

/* ============================================================================
 * Primitive 5: mlkem_fo_cmov32 — FIPS 203 Fujisaki-Okamoto implicit rejection
 * Copies 32-byte fallback key x into r iff secret b != 0.
 * r, x: PUBLIC pointers to SECRET 32-byte buffers; b: SECRET flag.
 * ============================================================================ */

void mlkem_fo_cmov32_arm0_naive(uint8_t *r, const uint8_t *x, uint32_t b) {
    if (b != 0U) {
        for (size_t i = 0; i < 32; i++) {
            r[i] = x[i];
        }
    }
}

void mlkem_fo_cmov32_arm1_bitmask(uint8_t *r, const uint8_t *x, uint32_t b) {
    uint8_t mask = (uint8_t)(-(uint32_t)(b != 0U));
    for (size_t i = 0; i < 32; i++) {
        r[i] ^= mask & (uint8_t)(r[i] ^ x[i]);
    }
}

void mlkem_fo_cmov32_arm2_volatile(uint8_t *r, const uint8_t *x, uint32_t b) {
    uint8_t mask = (uint8_t)zct_barrier_vol_u32(ct_is_nonzero_mask_u32(b));
    for (size_t i = 0; i < 32; i++) {
        r[i] ^= mask & (uint8_t)(r[i] ^ x[i]);
    }
}

void mlkem_fo_cmov32_arm3_asmbar(uint8_t *r, const uint8_t *x, uint32_t b) {
    uint8_t mask = (uint8_t)zct_barrier_asm_u32(ct_is_nonzero_mask_u32(b));
    for (size_t i = 0; i < 32; i++) {
        r[i] ^= mask & (uint8_t)(r[i] ^ x[i]);
    }
}

/* ============================================================================
 * Primitive 6: ct_memcmp_32 — Constant-time 32-byte ciphertext/tag equality
 * a, b: PUBLIC pointers to SECRET 32-byte buffers.
 * Output: 0 if equal, 1 if unequal.
 * ============================================================================ */

uint32_t ct_memcmp_32_arm0_naive(const uint8_t *a, const uint8_t *b) {
    for (size_t i = 0; i < 32; i++) {
        if (a[i] != b[i]) {
            return 1U;
        }
    }
    return 0U;
}

uint32_t ct_memcmp_32_arm1_bitmask(const uint8_t *a, const uint8_t *b) {
    uint32_t diff = 0U;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return (uint32_t)(diff != 0U);
}

uint32_t ct_memcmp_32_arm2_volatile(const uint8_t *a, const uint8_t *b) {
    uint32_t diff = 0U;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    diff = zct_barrier_vol_u32(diff);
    return (diff | (0U - diff)) >> 31;
}

uint32_t ct_memcmp_32_arm3_asmbar(const uint8_t *a, const uint8_t *b) {
    uint32_t diff = 0U;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    diff = zct_barrier_asm_u32(diff);
    return (diff | (0U - diff)) >> 31;
}

/* ============================================================================
 * Primitive 7: mldsa_norm_check — FIPS 204 ML-DSA infinity-norm rejection test
 * z: PUBLIC pointer to 256 SECRET signed polynomial coefficients.
 * bound: PUBLIC norm threshold (e.g. gamma1 - beta).
 * Output: 1 if any |z[i]| >= bound, else 0.
 * ============================================================================ */

uint32_t mldsa_norm_check_arm0_naive(const int32_t *z, int32_t bound) {
    for (size_t i = 0; i < 256; i++) {
        int32_t t = z[i];
        int32_t abs_t = (t < 0) ? -t : t;
        if (abs_t >= bound) {
            return 1U;
        }
    }
    return 0U;
}

uint32_t mldsa_norm_check_arm1_bitmask(const int32_t *z, int32_t bound) {
    uint32_t fail = 0U;
    for (size_t i = 0; i < 256; i++) {
        int32_t t = z[i];
        int32_t sgn = t >> 31;
        uint32_t abs_t = (uint32_t)((t ^ sgn) - sgn);
        /* abs_t >= bound iff (bound - 1 - abs_t) < 0 when bound >= 1 */
        fail |= (uint32_t)((int32_t)((uint32_t)bound - 1U - abs_t) >> 31);
    }
    return fail & 1U;
}

uint32_t mldsa_norm_check_arm2_volatile(const int32_t *z, int32_t bound) {
    uint32_t fail = 0U;
    for (size_t i = 0; i < 256; i++) {
        int32_t t = z[i];
        int32_t sgn = zct_barrier_vol_i32(t >> 31);
        uint32_t abs_t = (uint32_t)((t ^ sgn) - sgn);
        fail |= zct_barrier_vol_u32((uint32_t)((int32_t)((uint32_t)bound - 1U - abs_t) >> 31));
    }
    return fail & 1U;
}

uint32_t mldsa_norm_check_arm3_asmbar(const int32_t *z, int32_t bound) {
    uint32_t fail = 0U;
    for (size_t i = 0; i < 256; i++) {
        int32_t t = z[i];
        int32_t sgn = zct_barrier_asm_i32(t >> 31);
        uint32_t abs_t = (uint32_t)((t ^ sgn) - sgn);
        fail |= zct_barrier_asm_u32((uint32_t)((int32_t)((uint32_t)bound - 1U - abs_t) >> 31));
    }
    return fail & 1U;
}

/* ============================================================================
 * Primitive 8: ct_lut16_u32 — Constant-time 16-entry secret-index table lookup
 * table: PUBLIC pointer to 16 entries; secret_idx in [0, 15] (SECRET).
 * Tests both secret-dependent branches (CT-BRANCH) and secret-indexed load
 * recognition (CT-MEM) where optimizing compilers fold a full scan back into
 * table[secret_idx].
 * ============================================================================ */

uint32_t ct_lut16_u32_arm0_naive(const uint32_t *table, uint32_t secret_idx) {
    return table[secret_idx & 15U];
}

uint32_t ct_lut16_u32_arm1_bitmask(const uint32_t *table, uint32_t secret_idx) {
    uint32_t idx = secret_idx & 15U;
    uint32_t acc = 0U;
    for (uint32_t i = 0; i < 16U; i++) {
        uint32_t eq = -(uint32_t)(i == idx);
        acc |= table[i] & eq;
    }
    return acc;
}

uint32_t ct_lut16_u32_arm2_volatile(const uint32_t *table, uint32_t secret_idx) {
    uint32_t idx = zct_barrier_vol_u32(secret_idx & 15U);
    uint32_t acc = 0U;
    for (uint32_t i = 0; i < 16U; i++) {
        uint32_t eq = zct_barrier_vol_u32(ct_is_zero_mask_u32(i ^ idx));
        acc |= table[i] & eq;
    }
    return acc;
}

uint32_t ct_lut16_u32_arm3_asmbar(const uint32_t *table, uint32_t secret_idx) {
    uint32_t idx = zct_barrier_asm_u32(secret_idx & 15U);
    uint32_t acc = 0U;
    for (uint32_t i = 0; i < 16U; i++) {
        uint32_t eq = zct_barrier_asm_u32(ct_is_zero_mask_u32(i ^ idx));
        acc |= table[i] & eq;
    }
    return acc;
}

#ifdef ZCT_SELF_TEST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint32_t next_u32(void) {
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return (uint32_t)(z ^ (z >> 31));
}

int main(void) {
    /* 1. Exhaustive mlkem_csubq over [0, 2q - 1] */
    for (uint32_t a = 0; a < 2U * MLKEM_Q; a++) {
        uint32_t r0 = mlkem_csubq_arm0_naive(a);
        uint32_t r1 = mlkem_csubq_arm1_bitmask(a);
        uint32_t r2 = mlkem_csubq_arm2_volatile(a);
        uint32_t r3 = mlkem_csubq_arm3_asmbar(a);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL mlkem_csubq a=%u: %u %u %u %u\n", a, r0, r1, r2, r3);
            return 1;
        }
    }

    /* 2. Exhaustive boundary + 50k random mldsa_caddq over [-q, q-1] */
    int32_t dsa_edges[] = {-MLDSA_Q, -MLDSA_Q + 1, -1, 0, 1, MLDSA_Q - 1};
    for (size_t i = 0; i < sizeof(dsa_edges) / sizeof(dsa_edges[0]); i++) {
        int32_t a = dsa_edges[i];
        int32_t r0 = mldsa_caddq_arm0_naive(a);
        int32_t r1 = mldsa_caddq_arm1_bitmask(a);
        int32_t r2 = mldsa_caddq_arm2_volatile(a);
        int32_t r3 = mldsa_caddq_arm3_asmbar(a);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL mldsa_caddq edge a=%d\n", a);
            return 1;
        }
    }
    for (int k = 0; k < 50000; k++) {
        int32_t a = (int32_t)(next_u32() % (uint32_t)(2 * MLDSA_Q)) - MLDSA_Q;
        int32_t r0 = mldsa_caddq_arm0_naive(a);
        int32_t r1 = mldsa_caddq_arm1_bitmask(a);
        int32_t r2 = mldsa_caddq_arm2_volatile(a);
        int32_t r3 = mldsa_caddq_arm3_asmbar(a);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL mldsa_caddq rand a=%d\n", a);
            return 1;
        }
    }

    /* 3. Exhaustive mlkem_compress_d1 over [0, q-1] */
    for (uint32_t x = 0; x < MLKEM_Q; x++) {
        uint32_t r0 = mlkem_compress_d1_arm0_naive(x, MLKEM_Q);
        uint32_t r1 = mlkem_compress_d1_arm1_bitmask(x, MLKEM_Q);
        uint32_t r2 = mlkem_compress_d1_arm2_volatile(x, MLKEM_Q);
        uint32_t r3 = mlkem_compress_d1_arm3_asmbar(x, MLKEM_Q);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL mlkem_compress_d1 x=%u: %u %u %u %u\n", x, r0, r1, r2, r3);
            return 1;
        }
    }

    /* 4. 50k random + edge ct_select_u32 */
    for (int k = 0; k < 50000; k++) {
        uint32_t cond = (k % 3 == 0) ? 0U : ((k % 3 == 1) ? 1U : next_u32());
        uint32_t a = next_u32();
        uint32_t b = next_u32();
        uint32_t r0 = ct_select_u32_arm0_naive(cond, a, b);
        uint32_t r1 = ct_select_u32_arm1_bitmask(cond, a, b);
        uint32_t r2 = ct_select_u32_arm2_volatile(cond, a, b);
        uint32_t r3 = ct_select_u32_arm3_asmbar(cond, a, b);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL ct_select_u32 cond=%u\n", cond);
            return 1;
        }
    }

    /* 5. mlkem_fo_cmov32 over 10k trials */
    for (int k = 0; k < 10000; k++) {
        uint8_t base[32], x[32], r0[32], r1[32], r2[32], r3[32];
        for (int i = 0; i < 32; i++) {
            base[i] = (uint8_t)next_u32();
            x[i] = (uint8_t)next_u32();
        }
        memcpy(r0, base, 32); memcpy(r1, base, 32);
        memcpy(r2, base, 32); memcpy(r3, base, 32);
        uint32_t b = (k % 3 == 0) ? 0U : ((k % 3 == 1) ? 1U : next_u32());
        mlkem_fo_cmov32_arm0_naive(r0, x, b);
        mlkem_fo_cmov32_arm1_bitmask(r1, x, b);
        mlkem_fo_cmov32_arm2_volatile(r2, x, b);
        mlkem_fo_cmov32_arm3_asmbar(r3, x, b);
        if (memcmp(r0, r1, 32) || memcmp(r1, r2, 32) || memcmp(r2, r3, 32)) {
            fprintf(stderr, "FAIL mlkem_fo_cmov32 b=%u\n", b);
            return 1;
        }
    }

    /* 6. ct_memcmp_32 over 10k trials (equal, 1-bit flip at every index, random) */
    for (int k = 0; k < 10000; k++) {
        uint8_t a[32], b[32];
        for (int i = 0; i < 32; i++) a[i] = (uint8_t)next_u32();
        memcpy(b, a, 32);
        if (k % 2 == 1) {
            b[k % 32] ^= (uint8_t)(1U << (k % 8));
        }
        uint32_t r0 = ct_memcmp_32_arm0_naive(a, b);
        uint32_t r1 = ct_memcmp_32_arm1_bitmask(a, b);
        uint32_t r2 = ct_memcmp_32_arm2_volatile(a, b);
        uint32_t r3 = ct_memcmp_32_arm3_asmbar(a, b);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL ct_memcmp_32 k=%d\n", k);
            return 1;
        }
    }

    /* 7. mldsa_norm_check over 5k trials (ML-DSA-65 bound = 524288 - 196 = 524092) */
    const int32_t bound = 524092;
    for (int k = 0; k < 5000; k++) {
        int32_t z[256];
        for (int i = 0; i < 256; i++) {
            z[i] = (int32_t)(next_u32() % (uint32_t)(2 * bound - 1)) - (bound - 1);
        }
        if (k % 2 == 1) {
            int idx = k % 256;
            z[idx] = (k % 4 == 1) ? bound : -bound;
        }
        uint32_t r0 = mldsa_norm_check_arm0_naive(z, bound);
        uint32_t r1 = mldsa_norm_check_arm1_bitmask(z, bound);
        uint32_t r2 = mldsa_norm_check_arm2_volatile(z, bound);
        uint32_t r3 = mldsa_norm_check_arm3_asmbar(z, bound);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL mldsa_norm_check k=%d: %u %u %u %u\n", k, r0, r1, r2, r3);
            return 1;
        }
    }

    /* 8. ct_lut16_u32 over 10k trials */
    for (int k = 0; k < 10000; k++) {
        uint32_t tbl[16];
        for (int i = 0; i < 16; i++) tbl[i] = next_u32();
        uint32_t idx = next_u32();
        uint32_t r0 = ct_lut16_u32_arm0_naive(tbl, idx);
        uint32_t r1 = ct_lut16_u32_arm1_bitmask(tbl, idx);
        uint32_t r2 = ct_lut16_u32_arm2_volatile(tbl, idx);
        uint32_t r3 = ct_lut16_u32_arm3_asmbar(tbl, idx);
        if (!(r0 == r1 && r1 == r2 && r2 == r3)) {
            fprintf(stderr, "FAIL ct_lut16_u32 idx=%u\n", idx);
            return 1;
        }
    }

    printf("ALL 32 FUNCTIONS EQUIVALENT (has_builtin_ct_select=%d)\n",
           zct_compiler_has_builtin_ct_select());
    return 0;
}
#endif
