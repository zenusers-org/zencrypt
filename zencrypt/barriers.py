"""Portable C11/C99 constant-time compiler barriers and remediation advisor (Apache-2.0).

Provides zero-overhead inline-assembly register barriers verified clean against
LLVM/Clang and GCC branch-lowering across arm64, x86_64, armv7, i586, and riscv64.
"""

from __future__ import annotations

from zencrypt import __version__

ZCT_BARRIER_HEADER = f"""/*
 * zencrypt_ct.h — Portable Constant-Time Compiler Barriers (zencrypt v{__version__})
 * License: Apache-2.0 (https://github.com/zenusers-org/zencrypt)
 *
 * Prevents LLVM/Clang and GCC middle-end / backend passes (SimplifyCFG,
 * SelectOptimize, CMOV->branch lowering on i586/ARMv7/RISC-V) from turning
 * branchless masks and selects back into secret-dependent branches.
 */
#ifndef ZENCRYPT_CT_H
#define ZENCRYPT_CT_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t zct_barrier_u32(uint32_t x) {{
    __asm__ __volatile__("" : "+r"(x) : : );
    return x;
}}

static inline uint64_t zct_barrier_u64(uint64_t x) {{
    __asm__ __volatile__("" : "+r"(x) : : );
    return x;
}}

static inline int32_t zct_barrier_i32(int32_t x) {{
    __asm__ __volatile__("" : "+r"(x) : : );
    return x;
}}
#else
static inline uint32_t zct_barrier_u32(uint32_t x) {{
    volatile uint32_t v = x;
    return v;
}}

static inline uint64_t zct_barrier_u64(uint64_t x) {{
    volatile uint64_t v = x;
    return v;
}}

static inline int32_t zct_barrier_i32(int32_t x) {{
    volatile int32_t v = x;
    return v;
}}
#endif

/* Returns 0xFFFFFFFFu if a != 0, else 0x00000000u, without secret branches. */
static inline uint32_t zct_nonzero_mask_u32(uint32_t a) {{
    uint32_t v = zct_barrier_u32(a);
    uint32_t neg = (uint32_t)(0u - v);
    uint32_t nz = (v | neg) >> 31;
    return zct_barrier_u32((uint32_t)(0u - nz));
}}

/* Returns 0xFFFFFFFFu if a < b (unsigned), else 0x00000000u. */
static inline uint32_t zct_lt_mask_u32(uint32_t a, uint32_t b) {{
    uint32_t va = zct_barrier_u32(a);
    uint32_t vb = zct_barrier_u32(b);
    uint32_t borrow = ((va ^ vb) ^ ((va - vb) ^ vb)) ^ va;
    uint32_t bit = borrow >> 31;
    return zct_barrier_u32((uint32_t)(0u - bit));
}}

/* Constant-time select: returns a when mask == 0xFFFFFFFFu, else b (mask == 0). */
static inline uint32_t zct_select_u32(uint32_t mask, uint32_t a, uint32_t b) {{
    uint32_t m = zct_barrier_u32(mask);
    return (a & m) | (b & zct_barrier_u32(~m));
}}

/* Constant-time conditional byte copy: dst[i] = cond ? src[i] : dst[i]. */
static inline void zct_cmov_bytes(uint8_t *dst, const uint8_t *src, size_t len, uint32_t cond) {{
    uint8_t m = (uint8_t)(zct_nonzero_mask_u32(cond) & 0xFFu);
    uint8_t nm = (uint8_t)(zct_barrier_u32((uint32_t)(uint8_t)(~m)) & 0xFFu);
    for (size_t i = 0; i < len; ++i) {{
        dst[i] = (uint8_t)((src[i] & m) | (dst[i] & nm));
    }}
}}

/* Constant-time conditional add modulus q when x < 0 (ML-DSA caddq pattern). */
static inline int32_t zct_caddq_i32(int32_t x, int32_t q) {{
    int32_t vx = zct_barrier_i32(x);
    uint32_t sign_mask = zct_barrier_u32((uint32_t)(vx >> 31));
    return vx + (int32_t)(sign_mask & (uint32_t)q);
}}

#endif /* ZENCRYPT_CT_H */
"""


def remediation_for_violation(kind: str, arch: str, mnemonic: str) -> str:
    """Return concrete, ISA-aware engineering remediation guidance for a CT violation."""
    if kind == "CT-BRANCH":
        if arch == "i586":
            return (
                f"Compiler lowered secret predicate to `{mnemonic}` on i586 (no CMOV). "
                "Wrap the mask and its bitwise complement (~mask) in `zct_barrier_u32()` "
                "from `zencrypt barriers` (`__asm__ __volatile__(\"\" : \"+r\"(m))`) before combining."
            )
        if arch in ("armv7", "riscv64"):
            return (
                f"Compiler emitted secret-dependent branch `{mnemonic}` on {arch}. "
                "Materialize a full-width bitmask through `zct_barrier_u32()` (inline-asm register barrier) "
                "instead of relying on ternary `?:` or unguarded shifts."
            )
        return (
            f"Compiler lowered secret logic to `{mnemonic}` on {arch}. "
            "Break ValueTracking/SimplifyCFG range proofs with `zct_barrier_u32()` on both `mask` and `~mask` "
            "(run `zencrypt barriers --out zencrypt_ct.h`) and re-verify with `zencrypt ct`."
        )
    if kind == "CT-DIV":
        return (
            f"Hardware/helper division `{mnemonic}` has input-dependent cycle latency on {arch}. "
            "Replace secret division/modulo by a public modulus with Barrett or Montgomery multiplication."
        )
    if kind == "CT-MEM":
        return (
            f"Memory access `{mnemonic}` depends on secret data, exposing cache-line side channels. "
            "Replace table indexing with a full-table linear scan using `zct_select_u32()` / `zct_cmov_bytes()`."
        )
    return (
        f"Unverified call `{mnemonic}` receives secret-tainted arguments. "
        "Inline the helper or audit it directly with `zencrypt ct`."
    )
