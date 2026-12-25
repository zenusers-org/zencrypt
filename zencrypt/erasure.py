"""CWE-14 Secret-Erasure & Stack-Spill Static Binary Verifier (Apache-2.0).

Deterministically verifies whether secret buffers and secret register stack spills
allocated inside a function are actually overwritten with zeros before return,
catching compiler Dead Store Elimination (DSE) of `memset`/`for`-loop scrubbing
and compiler-inserted secret stack spills (e.g. `push %edx` alignment spills).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

from zencrypt.ct_analyzer import (
    DEFAULT_TAINT_SOURCES,
    Instruction,
    _disassemble_symbols,
    _extract_base_and_offset,
    _extract_raw_call_symbol,
    _is_x86_mem,
    detect_binary_arch,
    extract_x86_regs,
    norm_arm64_reg,
    norm_armv7_reg,
    norm_x86_reg,
)

_ZEROIZE_CALL_NAMES = (
    "explicit_bzero",
    "bzero",
    "memset_s",
    "openssl_cleanse",
    "sodium_memzero",
    "memzero",
    "securezero",
    "rtlsecurezeromemory",
    "wipe",
)


@dataclass
class ErasureViolation:
    kind: str  # CT-ERASE-DSE | CT-ERASE-SPILL
    address: str
    instruction: str
    reason: str
    unerased_bytes: int = 0
    region: str = ""


@dataclass
class ErasureResult:
    symbol: str
    arch: str
    symbol_found: bool
    instruction_count: int
    secret_bytes_tracked: int
    secret_bytes_erased: int
    unerased_buffer_bytes: int
    unerased_spill_bytes: int
    violations: list[ErasureViolation] = field(default_factory=list)

    @property
    def is_erased(self) -> bool:
        return self.symbol_found and len(self.violations) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "arch": self.arch,
            "symbol_found": self.symbol_found,
            "is_erased": self.is_erased,
            "instruction_count": self.instruction_count,
            "secret_bytes_tracked": self.secret_bytes_tracked,
            "secret_bytes_erased": self.secret_bytes_erased,
            "unerased_buffer_bytes": self.unerased_buffer_bytes,
            "unerased_spill_bytes": self.unerased_spill_bytes,
            "violations": [
                {
                    "kind": v.kind,
                    "address": v.address,
                    "instruction": v.instruction,
                    "reason": v.reason,
                    "unerased_bytes": v.unerased_bytes,
                    "region": v.region,
                }
                for v in self.violations
            ],
        }


def _parse_imm(op: str) -> int | None:
    s = op.strip()
    m = re.fullmatch(r"[\$#](-?(?:0x)?[0-9a-f]+)", s, re.I)
    if m:
        return int(m.group(1), 0)
    return None


def _x86_store_width(mnem: str, src_op: str) -> int:
    if mnem.endswith("b"):
        return 1
    if mnem.endswith("w"):
        return 2
    if mnem.endswith("l"):
        return 4
    if mnem.endswith("q"):
        return 8
    if mnem.startswith(("movaps", "movups", "movdqa", "movdqu", "vmovdqa", "vmovdqu")):
        return 16
    r = src_op.strip().lower().lstrip("%")
    if r.endswith(("l", "h")) and len(r) == 2:
        return 1
    if r.startswith("r") and len(r) == 3 and r[1] in "abcds":
        return 8
    if r.startswith("xmm"):
        return 16
    return 4


def _callee_erases_arg0(insns: list[Instruction], arch: str) -> bool:
    """Return True if a helper function (`scrub(buf, len)`) actually performs a live zeroing write or zeroizing call."""
    if not insns:
        return False
    zero_regs: set[str] = set()
    saw_zero_arg = False
    for ins in insns:
        m = ins.mnemonic
        ops = ins.operands
        if arch in ("x86_64", "i586") and "stos" in ins.raw.lower():
            return True
        raw_c = _extract_raw_call_symbol(ins, arch)
        if raw_c:
            low = raw_c.lstrip("_").lower()
            if any(k in low for k in _ZEROIZE_CALL_NAMES) or "memset" in low:
                return True
        # Indirect call (volatile fn-ptr like OpenSSL `memset_func`) or IFUNC `.plt` memset call with zero fill arg
        if arch in ("x86_64", "i586") and m in ("call", "callq", "calll", "jmp", "jmpq", "jmpl"):
            if ops and ops[0].startswith("*"):
                return True
            if (".plt" in ins.raw or saw_zero_arg) and m.startswith("call"):
                return True
            if ".plt" in ins.raw and m.startswith("jmp") and saw_zero_arg:
                return True
        if arch == "arm64" and m in ("blr", "br"):
            return True
        if arch == "armv7" and m in ("blx", "bx") and ops and norm_armv7_reg(ops[0]) not in (None, "lr"):
            return True
        if arch in ("x86_64", "i586"):
            if m in ("push", "pushl", "pushq") and ops and (_parse_imm(ops[0]) == 0 or norm_x86_reg(ops[0]) in zero_regs):
                saw_zero_arg = True
            if m.startswith(("xor", "pxor", "vpxor", "sub")) and len(ops) == 2:
                r0, r1 = norm_x86_reg(ops[0]), norm_x86_reg(ops[1])
                if r0 and r0 == r1:
                    zero_regs.add(r1)
                    if r1 == "rsi":
                        saw_zero_arg = True
                    continue
            if m.startswith("mov") and len(ops) == 2:
                imm = _parse_imm(ops[0])
                dst_r = norm_x86_reg(ops[1])
                if dst_r:
                    if imm == 0:
                        zero_regs.add(dst_r)
                        if dst_r == "rsi":
                            saw_zero_arg = True
                    else:
                        zero_regs.discard(dst_r)
                elif _is_x86_mem(ops[1]):
                    src_r = norm_x86_reg(ops[0])
                    if imm == 0 or (src_r and src_r in zero_regs):
                        regs = extract_x86_regs(ops[1])
                        if any(r not in ("rsp", "rbp") for r in regs):
                            return True
                        # `movl $0, 4(%esp)` preparing memset fill byte 0
                        saw_zero_arg = True
        elif arch == "arm64":
            if m in ("str", "strb", "strh", "stp") and len(ops) >= 2:
                if any(o.strip().lower() in ("wzr", "xzr") for o in ops[:-1]):
                    return True
                src_r = norm_arm64_reg(ops[0])
                if src_r and src_r in zero_regs:
                    return True
            if m == "mov" and len(ops) == 2:
                dst = norm_arm64_reg(ops[0])
                if dst:
                    if _parse_imm(ops[1]) == 0 or ops[1].strip().lower() in ("wzr", "xzr"):
                        zero_regs.add(dst)
                    else:
                        zero_regs.discard(dst)
        elif arch == "armv7":
            if m in ("str", "strb", "strh", "strd") and len(ops) >= 2:
                src_r = norm_armv7_reg(ops[0])
                if src_r and src_r in zero_regs:
                    return True
            if m in ("mov", "movs", "eor", "eors") and len(ops) >= 2:
                dst = norm_armv7_reg(ops[0])
                if dst:
                    if (m.startswith("mov") and _parse_imm(ops[1]) == 0) or (
                        m.startswith("eor") and len(ops) == 3 and norm_armv7_reg(ops[1]) == norm_armv7_reg(ops[2])
                    ):
                        zero_regs.add(dst)
                    else:
                        zero_regs.discard(dst)
    return False


def analyze_secret_erasure(
    symbol: str,
    insns: list[Instruction],
    arch: str,
    *,
    taint_source_prefixes: frozenset[str] = DEFAULT_TAINT_SOURCES | frozenset({"high_input", "get_secret"}),
    callee_table: dict[str, list[Instruction]] | None = None,
) -> ErasureResult:
    """Analyze whether secret buffers & secret stack spills in `symbol` are erased before return."""
    if not insns:
        return ErasureResult(symbol, arch, False, 0, 0, 0, 0, 0, [])

    ptr_sz = 4 if arch in ("i586", "armv7") else 8
    taint_prefs = tuple(p.lower() for p in taint_source_prefixes)
    callees = callee_table or {}

    esp_d = 0
    has_fp = False
    fp_delta = 0
    amap: dict[str, tuple[str, int]] = {}
    const_map: dict[str, int] = {}
    sec_regs: set[str] = set()
    ptr_sec_regs: set[str] = set()

    born_bytes: dict[tuple[str, int], tuple[str, str, str]] = {}
    live_bytes: dict[tuple[str, int], tuple[str, str, str]] = {}
    # Track pointer-incremented zeroing stores inside loops (reg -> (base, start_off, step))
    zero_store_ptrs: dict[str, tuple[str, int]] = {}

    def _canon_stack(op: str) -> tuple[str, int] | None:
        if arch in ("x86_64", "i586"):
            b, o = _extract_base_and_offset(op, arch)
            if b is None:
                m_idx = re.match(r"^\s*(-?(?:0x)?[0-9a-f]+)?\s*\(\s*(%[a-z0-9]+)\s*,", op, re.I)
                if m_idx:
                    b = norm_x86_reg(m_idx.group(2))
                    o = int(m_idx.group(1), 0) if m_idx.group(1) else 0
            if b == "rsp":
                return ("rsp", o - esp_d)
            if b == "rbp":
                return ("rsp", fp_delta + o) if has_fp else ("rbp", o)
            if b and b in amap:
                ab, ao = amap[b]
                return (ab, ao + o)
        elif arch == "arm64":
            m_b = re.search(r"\[\s*(sp|x29|fp|x\d+)\s*(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?\s*\]", op, re.I)
            if m_b:
                r = norm_arm64_reg(m_b.group(1))
                o = int(m_b.group(2), 0) if m_b.group(2) else 0
                if r == "sp":
                    return ("sp", o - esp_d)
                if r and r in amap:
                    return (amap[r][0], amap[r][1] + o)
        return None

    def _mark_secret_region(base: str, off: int, length: int, kind: str, addr: str, raw: str) -> None:
        for i in range(length):
            key = (base, off + i)
            born_bytes[key] = (kind, addr, raw)
            live_bytes[key] = (kind, addr, raw)

    def _erase_region(base: str, off: int, length: int) -> None:
        for i in range(length):
            live_bytes.pop((base, off + i), None)

    def _erase_buf_from(base: str, start_off: int, end_off: int | None = None) -> None:
        # Erase all contiguous secret buffer bytes starting at (base, start_off)
        if end_off is not None and end_off > start_off:
            _erase_region(base, start_off, end_off - start_off)
            return
        to_del = [k for k, v in live_bytes.items() if v[0] == "buf" and k[0] == base and start_off <= k[1] < start_off + 256]
        for k in to_del:
            live_bytes.pop(k, None)

    # Pre-index addresses to detect backward loop edges
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns) if ins.address}
    last_cmp_end: tuple[str, int] | None = None

    for idx, ins in enumerate(insns):
        m = ins.mnemonic
        ops = ins.operands

        if arch in ("x86_64", "i586"):
            # `rep stos*` zero fill (`rep stos %eax,%es:(%edi)` or `rep stosl`)
            if "stos" in ins.raw.lower():
                if const_map.get("rax") == 0 and "rdi" in amap:
                    ab, ao = amap["rdi"]
                    raw_l = ins.raw.lower()
                    unit = 1 if "stosb" in raw_l else (2 if "stosw" in raw_l else (8 if "stosq" in raw_l else 4))
                    cnt = const_map.get("rcx", 64)
                    _erase_region(ab, ao, cnt * unit)
                continue

            # Track frame pointer setup `mov %esp, %ebp`
            if m in ("mov", "movl", "movq") and len(ops) == 2:
                r0, r1 = norm_x86_reg(ops[0]), norm_x86_reg(ops[1])
                if r0 == "rsp" and r1 == "rbp":
                    has_fp = True
                    fp_delta = -esp_d
                    amap["rbp"] = ("rsp", -esp_d)
                    continue

            # Stack pointer arithmetic
            if m in ("push", "pushl", "pushq"):
                src = ops[0] if ops else ""
                src_r = norm_x86_reg(src)
                imm = _parse_imm(src)
                esp_d += ptr_sz
                slot_off = -esp_d
                slot_k = f"stack:rsp:{slot_off}"
                if src_r and src_r in amap:
                    amap[slot_k] = amap[src_r]
                else:
                    amap.pop(slot_k, None)
                if imm is not None:
                    const_map[slot_k] = imm
                elif src_r and src_r in const_map:
                    const_map[slot_k] = const_map[src_r]
                else:
                    const_map.pop(slot_k, None)
                # Detect secret register stack spill (e.g. GCC `push %edx` alignment spill!)
                if src_r and src_r in sec_regs:
                    _mark_secret_region("rsp", slot_off, ptr_sz, "spill", ins.address, ins.raw)
                elif imm == 0 or (src_r and const_map.get(src_r) == 0):
                    _erase_region("rsp", slot_off, ptr_sz)
                continue

            if m in ("pop", "popl", "popq"):
                dst_r = norm_x86_reg(ops[0]) if ops else None
                slot_k = f"stack:rsp:{-esp_d}"
                if dst_r:
                    if slot_k in amap:
                        amap[dst_r] = amap[slot_k]
                    else:
                        amap.pop(dst_r, None)
                    if slot_k in const_map:
                        const_map[dst_r] = const_map[slot_k]
                    else:
                        const_map.pop(dst_r, None)
                esp_d = max(0, esp_d - ptr_sz)
                continue

            if m in ("sub", "subl", "subq") and len(ops) == 2 and norm_x86_reg(ops[1]) == "rsp":
                imm = _parse_imm(ops[0])
                if imm is not None:
                    esp_d += imm
                continue
            if m in ("add", "addl", "addq") and len(ops) == 2 and norm_x86_reg(ops[1]) == "rsp":
                imm = _parse_imm(ops[0])
                if imm is not None:
                    esp_d = max(0, esp_d - imm)
                continue
            if m in ("mov", "movl", "movq") and len(ops) == 2 and norm_x86_reg(ops[1]) == "rsp":
                src_r = norm_x86_reg(ops[0])
                if src_r and src_r in amap and amap[src_r][0] == "rsp":
                    esp_d = max(0, -amap[src_r][1])
                continue
            if m in ("lea", "leal", "leaq") and len(ops) == 2 and norm_x86_reg(ops[1]) == "rsp":
                ca = _canon_stack(ops[0])
                if ca and ca[0] == "rsp":
                    esp_d = max(0, -ca[1])
                continue
            if m in ("leave", "leavel", "leaveq"):
                esp_d = 0
                continue

            # Pointer-increment zeroing loop back-edge (`movb $0, (%ebx); inc %ebx; cmp %ebx, %eax; jne loop`)
            if m in ("jne", "jnz", "jb", "jl", "jbe", "jle") and ops:
                m_tgt = re.match(r"^(?:0x)?([0-9a-f]+)", ops[0].strip(), re.I)
                if m_tgt and m_tgt.group(1).lstrip("0") in {k.lstrip("0") for k in addr_to_idx}:
                    tgt_hex = m_tgt.group(1).lstrip("0")
                    tgt_idx = next((v for k, v in addr_to_idx.items() if k.lstrip("0") == tgt_hex), idx)
                    if tgt_idx < idx and zero_store_ptrs:
                        for _, (zb, zo) in list(zero_store_ptrs.items()):
                            end_o = last_cmp_end[1] if (last_cmp_end and last_cmp_end[0] == zb) else None
                            _erase_buf_from(zb, zo, end_o)
                        zero_store_ptrs.clear()
                continue

            # Increment/decrement on pointer register
            if m in ("inc", "incl", "incq") and len(ops) == 1:
                r = norm_x86_reg(ops[0])
                if r and r in amap:
                    amap[r] = (amap[r][0], amap[r][1] + 1)
                if r:
                    const_map.pop(r, None)
                continue

            # Zero-idioms (`xor %eax, %eax`, `pxor %xmm0, %xmm0`, `xorps %xmm0, %xmm0`)
            if m.startswith(("xor", "pxor", "vpxor", "sub")) and len(ops) == 2:
                r0, r1 = norm_x86_reg(ops[0]), norm_x86_reg(ops[1])
                if r0 and r0 == r1:
                    const_map[r1] = 0
                    sec_regs.discard(r1)
                    ptr_sec_regs.discard(r1)
                    amap.pop(r1, None)
                    continue

            # Calls
            if m in ("call", "callq", "calll"):
                raw_c = _extract_raw_call_symbol(ins, arch)
                low_c = raw_c.lstrip("_").lower() if raw_c else ""

                if arch == "i586":
                    a0_k = f"stack:rsp:{-esp_d}"
                    a1_k = f"stack:rsp:{-esp_d + 4}"
                    a2_k = f"stack:rsp:{-esp_d + 8}"
                else:
                    a0_k, a1_k, a2_k = "rdi", "rsi", "rdx"

                a0_addr = amap.get(a0_k)
                a1_val = const_map.get(a1_k)
                a2_val = const_map.get(a2_k)

                # 1) Taint-source buffer birth
                if low_c and any(low_c.startswith(tp) for tp in taint_prefs):
                    if a0_addr:
                        m_len = re.search(r"_(\d+)$", low_c)
                        nbytes = int(m_len.group(1)) if m_len else (a1_val if (a1_val and 0 < a1_val <= 1024) else 32)
                        _mark_secret_region(a0_addr[0], a0_addr[1], nbytes, "buf", ins.address, ins.raw)
                        for rk, rv in list(amap.items()):
                            if rv == a0_addr and not rk.startswith("stack:"):
                                ptr_sec_regs.add(rk)
                    else:
                        sec_regs.add("rax")
                    continue

                # 2) Direct zeroizing library call (`explicit_bzero`, `bzero`, `memset`, `memset_s`, etc.)
                if low_c and (any(k in low_c for k in _ZEROIZE_CALL_NAMES) or "memset" in low_c):
                    if a0_addr:
                        if "memset_s" in low_c:
                            nbytes = a1_val if (a1_val and a1_val > 0) else 32
                            _erase_region(a0_addr[0], a0_addr[1], nbytes)
                        elif "memset" in low_c:
                            if a1_val in (0, None):
                                nbytes = a2_val if (a2_val and a2_val > 0) else 32
                                _erase_region(a0_addr[0], a0_addr[1], nbytes)
                        else:
                            nbytes = a1_val if (a1_val and a1_val > 0) else 32
                            _erase_region(a0_addr[0], a0_addr[1], nbytes)
                    continue

                # 3) Indirect call (`call *%eax`) OR IFUNC `.plt` memset call (`call <.plt+...>`) with (buf, 0, len)
                if (ops and ops[0].startswith("*")) or ".plt" in ins.raw:
                    if a0_addr and a1_val == 0 and a2_val and a2_val > 0:
                        _erase_region(a0_addr[0], a0_addr[1], a2_val)
                    elif a0_addr and ".plt" in ins.raw and a1_val and a1_val > 0 and a2_val is None:
                        # `bzero(buf, len)` via `.plt`
                        _erase_region(a0_addr[0], a0_addr[1], a1_val)
                    continue

                # 4) Local helper callee (`scrub`, `wipe`, etc.) verified inter-procedurally!
                if raw_c:
                    callee_ins = callees.get(raw_c) or callees.get(raw_c.lstrip("_"))
                    if callee_ins is not None and _callee_erases_arg0(callee_ins, arch):
                        if a0_addr:
                            nbytes = a1_val if (a1_val and a1_val > 0) else (a2_val if (a2_val and a2_val > 0) else 32)
                            _erase_region(a0_addr[0], a0_addr[1], nbytes)
                continue

            # `lea`
            if m in ("lea", "leal", "leaq") and len(ops) == 2:
                dst_r = norm_x86_reg(ops[1])
                if dst_r:
                    ca = _canon_stack(ops[0])
                    if ca:
                        amap[dst_r] = ca
                        if any(k[0] == ca[0] and ca[1] <= k[1] < ca[1] + 64 for k in live_bytes):
                            ptr_sec_regs.add(dst_r)
                    else:
                        amap.pop(dst_r, None)
                    const_map.pop(dst_r, None)
                    sec_regs.discard(dst_r)
                continue

            # `cmp` / `test`
            if m in ("cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw", "testl", "testq"):
                tainted_cmp = False
                last_cmp_end = None
                for op in ops:
                    r = norm_x86_reg(op)
                    if r and r in amap and r not in zero_store_ptrs:
                        last_cmp_end = amap[r]
                    if r and r in sec_regs:
                        tainted_cmp = True
                    elif _is_x86_mem(op):
                        ca = _canon_stack(op)
                        if ca and ca in live_bytes:
                            tainted_cmp = True
                        elif any(rg in ptr_sec_regs for rg in extract_x86_regs(op)):
                            tainted_cmp = True
                if tainted_cmp:
                    sec_regs.add("FLAGS")
                else:
                    sec_regs.discard("FLAGS")
                continue

            if m.startswith("set") and len(ops) == 1:
                dst_r = norm_x86_reg(ops[0])
                if dst_r:
                    if "FLAGS" in sec_regs:
                        sec_regs.add(dst_r)
                    else:
                        sec_regs.discard(dst_r)
                    const_map.pop(dst_r, None)
                continue

            if len(ops) >= 2:
                src_op, dst_op = ops[0], ops[-1]
                src_r = norm_x86_reg(src_op)
                dst_r = norm_x86_reg(dst_op)
                imm = _parse_imm(src_op)

                src_is_sec = False
                src_is_zero = (imm == 0) or (src_r is not None and const_map.get(src_r) == 0)
                src_mem_slot = None
                if src_r and src_r in sec_regs:
                    src_is_sec = True
                elif _is_x86_mem(src_op):
                    ca_s = _canon_stack(src_op)
                    if ca_s:
                        src_mem_slot = f"stack:{ca_s[0]}:{ca_s[1]}"
                        if ca_s in live_bytes:
                            src_is_sec = True
                    if not src_is_sec and any(rg in ptr_sec_regs for rg in extract_x86_regs(src_op)):
                        # Ignore reloading pointer itself from a non-secret stack slot (e.g. `mov 0x10(%esp), %eax`)
                        if not (src_mem_slot and src_mem_slot in amap):
                            src_is_sec = True

                # Memory store
                if _is_x86_mem(dst_op):
                    ca = _canon_stack(dst_op)
                    w = _x86_store_width(m, src_op)
                    if ca:
                        slot_k = f"stack:{ca[0]}:{ca[1]}"
                        if src_is_zero:
                            _erase_region(ca[0], ca[1], w)
                            const_map[slot_k] = 0
                            regs_in_dst = extract_x86_regs(dst_op)
                            if len(regs_in_dst) >= 2:
                                _erase_buf_from(ca[0], ca[1])
                            elif len(regs_in_dst) == 1 and regs_in_dst[0] in amap and regs_in_dst[0] not in ("rsp", "rbp"):
                                # Track base pointer for pointer-increment zeroing loop (`movb $0, (%ebx); inc %ebx`)
                                zero_store_ptrs.setdefault(regs_in_dst[0], ca)
                        elif src_is_sec:
                            _mark_secret_region(ca[0], ca[1], w, "spill", ins.address, ins.raw)
                            const_map.pop(slot_k, None)
                        else:
                            if imm is not None:
                                const_map[slot_k] = imm
                            elif src_r and src_r in const_map:
                                const_map[slot_k] = const_map[src_r]
                            else:
                                const_map.pop(slot_k, None)
                            if src_r and src_r in amap:
                                amap[slot_k] = amap[src_r]
                            else:
                                amap.pop(slot_k, None)
                    elif src_is_zero:
                        for rg in extract_x86_regs(dst_op):
                            if rg in amap:
                                _erase_buf_from(amap[rg][0], amap[rg][1])
                # Register destination
                elif dst_r:
                    is_mov = m.startswith(("mov", "vmov", "pmov"))
                    if is_mov:
                        if imm is not None:
                            const_map[dst_r] = imm
                            amap.pop(dst_r, None)
                            sec_regs.discard(dst_r)
                            ptr_sec_regs.discard(dst_r)
                        elif src_r:
                            if src_r in const_map:
                                const_map[dst_r] = const_map[src_r]
                            else:
                                const_map.pop(dst_r, None)
                            if src_r in amap:
                                amap[dst_r] = amap[src_r]
                            else:
                                amap.pop(dst_r, None)
                            if src_r in sec_regs:
                                sec_regs.add(dst_r)
                            else:
                                sec_regs.discard(dst_r)
                            if src_r in ptr_sec_regs:
                                ptr_sec_regs.add(dst_r)
                            else:
                                ptr_sec_regs.discard(dst_r)
                        else:
                            # Memory load into register: propagate saved pointer address `amap[src_mem_slot]`!
                            if src_mem_slot and src_mem_slot in amap:
                                amap[dst_r] = amap[src_mem_slot]
                                ptr_sec_regs.add(dst_r)
                                sec_regs.discard(dst_r)
                            else:
                                amap.pop(dst_r, None)
                                if src_is_sec:
                                    sec_regs.add(dst_r)
                                else:
                                    sec_regs.discard(dst_r)
                                ptr_sec_regs.discard(dst_r)
                            if src_mem_slot and src_mem_slot in const_map:
                                const_map[dst_r] = const_map[src_mem_slot]
                            else:
                                const_map.pop(dst_r, None)
                    else:
                        if m.startswith("add") and dst_r in amap:
                            ab, ao = amap[dst_r]
                            if imm is not None:
                                amap[dst_r] = (ab, ao + imm)
                            elif src_r and src_r not in amap:
                                amap[dst_r] = (ab, ao + const_map.get(src_r, 0))
                            else:
                                amap.pop(dst_r, None)
                        else:
                            amap.pop(dst_r, None)
                        const_map.pop(dst_r, None)
                        if src_is_sec or dst_r in sec_regs:
                            sec_regs.add(dst_r)

    buf_live = {k: v for k, v in live_bytes.items() if v[0] == "buf"}
    spill_live = {k: v for k, v in live_bytes.items() if v[0] == "spill"}

    violations: list[ErasureViolation] = []
    if buf_live:
        first_k = min(buf_live)
        _, addr, raw = buf_live[first_k]
        violations.append(
            ErasureViolation(
                kind="CT-ERASE-DSE",
                address=addr,
                instruction=raw,
                reason=f"Secret buffer has {len(buf_live)} unerased byte(s) at function exit (likely Dead Store Elimination of scrub/memset)",
                unerased_bytes=len(buf_live),
                region=f"{first_k[0]}:{first_k[1]}",
            )
        )
    if spill_live:
        first_k = min(spill_live)
        _, addr, raw = spill_live[first_k]
        violations.append(
            ErasureViolation(
                kind="CT-ERASE-SPILL",
                address=addr,
                instruction=raw,
                reason=f"Compiler spilled {len(spill_live)} secret byte(s) to stack frame outside scrubbed buffer ({raw})",
                unerased_bytes=len(spill_live),
                region=f"{first_k[0]}:{first_k[1]}",
            )
        )

    total_born = len(born_bytes)
    total_erased = total_born - len(live_bytes)
    return ErasureResult(
        symbol=symbol,
        arch=arch,
        symbol_found=True,
        instruction_count=len(insns),
        secret_bytes_tracked=total_born,
        secret_bytes_erased=total_erased,
        unerased_buffer_bytes=len(buf_live),
        unerased_spill_bytes=len(spill_live),
        violations=violations,
    )


def scan_binary_erasure(
    binary_path: Path,
    symbol: str,
    arch: str = "auto",
    *,
    taint_source_prefixes: frozenset[str] = DEFAULT_TAINT_SOURCES | frozenset({"high_input", "get_secret"}),
) -> ErasureResult:
    resolved_arch = detect_binary_arch(binary_path) if arch == "auto" else arch
    if not resolved_arch:
        resolved_arch = "x86_64"
    funcs = _disassemble_symbols(binary_path, [symbol], resolved_arch)
    insns = funcs.get(symbol, [])
    if not insns:
        return ErasureResult(symbol, resolved_arch, False, 0, 0, 0, 0, 0, [])

    callee_syms: list[str] = []
    for ins in insns:
        cs = _extract_raw_call_symbol(ins, resolved_arch)
        if cs and cs != symbol and cs not in callee_syms:
            low = cs.lstrip("_").lower()
            if not any(low.startswith(p) for p in ("high_input", "low_input", "__stack_chk", "explicit_bzero", "memset", "bzero")):
                callee_syms.append(cs)
    callees = _disassemble_symbols(binary_path, callee_syms[:16], resolved_arch) if callee_syms else {}
    return analyze_secret_erasure(
        symbol,
        insns,
        resolved_arch,
        taint_source_prefixes=taint_source_prefixes,
        callee_table=callees,
    )
