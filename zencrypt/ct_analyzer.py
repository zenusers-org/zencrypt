#!/usr/bin/env python3
"""zencrypt-ct — Multi-ISA Static Binary & Assembly Constant-Time Verifier.

Stdlib-only Apache-2.0 analyzer implementing intra-procedural CFG fixpoint
secret-taint propagation across five real architectures:
  - arm64   (AArch64 Mach-O / ELF assembly and objdump disassembly)
  - x86_64  (x86-64 AT&T assembly and objdump disassembly)
  - armv7   (32-bit ARM / Thumb-2 ELF assembly)
  - i586    (32-bit x86 without CMOV, cdecl stack ABI)
  - riscv64 (RV64GC + Zicond ELF assembly and objdump disassembly)

Detects deterministic ISA-level constant-time violations (zero ML heuristics):
  - CT-BRANCH : secret-dependent conditional branch or conditional return
  - CT-DIV    : variable-latency hardware division or div helper on secret data
  - CT-MEM    : secret-dependent memory address / index or predicated load/store
  - CT-CALL   : call to unverified helper with secret-tainted argument

ZenUsers — Proof-Carrying Security for the AI & Post-Quantum Era (Apache-2.0)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from typing import Any, Iterable

from zencrypt.barriers import remediation_for_violation

# =============================================================================
# Data structures
# =============================================================================

@dataclass(frozen=True)
class SecretSpec:
    """Declares secret scalar args, secret buffer args, struct pointer-to-secret fields, inline secret struct fields, and taint-source calls."""
    secret_args: frozenset[int] = frozenset()
    secret_deref_args: frozenset[int] = frozenset()
    taint_source_prefixes: frozenset[str] = frozenset()
    secret_field_derefs: frozenset[tuple[int, int]] = frozenset()  # (arg_idx, byte_offset) -> field holds ptr_to_secret
    secret_inline_fields: frozenset[tuple[int, int, int]] = frozenset()  # (arg_idx, off_lo, off_hi) -> inline secret range inside struct


@dataclass
class Instruction:
    idx: int
    raw: str
    mnemonic: str
    operands: list[str]
    address: str = ""
    block_label: str = ""
    source_file: str = ""
    source_line: int = 0
    source_col: int = 0


@dataclass
class Violation:
    kind: str            # CT-BRANCH | CT-DIV | CT-MEM | CT-CALL
    instruction: str
    mnemonic: str
    address: str
    reason: str
    tainted_inputs: list[str]
    source_file: str = ""
    source_line: int = 0
    source_col: int = 0
    remediation: str = ""


@dataclass
class AnalysisResult:
    symbol: str
    arch: str
    instruction_count: int
    basic_block_count: int
    ct_select_count: int
    branch_total: int
    div_total: int
    violations: list[Violation] = field(default_factory=list)
    inline_asm_barriers: int = 0
    stack_spills: int = 0
    return_is_secret: bool = False
    return_is_ptr_secret: bool = False
    symbol_found: bool = True
    indirect_calls_with_secret: int = 0

    @property
    def is_constant_time(self) -> bool:
        return self.symbol_found and len(self.violations) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "arch": self.arch,
            "symbol_found": self.symbol_found,
            "indirect_calls_with_secret": self.indirect_calls_with_secret,
            "is_constant_time": self.is_constant_time,
            "instruction_count": self.instruction_count,
            "basic_block_count": self.basic_block_count,
            "ct_select_count": self.ct_select_count,
            "branch_total": self.branch_total,
            "div_total": self.div_total,
            "inline_asm_barriers": self.inline_asm_barriers,
            "stack_spills": self.stack_spills,
            "violation_counts": {
                k: sum(1 for v in self.violations if v.kind == k)
                for k in ("CT-BRANCH", "CT-DIV", "CT-MEM", "CT-CALL")
            },
            "violations": [
                {
                    "kind": v.kind,
                    "mnemonic": v.mnemonic,
                    "instruction": v.instruction,
                    "address": v.address,
                    "reason": v.reason,
                    "tainted_inputs": v.tainted_inputs,
                    "source_file": v.source_file,
                    "source_line": v.source_line,
                    "source_col": v.source_col,
                    "remediation": v.remediation,
                }
                for v in self.violations
            ],
        }


# =============================================================================
# Operand splitting & register canonicalization
# =============================================================================

def split_operands(op_str: str) -> list[str]:
    """Split assembly operand string on commas outside brackets/parens/braces."""
    ops: list[str] = []
    cur: list[str] = []
    depth_p = 0
    depth_b = 0
    depth_c = 0
    for ch in op_str:
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
        if ch == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
            tok = "".join(cur).strip()
            if tok:
                ops.append(tok)
            cur = []
        else:
            cur.append(ch)
    tok = "".join(cur).strip()
    if tok:
        ops.append(tok)
    return ops


# --- ARM64 register normalization ---
ARM64_REG_RE = re.compile(r"\b(x|w|q|d|s|h|b|v)(\d{1,2})(?:\.[0-9]+[bhsd])?\b|\b(sp|xzr|wzr|lr|fp)\b", re.I)

def norm_arm64_reg(tok: str) -> str | None:
    t = tok.strip().lower()
    if t in ("wzr", "xzr"):
        return "zero"
    if t == "sp":
        return "sp"
    if t == "lr":
        return "r30"
    if t == "fp":
        return "r29"
    m = re.fullmatch(r"(x|w)(\d{1,2})", t)
    if m:
        n = int(m.group(2))
        if 0 <= n <= 30:
            return f"r{n}"
    m = re.fullmatch(r"(q|d|s|h|b|v)(\d{1,2})(?:\.[0-9]*[bhsd](?:\[\d+\])?)?", t)
    if m:
        n = int(m.group(2))
        if 0 <= n <= 31:
            return f"v{n}"
    return None


def extract_arm64_regs(expr: str) -> list[str]:
    out: list[str] = []
    for m in ARM64_REG_RE.finditer(expr):
        r = norm_arm64_reg(m.group(0).split(".")[0])
        if r and r != "zero":
            out.append(r)
    return out


# --- x86_64 / i586 register normalization ---
X86_REG_MAP = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "rip": "rip", "eip": "rip",
}
for _i in range(8, 16):
    for _suf in ("", "d", "w", "b"):
        X86_REG_MAP[f"r{_i}{_suf}"] = f"r{_i}"
for _i in range(0, 32):
    X86_REG_MAP[f"xmm{_i}"] = f"xmm{_i}"
    X86_REG_MAP[f"ymm{_i}"] = f"xmm{_i}"
    X86_REG_MAP[f"zmm{_i}"] = f"xmm{_i}"

X86_REG_RE = re.compile(r"%([a-z0-9]+)", re.I)

def norm_x86_reg(tok: str) -> str | None:
    t = tok.strip().lower().lstrip("%")
    return X86_REG_MAP.get(t)


def extract_x86_regs(expr: str) -> list[str]:
    out: list[str] = []
    for m in X86_REG_RE.finditer(expr):
        r = X86_REG_MAP.get(m.group(1).lower())
        if r and r != "rip":
            out.append(r)
    return out


# --- ARMv7 register normalization ---
ARMV7_REG_MAP = {f"r{i}": f"r{i}" for i in range(16)}
ARMV7_REG_MAP.update({"sl": "r10", "fp": "r11", "ip": "r12", "sp": "sp", "r13": "sp", "lr": "lr", "r14": "lr", "pc": "pc", "r15": "pc"})
for _i in range(16):
    ARMV7_REG_MAP[f"q{_i}"] = f"v{_i}"
for _i in range(32):
    ARMV7_REG_MAP[f"d{_i}"] = f"v{_i // 2}"
    ARMV7_REG_MAP[f"s{_i}"] = f"v{_i // 4}"

ARMV7_REG_RE = re.compile(r"\b(r1[0-5]|r[0-9]|sp|lr|pc|fp|ip|sl|q1[0-5]|q[0-9]|d[12]?[0-9]|d3[01]|s[12]?[0-9]|s3[01])\b", re.I)

def norm_armv7_reg(tok: str) -> str | None:
    t = tok.strip().lower().rstrip("!")
    return ARMV7_REG_MAP.get(t)


def extract_armv7_regs(expr: str) -> list[str]:
    out: list[str] = []
    for m in ARMV7_REG_RE.finditer(expr):
        r = ARMV7_REG_MAP.get(m.group(1).lower())
        if r and r != "pc":
            out.append(r)
    return out


# --- RISC-V 64 (RV64GC + Zicond) register normalization ---
RISCV_REG_MAP: dict[str, str] = {f"x{i}": f"x{i}" for i in range(32)}
RISCV_REG_MAP.update({
    "zero": "x0", "ra": "x1", "sp": "x2", "gp": "x3", "tp": "x4",
    "t0": "x5", "t1": "x6", "t2": "x7",
    "s0": "x8", "fp": "x8", "s1": "x9",
    "a0": "x10", "a1": "x11", "a2": "x12", "a3": "x13",
    "a4": "x14", "a5": "x15", "a6": "x16", "a7": "x17",
    "s2": "x18", "s3": "x19", "s4": "x20", "s5": "x21",
    "s6": "x22", "s7": "x23", "s8": "x24", "s9": "x25",
    "s10": "x26", "s11": "x27",
    "t3": "x28", "t4": "x29", "t5": "x30", "t6": "x31",
})
for _i in range(32):
    RISCV_REG_MAP[f"f{_i}"] = f"f{_i}"
for _i, _nm in enumerate(
    ["ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7",
     "fs0", "fs1", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5",
     "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7",
     "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11"]
):
    RISCV_REG_MAP[_nm] = f"f{_i}"

RISCV_REG_RE = re.compile(
    r"\b(x(?:3[01]|[12]?[0-9])|f(?:3[01]|[12]?[0-9])|zero|ra|sp|gp|tp|fp|"
    r"s1[01]|s[0-9]|a[0-7]|t[0-6]|ft1[01]|ft[0-9]|fs1[01]|fs[0-9]|fa[0-7])\b",
    re.I,
)


def norm_riscv_reg(tok: str) -> str | None:
    return RISCV_REG_MAP.get(tok.strip().lower())


def extract_riscv_regs(expr: str) -> list[str]:
    out: list[str] = []
    for m in RISCV_REG_RE.finditer(expr):
        r = RISCV_REG_MAP.get(m.group(1).lower())
        if r and r != "x0":
            out.append(r)
    return out


# =============================================================================
# Assembly & objdump parser
# =============================================================================

OBJDUMP_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+|[0-9a-fA-F]{8}\s+)+(.+?)\s*$"
)
LABEL_LINE_RE = re.compile(r"^([A-Za-z_.$@?][A-Za-z0-9_.$@?]*):\s*$")
OBJDUMP_SYM_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")


def strip_comment(line: str, arch: str) -> str:
    """Strip inline assembly comments safely without eating ARM #imm."""
    if arch == "arm64":
        idx = line.find(";")
        if idx >= 0:
            line = line[:idx]
        idx2 = line.find("//")
        if idx2 >= 0:
            line = line[:idx2]
    elif arch == "armv7":
        idx = line.find("@")
        if idx >= 0:
            line = line[:idx]
        idx2 = line.find("//")
        if idx2 >= 0:
            line = line[:idx2]
    elif arch == "riscv64":
        for marker in ("#", "//", ";"):
            idx = line.find(marker)
            if idx >= 0:
                line = line[:idx]
    else:
        for marker in ("##", "#", ";"):
            idx = line.find(marker)
            if idx >= 0:
                line = line[:idx]
    return line.strip()


_FILE_DIR_RE = re.compile(r'^\.file\s+(\d+)\s+"([^"]+)"(?:\s+"([^"]+)")?')
_LOC_DIR_RE = re.compile(r"^\.loc\s+(\d+)\s+(\d+)(?:\s+(\d+))?")


def parse_functions_from_asm(asm_text: str, arch: str) -> dict[str, tuple[list[Instruction], int]]:
    """Parse compiler-emitted .s assembly into {func_name: (instructions, asm_barriers)}.

    Preserves DWARF `.file` / `.loc` source coordinates when `-gline-tables-only`
    or `-g` is enabled without letting debug labels split functions.
    """
    funcs: dict[str, tuple[list[Instruction], int]] = {}
    cur_func: str | None = None
    cur_insns: list[Instruction] = []
    cur_block = "entry"
    cur_barriers = 0
    in_text = True
    file_table: dict[int, str] = {}
    cur_src_file = ""
    cur_src_line = 0
    cur_src_col = 0

    def flush() -> None:
        nonlocal cur_func, cur_insns, cur_barriers
        if cur_func and cur_insns:
            clean_name = cur_func[1:] if (cur_func.startswith("_") and arch in ("arm64", "x86_64")) else cur_func
            funcs[clean_name] = (cur_insns, cur_barriers)
        cur_func = None
        cur_insns = []
        cur_barriers = 0

    for raw_line in asm_text.splitlines():
        if ("InlineAsm Start" in raw_line or raw_line.strip() in ("#APP", "//APP", "@APP")) and cur_func:
            cur_barriers += 1
            continue
        stripped_raw = raw_line.strip()
        if not stripped_raw:
            continue
        # Parse DWARF .file and .loc directives before stripping comments
        m_file = _FILE_DIR_RE.match(stripped_raw)
        if m_file:
            fid = int(m_file.group(1))
            if m_file.group(3):
                file_table[fid] = m_file.group(3)
            else:
                file_table[fid] = m_file.group(2)
            continue
        m_loc = _LOC_DIR_RE.match(stripped_raw)
        if m_loc:
            fid = int(m_loc.group(1))
            cur_src_file = file_table.get(fid, cur_src_file)
            cur_src_line = int(m_loc.group(2))
            cur_src_col = int(m_loc.group(3)) if m_loc.group(3) else 0
            continue

        if stripped_raw.startswith(".section") or stripped_raw in (".text", ".data", ".rodata", ".bss"):
            if any(k in stripped_raw for k in ("__TEXT,__text", ".text")):
                in_text = True
            elif any(
                k in stripped_raw
                for k in ("__const", "__literal", "__DWARF", ".debug", ".rodata", ".data", ".bss", "cstring", ".note", ".eh_frame")
            ):
                flush()
                in_text = False
            continue
        if not in_text:
            continue
        if stripped_raw.startswith((".cfi_endproc", ".fnend")):
            flush()
            continue

        line = strip_comment(raw_line, arch)
        if not line:
            continue

        # Label line?
        m_lbl = LABEL_LINE_RE.match(line)
        if m_lbl:
            lbl = m_lbl.group(1)
            is_local = (
                lbl.startswith(
                    (
                        ".L", "LBB", "Lloh", "Ltmp", "Lfunc_begin", "Lfunc_end",
                        "Ldebug_", "Lsection_", "Lset", "Lline_", "lCPI", "LCPI",
                    )
                )
                or bool(re.fullmatch(r"L[0-9_]+", lbl))
            )
            if is_local:
                if cur_func and not lbl.startswith(("Ltmp", "Lfunc_begin", "Lfunc_end", "Ldebug_", ".Ltmp", ".Lfunc_")):
                    cur_block = lbl
            else:
                flush()
                cur_func = lbl
                cur_block = "entry"
                cur_insns = []
                cur_barriers = 0
                cur_src_line = 0
                cur_src_col = 0
            continue

        # Skip assembler directives.
        if line.startswith("."):
            continue
        if cur_func is None:
            continue

        parts = line.split(None, 1)
        mnem = parts[0].lower()
        ops = split_operands(parts[1]) if len(parts) > 1 else []
        cur_insns.append(
            Instruction(
                idx=len(cur_insns),
                raw=line,
                mnemonic=mnem,
                operands=ops,
                address=f"#{len(cur_insns)}",
                block_label=cur_block,
                source_file=cur_src_file,
                source_line=cur_src_line,
                source_col=cur_src_col,
            )
        )

    flush()
    return funcs


def parse_functions_from_objdump(disasm_text: str, arch: str) -> dict[str, list[Instruction]]:
    """Parse llvm-objdump / objdump -d output into {symbol: instructions}."""
    funcs: dict[str, list[Instruction]] = {}
    cur_sym: str | None = None
    cur_insns: list[Instruction] = []

    for raw_line in disasm_text.splitlines():
        m_sym = OBJDUMP_SYM_RE.match(raw_line.strip())
        if m_sym:
            if cur_sym and cur_insns:
                funcs[cur_sym] = cur_insns
            cur_sym = m_sym.group(1)
            cur_insns = []
            continue
        if cur_sym is None:
            continue
        m_ins = OBJDUMP_LINE_RE.match(raw_line)
        if not m_ins:
            continue
        addr = m_ins.group(1).lower()
        body = strip_comment(m_ins.group(2), arch)
        # Strip trailing <sym+0x...> annotations from objdump
        body_clean = re.sub(r"\s*<[^>]+>\s*$", "", body).strip()
        if not body_clean:
            continue
        parts = body_clean.split(None, 1)
        mnem = parts[0].lower()
        ops = split_operands(parts[1]) if len(parts) > 1 else []
        cur_insns.append(
            Instruction(
                idx=len(cur_insns),
                raw=body,
                mnemonic=mnem,
                operands=ops,
                address=addr,
                block_label=addr,
            )
        )
    if cur_sym and cur_insns:
        funcs[cur_sym] = cur_insns
    return funcs


# =============================================================================
# Instruction Classification & Fixpoint CFG Taint Engine
# =============================================================================

ARM64_COND_BRANCHES = {
    "cbz", "cbnz", "tbz", "tbnz",
    "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
    "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le",
}
ARM64_SELECT_OPS = {"csel", "cset", "csetm", "csinc", "csinv", "csneg", "cinc", "cinv", "cneg", "ccmp", "ccmn"}
ARM64_DIV_OPS = {"udiv", "sdiv", "fdiv", "fsqrt"}
ARM64_LOAD_OPS = {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldp", "ld1", "ldnp"}
ARM64_STORE_OPS = {"str", "strb", "strh", "stur", "sturb", "sturh", "stp", "st1", "stnp"}
ARM64_FLAG_ONLY = {"cmp", "cmn", "tst", "fcmp"}

X86_COND_BRANCHES = {
    "je", "jne", "jz", "jnz", "jl", "jle", "jg", "jge", "jb", "jbe", "ja", "jae",
    "js", "jns", "jo", "jno", "jp", "jnp", "jc", "jnc", "jcxz", "jecxz", "jrcxz",
}
X86_DIV_OPS = {"div", "divb", "divw", "divl", "divq", "idiv", "idivb", "idivw", "idivl", "idivq"}
X86_FP_DIV_OPS = {
    "divss", "divsd", "divps", "divpd", "vdivss", "vdivsd", "vdivps", "vdivpd",
    "sqrtss", "sqrtsd", "sqrtps", "sqrtpd", "vsqrtss", "vsqrtsd", "vsqrtps", "vsqrtpd",
}
X86_CMP_OPS = {"cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw", "testl", "testq"}

ARMV7_COND_CODES = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
ARMV7_COND_BRANCHES = {f"b{c}" for c in ARMV7_COND_CODES} | {f"bx{c}" for c in ARMV7_COND_CODES} | {"cbz", "cbnz"}
ARMV7_DIV_OPS = {"udiv", "sdiv", "vdiv", "vsqrt"}
ARMV7_DIV_HELPERS = {"__aeabi_uidiv", "__aeabi_idiv", "__aeabi_uidivmod", "__aeabi_idivmod", "__udivsi3", "__divsi3"}

RISCV_COND_BRANCHES = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu",
    "beqz", "bnez", "bltz", "bgez", "blez", "bgtz",
    "bgt", "ble", "bgtu", "bleu",
}
RISCV_DIV_OPS = {"div", "divu", "divw", "divuw", "rem", "remu", "remw", "remuw", "fdiv.s", "fdiv.d", "fsqrt.s", "fsqrt.d"}
RISCV_LOAD_OPS = {"lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", "flw", "fld"}
RISCV_STORE_OPS = {"sb", "sh", "sw", "sd", "fsw", "fsd"}
RISCV_SELECT_OPS = {"czero.eqz", "czero.nez"}


def _mem_slot_key(expr: str, arch: str, esp_delta: int = 0) -> str | None:
    """Return canonical stack-frame key if operand references sp/rbp/ebp/fp with constant offset."""
    e = expr.strip().lower()
    if arch == "arm64":
        m = re.fullmatch(r"\[\s*(sp|x29|fp)\s*(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?\s*\]!?", e)
        if m:
            off = int(m.group(2), 0) if m.group(2) else 0
            return f"stack:{m.group(1)}:{off}"
    elif arch == "armv7":
        m = re.fullmatch(r"\[\s*(sp|r11|fp)\s*(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?\s*\]!?", e)
        if m:
            off = int(m.group(2), 0) if m.group(2) else 0
            reg = "sp" if m.group(1) == "sp" else "fp"
            if reg == "sp":
                return f"stack:sp:{off - esp_delta}"
            return f"stack:fp:{off}"
    elif arch == "riscv64":
        m = re.fullmatch(r"(-?(?:0x)?[0-9a-f]+)?\(\s*(sp|x2|s0|fp|x8)\s*\)", e)
        if m:
            off = int(m.group(1), 0) if m.group(1) else 0
            reg = "sp" if m.group(2) in ("sp", "x2") else "s0"
            return f"stack:{reg}:{off}"
    else:
        m = re.fullmatch(r"(-?(?:0x)?[0-9a-f]+)?\(\s*%(rsp|esp|rbp|ebp)\s*\)", e)
        if m:
            off = int(m.group(1), 0) if m.group(1) else 0
            reg = m.group(2)
            if reg in ("rsp", "esp"):
                return f"stack:rsp:{off - esp_delta}"
            return f"stack:rbp:{off}"
    return None


def _is_x86_mem(op: str) -> bool:
    return "(" in op and ")" in op


def _build_cfg(insns: list[Instruction], arch: str) -> tuple[list[list[Instruction]], list[list[int]]]:
    """Partition instructions into basic blocks and build successor index lists."""
    if not insns:
        return [], []
    label_to_idx: dict[str, int] = {}
    leaders: set[int] = {0}
    prev_lbl = insns[0].block_label
    if prev_lbl:
        label_to_idx[prev_lbl] = 0

    for i, ins in enumerate(insns):
        if i > 0 and ins.block_label != insns[i - 1].block_label:
            leaders.add(i)
            if ins.block_label and ins.block_label not in label_to_idx:
                label_to_idx[ins.block_label] = i
        if ins.address and not ins.address.startswith("#"):
            label_to_idx[ins.address] = i
            label_to_idx[f"0x{ins.address}"] = i

    def is_term(ins: Instruction) -> tuple[bool, bool, str | None]:
        """Return (is_terminator, falls_through, target_label_or_addr)."""
        m = ins.mnemonic
        if arch == "arm64":
            if m in ("ret", "retab", "retaa"):
                return True, False, None
            if m == "b":
                tgt = ins.operands[0] if ins.operands else None
                return True, False, tgt
            if m in ARM64_COND_BRANCHES:
                tgt = ins.operands[-1] if ins.operands else None
                return True, True, tgt
        elif arch == "armv7":
            if m == "bx" and ins.operands and ins.operands[0].lower() == "lr":
                return True, False, None
            if m == "pop" and any("pc" in o.lower() for o in ins.operands):
                return True, False, None
            if m == "ldr" and ins.operands and ins.operands[0].strip().lower() == "pc":
                return True, False, None
            if m == "b":
                return True, False, ins.operands[0] if ins.operands else None
            if m in ARMV7_COND_BRANCHES:
                if m.startswith("bx"):
                    return True, True, None
                return True, True, ins.operands[-1] if ins.operands else None
        elif arch == "riscv64":
            if m in ("ret", "jr"):
                return True, False, None
            if m == "j":
                return True, False, ins.operands[0] if ins.operands else None
            if m == "jal" and ins.operands and norm_riscv_reg(ins.operands[0]) == "x0":
                return True, False, ins.operands[1] if len(ins.operands) > 1 else None
            if m in RISCV_COND_BRANCHES:
                return True, True, ins.operands[-1] if ins.operands else None
        else:
            if m in ("ret", "retq", "retl"):
                return True, False, None
            if m in ("jmp", "jmpq", "jmpl"):
                tgt = ins.operands[0] if ins.operands else None
                return True, False, tgt
            if m in X86_COND_BRANCHES:
                tgt = ins.operands[-1] if ins.operands else None
                return True, True, tgt
        return False, True, None

    for i, ins in enumerate(insns):
        term, _, tgt = is_term(ins)
        if term:
            if i + 1 < len(insns):
                leaders.add(i + 1)
            if tgt:
                clean_t = tgt.strip().lstrip("0x")
                if tgt in label_to_idx:
                    leaders.add(label_to_idx[tgt])
                elif clean_t in label_to_idx:
                    leaders.add(label_to_idx[clean_t])

    sorted_leaders = sorted(leaders)
    idx_to_bb = {l: b for b, l in enumerate(sorted_leaders)}
    blocks: list[list[Instruction]] = []
    for bi, start in enumerate(sorted_leaders):
        end = sorted_leaders[bi + 1] if bi + 1 < len(sorted_leaders) else len(insns)
        blocks.append(insns[start:end])

    succs: list[list[int]] = [[] for _ in blocks]
    for bi, blk in enumerate(blocks):
        last = blk[-1]
        term, falls, tgt = is_term(last)
        if falls and bi + 1 < len(blocks):
            succs[bi].append(bi + 1)
        if tgt:
            clean_t = tgt.strip().lstrip("0x")
            target_i = label_to_idx.get(tgt, label_to_idx.get(clean_t))
            if target_i is not None and target_i in idx_to_bb:
                tb = idx_to_bb[target_i]
                if tb not in succs[bi]:
                    succs[bi].append(tb)
    return blocks, succs


def _initial_taint(arch: str, spec: SecretSpec, insns: list[Instruction]) -> tuple[set[str], set[str]]:
    """Return (secret_locs, ptr_to_secret_locs) per target ABI."""
    sec: set[str] = set()
    ptr_sec: set[str] = set()
    if arch == "arm64":
        abi = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
        for a in spec.secret_args:
            if a < len(abi):
                sec.add(abi[a])
        for a in spec.secret_deref_args:
            if a < len(abi):
                ptr_sec.add(abi[a])
    elif arch == "x86_64":
        abi = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
        for a in spec.secret_args:
            if a < len(abi):
                sec.add(abi[a])
        for a in spec.secret_deref_args:
            if a < len(abi):
                ptr_sec.add(abi[a])
    elif arch == "armv7":
        abi = ["r0", "r1", "r2", "r3"]
        for a in spec.secret_args:
            if a < len(abi):
                sec.add(abi[a])
        for a in spec.secret_deref_args:
            if a < len(abi):
                ptr_sec.add(abi[a])
    elif arch == "riscv64":
        abi = ["x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"]
        for a in spec.secret_args:
            if a < len(abi):
                sec.add(abi[a])
        for a in spec.secret_deref_args:
            if a < len(abi):
                ptr_sec.add(abi[a])
    elif arch == "i586":
        # cdecl: at function entry (esp_delta == 0), arg k lives at (4 + 4*k)(%esp),
        # and after standard frame setup (pushl %ebp; movl %esp, %ebp), at (8 + 4*k)(%ebp).
        for a in spec.secret_args:
            sec.add(f"stack:rsp:{4 + 4 * a}")
            sec.add(f"stack:rbp:{8 + 4 * a}")
        for a in spec.secret_deref_args:
            ptr_sec.add(f"stack:rsp:{4 + 4 * a}")
            ptr_sec.add(f"stack:rbp:{8 + 4 * a}")
    return sec, ptr_sec


def _extract_base_and_offset(expr: str, arch: str) -> tuple[str | None, int]:
    """Parse simple `[base, #off]` or `off(%base)` memory operand into (canonical_reg, byte_offset)."""
    e = expr.strip().lower()
    if arch == "arm64":
        m = re.fullmatch(r"\[\s*([xw]\d{1,2}|sp|fp)\s*(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?\s*\]!?", e)
        if m:
            return norm_arm64_reg(m.group(1)), (int(m.group(2), 0) if m.group(2) else 0)
    elif arch == "armv7":
        m = re.fullmatch(r"\[\s*(r1[0-5]|r[0-9]|sp|fp|ip)\s*(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?\s*\]!?", e)
        if m:
            return norm_armv7_reg(m.group(1)), (int(m.group(2), 0) if m.group(2) else 0)
    elif arch == "riscv64":
        m = re.fullmatch(r"(-?(?:0x)?[0-9a-f]+)?\(\s*([a-z0-9]+)\s*\)", e)
        if m:
            return norm_riscv_reg(m.group(2)), (int(m.group(1), 0) if m.group(1) else 0)
    else:
        m = re.fullmatch(r"(-?(?:0x)?[0-9a-f]+)?\(\s*%([a-z0-9]+)\s*\)", e)
        if m:
            return norm_x86_reg(m.group(2)), (int(m.group(1), 0) if m.group(1) else 0)
    return None, 0


def _step_arm64(
    ins: Instruction,
    sec: set[str],
    ptr_sec: set[str],
    record_violations: bool,
    violations: list[Violation],
    counters: dict[str, int],
    field_map: dict[str, set[int]] | None = None,
) -> None:
    m = ins.mnemonic
    ops = ins.operands
    base_m = m.split(".")[0]
    fmap = field_map if field_map is not None else {}

    # Branches
    if m in ARM64_COND_BRANCHES:
        if record_violations:
            counters["branch_total"] += 1
        if m in ("cbz", "cbnz", "tbz", "tbnz"):
            r = norm_arm64_reg(ops[0]) if ops else None
            if r and r in sec and record_violations:
                violations.append(
                    Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent {m} on {r}", [r])
                )
        else:
            if "FLAGS" in sec and record_violations:
                violations.append(
                    Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent branch {m} on tainted NZCV flags", ["FLAGS"])
                )
        return

    # Unconditional branch / ret / nop
    if m in ("b", "ret", "nop", "brk", "isb", "dsb", "dmb"):
        return

    # Calls
    if m in ("bl", "blr"):
        tgt = ops[0] if ops else ""
        tainted_args = [f"r{i}" for i in range(4) if f"r{i}" in sec]
        if any(k in tgt for k in ("udiv", "sdiv", "div")) and tainted_args and record_violations:
            counters["div_total"] += 1
            violations.append(
                Violation("CT-DIV", ins.raw, m, ins.address, f"Call to division helper {tgt} with tainted arg", tainted_args)
            )
        elif m == "blr" and ops and norm_arm64_reg(ops[0]) in sec and record_violations:
            violations.append(
                Violation("CT-BRANCH", ins.raw, m, ins.address, "Indirect call through secret-tainted register", [ops[0]])
            )
        return

    # Division
    if base_m in ARM64_DIV_OPS:
        if record_violations:
            counters["div_total"] += 1
        dst = norm_arm64_reg(ops[0]) if ops else None
        srcs = [r for op in ops[1:] for r in extract_arm64_regs(op)]
        tainted = [r for r in srcs if r in sec]
        if tainted and record_violations:
            violations.append(
                Violation("CT-DIV", ins.raw, m, ins.address, f"Variable-latency {m} on secret operand", tainted)
            )
        if dst and dst != "zero":
            if tainted:
                sec.add(dst)
            else:
                sec.discard(dst)
        return

    # Flag-setting comparisons
    if base_m in ARM64_FLAG_ONLY:
        srcs = [r for op in ops for r in extract_arm64_regs(op)]
        if any(r in sec for r in srcs):
            sec.add("FLAGS")
        else:
            sec.discard("FLAGS")
        return

    # Conditional select / cset (constant-time on ISA, propagates taint)
    if base_m in ARM64_SELECT_OPS:
        if record_violations:
            counters["ct_select_count"] += 1
        if base_m in ("ccmp", "ccmn"):
            srcs = [r for op in ops for r in extract_arm64_regs(op)]
            if "FLAGS" in sec or any(r in sec for r in srcs):
                sec.add("FLAGS")
            else:
                sec.discard("FLAGS")
            return
        dst = norm_arm64_reg(ops[0]) if ops else None
        srcs = [r for op in ops[1:] for r in extract_arm64_regs(op)]
        if dst and dst != "zero":
            if "FLAGS" in sec or any(r in sec for r in srcs):
                sec.add(dst)
            else:
                sec.discard(dst)
        return

    # Loads
    if base_m in ARM64_LOAD_OPS:
        mem_idx = 2 if base_m in ("ldp", "ldnp") else 1
        if len(ops) <= mem_idx:
            return
        dsts = [norm_arm64_reg(o) for o in ops[:mem_idx]]
        mem_expr = ",".join(ops[mem_idx:])
        addr_regs = extract_arm64_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(
                Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent memory load address ({tainted_addr})", tainted_addr)
            )
        slot = _mem_slot_key(mem_expr, "arm64")
        loaded_sec = False
        loaded_ptr = False
        if slot:
            if slot in sec:
                loaded_sec = True
            if slot in ptr_sec:
                loaded_ptr = True
        if any(r in ptr_sec for r in addr_regs):
            loaded_sec = True
        b_reg, b_off = _extract_base_and_offset(mem_expr, "arm64")
        if b_reg and b_reg in fmap and b_off in fmap[b_reg]:
            loaded_ptr = True
        for d in dsts:
            if not d or d == "zero":
                continue
            fmap.pop(d, None)
            if loaded_sec:
                sec.add(d)
                ptr_sec.discard(d)
            elif loaded_ptr:
                ptr_sec.add(d)
                sec.discard(d)
            else:
                sec.discard(d)
                ptr_sec.discard(d)
        return

    # Stores
    if base_m in ARM64_STORE_OPS:
        mem_idx = 2 if base_m in ("stp", "stnp") else 1
        if len(ops) <= mem_idx:
            return
        vals = [norm_arm64_reg(o) for o in ops[:mem_idx]]
        mem_expr = ",".join(ops[mem_idx:])
        addr_regs = extract_arm64_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(
                Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent memory store address ({tainted_addr})", tainted_addr)
            )
        slot = _mem_slot_key(mem_expr, "arm64")
        if slot:
            if record_violations and any(v in sec for v in vals if v):
                counters["stack_spills"] += 1
            if any(v in sec for v in vals if v):
                sec.add(slot)
                ptr_sec.discard(slot)
            elif any(v in ptr_sec for v in vals if v):
                ptr_sec.add(slot)
                sec.discard(slot)
            else:
                sec.discard(slot)
                ptr_sec.discard(slot)
        return

    # General data-processing instruction: dst = ops[0], srcs = ops[1:]
    if not ops:
        return
    dst = norm_arm64_reg(ops[0].split(".")[0])
    srcs = [r for op in ops[1:] for r in extract_arm64_regs(op)]

    # Self-XOR / self-SUB zeroes register
    if base_m in ("eor", "sub", "subs") and len(ops) == 3:
        s1 = norm_arm64_reg(ops[1].split(".")[0])
        s2 = norm_arm64_reg(ops[2].split(".")[0])
        if s1 and s1 == s2:
            if dst:
                sec.discard(dst)
                ptr_sec.discard(dst)
            if base_m.endswith("s"):
                sec.discard("FLAGS")
            return

    src_is_sec = any(r in sec for r in srcs)
    src_is_ptr = any(r in ptr_sec for r in srcs) and not src_is_sec
    if base_m in ("adc", "adcs", "sbc", "sbcs", "ngc", "ngcs") and "FLAGS" in sec:
        src_is_sec = True

    if dst and dst != "zero":
        if base_m == "mov" and len(ops) == 2:
            src0 = norm_arm64_reg(ops[1].split(".")[0])
            if src0 and src0 in fmap:
                fmap[dst] = set(fmap[src0])
            else:
                fmap.pop(dst, None)
        else:
            fmap.pop(dst, None)
        if src_is_sec:
            sec.add(dst)
            ptr_sec.discard(dst)
        elif src_is_ptr and base_m in ("mov", "add", "sub", "adrp", "adr"):
            ptr_sec.add(dst)
            sec.discard(dst)
        else:
            sec.discard(dst)
            ptr_sec.discard(dst)

    # Instructions ending with 's' (adds, subs, ands, bics, negs) update NZCV flags.
    if base_m in ("adds", "subs", "ands", "bics", "negs", "adcs", "sbcs"):
        if src_is_sec:
            sec.add("FLAGS")
        else:
            sec.discard("FLAGS")


def _slot_in_ranges(slot_key: str, ranges: set[tuple[str, int, int]]) -> bool:
    """Return True if canonical stack/global slot falls inside any secret byte interval."""
    if not ranges or not slot_key.startswith("stack:"):
        return False
    parts = slot_key.split(":")
    if len(parts) != 3:
        return False
    base = parts[1]
    try:
        off = int(parts[2])
    except ValueError:
        return False
    for rb, rlo, rhi in ranges:
        if rb == base and rlo <= off < rhi:
            return True
    return False


def _addr_in_ranges(addr: tuple[str, int], ranges: set[tuple[str, int, int]]) -> bool:
    base, off = addr
    for rb, rlo, rhi in ranges:
        if rb == base and rlo <= off < rhi:
            return True
    return False


def _step_x86(
    ins: Instruction,
    arch: str,
    sec: set[str],
    ptr_sec: set[str],
    record_violations: bool,
    violations: list[Violation],
    counters: dict[str, int],
    esp_delta: int = 0,
    addr_map: dict[str, tuple[str, int]] | None = None,
    sec_ranges: set[tuple[str, int, int]] | None = None,
    field_map: dict[str, set[int]] | None = None,
    inline_field_map: dict[str, set[tuple[int, int]]] | None = None,
) -> int:
    m = ins.mnemonic
    ops = ins.operands
    ptr_sz = 4 if arch == "i586" else 8
    amap = addr_map if addr_map is not None else {}
    sranges = sec_ranges if sec_ranges is not None else set()
    fmap = field_map if field_map is not None else {}
    ifmap = inline_field_map if inline_field_map is not None else {}

    def _slot_taint(slot_k: str) -> tuple[bool, bool]:
        if slot_k in sec or _slot_in_ranges(slot_k, sranges):
            return True, False
        if slot_k in ptr_sec:
            return False, True
        return False, False

    def _eval_src(op: str) -> tuple[bool, bool, tuple[str, int] | None]:
        if _is_x86_mem(op):
            slot = _mem_slot_key(op, arch, esp_delta)
            if slot:
                ss, sp = _slot_taint(slot)
                return ss, sp, amap.get(slot)
            regs = extract_x86_regs(op)
            if any(r in sec for r in regs):
                return True, False, None
            if any(r in ptr_sec for r in regs):
                return True, False, None
            return False, False, None
        # Global immediate address ($0x804...)
        m_imm = re.fullmatch(r"\$(0x[0-9a-f]+|\d+)", op.strip(), re.I)
        if m_imm:
            val = int(m_imm.group(1), 0)
            gkey = f"global:{val}"
            if gkey in sec or _addr_in_ranges(("global", val), sranges):
                return False, True, ("global", val)
            return False, False, ("global", val) if val >= 0x10000 else None
        r = norm_x86_reg(op)
        if r:
            return (r in sec), (r in ptr_sec), amap.get(r)
        return False, False, None

    # Track stack pointer delta AND propagate taint/addresses across push/pop/leave
    if m in ("pushl", "pushq", "push"):
        s_sec, s_ptr, s_addr = _eval_src(ops[0]) if ops else (False, False, None)
        new_delta = esp_delta + ptr_sz
        slot_k = f"stack:rsp:{-new_delta}"
        if s_sec:
            sec.add(slot_k)
            ptr_sec.discard(slot_k)
        elif s_ptr:
            ptr_sec.add(slot_k)
            sec.discard(slot_k)
        else:
            sec.discard(slot_k)
            ptr_sec.discard(slot_k)
        if s_addr is not None:
            amap[slot_k] = s_addr
        else:
            amap.pop(slot_k, None)
        return new_delta
    if m in ("popl", "popq", "pop"):
        slot_k = f"stack:rsp:{-esp_delta}"
        dst_r = norm_x86_reg(ops[0]) if ops else None
        if dst_r:
            ss, sp = _slot_taint(slot_k)
            if ss:
                sec.add(dst_r)
                ptr_sec.discard(dst_r)
            elif sp:
                ptr_sec.add(dst_r)
                sec.discard(dst_r)
            else:
                sec.discard(dst_r)
                ptr_sec.discard(dst_r)
            if slot_k in amap:
                amap[dst_r] = amap[slot_k]
            else:
                amap.pop(dst_r, None)
        return max(0, esp_delta - ptr_sz)
    if m in ("leave", "leavel", "leaveq"):
        return 0
    if m in ("subl", "subq", "sub") and len(ops) == 2 and ops[1].lower() in ("%esp", "%rsp"):
        m_imm = re.fullmatch(r"\$(-?(?:0x)?[0-9a-f]+)", ops[0], re.I)
        if m_imm:
            return esp_delta + int(m_imm.group(1), 0)
    if m in ("addl", "addq", "add") and len(ops) == 2 and ops[1].lower() in ("%esp", "%rsp"):
        m_imm = re.fullmatch(r"\$(-?(?:0x)?[0-9a-f]+)", ops[0], re.I)
        if m_imm:
            return max(0, esp_delta - int(m_imm.group(1), 0))
    if m in ("andl", "andq", "and") and len(ops) == 2 and ops[1].lower() in ("%esp", "%rsp"):
        return esp_delta

    # Conditional branch
    if m in X86_COND_BRANCHES:
        if record_violations:
            counters["branch_total"] += 1
        if m in ("jcxz", "jecxz", "jrcxz"):
            if "rcx" in sec and record_violations:
                violations.append(Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent {m} on rcx", ["rcx"]))
        elif "FLAGS" in sec and record_violations:
            violations.append(
                Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent branch {m} on tainted EFLAGS", ["FLAGS"])
            )
        return esp_delta

    if m in ("jmp", "jmpq", "jmpl", "ret", "retq", "retl", "nop", "nopl", "nopw", "ud2", "endbr64", "cltd", "cdq", "cqto"):
        if m in ("cltd", "cdq", "cqto"):
            if "rax" in sec:
                sec.add("rdx")
            else:
                sec.discard("rdx")
        return esp_delta

    if m in ("call", "callq", "calll"):
        tgt = ops[0] if ops else ""
        if any(k in tgt for k in ("udiv", "divsi", "divdi", "modsi")) and record_violations:
            counters["div_total"] += 1
            violations.append(Violation("CT-DIV", ins.raw, m, ins.address, f"Division helper call {tgt}", ["stack/args"]))
        if ops and ops[0].startswith("*"):
            t = [r for r in extract_x86_regs(ops[0]) if r in sec]
            if t and record_violations:
                violations.append(Violation("CT-BRANCH", ins.raw, m, ins.address, "Indirect call through tainted register", t))
        return esp_delta

    # Variable-latency FP division / square-root (e.g. divsd/vdivsd/sqrtsd — FN-DSA/Falcon timing)
    if m in X86_FP_DIV_OPS and len(ops) >= 2:
        if record_violations:
            counters["div_total"] += 1
        dst_r = norm_x86_reg(ops[-1])
        tainted: list[str] = []
        for op in ops:
            for r in extract_x86_regs(op):
                if r in sec and r not in tainted:
                    tainted.append(r)
            if _is_x86_mem(op):
                slot = _mem_slot_key(op, arch, esp_delta)
                if slot and (slot in sec or _slot_in_ranges(slot, sranges)):
                    tainted.append(slot)
        if tainted and record_violations:
            violations.append(
                Violation("CT-DIV", ins.raw, m, ins.address, f"Variable-latency floating-point {m} on secret operand", tainted)
            )
        if dst_r:
            if tainted:
                sec.add(dst_r)
                ptr_sec.discard(dst_r)
            else:
                sec.discard(dst_r)
        return esp_delta

    # Variable-latency division (div/idiv uses implicit rax/rdx + operand)
    if m in X86_DIV_OPS:
        if record_violations:
            counters["div_total"] += 1
        op_regs = extract_x86_regs(ops[0]) if ops else []
        slot = _mem_slot_key(ops[0], arch, esp_delta) if (ops and _is_x86_mem(ops[0])) else None
        tainted = [r for r in (op_regs + ["rax", "rdx"]) if r in sec]
        if slot and slot in sec:
            tainted.append(slot)
        if tainted and record_violations:
            violations.append(Violation("CT-DIV", ins.raw, m, ins.address, f"Variable-latency {m} on secret operand", tainted))
        if tainted:
            sec.add("rax")
            sec.add("rdx")
        return esp_delta

    # Check memory operand addresses (except lea, which computes an address without dereferencing)
    is_lea = m.startswith("lea")
    if not is_lea:
        for op in ops:
            if _is_x86_mem(op):
                addr_regs = extract_x86_regs(op)
                tainted_addr = [r for r in addr_regs if r in sec]
                if tainted_addr and record_violations:
                    violations.append(
                        Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent memory address in {op}", tainted_addr)
                    )

    # Helper to test if an AT&T operand reads secret or ptr_to_secret
    def op_state(op: str) -> tuple[bool, bool]:
        if _is_x86_mem(op):
            slot = _mem_slot_key(op, arch, esp_delta)
            if slot:
                ss, sp = _slot_taint(slot)
                if is_lea:
                    # Taking the address of a stack slot yields a public pointer to that slot's content
                    return False, ss
                return ss, sp
            regs = extract_x86_regs(op)
            if any(r in sec for r in regs):
                return True, False
            if any(r in ptr_sec for r in regs):
                # Reading memory through a pointer-to-secret yields secret data (unless lea)
                return (not is_lea), is_lea
            if not is_lea and fmap:
                b_reg, b_off = _extract_base_and_offset(op, arch)
                if b_reg and b_reg in fmap and b_off in fmap[b_reg]:
                    return False, True
            if ifmap:
                b_reg, b_off = _extract_base_and_offset(op, arch)
                if b_reg and b_reg in ifmap and any(lo <= b_off < hi for lo, hi in ifmap[b_reg]):
                    return (not is_lea), is_lea
            return False, False
        # Absolute memory reference (e.g. movzbl 0x804b040, %eax)
        m_abs = re.fullmatch(r"(0x[0-9a-f]+)", op.strip(), re.I)
        if m_abs:
            val = int(m_abs.group(1), 0)
            if _addr_in_ranges(("global", val), sranges):
                return True, False
        r = norm_x86_reg(op)
        if r:
            return (r in sec), (r in ptr_sec)
        return False, False

    # Comparisons (cmp / test): only update FLAGS
    if m in X86_CMP_OPS:
        if any(op_state(op)[0] for op in ops):
            sec.add("FLAGS")
        else:
            sec.discard("FLAGS")
        return esp_delta

    # setcc (sets destination byte from FLAGS — constant-time)
    if m.startswith("set") and len(ops) == 1:
        if record_violations:
            counters["ct_select_count"] += 1
        dst_r = norm_x86_reg(ops[0])
        dst_s = _mem_slot_key(ops[0], arch, esp_delta) if _is_x86_mem(ops[0]) else None
        key = dst_r or dst_s
        if key:
            if "FLAGS" in sec:
                sec.add(key)
                ptr_sec.discard(key)
            else:
                sec.discard(key)
        return esp_delta

    # cmovcc (AT&T: cmovcc src, dst — constant-time select!)
    if m.startswith("cmov") and len(ops) == 2:
        if record_violations:
            counters["ct_select_count"] += 1
        s_sec, s_ptr = op_state(ops[0])
        d_sec, d_ptr = op_state(ops[1])
        dst = norm_x86_reg(ops[1])
        if dst:
            if "FLAGS" in sec or s_sec or d_sec:
                sec.add(dst)
                ptr_sec.discard(dst)
            elif s_ptr or d_ptr:
                ptr_sec.add(dst)
                sec.discard(dst)
        return esp_delta

    # Unary ops: neg, not, inc, dec, bswap
    if len(ops) == 1:
        s_sec, _ = op_state(ops[0])
        if m.startswith(("neg", "inc", "dec", "mul", "imul")):
            if s_sec:
                sec.add("FLAGS")
                if m.startswith(("mul", "imul")):
                    sec.add("rax")
                    sec.add("rdx")
            else:
                sec.discard("FLAGS")
        return esp_delta

    # 2- or 3-operand AT&T instructions: last operand is destination
    if len(ops) >= 2:
        dst_op = ops[-1]
        src_ops = ops[:-1]
        dst_r = norm_x86_reg(dst_op)
        dst_s = _mem_slot_key(dst_op, arch, esp_delta) if _is_x86_mem(dst_op) else None
        dst_key = dst_r or dst_s

        # Self-xor / self-sub zeroes register & flags (e.g. xorl %eax, %eax)
        if m.startswith(("xor", "pxor", "vpxor", "sub")) and len(ops) == 2:
            r0 = norm_x86_reg(ops[0])
            r1 = norm_x86_reg(ops[1])
            if r0 and r0 == r1:
                sec.discard(r1)
                ptr_sec.discard(r1)
                if m.startswith(("xor", "sub")):
                    sec.discard("FLAGS")
                return esp_delta

        # Moves & lea overwrite destination; read-modify-write ALU ops combine src + dst
        is_overwrite = (
            m.startswith(("mov", "pmov", "vmov", "lea", "pshuf", "vpshuf", "punpck", "shuf"))
            or len(ops) == 3
        )
        in_ops = src_ops if is_overwrite else ops
        any_sec = False
        any_ptr = False
        for op in in_ops:
            o_sec, o_ptr = op_state(op)
            any_sec = any_sec or o_sec
            any_ptr = any_ptr or o_ptr
        if m.startswith(("adc", "sbb")) and "FLAGS" in sec:
            any_sec = True

        if dst_s and any_sec and record_violations:
            counters["stack_spills"] += 1

        if dst_key:
            if any_sec:
                sec.add(dst_key)
                ptr_sec.discard(dst_key)
            elif any_ptr and (is_lea or m.startswith(("mov", "add", "sub"))):
                ptr_sec.add(dst_key)
                sec.discard(dst_key)
            else:
                sec.discard(dst_key)
                ptr_sec.discard(dst_key)

            # Track symbolic stack/global pointer addresses and struct-field taint maps
            src_k0 = (
                norm_x86_reg(src_ops[0])
                or (_mem_slot_key(src_ops[0], arch, esp_delta) if _is_x86_mem(src_ops[0]) else None)
            ) if len(src_ops) == 1 else None
            if is_lea and len(src_ops) == 1:
                slot_s = _mem_slot_key(src_ops[0], arch, esp_delta)
                if slot_s and slot_s.startswith("stack:"):
                    parts_s = slot_s.split(":")
                    amap[dst_key] = (parts_s[1], int(parts_s[2]))
                else:
                    amap.pop(dst_key, None)
                fmap.pop(dst_key, None)
                ifmap.pop(dst_key, None)
            elif m.startswith("mov") and len(src_ops) == 1:
                _, _, s_addr = _eval_src(src_ops[0])
                if s_addr is not None:
                    amap[dst_key] = s_addr
                else:
                    amap.pop(dst_key, None)
                if src_k0 and src_k0 in fmap:
                    fmap[dst_key] = set(fmap[src_k0])
                else:
                    fmap.pop(dst_key, None)
                if src_k0 and src_k0 in ifmap:
                    ifmap[dst_key] = set(ifmap[src_k0])
                else:
                    ifmap.pop(dst_key, None)
            elif m.startswith("add") and len(src_ops) == 1:
                m_imm = re.fullmatch(r"\$(-?(?:0x)?[0-9a-f]+)", src_ops[0].strip(), re.I)
                imm_v = int(m_imm.group(1), 0) if m_imm else None
                if imm_v is not None and dst_key in amap:
                    b0, o0 = amap[dst_key]
                    amap[dst_key] = (b0, o0 + imm_v)
                else:
                    amap.pop(dst_key, None)
                if imm_v is not None and dst_key in ifmap and any(lo <= imm_v < hi for lo, hi in ifmap[dst_key]):
                    ptr_sec.add(dst_key)
                    sec.discard(dst_key)
                    ifmap.pop(dst_key, None)
                elif imm_v is not None and dst_key in ifmap:
                    shifted = {(lo - imm_v, hi - imm_v) for lo, hi in ifmap[dst_key] if hi > imm_v}
                    if shifted:
                        ifmap[dst_key] = shifted
                    else:
                        ifmap.pop(dst_key, None)
                else:
                    ifmap.pop(dst_key, None)
                fmap.pop(dst_key, None)
            else:
                amap.pop(dst_key, None)
                fmap.pop(dst_key, None)
                ifmap.pop(dst_key, None)

        # Arithmetic / bitwise x86 instructions update EFLAGS
        if m.startswith(("add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "shr", "sar", "sal", "ror", "rol", "imul", "neg")):
            if any_sec:
                sec.add("FLAGS")
            else:
                sec.discard("FLAGS")
    return esp_delta


def _armv7_split_cond(mnem: str) -> tuple[str, str | None]:
    """Split ARMv7 mnemonic into (base, cond_suffix_or_None)."""
    if mnem in ("cmp", "cmn", "tst", "teq", "mov", "mvn", "add", "sub", "rsb", "and", "orr", "eor", "bic",
                "lsl", "lsr", "asr", "ror", "mul", "mla", "umull", "smull", "ldr", "ldrb", "ldrh",
                "str", "strb", "strh", "push", "pop", "bx", "bl", "blx", "b", "uxtb", "uxth", "sxtb", "sxth",
                "clz", "rbit", "rev", "bfi", "ubfx", "sbfx", "movw", "movt", "udiv", "sdiv", "nop"):
        return mnem, None
    # Handle flag-setting 's' suffix (adds, subs, ands, orrs, eors, lsls, lsrs, asrs, movs, rsbs)
    if mnem.endswith("s") and mnem[:-1] in ("add", "sub", "rsb", "and", "orr", "eor", "bic", "mov", "mvn", "lsl", "lsr", "asr", "mul", "adc", "sbc"):
        return mnem, None
    for c in ARMV7_COND_CODES:
        if mnem.endswith(c) and len(mnem) > len(c):
            base = mnem[:-len(c)]
            if base in ("b", "bx", "bl", "blx", "mov", "mvn", "movw", "add", "sub", "rsb", "and", "orr", "eor",
                        "bic", "ldr", "ldrb", "ldrh", "str", "strb", "strh", "cmp", "tst", "lsl", "lsr", "asr", "pop", "push"):
                return base, c
    return mnem, None


def _step_armv7(
    ins: Instruction,
    sec: set[str],
    ptr_sec: set[str],
    record_violations: bool,
    violations: list[Violation],
    counters: dict[str, int],
    sp_delta: int = 0,
    addr_map: dict[str, tuple[str, int]] | None = None,
    sec_ranges: set[tuple[str, int, int]] | None = None,
) -> int:
    m = ins.mnemonic
    ops = ins.operands
    base, cond = _armv7_split_cond(m)
    amap = addr_map if addr_map is not None else {}
    sranges = sec_ranges if sec_ranges is not None else set()

    # Conditional branch / conditional return
    if m in ARMV7_COND_BRANCHES or (base in ("b", "bx") and cond is not None):
        if record_violations:
            counters["branch_total"] += 1
        if m in ("cbz", "cbnz"):
            r = norm_armv7_reg(ops[0]) if ops else None
            if r and r in sec and record_violations:
                violations.append(Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent {m} on {r}", [r]))
        elif "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent branch {m} on tainted CPSR flags", ["FLAGS"]))
        return sp_delta

    if base == "push":
        n_regs = len(extract_armv7_regs(",".join(ops)))
        return sp_delta + 4 * max(1, n_regs)
    if base == "pop" and cond is None:
        n_regs = len(extract_armv7_regs(",".join(ops)))
        return max(0, sp_delta - 4 * max(1, n_regs))
    if base in ("b", "bx", "nop"):
        return sp_delta
    if base == "pop" and cond is not None and any("pc" in o.lower() for o in ops):
        if record_violations:
            counters["branch_total"] += 1
        if "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-BRANCH", ins.raw, m, ins.address, f"Secret-dependent conditional return {m}", ["FLAGS"]))
        return sp_delta

    # Track sp adjustments: sub sp, sp, #N / add sp, sp, #N
    if base in ("sub", "add") and len(ops) == 3 and norm_armv7_reg(ops[0]) == "sp" and norm_armv7_reg(ops[1]) == "sp":
        m_imm = re.fullmatch(r"#?(-?(?:0x)?[0-9a-f]+)", ops[2].strip(), re.I)
        if m_imm:
            delta = int(m_imm.group(1), 0)
            return (sp_delta + delta) if base == "sub" else max(0, sp_delta - delta)

    # Calls (including __aeabi_uidiv division helper!)
    if base in ("bl", "blx"):
        tgt = (ops[0] if ops else "") + " " + ins.raw
        tainted_args = [f"r{i}" for i in range(4) if f"r{i}" in sec]
        if any(h in tgt for h in ARMV7_DIV_HELPERS) and tainted_args:
            if record_violations:
                counters["div_total"] += 1
                violations.append(Violation("CT-DIV", ins.raw, m, ins.address, f"Software division helper {ops[0] if ops else ''} on secret operand", tainted_args))
            sec.add("r0")
        return sp_delta

    # Hardware division
    if base in ARMV7_DIV_OPS:
        if record_violations:
            counters["div_total"] += 1
        dst = norm_armv7_reg(ops[0]) if ops else None
        srcs = [r for op in ops[1:] for r in extract_armv7_regs(op)]
        tainted = [r for r in srcs if r in sec]
        if tainted and record_violations:
            violations.append(Violation("CT-DIV", ins.raw, m, ins.address, f"Variable-latency {m} on secret operand", tainted))
        if dst:
            if tainted:
                sec.add(dst)
            else:
                sec.discard(dst)
            amap.pop(dst, None)
        return sp_delta

    # Comparisons
    if base in ("cmp", "cmn", "tst", "teq"):
        srcs = [r for op in ops for r in extract_armv7_regs(op)]
        if any(r in sec for r in srcs) or (cond is not None and "FLAGS" in sec):
            sec.add("FLAGS")
        else:
            sec.discard("FLAGS")
        return sp_delta

    # Multi-register loads/stores (ldm/ldmia/ldmib/ldmda/ldmdb/stm/stmia/stmib/stmda/stmdb)
    if base.startswith(("ldm", "stm")) and len(ops) >= 2:
        base_r = norm_armv7_reg(ops[0])
        reg_list = extract_armv7_regs(",".join(ops[1:]))
        if base_r and base_r in sec and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent {m} base address ({base_r})", [base_r]))
        if cond is not None and "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-predicated conditional {m}", ["FLAGS"]))
        if base.startswith("ldm"):
            loaded_sec = (base_r in ptr_sec) if base_r else False
            for r in reg_list:
                if r == "sp":
                    continue
                if loaded_sec:
                    sec.add(r)
                    ptr_sec.discard(r)
                else:
                    sec.discard(r)
                    ptr_sec.discard(r)
                amap.pop(r, None)
        return sp_delta

    # Dual-register loads/stores (ldrd / strd)
    if base in ("ldrd", "strd") and len(ops) >= 3:
        r_list = [norm_armv7_reg(ops[0]), norm_armv7_reg(ops[1])]
        mem_expr = ",".join(ops[2:])
        addr_regs = extract_armv7_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent {m} address ({tainted_addr})", tainted_addr))
        if cond is not None and "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-predicated conditional {m}", ["FLAGS"]))
        slot = _mem_slot_key(mem_expr, "armv7", sp_delta)
        if base == "ldrd":
            loaded_sec = (bool(slot) and (slot in sec or _slot_in_ranges(slot, sranges))) or any(r in ptr_sec for r in addr_regs)
            for d in r_list:
                if not d:
                    continue
                if loaded_sec:
                    sec.add(d)
                    ptr_sec.discard(d)
                else:
                    sec.discard(d)
                    ptr_sec.discard(d)
                amap.pop(d, None)
        elif slot:
            if any(v in sec for v in r_list if v):
                if record_violations:
                    counters["stack_spills"] += 1
                sec.add(slot)
                ptr_sec.discard(slot)
        return sp_delta

    # Single-register Loads / Stores
    if base in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "vldr"):
        if len(ops) < 2:
            return sp_delta
        dst = norm_armv7_reg(ops[0])
        mem_expr = ",".join(ops[1:])
        # Post-indexed stack pop `ldr pc, [sp], #4`
        if dst == "pc" and "sp" in mem_expr.lower():
            return sp_delta
        addr_regs = extract_armv7_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent load address ({tainted_addr})", tainted_addr))
        if cond is not None and "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-predicated conditional load {m}", ["FLAGS"]))
        slot = _mem_slot_key(mem_expr, "armv7", sp_delta)
        loaded_sec = (bool(slot) and (slot in sec or _slot_in_ranges(slot, sranges))) or any(r in ptr_sec for r in addr_regs)
        loaded_ptr = (slot in ptr_sec if slot else False) and not loaded_sec
        if dst:
            if loaded_sec:
                sec.add(dst)
                ptr_sec.discard(dst)
            elif loaded_ptr:
                ptr_sec.add(dst)
                sec.discard(dst)
            else:
                sec.discard(dst)
                ptr_sec.discard(dst)
            if slot and slot in amap:
                amap[dst] = amap[slot]
            else:
                amap.pop(dst, None)
        return sp_delta

    if base in ("str", "strb", "strh", "vstr"):
        if len(ops) < 2:
            return sp_delta
        val = norm_armv7_reg(ops[0])
        mem_expr = ",".join(ops[1:])
        # Pre-indexed stack push `str lr, [sp, #-0x4]!`
        new_sp = sp_delta
        if "sp" in mem_expr.lower() and mem_expr.strip().endswith("!"):
            m_pre = re.search(r"#(-?(?:0x)?[0-9a-f]+)", mem_expr, re.I)
            if m_pre:
                delta = int(m_pre.group(1), 0)
                if delta < 0:
                    new_sp = sp_delta + (-delta)
        addr_regs = extract_armv7_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-dependent store address ({tainted_addr})", tainted_addr))
        if cond is not None and "FLAGS" in sec and record_violations:
            violations.append(Violation("CT-MEM", ins.raw, m, ins.address, f"Secret-predicated conditional store {m}", ["FLAGS"]))
        slot = _mem_slot_key(mem_expr, "armv7", new_sp)
        if slot:
            if val in sec:
                if record_violations:
                    counters["stack_spills"] += 1
                sec.add(slot)
                ptr_sec.discard(slot)
            elif val in ptr_sec:
                ptr_sec.add(slot)
                sec.discard(slot)
            else:
                sec.discard(slot)
                ptr_sec.discard(slot)
            if val and val in amap:
                amap[slot] = amap[val]
            else:
                amap.pop(slot, None)
        return new_sp

    # Predicated data-processing move/ALU (e.g. moveq, addne)
    if not ops:
        return sp_delta
    dst = norm_armv7_reg(ops[0])
    srcs = [r for op in ops[1:] for r in extract_armv7_regs(op)]
    if cond is not None and record_violations:
        counters["ct_select_count"] += 1

    # Track stack pointer address derivations: `mov r0, sp`, `add r0, sp, #12`, `sub r0, fp, #16`
    if cond is None and dst and base in ("mov", "add", "sub"):
        src0 = norm_armv7_reg(ops[1]) if len(ops) >= 2 else None
        if base == "mov" and src0 == "sp":
            addr = ("sp", -sp_delta)
            amap[dst] = addr
            if _addr_in_ranges(addr, sranges):
                ptr_sec.add(dst)
                sec.discard(dst)
                return sp_delta
        elif base in ("add", "sub") and src0 in ("sp", "r11", "fp") and len(ops) == 3:
            m_imm = re.fullmatch(r"#?(-?(?:0x)?[0-9a-f]+)", ops[2].strip(), re.I)
            if m_imm:
                imm = int(m_imm.group(1), 0)
                signed = imm if base == "add" else -imm
                if src0 == "sp":
                    addr = ("sp", signed - sp_delta)
                else:
                    addr = ("fp", signed)
                amap[dst] = addr
                if _addr_in_ranges(addr, sranges):
                    ptr_sec.add(dst)
                    sec.discard(dst)
                    return sp_delta
        elif base == "mov" and src0 and src0 in amap:
            amap[dst] = amap[src0]
        else:
            amap.pop(dst, None)

    # Self-eor / self-sub zeroes register when unpredicated
    if cond is None and base in ("eor", "eors", "sub", "subs") and len(ops) == 3:
        if norm_armv7_reg(ops[1]) == norm_armv7_reg(ops[2]) and norm_armv7_reg(ops[1]):
            if dst:
                sec.discard(dst)
                ptr_sec.discard(dst)
            if base.endswith("s"):
                sec.discard("FLAGS")
            return sp_delta

    src_sec = any(r in sec for r in srcs) or (cond is not None and "FLAGS" in sec)
    src_ptr = any(r in ptr_sec for r in srcs) and not src_sec

    if dst:
        if cond is not None:
            if src_sec or dst in sec:
                sec.add(dst)
                ptr_sec.discard(dst)
            elif src_ptr:
                ptr_sec.add(dst)
        else:
            if src_sec:
                sec.add(dst)
                ptr_sec.discard(dst)
            elif src_ptr and base in ("mov", "add", "sub", "adds", "subs"):
                ptr_sec.add(dst)
                sec.discard(dst)
            else:
                sec.discard(dst)
                ptr_sec.discard(dst)

    if base.endswith("s") and base not in ("lsrs", "lsls", "asrs") or base in ("adds", "subs", "rsbs", "ands", "orrs", "eors", "bics", "movs", "mvns", "lsrs", "lsls", "asrs"):
        if src_sec:
            sec.add("FLAGS")
        else:
            sec.discard("FLAGS")
    return sp_delta


def _step_riscv64(
    ins: Instruction,
    sec: set[str],
    ptr_sec: set[str],
    record_violations: bool,
    violations: list[Violation],
    counters: dict[str, int],
) -> None:
    m = ins.mnemonic
    ops = ins.operands

    # Conditional branches compare register(s) directly (no condition flags register)
    if m in RISCV_COND_BRANCHES:
        if record_violations:
            counters["branch_total"] += 1
        cmp_ops = ops[:-1] if len(ops) >= 2 else ops
        srcs = [r for op in cmp_ops for r in extract_riscv_regs(op)]
        tainted = [r for r in srcs if r in sec]
        if tainted and record_violations:
            violations.append(
                Violation(
                    "CT-BRANCH", ins.raw, m, ins.address,
                    f"Secret-dependent branch {m} on {tainted}", tainted,
                    ins.source_file, ins.source_line, ins.source_col,
                    remediation_for_violation("CT-BRANCH", "riscv64", m),
                )
            )
        return

    if m in ("j", "ret", "nop", "fence", "ebreak"):
        return

    if m in ("call", "jal", "jalr", "jr", "tail"):
        tgt = ops[-1] if ops else ""
        tainted_args = [f"x{i}" for i in range(10, 18) if f"x{i}" in sec]
        if any(k in tgt for k in ("div", "mod")) and tainted_args and record_violations:
            counters["div_total"] += 1
            violations.append(
                Violation(
                    "CT-DIV", ins.raw, m, ins.address,
                    f"Call to division helper {tgt} with tainted arg", tainted_args,
                    ins.source_file, ins.source_line, ins.source_col,
                    remediation_for_violation("CT-DIV", "riscv64", m),
                )
            )
        elif m in ("jalr", "jr") and ops:
            reg_t = [r for r in extract_riscv_regs(ops[-1]) if r in sec]
            if reg_t and record_violations:
                violations.append(
                    Violation(
                        "CT-BRANCH", ins.raw, m, ins.address,
                        f"Indirect jump/call {m} through secret-tainted register", reg_t,
                        ins.source_file, ins.source_line, ins.source_col,
                        remediation_for_violation("CT-BRANCH", "riscv64", m),
                    )
                )
        return

    # Variable-latency hardware division / remainder
    if m in RISCV_DIV_OPS:
        if record_violations:
            counters["div_total"] += 1
        dst = norm_riscv_reg(ops[0]) if ops else None
        srcs = [r for op in ops[1:] for r in extract_riscv_regs(op)]
        tainted = [r for r in srcs if r in sec]
        if tainted and record_violations:
            violations.append(
                Violation(
                    "CT-DIV", ins.raw, m, ins.address,
                    f"Variable-latency {m} on secret operand", tainted,
                    ins.source_file, ins.source_line, ins.source_col,
                    remediation_for_violation("CT-DIV", "riscv64", m),
                )
            )
        if dst and dst != "x0":
            if tainted:
                sec.add(dst)
                ptr_sec.discard(dst)
            else:
                sec.discard(dst)
                ptr_sec.discard(dst)
        return

    # Zicond constant-time conditional zero (czero.eqz / czero.nez)
    if m in RISCV_SELECT_OPS:
        if record_violations:
            counters["ct_select_count"] += 1
        dst = norm_riscv_reg(ops[0]) if ops else None
        srcs = [r for op in ops[1:] for r in extract_riscv_regs(op)]
        if dst and dst != "x0":
            if any(r in sec for r in srcs):
                sec.add(dst)
                ptr_sec.discard(dst)
            else:
                sec.discard(dst)
                ptr_sec.discard(dst)
        return

    # Loads: lw rd, off(rs1)
    if m in RISCV_LOAD_OPS and len(ops) >= 2:
        dst = norm_riscv_reg(ops[0])
        mem_expr = ops[1]
        addr_regs = extract_riscv_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(
                Violation(
                    "CT-MEM", ins.raw, m, ins.address,
                    f"Secret-dependent load address ({tainted_addr})", tainted_addr,
                    ins.source_file, ins.source_line, ins.source_col,
                    remediation_for_violation("CT-MEM", "riscv64", m),
                )
            )
        slot = _mem_slot_key(mem_expr, "riscv64")
        loaded_sec = (slot in sec if slot else False) or any(r in ptr_sec for r in addr_regs)
        loaded_ptr = (slot in ptr_sec if slot else False) and not loaded_sec
        if dst and dst != "x0":
            if loaded_sec:
                sec.add(dst)
                ptr_sec.discard(dst)
            elif loaded_ptr:
                ptr_sec.add(dst)
                sec.discard(dst)
            else:
                sec.discard(dst)
                ptr_sec.discard(dst)
        return

    # Stores: sw rs2, off(rs1)
    if m in RISCV_STORE_OPS and len(ops) >= 2:
        val = norm_riscv_reg(ops[0])
        mem_expr = ops[1]
        addr_regs = extract_riscv_regs(mem_expr)
        tainted_addr = [r for r in addr_regs if r in sec]
        if tainted_addr and record_violations:
            violations.append(
                Violation(
                    "CT-MEM", ins.raw, m, ins.address,
                    f"Secret-dependent store address ({tainted_addr})", tainted_addr,
                    ins.source_file, ins.source_line, ins.source_col,
                    remediation_for_violation("CT-MEM", "riscv64", m),
                )
            )
        slot = _mem_slot_key(mem_expr, "riscv64")
        if slot:
            if val and val in sec:
                if record_violations:
                    counters["stack_spills"] += 1
                sec.add(slot)
                ptr_sec.discard(slot)
            elif val and val in ptr_sec:
                ptr_sec.add(slot)
                sec.discard(slot)
            else:
                sec.discard(slot)
                ptr_sec.discard(slot)
        return

    # General ALU / pseudo-ops (mv, li, addi, add, sub, xor, and, or, slt, sltu, seqz, snez, ...)
    if not ops:
        return
    dst = norm_riscv_reg(ops[0])
    srcs = [r for op in ops[1:] for r in extract_riscv_regs(op)]

    if m in ("xor", "sub", "subw") and len(ops) == 3:
        s1, s2 = norm_riscv_reg(ops[1]), norm_riscv_reg(ops[2])
        if s1 and s1 == s2 and dst and dst != "x0":
            sec.discard(dst)
            ptr_sec.discard(dst)
            return

    if dst and dst != "x0":
        if any(r in sec for r in srcs):
            sec.add(dst)
            ptr_sec.discard(dst)
        elif any(r in ptr_sec for r in srcs) and m in ("mv", "add", "addi", "sub", "addw"):
            ptr_sec.add(dst)
            sec.discard(dst)
        else:
            sec.discard(dst)
            ptr_sec.discard(dst)


_OBJDUMP_ANGLE_SYM_RE = re.compile(r"<([A-Za-z_.$@?][A-Za-z0-9_.$@?]*)>")



def _is_register_indirect_call(ins: Instruction, arch: str) -> bool:
    m = ins.mnemonic
    ops = ins.operands
    if arch == "arm64":
        return m == "blr"
    if arch == "armv7":
        return m == "blx" and bool(ops) and norm_armv7_reg(ops[0]) is not None
    if arch == "riscv64":
        return m == "jalr" and bool(ops) and ops[-1].strip().lower() not in ("ra", "x1", "zero", "x0")
    if arch in ("x86_64", "i586") and m in ("call", "callq", "calll") and ops and ops[0].startswith("*"):
        # Exclude PIC GOT calls `call *0x...(%rip)`
        if "%rip" in ops[0].lower():
            return False
        return True
    return False


def _extract_raw_call_symbol(ins: Instruction, arch: str) -> str | None:
    """Extract called symbol name from either .s assembly operands or objdump <sym> annotations."""
    m = ins.mnemonic
    ops = ins.operands
    if not ops:
        return None
    is_call_or_jmp = False
    raw_tgt = ""
    if arch == "arm64" and m in ("bl", "b"):
        is_call_or_jmp, raw_tgt = True, ops[0]
    elif arch == "armv7" and m in ("bl", "blx", "b"):
        is_call_or_jmp, raw_tgt = True, ops[0]
    elif arch == "riscv64" and m in ("call", "tail", "jal", "j"):
        is_call_or_jmp, raw_tgt = True, ops[-1]
    elif arch in ("x86_64", "i586") and m in ("call", "callq", "calll", "jmp", "jmpq", "jmpl"):
        if not ops[0].startswith("*"):
            is_call_or_jmp, raw_tgt = True, ops[0]
    if not is_call_or_jmp:
        return None
    # Prefer objdump `<symbol>` annotation when operand is a hex address (ignore intra-function `<sym+0x...>`)
    m_ang = _OBJDUMP_ANGLE_SYM_RE.search(ins.raw)
    if m_ang and "+" not in m_ang.group(1):
        return m_ang.group(1).split("@", 1)[0]
    cand = raw_tgt.strip().split("@", 1)[0]
    if cand.startswith("0x") or cand.isdigit():
        return None
    return cand


def _extract_direct_call_target(ins: Instruction, arch: str, callee_table: dict[str, tuple[list[Instruction], int]]) -> str | None:
    """Return normalized callee symbol if instruction calls or tail-calls a symbol in callee_table."""
    cand = _extract_raw_call_symbol(ins, arch)
    if not cand:
        return None
    if cand in callee_table:
        return cand
    stripped = cand[1:] if (cand.startswith("_") and arch in ("arm64", "x86_64")) else cand
    if stripped in callee_table:
        return stripped
    return None


def _abi_arg_regs(arch: str) -> tuple[list[str], str]:
    if arch == "arm64":
        return ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"], "r0"
    if arch == "x86_64":
        return ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], "rax"
    if arch == "armv7":
        return ["r0", "r1", "r2", "r3"], "r0"
    if arch == "riscv64":
        return ["x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"], "x10"
    return [], "rax"


def _seed_taint_source_call(
    callee_name: str,
    arch: str,
    esp_d: int,
    sec: set[str],
    ptr_sec: set[str],
    amap: dict[str, tuple[str, int]],
    sranges: set[tuple[str, int, int]],
) -> None:
    """Seed secret stack/global buffer range when calling a taint-source API (e.g. RAND_bytes, high_input_N)."""
    if arch == "i586":
        arg0_key = f"stack:rsp:{-esp_d}"
    elif arch == "x86_64":
        arg0_key = "rdi"
    elif arch in ("arm64", "armv7"):
        arg0_key = "r0"
    else:
        arg0_key = "x10"
    addr = amap.get(arg0_key)
    if addr is None:
        # Also mark return register secret for scalar secret sources
        _, ret_r = _abi_arg_regs(arch)
        sec.add(ret_r)
        return
    base, off = addr
    # Infer exact byte length from suffix (e.g. high_input_12 -> 12), default 64 bytes
    m_len = re.search(r"_(\d+)$", callee_name)
    nbytes = int(m_len.group(1)) if m_len else 64
    sranges.add((base, off, off + max(1, nbytes)))
    if base == "global":
        sec.add(f"global:{off}")
    else:
        sec.add(f"stack:{base}:{off}")
    # Any register currently pointing into this range becomes ptr_sec
    for k, a in amap.items():
        if _addr_in_ranges(a, sranges):
            ptr_sec.add(k)


def _x86_callee_ret_pop_bytes(insns: list[Instruction]) -> int:
    """Return i386 SysV struct-return / stdcall callee stack pop bytes (`retl $N`)."""
    for ins in insns:
        if ins.mnemonic in ("ret", "retl", "retq") and len(ins.operands) == 1:
            m_imm = re.fullmatch(r"\$(0x[0-9a-f]+|\d+)", ins.operands[0].strip(), re.I)
            if m_imm:
                return int(m_imm.group(1), 0)
    return 0


def analyze_function(
    symbol: str,
    insns: list[Instruction],
    arch: str,
    spec: SecretSpec,
    *,
    inline_asm_barriers: int = 0,
    callee_table: dict[str, tuple[list[Instruction], int]] | None = None,
    strict_indirect_calls: bool = False,
    _call_stack: frozenset[str] = frozenset(),
) -> AnalysisResult:
    """Run fixpoint CFG secret-taint analysis (with inter-procedural call-graph & taint-source seeding)."""
    blocks, succs = _build_cfg(insns, arch)
    if not blocks:
        return AnalysisResult(symbol, arch, 0, 0, 0, 0, 0, [], inline_asm_barriers, 0, symbol_found=False)

    init_sec, init_ptr = _initial_taint(arch, spec, insns)
    n_bb = len(blocks)
    in_sec: list[set[str]] = [set() for _ in range(n_bb)]
    in_ptr: list[set[str]] = [set() for _ in range(n_bb)]
    in_esp: list[int | None] = [None for _ in range(n_bb)]
    in_amap: list[dict[str, tuple[str, int]]] = [{} for _ in range(n_bb)]
    in_ranges: list[set[tuple[str, int, int]]] = [set() for _ in range(n_bb)]
    in_fmap: list[dict[str, set[int]]] = [{} for _ in range(n_bb)]
    in_ifmap: list[dict[str, set[tuple[int, int]]]] = [{} for _ in range(n_bb)]
    in_sec[0] = set(init_sec)
    in_ptr[0] = set(init_ptr)
    in_esp[0] = 0
    abi_regs, ret_reg = _abi_arg_regs(arch)
    for arg_i, byte_off in spec.secret_field_derefs:
        if arch == "i586":
            in_fmap[0].setdefault(f"stack:rsp:{4 + 4 * arg_i}", set()).add(byte_off)
            in_fmap[0].setdefault(f"stack:rbp:{8 + 4 * arg_i}", set()).add(byte_off)
        elif arg_i < len(abi_regs):
            in_fmap[0].setdefault(abi_regs[arg_i], set()).add(byte_off)
    for arg_i, lo_off, hi_off in spec.secret_inline_fields:
        if arch == "i586":
            in_ifmap[0].setdefault(f"stack:rsp:{4 + 4 * arg_i}", set()).add((lo_off, hi_off))
            in_ifmap[0].setdefault(f"stack:rbp:{8 + 4 * arg_i}", set()).add((lo_off, hi_off))
        elif arg_i < len(abi_regs):
            in_ifmap[0].setdefault(abi_regs[arg_i], set()).add((lo_off, hi_off))

    callee_ret_pops: dict[str, int] = {}
    if callee_table and arch == "i586":
        for cname, (cins, _) in callee_table.items():
            pop_b = _x86_callee_ret_pop_bytes(cins)
            if pop_b:
                callee_ret_pops[cname] = pop_b

    worklist = list(range(n_bb))
    in_queue = set(worklist)
    max_iters = max(200, n_bb * 40)
    iters = 0
    interproc_cache: dict[tuple[Any, ...], AnalysisResult] = {}
    taint_prefixes = tuple(p.lower() for p in spec.taint_source_prefixes)

    def exec_block(
        bi: int, record: bool, violations: list[Violation], counters: dict[str, int]
    ) -> tuple[
        set[str], set[str], int, dict[str, tuple[str, int]],
        set[tuple[str, int, int]], dict[str, set[int]], dict[str, set[tuple[int, int]]],
    ]:
        s = set(in_sec[bi])
        p = set(in_ptr[bi])
        esp_d = in_esp[bi] if in_esp[bi] is not None else 0
        amap = dict(in_amap[bi])
        sranges = set(in_ranges[bi])
        fmap = {k: set(v) for k, v in in_fmap[bi].items()}
        ifmap = {k: set(v) for k, v in in_ifmap[bi].items()}
        blk = blocks[bi]
        exit_cond: str | None = None
        if arch == "armv7" and blk:
            lb, lc = _armv7_split_cond(blk[-1].mnemonic)
            if lc is not None and (lb == "bx" or (lb == "pop" and any("pc" in o.lower() for o in blk[-1].operands))):
                exit_cond = lc

        for idx_i, ins in enumerate(blk):
            before_v = len(violations)
            if arch == "arm64":
                _step_arm64(ins, s, p, record, violations, counters, fmap)
            elif arch == "armv7":
                if exit_cond is not None and idx_i < len(blk) - 1:
                    _, ic = _armv7_split_cond(ins.mnemonic)
                    if ic == exit_cond:
                        s_tmp, p_tmp = set(s), set(p)
                        _step_armv7(ins, s_tmp, p_tmp, record, violations, counters, esp_d, dict(amap), set(sranges))
                        for v_new in violations[before_v:]:
                            if not v_new.source_file:
                                v_new.source_file = ins.source_file
                                v_new.source_line = ins.source_line
                                v_new.source_col = ins.source_col
                            if not v_new.remediation:
                                v_new.remediation = remediation_for_violation(v_new.kind, arch, v_new.mnemonic)
                        continue
                esp_d = _step_armv7(ins, s, p, record, violations, counters, esp_d, amap, sranges)
            elif arch == "riscv64":
                _step_riscv64(ins, s, p, record, violations, counters)
            else:
                esp_d = _step_x86(ins, arch, s, p, record, violations, counters, esp_d, amap, sranges, fmap, ifmap)

            # Register-indirect call boundary check (vtable / function-pointer calls with secret args)
            if record and _is_register_indirect_call(ins, arch):
                t_args = [r for r in abi_regs if r in s or r in p]
                if t_args:
                    counters["indirect_calls_with_secret"] = counters.get("indirect_calls_with_secret", 0) + 1
                    if strict_indirect_calls:
                        violations.append(
                            Violation(
                                "CT-CALL",
                                ins.raw,
                                ins.mnemonic,
                                ins.address,
                                f"Secret argument(s) {t_args} crossed unresolved indirect call {ins.raw}",
                                t_args,
                                ins.source_file,
                                ins.source_line,
                                ins.source_col,
                                "Devirtualize or statically audit all target implementations of this function pointer / vtable call.",
                            )
                        )

            # Taint-source call seeding (e.g. RAND_bytes, getrandom, high_input_N)
            raw_callee = _extract_raw_call_symbol(ins, arch)
            if raw_callee and taint_prefixes:
                clean_rc = raw_callee.lstrip("_").lower()
                if any(clean_rc.startswith(tp) for tp in taint_prefixes):
                    _seed_taint_source_call(clean_rc, arch, esp_d, s, p, amap, sranges)
                    raw_callee = None

            # Inter-procedural call-graph resolution for internal calls & tail-calls
            if callee_table and raw_callee:
                callee = _extract_direct_call_target(ins, arch, callee_table)
                if callee and callee not in _call_stack and callee != symbol.split("[", 1)[0]:
                    c_field_derefs_set: set[tuple[int, int]] = set()
                    c_inline_fields_set: set[tuple[int, int, int]] = set()
                    if arch == "i586":
                        arg_keys = [(k, f"stack:rsp:{4 * k - esp_d}") for k in range(6)]
                    else:
                        arg_keys = list(enumerate(abi_regs))

                    c_sec_set: set[int] = set()
                    c_ptr_set: set[int] = set()
                    for k, ak in arg_keys:
                        if ak in s or _slot_in_ranges(ak, sranges):
                            c_sec_set.add(k)
                        if ak in p or (ak in amap and _addr_in_ranges(amap[ak], sranges)):
                            c_ptr_set.add(k)
                        if ak in fmap:
                            for f_off in fmap[ak]:
                                c_field_derefs_set.add((k, f_off))
                        if ak in ifmap:
                            for lo_o, hi_o in ifmap[ak]:
                                c_inline_fields_set.add((k, lo_o, hi_o))
                        if ak in amap and k not in c_ptr_set:
                            ab, ao = amap[ak]
                            # Derive struct-field pointer secrets (e.g. rec->data = secret_buf)
                            prefix_ab = f"stack:{ab}:"
                            for pk in p:
                                if pk.startswith(prefix_ab):
                                    try:
                                        po = int(pk.split(":")[2])
                                    except ValueError:
                                        continue
                                    if 0 <= po - ao < 128:
                                        c_field_derefs_set.add((k, po - ao))
                            # Derive inline secret sub-buffer ranges inside structs (e.g. ctx->skey at +4)
                            for rb, rlo, rhi in sranges:
                                if rb == ab and 0 < rlo - ao < 64:
                                    c_inline_fields_set.add((k, rlo - ao, rhi - ao))

                    c_sec = frozenset(c_sec_set)
                    c_ptr = frozenset(c_ptr_set)
                    c_fdefs = frozenset(c_field_derefs_set)
                    c_iflds = frozenset(c_inline_fields_set)
                    if c_sec or c_ptr or c_fdefs or c_iflds:
                        cache_key = (callee, c_sec, c_ptr, c_fdefs, c_iflds)
                        if cache_key not in interproc_cache:
                            c_ins, c_bar = callee_table[callee]
                            interproc_cache[cache_key] = analyze_function(
                                callee,
                                c_ins,
                                arch,
                                SecretSpec(
                                    secret_args=c_sec,
                                    secret_deref_args=c_ptr,
                                    secret_field_derefs=c_fdefs,
                                    secret_inline_fields=c_iflds,
                                ),
                                inline_asm_barriers=c_bar,
                                callee_table=callee_table,
                                strict_indirect_calls=strict_indirect_calls,
                                _call_stack=_call_stack | {symbol.split("[", 1)[0]},
                            )
                        sub_res = interproc_cache[cache_key]
                        if sub_res.return_is_secret:
                            s.add(ret_reg)
                            p.discard(ret_reg)
                        elif sub_res.return_is_ptr_secret:
                            p.add(ret_reg)
                            s.discard(ret_reg)
                        else:
                            s.discard(ret_reg)
                            p.discard(ret_reg)
                        if record and sub_res.violations:
                            existing = {(v.kind, v.instruction, v.address) for v in violations}
                            for sv in sub_res.violations:
                                sig = (sv.kind, sv.instruction, f"{callee}:{sv.address}")
                                if sig not in existing:
                                    existing.add(sig)
                                    violations.append(
                                        Violation(
                                            sv.kind,
                                            sv.instruction,
                                            sv.mnemonic,
                                            f"{callee}:{sv.address}",
                                            f"[via {callee}] {sv.reason}",
                                            sv.tainted_inputs,
                                            sv.source_file,
                                            sv.source_line,
                                            sv.source_col,
                                            sv.remediation,
                                        )
                                    )
                # Account for i386 SysV struct-return callee stack pops (`retl $N`)
                if arch == "i586" and callee and callee in callee_ret_pops and ins.mnemonic in ("call", "calll", "callq"):
                    esp_d = max(0, esp_d - callee_ret_pops[callee])

            if record and len(violations) > before_v:
                for v_new in violations[before_v:]:
                    if not v_new.source_file:
                        v_new.source_file = ins.source_file
                        v_new.source_line = ins.source_line
                        v_new.source_col = ins.source_col
                    if not v_new.remediation:
                        v_new.remediation = remediation_for_violation(v_new.kind, arch, v_new.mnemonic)
        return s, p, esp_d, amap, sranges, fmap, ifmap

    dummy_v: list[Violation] = []
    dummy_c = {"ct_select_count": 0, "branch_total": 0, "div_total": 0, "stack_spills": 0}
    while worklist and iters < max_iters:
        iters += 1
        bi = worklist.pop(0)
        in_queue.discard(bi)
        out_s, out_p, out_esp, out_amap, out_ranges, out_fmap, out_ifmap = exec_block(bi, False, dummy_v, dummy_c)
        for sb in succs[bi]:
            changed = False
            if in_esp[sb] is None:
                in_esp[sb] = out_esp
                changed = True
            old_len = (
                len(in_sec[sb]) + len(in_ptr[sb]) + len(in_ranges[sb]) + len(in_amap[sb])
                + sum(len(v) for v in in_fmap[sb].values())
                + sum(len(v) for v in in_ifmap[sb].values())
            )
            in_sec[sb].update(out_s)
            in_ptr[sb].update(out_p - in_sec[sb])
            in_ranges[sb].update(out_ranges)
            for k, v in out_amap.items():
                if k not in in_amap[sb]:
                    in_amap[sb][k] = v
            for k, v in out_fmap.items():
                in_fmap[sb].setdefault(k, set()).update(v)
            for k, v in out_ifmap.items():
                in_ifmap[sb].setdefault(k, set()).update(v)
            new_len = (
                len(in_sec[sb]) + len(in_ptr[sb]) + len(in_ranges[sb]) + len(in_amap[sb])
                + sum(len(v) for v in in_fmap[sb].values())
                + sum(len(v) for v in in_ifmap[sb].values())
            )
            if new_len > old_len:
                changed = True
            if changed and sb not in in_queue:
                worklist.append(sb)
                in_queue.add(sb)

    # Final pass at fixpoint: record every deterministic violation once and compute return taint.
    violations: list[Violation] = []
    counters = {"ct_select_count": 0, "branch_total": 0, "div_total": 0, "stack_spills": 0}
    ret_is_sec = False
    ret_is_ptr = False
    for bi in range(n_bb):
        out_s, out_p, _, _, _, _, _ = exec_block(bi, True, violations, counters)
        if not succs[bi]:
            if ret_reg in out_s:
                ret_is_sec = True
            if ret_reg in out_p:
                ret_is_ptr = True

    return AnalysisResult(
        symbol=symbol,
        arch=arch,
        instruction_count=len(insns),
        basic_block_count=n_bb,
        ct_select_count=counters["ct_select_count"],
        branch_total=counters["branch_total"],
        div_total=counters["div_total"],
        violations=violations,
        inline_asm_barriers=inline_asm_barriers,
        stack_spills=counters["stack_spills"],
        return_is_secret=ret_is_sec,
        return_is_ptr_secret=ret_is_ptr,
        symbol_found=True,
        indirect_calls_with_secret=counters.get("indirect_calls_with_secret", 0),
    )


# =============================================================================
# Compiler & Binary Driver Helpers
# =============================================================================

_IS_DARWIN = sys.platform == "darwin"

TARGET_PROFILES: dict[str, dict[str, Any]] = {
    "arm64": {
        "arch": "arm64",
        "flags": ["-target", "arm64-apple-macos"] if _IS_DARWIN else ["-target", "aarch64-unknown-linux-gnu", "-ffreestanding"],
        "label": "AArch64 (arm64-apple-macos)" if _IS_DARWIN else "AArch64 (aarch64-linux-gnu)",
    },
    "x86_64": {
        "arch": "x86_64",
        "flags": ["-target", "x86_64-apple-macos13"] if _IS_DARWIN else ["-target", "x86_64-unknown-linux-gnu", "-ffreestanding"],
        "label": "x86-64 (x86_64-apple-macos13)" if _IS_DARWIN else "x86-64 (x86_64-linux-gnu)",
    },
    "armv7": {
        "arch": "armv7",
        "flags": ["-target", "armv7-unknown-linux-gnueabihf", "-ffreestanding"],
        "label": "ARMv7-A (armv7-linux-gnueabihf)",
    },
    "i586": {
        "arch": "i586",
        "flags": ["-target", "i386-unknown-linux-gnu", "-march=i586", "-ffreestanding"],
        "label": "x86 i586 (no CMOV)",
    },
    "riscv64": {
        "arch": "riscv64",
        "flags": ["-target", "riscv64-unknown-linux-gnu", "-ffreestanding"],
        "label": "RISC-V 64 (riscv64-linux-gnu)",
    },
}

DEFAULT_TAINT_SOURCES: frozenset[str] = frozenset({
    "rand_bytes", "getrandom", "arc4random_buf", "bcryptgenrandom",
    "secrandomcopybytes", "sodium_randombytes", "randombytes",
})

RUST_TARGET_TRIPLES: dict[str, str] = {
    "arm64": "aarch64-apple-darwin" if _IS_DARWIN else "aarch64-unknown-linux-gnu",
    "x86_64": "x86_64-apple-darwin" if _IS_DARWIN else "x86_64-unknown-linux-gnu",
    "armv7": "armv7-unknown-linux-gnueabihf",
    "i586": "i586-unknown-linux-gnu",
    "riscv64": "riscv64gc-unknown-linux-gnu",
}


def compile_rust_to_asm(
    source_path: Path,
    target_key: str,
    opt_flag: str = "-O3",
    *,
    compiler: str = "rustc",
    extra_flags: Iterable[str] = (),
    debug_lines: bool = True,
) -> str:
    """Compile a Rust source file to target assembly via `rustc --emit=asm`."""
    opt_lvl = opt_flag.lstrip("-").lstrip("O") or "3"
    if opt_lvl not in ("0", "1", "2", "3", "s", "z"):
        opt_lvl = "3"
    triple = RUST_TARGET_TRIPLES.get(target_key)
    cmd = [
        compiler,
        "--crate-type=lib",
        f"-Copt-level={opt_lvl}",
        "--emit=asm",
        "-o",
        "-",
    ]
    if target_key in ("x86_64", "i586"):
        cmd.append("-Cllvm-args=-x86-asm-syntax=att")
    if triple:
        cmd.extend(["--target", triple])
    if debug_lines:
        cmd.append("-Cdebuginfo=1")
    cmd.extend(list(extra_flags))
    cmd.append(str(source_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return res.stdout


def detect_binary_arch(binary_path: Path) -> str | None:
    """Inspect ELF or Mach-O binary headers (stdlib-only) to determine ISA automatically."""
    try:
        data = binary_path.read_bytes()[:64]
    except OSError:
        return None
    if len(data) < 20:
        return None
    # ELF header
    if data[:4] == b"\x7fELF":
        endian = "<" if data[5] == 1 else ">"
        e_machine = struct.unpack(f"{endian}H", data[18:20])[0]
        return {
            183: "arm64",    # EM_AARCH64
            62: "x86_64",    # EM_X86_64
            40: "armv7",     # EM_ARM
            3: "i586",       # EM_386
            243: "riscv64",  # EM_RISCV
        }.get(e_machine)
    # Mach-O 64-bit / 32-bit
    magic = data[:4]
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        cputype = struct.unpack("<I", data[4:8])[0]
        return {0x0100000C: "arm64", 0x01000007: "x86_64", 12: "armv7", 7: "i586"}.get(cputype)
    if magic in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        cputype = struct.unpack(">I", data[4:8])[0]
        return {0x0100000C: "arm64", 0x01000007: "x86_64", 12: "armv7", 7: "i586"}.get(cputype)
    # Fat/Universal Mach-O (big-endian header: magic, nfat_arch, first arch cputype)
    if magic == b"\xca\xfe\xba\xbe" and len(data) >= 16:
        n_arch = struct.unpack(">I", data[4:8])[0]
        # Prefer host slice if present (arm64 on Apple Silicon)
        slices: list[str] = []
        for idx in range(min(n_arch, 4)):
            off = 8 + idx * 20
            if off + 4 <= len(data):
                ct = struct.unpack(">I", data[off : off + 4])[0]
                mapped = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(ct)
                if mapped:
                    slices.append(mapped)
        if "arm64" in slices:
            return "arm64"
        if slices:
            return slices[0]
    return None


def compile_to_asm(
    source_path: Path,
    target_key: str,
    opt_flag: str,
    *,
    compiler: str = "clang",
    extra_flags: Iterable[str] = (),
    debug_lines: bool = True,
) -> str:
    prof = TARGET_PROFILES[target_key]
    dbg_flags = ["-gline-tables-only"] if (debug_lines and "clang" in Path(compiler).name) else (["-g1"] if debug_lines else [])
    cmd = [
        compiler,
        "-std=c11",
        *prof["flags"],
        opt_flag,
        *dbg_flags,
        *list(extra_flags),
        "-S",
        "-o",
        "-",
        str(source_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return res.stdout


_SKIP_CALLEE_PREFIXES = (
    "__libc_", "_start", "__stack_chk", "__x86.get_pc_thunk", "__aeabi_",
    "high_input_", "low_input_", "malloc", "calloc", "realloc", "free",
    "printf", "fprintf", "puts", "abort", "exit", "_exit", "memset", "memcpy", "memmove",
)


def _disassemble_symbols(binary_path: Path, symbols: list[str], arch: str) -> dict[str, list[Instruction]]:
    """Disassemble one or more symbols via a single fast objdump invocation."""
    if not symbols:
        return {}
    sym_csv = ",".join(symbols)
    cmd = ["objdump", "-d", f"--disassemble-symbols={sym_csv}", str(binary_path)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        # GNU binutils objdump takes one --disassemble=<sym> per symbol
        out_chunks: list[str] = []
        for s in symbols:
            r2 = subprocess.run(["objdump", "-d", f"--disassemble={s}", str(binary_path)], capture_output=True, text=True)
            if r2.returncode == 0:
                out_chunks.append(r2.stdout)
        return parse_functions_from_objdump("\n".join(out_chunks), arch)
    return parse_functions_from_objdump(res.stdout, arch)


def scan_binary_symbol(
    binary_path: Path,
    symbol: str,
    arch: str,
    spec: SecretSpec,
    *,
    interproc: bool = True,
    max_call_depth: int = 3,
    strict_indirect_calls: bool = False,
) -> AnalysisResult:
    resolved_arch = detect_binary_arch(binary_path) if arch == "auto" else arch
    if not resolved_arch:
        resolved_arch = "arm64"
    funcs = _disassemble_symbols(binary_path, [symbol], resolved_arch)
    insns = funcs.get(symbol, [])
    if not insns:
        return analyze_function(symbol, [], resolved_arch, spec)

    callee_table: dict[str, tuple[list[Instruction], int]] | None = None
    if interproc:
        visited: set[str] = {symbol}
        frontier: list[Instruction] = list(insns)
        all_funcs: dict[str, list[Instruction]] = {symbol: insns}
        taint_prefs = tuple(p.lower() for p in spec.taint_source_prefixes)
        for _ in range(max_call_depth):
            next_syms: list[str] = []
            for ins in frontier:
                csym = _extract_raw_call_symbol(ins, resolved_arch)
                if not csym or csym in visited:
                    continue
                low = csym.lstrip("_").lower()
                if low.startswith(_SKIP_CALLEE_PREFIXES) or any(low.startswith(tp) for tp in taint_prefs):
                    continue
                visited.add(csym)
                next_syms.append(csym)
            if not next_syms:
                break
            batch = _disassemble_symbols(binary_path, next_syms[:32], resolved_arch)
            frontier = []
            for k, v in batch.items():
                if v:
                    all_funcs[k] = v
                    frontier.extend(v)
            if not frontier:
                break
        if len(all_funcs) > 1:
            callee_table = {k: (v, 0) for k, v in all_funcs.items()}

    return analyze_function(symbol, insns, resolved_arch, spec, callee_table=callee_table, strict_indirect_calls=strict_indirect_calls)


_AUTO_PQC_INCLUDE_RE = re.compile(
    r"(?:(?:ml_?(?:kem|dsa)|kyber|dilithium|symcryptmldsa|libcrux_ml).*?"
    r"(?:decompose|make_hint|compute_one_hint|poly_ntt|poly_invntt|poly_reduce|poly_caddq|poly_csubq|"
    r"poly_compress|poly_tomsg|poly_frommsg|poly_tomont|mod_sub|mod_add|csubq|caddq|reduce_once)|"
    r"constant_time_(?:lt|ge|eq|is_zero|select|conditional_mem)|"
    r"^_?(?:decap|CRYPTO_memcmp)$)",
    re.I,
)
_AUTO_PQC_EXCLUDE_RE = re.compile(
    r"(?:use_hint|verify|vartime|test|selftest|self_test|print|dump|new|free|dup|asn1|der|pem|evp_|oqs_sig_.*verify)",
    re.I,
)


def discover_pqc_binary_symbols(binary_path: Path, *, limit: int = 20) -> list[tuple[str, SecretSpec]]:
    """Auto-discover defined secret-path PQC & constant-time text symbols via `nm` (with `nm -D` fallback)."""
    res = subprocess.run(["nm", str(binary_path)], capture_output=True, text=True)
    stdout = res.stdout if res.returncode == 0 and res.stdout.strip() else ""
    if not stdout:
        # Stripped Linux ELF shared libraries store exported symbols in .dynsym (`nm -D`)
        res_d = subprocess.run(["nm", "-D", str(binary_path)], capture_output=True, text=True)
        stdout = res_d.stdout if res_d.returncode == 0 else ""
    if not stdout:
        return []
    found: list[tuple[str, SecretSpec]] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sym_type, sym = parts[-2], parts[-1]
        if sym_type not in ("T", "t") or sym in seen:
            continue
        clean = sym.lstrip("_")
        if not _AUTO_PQC_INCLUDE_RE.search(clean) or _AUTO_PQC_EXCLUDE_RE.search(clean):
            continue
        seen.add(sym)
        low = clean.lower()
        if any(k in low for k in ("poly_", "memcmp", "conditional_mem", "decap")):
            spec = SecretSpec(secret_deref_args=frozenset({0, 1}))
        elif "decompose" in low or "make_hint" in low:
            spec = SecretSpec(secret_args=frozenset({0, 1}), secret_deref_args=frozenset({0}))
        else:
            spec = SecretSpec(secret_args=frozenset({0, 1}))
        found.append((sym, spec))
        if len(found) >= limit:
            break
    return found


# =============================================================================
# CLI
# =============================================================================

def _parse_int_set(csv: str) -> frozenset[int]:
    if not csv.strip():
        return frozenset()
    return frozenset(int(x.strip()) for x in csv.split(",") if x.strip())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="zencrypt-ct", description="Multi-ISA constant-time binary/assembly verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_c = sub.add_parser("check-c", help="Compile a C file and verify a symbol's constant-time lowering")
    p_c.add_argument("source", type=Path)
    p_c.add_argument("--symbol", required=True)
    p_c.add_argument("--target", choices=sorted(TARGET_PROFILES), default="arm64")
    p_c.add_argument("--opt", default="-O3")
    p_c.add_argument("--secret-args", default="0", help="Comma-separated 0-indexed secret scalar args")
    p_c.add_argument("--secret-deref-args", default="", help="Comma-separated 0-indexed pointer-to-secret args")
    p_c.add_argument("--json", action="store_true")

    p_b = sub.add_parser("check-bin", help="Scan an existing Mach-O / ELF binary symbol via objdump")
    p_b.add_argument("binary", type=Path)
    p_b.add_argument("--symbol", required=True)
    p_b.add_argument("--arch", choices=("auto", "arm64", "x86_64", "armv7", "i586", "riscv64"), default="auto")
    p_b.add_argument("--secret-args", default="0")
    p_b.add_argument("--secret-deref-args", default="")
    p_b.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    spec = SecretSpec(_parse_int_set(args.secret_args), _parse_int_set(args.secret_deref_args))

    if args.cmd == "check-c":
        asm = compile_to_asm(args.source, args.target, args.opt)
        arch = TARGET_PROFILES[args.target]["arch"]
        funcs = parse_functions_from_asm(asm, arch)
        if args.symbol not in funcs:
            print(f"ERROR: symbol {args.symbol!r} not found (available: {sorted(funcs)[:10]})", file=sys.stderr)
            return 2
        insns, barriers = funcs[args.symbol]
        result = analyze_function(args.symbol, insns, arch, spec, inline_asm_barriers=barriers)
    else:
        result = scan_binary_symbol(args.binary, args.symbol, args.arch, spec)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        status = "PASS (CT)" if result.is_constant_time else f"FAIL ({len(result.violations)} violations)"
        print(f"[{result.arch}] {result.symbol}: {status} ({result.instruction_count} insns, {result.basic_block_count} BBs)")
        for v in result.violations:
            print(f"  - {v.kind} @ {v.address}: {v.instruction}  [{v.reason}]")
    return 0 if result.is_constant_time else 1


if __name__ == "__main__":
    raise SystemExit(main())
