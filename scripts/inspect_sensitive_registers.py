# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify the exact ABI-preserving, stackless native register-clearing leaves."""

from __future__ import annotations

import re

from sensitive_stack_error import require

SYMBOL = r"[-\w.$]+"


def check_register_banks(body: str, target: str) -> None:
    """Fail when backend code uses architectural state our leaf cannot clear."""
    instructions = "\n".join(line.split("//", 1)[0].split("#", 1)[0]
                             for line in body.splitlines()
                             if not line.lstrip().startswith((".", "#", "//", ";")))
    if target.startswith("armv7-"):
        unsupported = r"\b(?:d(?:1[6-9]|2\d|3[01])|q(?:[89]|1[0-5])|s(?:3[2-9]|[45]\d|6[0-3]))\b"
    elif target.startswith("aarch64-"):
        unsupported = r"\b(?:z\d+(?:\.[bhsdq])?|p\d+(?:\.[bhsdq])?|za(?:\d+)?(?:\.[bhsdq])?|zt0)\b"
    elif target.startswith(("x86_64-", "i686-")):
        unsupported = r"\b(?:mm[0-7]|tmm[0-7]|r(?:1[6-9]|2\d|3[01])(?:d|w|b)?)\b|\bst\([0-7]\)|\b(?:fld|fst|fild|fist|fxsave|fxrstor|xsave|xrstor)\w*\b"
    else:
        require(target.startswith("wasm32-"), "STACK_REGISTER_TARGET_UNREVIEWED")
        return
    require(re.search(unsupported, instructions, re.I) is None,
            "STACK_REGISTER_BANK_UNREVIEWED")


def expected_register_instructions(target: str, kind: str) -> list[str]:
    if target.startswith("aarch64-"):
        require(kind == "clear_volatile", "STACK_REGISTER_ROUTINE_UNREVIEWED")
        return ([f"mov x{i}, xzr" for i in range(18)]
                + [f"movi v{i}.16b, #0" for i in (*range(8), *range(16, 32))]
                + [f"ins v{i}.d[1], xzr" for i in range(8, 16)] + ["ret"])
    if target.startswith("armv7-"):
        if kind == "clear_selected":
            return ["and r0, r0, #255", "cmp r0, #2", "it eq", "beq clear_vfp32",
                    "cmp r0, #1", "it eq", "beq clear_vfp16", "b clear_general"]
        general = [f"mov r{i}, #0" for i in (0, 1, 2, 3, 12)]
        if kind == "clear_general":
            return general + ["bx lr"]
        # The ARM leaves encode VMOV directly so the assembler need not
        # enable VFP on targets that select the floating-point bank at runtime.
        low = [f".inst 0x{0xec400b10 | index:08x}" for index in range(8)]
        if kind == "clear_vfp16":
            return general + low + ["bx lr"]
        require(kind == "clear_vfp32", "STACK_REGISTER_ROUTINE_UNREVIEWED")
        # A32/T32 `vmov d<n>, r0, r0` for d16-d31: D=1 selects the upper bank.
        upper = [f".inst 0x{0xec400b30 | (index - 16):08x}" for index in range(16, 32)]
        return general + low + upper + ["bx lr"]
    require(target.startswith(("x86_64-", "i686-")), "STACK_REGISTER_TARGET_UNREVIEWED")
    wide = target.startswith("x86_64-")
    # UEFI and Cygwin also use the Windows x64 calling convention.
    windows = wide and any(name in target for name in ("windows", "uefi", "cygwin"))
    gp = ["eax", "ecx", "edx"] + (([] if windows else ["esi", "edi"])
                                            + ["r8d", "r9d", "r10d", "r11d"] if wide else [])
    volatile = list(range(6 if windows else 16 if wide else 8))
    if kind == "clear_selected":
        operand = "cl" if windows else "dil" if wide else "byte ptr [esp + 4]"
        return [f"cmp {operand}, 2", "je clear_avx512", f"cmp {operand}, 1",
                "je clear_avx", "jmp clear_sse2"]
    if kind == "clear_sse2":
        vector = [f"pxor xmm{i}, xmm{i}" for i in volatile]
    elif kind == "clear_avx":
        vector = (["vzeroupper"] + [f"vxorps xmm{i}, xmm{i}, xmm{i}" for i in volatile]
                  if windows else ["vzeroall"])
    else:
        require(kind == "clear_avx512", "STACK_REGISTER_ROUTINE_UNREVIEWED")
        vector = (["mov eax, 15", "kmovw k1, eax"]
                  + [f"vmovdqa32 zmm{i}{{k1}}{{z}}, zmm{i}" for i in range(6, 16)] if windows else [])
        vector += [f"vpxord zmm{i}, zmm{i}, zmm{i}"
                   for i in (volatile + list(range(16, 32)) if wide else range(8))]
        vector += [f"kxorw k{i}, k{i}, k{i}" for i in range(8)]
    return vector + [f"xor {register}, {register}" for register in gp] + ["ret"]


def module_assembly(text: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    active = False
    name: str | None = None
    for line in text.splitlines():
        if line.startswith("module asm"):
            active, name = True, None
            continue
        if not active:
            continue
        quoted = re.fullmatch(r'\s*"(.*)"', line)
        if quoted is None:
            active, name = False, None
            continue
        instruction = re.sub(r"\\([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16)), quoted[1]).strip()
        label = re.fullmatch(rf"({SYMBOL}):", instruction)
        if label:
            symbol = label[1]
            if symbol.startswith(".Lfunc_end"):
                name = None
            elif "9registers12architecture" in symbol and "clear_" in symbol:
                name = symbol[1:] if symbol.startswith("__R") else symbol
                require(name not in result, "STACK_REGISTER_ROUTINE_DUPLICATE")
                result[name] = []
            elif name is not None:
                require(False, "STACK_REGISTER_BRANCH_UNREVIEWED")
        elif name is not None and instruction and (
                not instruction.startswith((".", "#", "//")) or instruction.startswith(".inst ")):
            # Raw instruction words are code and must match the reviewed list.
            result[name].append(instruction)
    return result


def inspect_register_leaves(text: str, target: str) -> set[str]:
    leaves = module_assembly(text)
    if target.startswith("wasm32-"):
        require(not leaves, "STACK_REGISTER_TARGET_UNREVIEWED")
        return set()
    if target.startswith("aarch64-"):
        required = {"clear_volatile"}
    elif target.startswith("armv7-"):
        required = {"clear_general", "clear_vfp16", "clear_vfp32", "clear_selected"}
    else:
        required = {"clear_sse2", "clear_avx", "clear_avx512", "clear_selected"}
    targets = required - {"clear_selected"}
    kinds = set()
    for name, instructions in leaves.items():
        kind = next((kind for kind in required if name.endswith(kind)), None)
        require(kind is not None, "STACK_REGISTER_ROUTINE_UNREVIEWED")
        if kind is not None:
            if kind == "clear_selected":
                normalized = []
                for instruction in instructions:
                    jump = re.fullmatch(rf"(je|jmp|beq|b) (_?{SYMBOL})", instruction)
                    if jump:
                        destination = jump[2][1:] if jump[2].startswith("__R") else jump[2]
                        require(destination in leaves, "STACK_REGISTER_BRANCH_UNREVIEWED")
                        name_kind = next((value for value in required if destination.endswith(value)), None)
                        require(name_kind in targets, "STACK_REGISTER_BRANCH_UNREVIEWED")
                        instruction = f"{jump[1]} {name_kind}"
                    normalized.append(instruction)
                instructions = normalized
            require(instructions == expected_register_instructions(target, kind),
                    "STACK_REGISTER_INSTRUCTIONS_UNREVIEWED")
            kinds.add(kind)
    require(kinds == required, "STACK_REGISTER_ROUTINE_MISSING")
    return set(leaves)
