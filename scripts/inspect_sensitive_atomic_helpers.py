# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bound the final platform compiler's outlined ARM64 atomic leaves."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

from sensitive_stack_error import require


def inspect_atomic_leaf(text: str, symbol: str) -> int:
    require(len(re.findall(rf'<{re.escape(symbol)}>:', text)) == 1, 'STACK_ATOMIC_HELPER_MISSING')
    instructions = re.findall(r'^\s*([0-9a-f]+):\s+([\w.]+)([^\n]*)', text, re.M)
    require(bool(instructions), 'STACK_ATOMIC_HELPER_UNREVIEWED')
    addresses = {int(address, 16) for address, _opcode, _operands in instructions}
    allowed = {'bti', 'adrp', 'adr', 'ldr', 'ldrb', 'ldrh', 'mov', 'cmp', 'ret',
               'cbz', 'cbnz', 'b', 'b.eq', 'b.ne', 'casa', 'casl', 'casal', 'cas',
               'ldxr', 'ldaxr', 'stxr', 'stlxr', 'ldadd', 'ldadda', 'ldaddl', 'ldaddal',
               'swp', 'swpa', 'swpl', 'swpal', 'add', 'sub', 'and', 'orr', 'eor', 'mvn', 'nop'}
    allowed.update(base + width for base in ('cas', 'casa', 'casl', 'casal', 'swp', 'swpa',
                   'swpl', 'swpal', 'ldxr', 'ldaxr', 'stxr', 'stlxr') for width in ('b', 'h'))
    allowed.update({'uxtb', 'uxth'})
    for _address, opcode, operands in instructions:
        require(opcode in allowed and re.search(r'\b(?:w?sp|[xw](?:19|2\d|30))\b', operands) is None,
                'STACK_ATOMIC_HELPER_UNREVIEWED')
        if opcode in {'b', 'b.eq', 'b.ne', 'cbz', 'cbnz'}:
            destination = re.search(r'0x([0-9a-f]+) <' + re.escape(symbol) + r'(?:\+0x[0-9a-f]+)?>\s*$', operands)
            require(destination is not None and int(destination[1], 16) in addresses,
                    'STACK_ATOMIC_HELPER_UNREVIEWED')
    require(any(opcode == 'ret' for _address, opcode, _operands in instructions),
            'STACK_ATOMIC_HELPER_UNREVIEWED')
    # A closed instruction set with no SP/FP/callee-save access, no calls and
    # only intra-function branches cannot add a retired stack frame.
    return 0


def compiler_atomic_helpers(assembly: str, target: str, tools: Path, scratch: Path) -> dict[str, int]:
    if target != 'aarch64-unknown-linux-gnu':
        return {}
    needed = set(re.findall(r'^\s*(?:bl|b)\s+(__aarch64_[\w]+)\s*$', assembly, re.M))
    if not needed:
        return {}
    machine = subprocess.check_output(['cc', '-dumpmachine'], text=True).strip()
    require(machine.startswith('aarch64-') and 'linux' in machine, 'STACK_PLATFORM_COMPILER_MISMATCH')
    archive = Path(subprocess.check_output(['cc', '-print-libgcc-file-name'], text=True).strip()).resolve()
    require(archive.is_file(), 'STACK_PLATFORM_COMPILER_RUNTIME_MISSING')
    symbols = subprocess.check_output([tools / 'llvm-nm', '--defined-only', '--print-file-name', archive],
                                      text=True, stderr=subprocess.DEVNULL)
    result = {}
    for name in sorted(needed):
        members = re.findall(r':([^:\n]+):\s+[0-9a-f]+\s+[TW]\s+' + re.escape(name) + r'$', symbols, re.M)
        require(len(members) == 1 and re.fullmatch(r'[\w.-]+\.o', members[0]) is not None,
                'STACK_ATOMIC_HELPER_MISSING')
        obj = scratch / (name + '.o')
        obj.write_bytes(subprocess.check_output([tools / 'llvm-ar', 'p', archive, members[0]]))
        body = subprocess.check_output([tools / 'llvm-objdump', '--disassemble-symbols=' + name,
                                        '--no-show-raw-insn', obj], text=True)
        result[name] = inspect_atomic_leaf(body, name)
    return result
