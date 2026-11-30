# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read prebuilt toolchain code without recompiling or changing its optimizer."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

from collect_sensitive_stack_modules import MachineModule
from sensitive_stack_error import require


def disassembly_source(text: str) -> str:
    lines: list[str] = []
    # A relocation can name an ELF section symbol instead of its function.
    # Resolve only an actual section whose first function starts at byte zero.
    sections = dict(re.findall(r'^Disassembly of section ([-\w.$]+):\n\s*\n0+ <([-\w.$]+)>:',
                               text, re.M))
    for raw in text.splitlines():
        label = re.fullmatch(r'\s*[0-9a-f]+ <([-\w.$]+)>:', raw)
        if label:
            lines.append(label[1] + ':')
            continue
        relocation = re.match(r'\s*[0-9a-f]+:\s+(ARM64_RELOC_\w+|X86_64_RELOC_\w+|R_\w+)\s+(\S+)\s*$', raw)
        if relocation:
            if lines and re.match(r'\s*(?:b(?:\.[a-z]+)?|bl|blr|br|cbz|cbnz|tbz|tbnz|call[ql]?|j\w+|loop\w*)\s', lines[-1]):
                opcode = lines[-1].split()[0]
                require(opcode in {'bl', 'b', 'call', 'callq', 'jmp', 'jmpq'},
                        'STACK_OBJECT_BRANCH_RELOCATION_UNREVIEWED')
                require(relocation[1] in {'ARM64_RELOC_BRANCH26', 'X86_64_RELOC_BRANCH',
                                          'R_AARCH64_CALL26', 'R_AARCH64_JUMP26',
                                          'R_X86_64_PLT32', 'R_X86_64_PC32', 'R_X86_64_GOTPCREL',
                                          'R_X86_64_GOTPCRELX', 'R_X86_64_REX_GOTPCRELX'},
                        'STACK_OBJECT_BRANCH_RELOCATION_UNREVIEWED')
                destination = relocation[2]
                if relocation[1].startswith('R_X86_64_'):
                    require(destination.endswith('-0x4'), 'STACK_OBJECT_BRANCH_ADDEND_UNREVIEWED')
                    destination = destination[:-4]
                destination = sections.get(destination, destination)
                require(re.fullmatch(r'[-\w.$]+', destination) is not None,
                        'STACK_OBJECT_BRANCH_RELOCATION_UNREVIEWED')
                lines[-1] = opcode + ' ' + destination
            continue
        instruction = re.match(r'\s*[0-9a-f]+:\s+(.*)', raw)
        if instruction is None:
            continue
        value = instruction[1].split(';', 1)[0].strip()
        value = re.sub(r'([#$])(-?)0x([0-9a-f]+)', lambda m: m[1] + str((-1 if m[2] else 1) * int(m[3], 16)), value)
        branch = re.fullmatch(r'(bl|b|callq?|jmpq?)\s+0x[0-9a-f]+ <([-\w.$]+)(\+0x[0-9a-f]+)?>', value)
        if branch:
            value = branch[1] + ' ' + ('.Lobject_' + branch[2] + branch[3].replace('+', '_')
                                      if branch[3] else branch[2])
        lines.append(value)
    return '\n'.join(lines)


def toolchain_modules(compiler: str, target: str, scratch: Path) -> list[MachineModule]:
    sysroot = Path(subprocess.check_output([compiler, '--print', 'sysroot'], text=True).strip())
    version = subprocess.check_output([compiler, '-vV'], text=True)
    match = re.search(r'^host: ([-\w]+)$', version, re.M)
    require(match is not None, 'STACK_LLVM_HOST_UNAVAILABLE')
    if match is None:
        return []
    binary = sysroot / 'lib/rustlib' / match[1] / 'bin'
    require(all((binary / name).is_file() for name in ('llvm-ar', 'llvm-dis', 'llvm-objcopy', 'llvm-objdump')),
            'STACK_LLVM_TOOLS_UNAVAILABLE')
    result = []
    scratch.mkdir()
    for name in ('std', 'alloc', 'core'):
        archives = list((sysroot / 'lib/rustlib' / target / 'lib').glob(f'lib{name}-*.rlib'))
        require(len(archives) == 1, 'STACK_TOOLCHAIN_ARCHIVE_MISSING')
        archive = archives[0]
        members = subprocess.check_output([binary / 'llvm-ar', 't', archive], text=True).splitlines()
        for member in members:
            if not member.endswith('.rcgu.o'):
                continue
            require(re.fullmatch(r'[\w.-]+\.o', member) is not None, 'STACK_TOOLCHAIN_MEMBER_INVALID')
            obj = scratch / member
            obj.write_bytes(subprocess.check_output([binary / 'llvm-ar', 'p', archive, member]))
            bitcode, ir = obj.with_suffix('.bc'), obj.with_suffix('.ll')
            section = '__LLVM,__bitcode' if 'apple' in target else '.llvmbc'
            subprocess.run([binary / 'llvm-objcopy', '--dump-section', f'{section}={bitcode}', obj],
                           check=True, capture_output=True)
            subprocess.run([binary / 'llvm-dis', bitcode, '-o', ir], check=True, capture_output=True)
            assembly = subprocess.check_output([binary / 'llvm-objdump', '-dr', '--no-show-raw-insn', obj], text=True)
            result.append(MachineModule(ir.read_text(), disassembly_source(assembly)))
    require(bool(result), 'STACK_TOOLCHAIN_ARCHIVE_MISSING')
    return result
