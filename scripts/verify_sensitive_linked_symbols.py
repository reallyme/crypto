# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require inspection bodies for every exported function in Cargo archives."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

from inspect_sensitive_registers import module_assembly
from parse_sensitive_calls import SYMBOL
from sensitive_stack_error import require


def linked_functions(symbols: str, target: str) -> set[str]:
    result = set()
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[1] not in ('T', 'W'):
            continue
        require(len(fields) in (3, 4) and re.fullmatch(SYMBOL, fields[0]) is not None
                and all(re.fullmatch(r'[0-9a-fA-F]+', value) for value in fields[2:]),
                'STACK_ARCHIVE_SYMBOL_UNREVIEWED')
        name = fields[0]
        if 'apple' in target:
            # These non-LTO members are Mach-O objects, not LLVM bitcode.
            require(name.startswith('_'), 'STACK_ARCHIVE_SYMBOL_UNREVIEWED')
            name = name[1:]
        result.add(name)
    return result


def emitted_functions(modules) -> set[str]:
    result = set()
    for module in modules:
        for header in re.findall(r'^define [^\n]+', module.ir, re.M):
            if 'available_externally' in header.split():
                continue
            match = re.search(rf'@({SYMBOL})\(', header)
            require(match is not None, 'STACK_ARCHIVE_SYMBOL_UNREVIEWED')
            if match is not None:
                result.add(match[1])
        result.update(re.findall(rf'^@({SYMBOL}) = [^\n]*\balias\b', module.ir, re.M))
        # Naked register leaves live in module assembly. Their exact ABI and
        # instructions are independently checked by the boundary validator.
        result.update(module_assembly(module.ir))
    return result


def verify_linked_symbols(modules, output: Path, target: str, compiler: str) -> None:
    version = subprocess.check_output([compiler, '-vV'], text=True)
    host = re.search(r'^host: ([-\w]+)$', version, re.M)
    require(host is not None, 'STACK_LLVM_HOST_UNAVAILABLE')
    if host is None:
        return
    sysroot = Path(subprocess.check_output([compiler, '--print', 'sysroot'], text=True).strip())
    binary = sysroot / 'lib/rustlib' / host[1] / 'bin/llvm-nm'
    require(binary.is_file(), 'STACK_LLVM_TOOLS_UNAVAILABLE')
    archives = sorted(output.rglob('*.rlib'))
    require(bool(archives), 'STACK_DEPENDENCY_ARCHIVE_MISSING')
    provided = emitted_functions(modules)
    for archive in archives:
        symbols = subprocess.check_output([binary, '--extern-only', '--defined-only',
                                           '--format=posix', archive], text=True,
                                          stderr=subprocess.DEVNULL)
        require(linked_functions(symbols, target) <= provided, 'STACK_DEPENDENCY_CGU_MISSING')
