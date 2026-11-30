# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep complete LLVM types when comparing erased callback ABIs."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL, arguments
from sensitive_stack_error import require

ATOM = re.compile(rf'(?:void|i\d+|half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|ptr(?:\s+addrspace\(\d+\))?|token|label|metadata|%{SYMBOL})(?![\w.$])')
CONVENTION = re.compile(r'\b(?:ccc|fastcc|coldcc|tailcc|ghccc|hipecc|webkit_jscc|anyregcc|preserve_mostcc|preserve_allcc|preserve_nonecc|cxx_fast_tlscc|swiftcc|swifttailcc|cfguard_checkcc|cc\s+\d+)\b')
ABI_WORDS = frozenset(('inreg', 'nest', 'swiftself', 'swiftasync', 'swifterror', 'signext', 'zeroext'))


def llvm_type(source: str, start: int = 0) -> tuple[str, int] | None:
    atom = ATOM.match(source, start)
    if atom:
        return ' '.join(atom[0].split()), atom.end()
    if start >= len(source) or source[start] not in '[{<':
        return None
    pairs, stack = {'[': ']', '{': '}', '<': '>'}, []
    for index in range(start, len(source)):
        character = source[index]
        if character in pairs:
            stack.append(pairs[character])
        elif character in ']}>':
            if not stack or stack.pop() != character:
                return None
            if not stack:
                value = re.sub(r'\s*([\[\]{}<>,])\s*', r'\1', source[start:index + 1])
                return ' '.join(value.split()), index + 1
    return None


def signature(line: str) -> tuple:
    callee = re.search(rf'[@%]({SYMBOL})\(', line)
    require(callee is not None, 'STACK_INDIRECT_SIGNATURE_INVALID')
    if callee is None:
        return ()
    prefix = line[:callee.start()].rstrip()
    result = [value for start in range(len(prefix))
              if (start == 0 or prefix[start - 1].isspace())
              and (value := llvm_type(prefix, start)) is not None and value[1] == len(prefix)]
    require(len(result) == 1, 'STACK_INDIRECT_SIGNATURE_INVALID')
    conventions = CONVENTION.findall(prefix)
    require(len(conventions) <= 1, 'STACK_INDIRECT_SIGNATURE_INVALID')
    parameters = []
    for piece in arguments(line):
        if piece == '...':
            parameters.append(('...', ''))
            continue
        value = llvm_type(piece)
        require(value is not None, 'STACK_INDIRECT_SIGNATURE_INVALID')
        if value is None:
            return ()
        attributes = []
        suffix = piece[value[1]:]
        for name in ('sret', 'byval', 'byref', 'inalloca', 'preallocated'):
            marker = re.search(rf'\b{name}\(', suffix)
            if marker:
                typed = llvm_type(suffix, marker.end())
                require(typed is not None and suffix[typed[1]:].startswith(')'),
                        'STACK_INDIRECT_SIGNATURE_INVALID')
                if typed is not None:
                    attributes.append(name + '(' + typed[0] + ')')
        attributes.extend(word for word in suffix.split() if word in ABI_WORDS)
        parameters.append((value[0], ' '.join(sorted(attributes))))
    return result[0][0], tuple(parameters), conventions[0] if conventions else 'ccc'
