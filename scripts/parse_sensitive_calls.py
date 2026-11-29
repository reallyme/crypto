# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Parse LLVM call operands without executing or interpreting input code."""

from __future__ import annotations

import re

from sensitive_stack_error import require

SYMBOL = r"[-\w.$]+"
OPERAND = rf"(?:[@%]{SYMBOL}|null)"


def packed_fields(source: str) -> list[str] | None:
    quoted, start, fields = False, 0, []
    pairs, stack = {'(': ')', '[': ']', '{': '}', '<': '>'}, []
    for index, character in enumerate(source):
        if character == '"':
            quoted = not quoted
        elif not quoted:
            if character in pairs:
                stack.append(pairs[character])
            elif character in ')]}>':
                if not stack or stack.pop() != character:
                    return None
            elif character == ',' and not stack:
                fields.append(source[start:index].strip())
                start = index + 1
    return None if quoted or stack else fields + [source[start:].strip()]


def arguments(line: str) -> list[str]:
    match = re.search(rf"[@%]{SYMBOL}\(", line)
    if match is None:
        return []
    source = line[match.end():]
    pairs, stack, quoted = {'(': ')', '[': ']', '{': '}', '<': '>'}, [], False
    for index, character in enumerate(source):
        if character == '"':
            quoted = not quoted
        elif not quoted:
            if character == ')' and not stack:
                fields = packed_fields(source[:index])
                require(fields is not None, 'STACK_CALL_ARGUMENTS_INVALID')
                if fields == ['']:
                    return []
                require(fields is not None and all(fields), 'STACK_CALL_ARGUMENTS_INVALID')
                return fields or []
            if character in pairs:
                stack.append(pairs[character])
            elif character in ')]}>':
                require(bool(stack) and stack.pop() == character, 'STACK_CALL_ARGUMENTS_INVALID')
    require(False, 'STACK_CALL_ARGUMENTS_INVALID')
    return []


def operand(source: str) -> str | None:
    literal_pointer = re.search(r"(inttoptr \(i(?:32|64) -?\d+ to ptr\))\s*$", source)
    if literal_pointer:
        return literal_pointer[1]
    constant_gep = re.search(rf"(getelementptr(?: inbounds| nuw| nusw)* \(i8, ptr {OPERAND}, i(?:32|64) -?\d+\))\s*$", source)
    if constant_gep:
        return constant_gep[1]
    match = re.search(rf"({OPERAND})\s*$", source)
    return match[1] if match else None


def has_attribute(source: str, attribute: str) -> bool:
    # Operand names are not attributes: %readonly must not turn a writable
    # argument into a proven read-only one.
    source = re.sub(r'"(?:\\.|[^"\\])*"', '""', source)
    match = re.search(rf"{OPERAND}\s*$", source)
    prefix = source[:match.start()] if match else source
    return attribute in prefix.split()
