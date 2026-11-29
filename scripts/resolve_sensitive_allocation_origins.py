# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Retain allocation identity when a checked GEP has an unknown byte offset."""

from __future__ import annotations

import re

from resolve_sensitive_stack_calls import SYMBOL, arguments, operand, packed_fields


def allocation_origins(callbacks, owner: str, value: str | None,
                       visited: frozenset[tuple[str, str]] = frozenset()):
    if value is None or (owner, value) in visited:
        return None
    points = callbacks.pointer(owner, value)
    if points is not None:
        return frozenset(point[:2] for point in points)
    visited = visited | {(owner, value)}
    expression = callbacks.values.get(owner, {}).get(value, '')
    if expression.startswith('getelementptr inbounds '):
        fields = packed_fields(re.sub(r'^getelementptr(?: inbounds| nuw| nusw)* ', '', expression))
        if fields and len(fields) >= 2:
            return allocation_origins(callbacks, owner, operand(fields[1]), visited)
    sources = []
    if expression.startswith('select i1 '):
        sources = [(owner, item) for item in re.findall(rf'ptr ([@%]{SYMBOL}|null)', expression)]
    elif expression.startswith('phi ptr '):
        sources = [(owner, item) for item in re.findall(rf'\[ ([@%]{SYMBOL}|null), %', expression)]
    elif not expression and value in callbacks.parameters.get(owner, []):
        index = callbacks.parameters[owner].index(value)
        from resolve_immutable_stack_pointers import parameter_inputs
        sources = parameter_inputs(callbacks, owner, index)
    if not sources:
        return None
    origins = [allocation_origins(callbacks, frame, item, visited) for frame, item in sources]
    return None if any(points is None for points in origins) else frozenset().union(*origins)
