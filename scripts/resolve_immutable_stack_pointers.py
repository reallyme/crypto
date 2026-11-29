# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind erased callback arguments only through immutable compiler vtables."""

from __future__ import annotations

import re

from resolve_sensitive_stack_calls import OPERAND, SYMBOL, operand
from parse_sensitive_globals import global_definition, symbol_address


def immutable_pointer(callbacks, owner: str, value: str | None,
                      visited: frozenset[tuple[str, str]] = frozenset()):
    cache = getattr(callbacks, 'immutable_address_cache', None)
    if cache is None:
        return resolve_immutable_pointer(callbacks, owner, value, visited)
    key = owner, value
    if key in visited:
        return None
    if key not in cache:
        # TOP breaks cycles conservatively. This cache is scoped to one
        # immutable use census; it must not survive caller/global changes.
        cache[key] = None
        cache[key] = resolve_immutable_pointer(callbacks, owner, value, visited)
    return cache[key]


def resolve_immutable_pointer(callbacks, owner: str, value: str | None,
                              visited: frozenset[tuple[str, str]] = frozenset()):
    if value is None or (owner, value) in visited:
        return None
    visited = visited | {(owner, value)}
    if value == 'null':
        return frozenset()
    if value.startswith('@'):
        name = symbol_address(callbacks.globals, value[1:])
        return frozenset({('', name, 0)}) if name is not None else None
    constant = re.fullmatch(rf'getelementptr(?: inbounds| nuw| nusw)* \(i8, ptr ({OPERAND}), i(?:32|64) (-?\d+)\)', value)
    expression = callbacks.values.get(owner, {}).get(value, '')
    gep = constant or re.fullmatch(
        rf'getelementptr(?: inbounds| nuw| nusw)* i8, ptr ({OPERAND}), i(?:32|64) (-?\d+)(?:,.*)?', expression)
    if gep:
        points = immutable_pointer(callbacks, owner, gep[1], visited)
        return None if points is None else frozenset((frame, name, offset + int(gep[2]))
                                                     for frame, name, offset in points)
    load = re.match(rf'load ptr, ptr ({OPERAND})(?:,|$)', expression)
    if load:
        locations = immutable_pointer(callbacks, owner, load[1], visited)
        if locations is None or not locations:
            return None
        results = []
        for frame, name, offset in locations:
            definition = global_definition(callbacks.globals.get(name, ''))
            if frame or definition is None or definition[0] != 'constant':
                return None
            points = callbacks.read_cell(('', name, offset))
            if points is None:
                return None
            results.append(points)
        return frozenset().union(*results)
    called = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', expression)
    if called and called[1] in callbacks.functions:
        returns = re.findall(rf'^\s*ret ptr ({OPERAND})(?:,|$)',
                             callbacks.functions[called[1]][1], re.M)
        if not returns:
            return None
        results = [immutable_pointer(callbacks, called[1], item, visited) for item in returns]
        return None if any(points is None for points in results) else frozenset().union(*results)
    if expression.startswith('phi ptr '):
        sources = [(owner, item) for item in re.findall(rf'\[ ({OPERAND}), %', expression)]
    elif expression.startswith('select i1 '):
        sources = [(owner, item) for item in re.findall(rf'ptr ({OPERAND})(?:,|$)', expression)]
    elif not expression and value in callbacks.parameters.get(owner, []):
        index = callbacks.parameters[owner].index(value)
        rows = callbacks.callers.get(owner, [])
        scope = getattr(callbacks, 'parameter_scope', None)
        if scope is not None:
            if owner not in scope:
                return None
            rows = [(caller, args) for caller, args in rows if caller in scope]
        # Mutable captures and erased indirect calls need the general solver.
        # This small proof deliberately never uses its provisional cell facts.
        if any(callbacks.call_sites.get((owner, caller, tuple(args)), set()) != {None}
               for caller, args in rows):
            return None
        sources = [(caller, operand(args[index]) if index < len(args) else None)
                   for caller, args in rows]
    else:
        return None
    if not sources:
        return None
    results = [immutable_pointer(callbacks, frame, item, visited) for frame, item in sources]
    return None if any(points is None for points in results) else frozenset().union(*results)


def parameter_inputs(callbacks, owner: str, index: int, *, read_operand=operand):
    inputs = []
    scope = getattr(callbacks, 'parameter_scope', None)
    if scope is not None and owner not in scope:
        return [(owner, None)]
    source = callbacks.contexts.get(owner, owner)
    for caller, args in callbacks.callers.get(owner, []):
        if scope is not None and caller not in scope:
            continue
        sites = callbacks.call_sites.get((owner, caller, tuple(args)), {None})
        possible = False
        for target in sites:
            points = immutable_pointer(callbacks, caller, target) if target is not None else None
            if (not points or any(frame or offset or name not in callbacks.functions
                                  for frame, name, offset in points)
                    or ('', source, 0) in points):
                possible = True
                break
        if possible:
            inputs.append((caller, read_operand(args[index]) if index < len(args) else None))
    return inputs
