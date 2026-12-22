# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject writes or writable escapes outside certified table initialization."""

from __future__ import annotations

import re

from inspect_sensitive_memory_writes import stored_width
from parse_sensitive_calls import SYMBOL, arguments, operand, packed_fields, has_attribute
from parse_sensitive_globals import global_definition
from prove_sensitive_native_once import table_layout
from resolve_immutable_stack_pointers import immutable_pointer


def no_write_capture(argument: str) -> bool:
    source = re.sub(r'"(?:\\.|[^"\\])*"', '""', argument)
    if has_attribute(source, 'nocapture'):
        return True
    capture = re.search(r'(?<![@%$\w.])captures\(([^)]*)\)', source)
    if capture is None:
        return False
    components = set(re.findall(r'[a-z_]+', capture[1]))
    return bool(components) and components <= {'none', 'address', 'address_is_null', 'read_provenance', 'ret'}


def valid_tables(callbacks, captures) -> set[str]:
    prior = getattr(callbacks, 'immutable_address_cache', None)
    callbacks.immutable_address_cache = {}
    try:
        return inspect_tables(callbacks, captures)
    finally:
        callbacks.immutable_address_cache = prior


def inspect_tables(callbacks, captures) -> set[str]:
    cb = callbacks
    names = {name for points in captures.table_values.values() for _frame, name, _offset in points}
    if not names:
        return set()
    layouts = {name: table_layout(cb, ('', name, 0)) for name in names}
    bad = set()
    for other, value in cb.globals.items():
        mentioned = names & set(re.findall(rf'@({SYMBOL})', value))
        metadata = (re.fullmatch(r'llvm\.(?:compiler\.)?used(?:\$module\$\d+)?', other)
                    and value.startswith('appending global ') and 'section "llvm.metadata"' in value)
        if mentioned and other not in names and not metadata:
            bad.update(mentioned)
    facts = {key: set(points) for key, points in captures.table_values.items()}
    returns = {}

    def points(owner, value):
        if value is None:
            return set()
        if value.startswith('@'):
            return {('', value[1:], 0)} if value[1:] in names else set()
        if value.startswith('getelementptr'):
            fields = packed_fields(re.sub(r'^getelementptr(?: inbounds| nuw| nusw)* \(', '', value).rstrip(')'))
            if fields and len(fields) == 3:
                base = points(owner, operand(fields[1]))
                index = re.fullmatch(r'i(?:32|64) (-?\d+)', fields[2])
                if fields[0] == 'i8' and index:
                    return {(frame, name, offset + int(index[1]) if offset is not None else None)
                            for frame, name, offset in base}
            return {('', name, None) for name in names & set(re.findall(rf'@({SYMBOL})', value))}
        return facts.get((owner, value), set())

    calls = {}
    for owner, (_header, body) in cb.functions.items():
        rows = []
        for raw in body.splitlines():
            direct = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', raw)
            indirect = re.search(rf'\b(?:call|invoke)\b[^@]*?(%{SYMBOL})\(', raw)
            if direct or indirect:
                if direct:
                    selected = {child for child in cb.edges.get(owner, set())
                                if cb.contexts.get(child, child) == direct[1]}
                    targets = frozenset(('', child, 0) for child in selected or {direct[1]})
                else:
                    targets = immutable_pointer(cb, owner, indirect[1])
                rows.append((raw.strip(), targets, arguments(raw)))
        calls[owner] = rows
    for _round in range(128):
        changed = False
        for owner, (_header, body) in cb.functions.items():
            for value, expression in cb.values[owner].items():
                result = set()
                if expression.startswith('getelementptr '):
                    fields = packed_fields(re.sub(r'^getelementptr(?: inbounds| nuw| nusw)* ', '', expression))
                    if fields and len(fields) >= 2:
                        base = points(owner, operand(fields[1]))
                        index = re.match(r'i(?:32|64) (-?\d+)(?:,|$)', fields[2]) if len(fields) == 3 else None
                        displacement = int(index[1]) if fields[0] == 'i8' and index else None
                        result = {(frame, name, offset + displacement
                                   if offset is not None and displacement is not None else None)
                                  for frame, name, offset in base}
                elif expression.startswith(('phi ptr ', 'select i1 ', 'freeze ptr ', 'bitcast ptr ', 'addrspacecast ptr ')):
                    result = set().union(*(points(owner, item) for item in re.findall(rf'[@%]{SYMBOL}', expression)))
                elif re.search(r'\b(?:call|invoke)\b', expression):
                    direct = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', expression)
                    if direct:
                        result = returns.get(direct[1], set())
                if result - facts.get((owner, value), set()):
                    facts.setdefault((owner, value), set()).update(result)
                    changed = True
            for raw in body.splitlines():
                returned = re.match(r'^\s*ret ptr (.*)', raw)
                if returned:
                    result = points(owner, operand(returned[1]))
                    if result - returns.get(owner, set()):
                        returns.setdefault(owner, set()).update(result)
                        changed = True
            for _line, targets, args in calls[owner]:
                if not targets:
                    continue
                for frame, target, offset in targets:
                    if frame or offset or target not in cb.parameters:
                        continue
                    for index, arg in enumerate(args):
                        result = points(owner, operand(arg))
                        if index < len(cb.parameters[target]) and result:
                            key = target, cb.parameters[target][index]
                            if result - facts.get(key, set()):
                                facts.setdefault(key, set()).update(result)
                                changed = True
        if not changed:
            break
    else:
        return set()

    def affected(owner, argument):
        return {name for _frame, name, _offset in points(owner, operand(argument))}

    for owner, (_header, body) in cb.functions.items():
        if owner in captures.native_owners:
            # Every use of this table's state at its caller is certified, and
            # the complete target-specific Once body is pinned. Its private
            # guard and waiter fields cannot expose the initializer capture.
            continue
        for raw in body.splitlines():
            line = raw.split(';', 1)[0].strip()
            if not line:
                continue
            returned = re.match(r'^ret ptr (.*)', line)
            if returned and (not cb.callers.get(owner) or owner in cb.roots):
                bad.update(affected(owner, returned[1]))
            if line.startswith('store '):
                fields = packed_fields(line[6:])
                if fields and len(fields) >= 2:
                    destination = affected(owner, fields[1])
                    if destination:
                        bad.update(destination)
                    source = affected(owner, fields[0])
                    if source and (owner, line) not in captures.initializers:
                        bad.update(source)
                continue
            atomic = re.search(r'(?:atomicrmw \w+|cmpxchg(?: weak)?) ptr ([^,]+),', line)
            if atomic:
                touched = affected(owner, atomic[1])
                if owner not in captures.native_owners:
                    bad.update(touched)
                continue
            cast = re.search(r'\bptrtoint ptr (.*?) to i', line)
            if cast:
                bad.update(affected(owner, cast[1]))
            loaded = re.match(rf'(%{SYMBOL}) = load(?: atomic)? ptr, ptr ([^,]+)', line)
            if loaded and (owner, loaded[1]) not in captures.facts:
                for _frame, name, offset in points(owner, operand(loaded[2])):
                    if layouts.get(name) is None or offset != layouts[name].length:
                        bad.add(name)
        for line, targets, args in calls[owner]:
            relevant = [index for index, arg in enumerate(args) if affected(owner, arg)]
            if not relevant:
                continue
            if (owner, line) in captures.calls or owner in captures.native_owners:
                continue
            direct = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', line)
            if direct and direct[1].startswith(('llvm.memcpy.', 'llvm.memmove.', 'llvm.memset.')):
                if (owner, line) not in captures.copies:
                    bad.update(affected(owner, args[0]))
                continue
            if direct and direct[1].startswith(('llvm.lifetime.', 'llvm.dbg.')):
                continue
            if targets and all(not frame and not offset and target in cb.functions
                               for frame, target, offset in targets):
                continue
            for index in relevant:
                if not has_attribute(args[index], 'readonly') or not no_write_capture(args[index]):
                    bad.update(affected(owner, args[index]))
    return names - bad
