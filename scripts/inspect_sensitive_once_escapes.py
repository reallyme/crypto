# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject write-capable escapes of a table or its owned stack captures."""

from __future__ import annotations

import re

from parse_sensitive_calls import OPERAND, SYMBOL, arguments, operand, has_attribute
from resolve_immutable_stack_pointers import immutable_pointer, parameter_inputs
from sensitive_stack_symbols import origin


def no_write_capture(argument: str) -> bool:
    source = re.sub(r'"(?:\\.|[^"\\])*"', '""', argument)
    if has_attribute(source, 'nocapture'):
        return True
    capture = re.search(r'(?<![@%$\w.])captures\(([^)]*)\)', source)
    if capture is None:
        return False
    components = set(re.findall(r'[a-z_]+', capture[1]))
    return bool(components) and components <= {'none', 'address', 'address_is_null', 'read_provenance', 'ret'}


class CaptureEscapes:
    def __init__(self, callbacks, name: str):
        self.callbacks, self.name = callbacks, name
        self.regions: set[tuple[str, str]] = set()

    def contains(self, owner: str, value: str | None, visited=frozenset()) -> bool:
        if value is None or (owner, value) in visited:
            return False
        visited = visited | {(owner, value)}
        points = self.callbacks.pointer(owner, value)
        if points:
            return any(not frame and name == self.name or (frame, name) in self.regions
                       for frame, name, _offset in points)
        expression = self.callbacks.values.get(owner, {}).get(value, '')
        load = re.match(rf'load ptr, ptr ({OPERAND})(?:,|$)', expression)
        if load:
            return self.cell_contains(owner, load[1], visited)
        if expression.startswith(('getelementptr ', 'phi ptr ', 'select i1 ', 'freeze ptr ',
                                  'bitcast ptr ', 'ptrtoint ', 'inttoptr ')):
            return any(self.contains(owner, source, visited) for source in re.findall(rf'[@%]{SYMBOL}', expression))
        if re.search(r'\b(?:call|invoke)\b[^@%]*\bptr\b', expression):
            return any(self.contains(owner, operand(arg), visited) for arg in arguments(expression)
                       if arg.startswith('ptr '))
        params = self.callbacks.parameters.get(owner, [])
        if not expression and value in params:
            return any(self.contains(frame, source, visited)
                       for frame, source in parameter_inputs(self.callbacks, owner, params.index(value)))
        return False

    def cell_contains(self, owner: str, value: str | None, visited=frozenset()) -> bool:
        points = self.callbacks.pointer(owner, value)
        if points is not None:
            return any((frame, name) in self.regions for frame, name, _offset in points)
        return self.contains(owner, value, visited)

    def owned_destination(self, owner: str, value: str | None) -> set | None:
        points = self.callbacks.pointer(owner, value)
        if not points or any(not self.callbacks.values.get(frame, {}).get(name, '').startswith('alloca ')
                             for frame, name, _offset in points):
            return None
        return {(frame, name) for frame, name, _offset in points}


def write_capable_escape(callbacks, name: str, roots: set[str], adapters: list, bindings: list) -> bool:
    analysis = CaptureEscapes(callbacks, name)
    functions = roots | {item.owner for item in adapters} | {owner for owner, _model in bindings}
    while True:
        before = len(functions)
        functions.update(caller for owner in list(functions) for caller, _args in callbacks.callers.get(owner, []))
        if len(functions) == before:
            break
    for _round in range(32):
        previous = len(analysis.regions), len(functions)
        for owner in list(functions):
            for line in callbacks.functions[owner][1].splitlines():
                store = re.match(rf'\s*store ptr ({OPERAND}), ptr ({OPERAND})(?:,|$)', line)
                if store and analysis.contains(owner, store[1]):
                    regions = analysis.owned_destination(owner, store[2])
                    if regions is None:
                        return True
                    analysis.regions.update(regions)
                if re.search(r'\bcall\b[^@]*@llvm\.mem(?:cpy|move)\.', line):
                    args = arguments(line)
                    if len(args) >= 2 and analysis.cell_contains(owner, operand(args[1])):
                        regions = analysis.owned_destination(owner, operand(args[0]))
                        if regions is None:
                            return True
                        analysis.regions.update(regions)
                if re.search(r'\b(?:call|invoke)\b', line) and any(
                        arg.startswith('ptr ') and analysis.contains(owner, operand(arg))
                        for arg in arguments(line)):
                    direct = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', line)
                    indirect = re.search(rf'\b(?:call|invoke)\b[^@]*?(%{SYMBOL})\(', line)
                    targets = (frozenset({('', direct[1], 0)}) if direct else
                               immutable_pointer(callbacks, owner, indirect[1]) if indirect else None)
                    if targets:
                        functions.update(target for frame, target, offset in targets
                                         if not frame and not offset and target in callbacks.functions)
        if (len(analysis.regions), len(functions)) == previous:
            break
    else:
        return True
    native = {owner: model for owner, model in bindings}
    for owner in functions:
        for raw in callbacks.functions[owner][1].splitlines():
            line = raw.strip()
            numeric = re.search(rf'\bptrtoint ptr ({OPERAND}) to i', line)
            if numeric and analysis.contains(owner, numeric[1]):
                return True
            returned = re.match(rf'ret ptr ({OPERAND})(?:,|$)', line)
            if returned and analysis.contains(owner, returned[1]):
                known = origin(owner) in {'p256', 'p384', 'p521', 'primeorder'}
                if owner in callbacks.roots or not known and not callbacks.callers.get(owner):
                    return True
            if not re.search(r'\b(?:call|invoke)\b', line):
                continue
            args = arguments(line)
            relevant = [index for index, arg in enumerate(args)
                        if arg.startswith('ptr ') and analysis.contains(owner, operand(arg))]
            if not relevant:
                continue
            direct = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', line)
            indirect = re.search(rf'\b(?:call|invoke)\b[^@]*?(%{SYMBOL})\(', line)
            if owner in native and (line == native[owner].callback_line
                    or direct and direct[1] in {'syscall', 'WaitOnAddress', 'WakeByAddressAll'}):
                continue
            if direct and direct[1].startswith(('llvm.memcpy.', 'llvm.memmove.', 'llvm.memset.',
                                               'llvm.lifetime.', 'llvm.dbg.')):
                continue
            if direct and any(child in native and callbacks.contexts.get(child, child) == direct[1]
                              for child in callbacks.edges.get(owner, set())):
                continue
            targets = (frozenset({('', direct[1], 0)}) if direct else
                       immutable_pointer(callbacks, owner, indirect[1]) if indirect else None)
            if targets and all(not frame and not offset and target in functions for frame, target, offset in targets):
                continue
            for index in relevant:
                if no_write_capture(args[index]):
                    continue
                if (not targets or any(frame or offset or target not in callbacks.functions
                                       or index >= len(arguments(callbacks.functions[target][0]))
                                       or not no_write_capture(arguments(callbacks.functions[target][0])[index])
                                       for frame, target, offset in targets)):
                    return True
    return False
