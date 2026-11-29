# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Establish a private LazyLock capture before its initializer union is read."""

from __future__ import annotations

from dataclasses import dataclass
import re

from inspect_sensitive_once_bodies import native_once_body, model_target
from parse_sensitive_calls import SYMBOL, OPERAND, arguments, operand, has_attribute
from prove_sensitive_stack_cleanup import blocks, requires_block, requires_edge
from prove_sensitive_native_once import table_layout
from resolve_immutable_stack_pointers import immutable_pointer
from sensitive_stack_symbols import origin
from parse_sensitive_globals import global_definition


@dataclass(frozen=True)
class Adapter:
    owner: str
    inner: str
    table: str
    reader: str
    scratch: str
    length: int
    poison_offset: int
    copy: str


def adapter_shape(callbacks, owner: str) -> Adapter | None:
    source = callbacks.contexts.get(owner, owner)
    if origin(source) != 'std' or '15call_once_force' not in source or '9lazy_lock' not in source:
        return None
    header, body = callbacks.functions[owner]
    params, values = arguments(header), callbacks.values[owner]
    if len(params) != 2 or not has_attribute(params[1], 'readonly'):
        return None
    data, poison = operand(params[0]), operand(params[1])
    loads = {}
    for value, expression in values.items():
        match = re.match(rf'load ptr, ptr ({OPERAND})(?:,|$)', expression)
        if match:
            if match[1] in loads:
                return None
            loads[match[1]] = value
    inner = loads.get(data)
    table = loads.get(inner)
    reader = loads.get(table)
    if None in (inner, table, reader) or len(loads) != 3:
        return None
    allocations = [(name, match) for name, expression in values.items()
                   if (match := re.match(r'alloca \[(\d+) x i8\],', expression))]
    if len(allocations) != 1:
        return None
    scratch, allocation = allocations[0]
    length = int(allocation[1])
    poison_addresses = [(name, match) for name, expression in values.items()
        if (match := re.match(rf'getelementptr(?: inbounds| nuw| nusw)* i8, ptr {re.escape(poison or "")}, i(?:32|64) (4|8)(?:,|$)', expression))]
    if len(poison_addresses) != 1:
        return None
    poison_address, position = poison_addresses[0]
    poison_loads = [name for name, expression in values.items()
                    if re.match(rf'load i8, ptr {re.escape(poison_address)}(?:,|$)', expression)]
    if len(poison_loads) != 1:
        return None
    truncations = [name for name, expression in values.items()
                   if re.match(rf'trunc(?: nuw| nsw)* i8 {re.escape(poison_loads[0])} to i1(?:,|$)', expression)]
    if len(truncations) != 1:
        return None
    byte_flag = truncations[0]
    body_blocks, edges = blocks(body)
    visiting, visited = set(), set()

    def acyclic(block):
        if block in visiting:
            return False
        if block in visited:
            return True
        visiting.add(block)
        if any(not acyclic(child) for child in edges.get(block, set())):
            return False
        visiting.remove(block)
        visited.add(block)
        return True

    if any(not acyclic(block) for block in body_blocks):
        return None
    call_sites = [(block, index, line) for block, lines in body_blocks.items()
                  for index, line in enumerate(lines)
                  if re.search(rf'\bcall void {re.escape(reader)}\(', line)]
    copies = [(block, index, line) for block, lines in body_blocks.items()
              for index, line in enumerate(lines) if '@llvm.memcpy.' in line]
    if len(call_sites) != 1 or len(copies) != 1:
        return None
    call_block, call_index, call = call_sites[0]
    copy_block, copy_index, copy = copies[0]
    call_args, copy_args = arguments(call), arguments(copy)
    if (len(call_args) != 1 or operand(call_args[0]) != scratch
            or f'sret([{length} x i8])' not in call_args[0]
            or len(copy_args) != 4 or operand(copy_args[0]) != table
            or operand(copy_args[1]) != scratch
            or copy_args[2] != f'i{callbacks.pointer_bytes * 8} {length}'
            or call_block != copy_block or call_index >= copy_index):
        return None
    guards = []
    for block, lines in body_blocks.items():
        branch = re.search(rf'br i1 {re.escape(byte_flag)}, label %({SYMBOL}), label %({SYMBOL})', '\n'.join(lines))
        if branch and requires_edge(body_blocks, edges, call_block, block, branch[2]):
            guards.append(block)
    if len(guards) != 1:
        return None
    null_stores = [line.strip() for line in body.splitlines()
                   if re.match(rf'\s*store ptr null, ptr {re.escape(inner)}(?:,|$)', line)]
    if len(null_stores) != 1 or not before_call(body, null_stores[0], call):
        return None
    allowed_values = {scratch, inner, table, reader, poison_address, poison_loads[0], byte_flag}
    null_tests = set()
    for name, expression in values.items():
        if re.match(rf'icmp (?:eq|ne) ptr {re.escape(table)}, null(?:,|$)', expression):
            allowed_values.add(name)
            null_tests.add(name)
    lifetimes = {}
    for block, lines in body_blocks.items():
        for line in lines:
            assigned = re.match(rf'(%{SYMBOL}) = ', line)
            if assigned:
                if assigned[1] not in allowed_values:
                    return None
                continue
            if re.match(rf'store ptr null, ptr {re.escape(inner)}(?:,|$)', line):
                continue
            if re.match(r'br i1 |unreachable$', line):
                continue
            if line == 'ret void':
                if not requires_block(body_blocks, edges, block, copy_block):
                    return None
                continue
            if line in (call, copy):
                continue
            direct = re.search(rf'\bcall\b[^@]*@({SYMBOL})\(', line)
            if direct:
                args = arguments(line)
                if direct[1] in ('llvm.lifetime.start.p0', 'llvm.lifetime.end.p0') and len(args) == 1 and operand(args[0]) == scratch:
                    if direct[1] in lifetimes:
                        return None
                    lifetimes[direct[1]] = line
                    continue
                if (direct[1] == 'llvm.assume' and len(args) == 1
                        and operand(args[0]) in null_tests
                        and values[operand(args[0])].startswith('icmp ne ptr ')):
                    continue
                if (direct[1] == 'llvm.experimental.noalias.scope.decl'
                        and len(args) == 1 and re.fullmatch(r'metadata !\d+', args[0])):
                    continue
                if origin(direct[1]) == 'std' and direct[1].endswith('9lazy_lock14panic_poisoned') and not args:
                    continue
                if origin(direct[1]) == 'core' and '6option13unwrap_failed' in direct[1] and all('@' in arg for arg in args):
                    continue
            return None
    if lifetimes:
        start = lifetimes.get('llvm.lifetime.start.p0')
        end = lifetimes.get('llvm.lifetime.end.p0')
        if (start is None or end is None or not before_call(body, start, call)
                or not before_call(body, copy, end)):
            return None
    return Adapter(owner, inner, table, reader, scratch, length, int(position[1]), copy)


def initialized_cell(callbacks, owner: str, cell: str):
    expression = callbacks.values[owner].get(cell, '')
    width = callbacks.pointer_bytes
    if re.match(rf'alloca (?:ptr|\[{width} x i8\])(?:,|$)', expression) is None:
        return None
    stores = [(line.strip(), match[1]) for line in callbacks.functions[owner][1].splitlines()
              if (match := re.match(rf'\s*store ptr ({OPERAND}), ptr {re.escape(cell)}(?:,|$)', line))]
    return stores[0] if len(stores) == 1 else None


def private_uses(callbacks, owner: str, cell: str, allowed: set[str]) -> bool:
    uses = re.compile(rf'(?<![\w.$]){re.escape(cell)}(?![\w.$])')
    for raw in callbacks.functions[owner][1].splitlines():
        line = raw.split(';', 1)[0].strip()
        if not uses.search(line) or line.startswith(cell + ' = alloca '):
            continue
        if line in allowed:
            continue
        direct = re.search(rf'\bcall\b[^@]*@({SYMBOL})\(', line)
        args = arguments(line)
        if direct and direct[1].startswith('llvm.lifetime.') and len(args) == 1 and operand(args[0]) == cell:
            continue
        return False
    return True


def before_call(body: str, initialized: str, call: str) -> bool:
    body_blocks, edges = blocks(body)
    stores = [(block, index) for block, lines in body_blocks.items()
              for index, line in enumerate(lines) if line == initialized]
    uses = [(block, index) for block, lines in body_blocks.items()
            for index, line in enumerate(lines) if line == call]
    if len(stores) != 1 or len(uses) != 1:
        return False
    (store_block, store_index), (call_block, call_index) = stores[0], uses[0]
    return (store_block == call_block and store_index < call_index
            or store_block != call_block and requires_block(body_blocks, edges, call_block, store_block))


class NativeCaptures:
    def __init__(self, callbacks, toolchain):
        self.callbacks = callbacks
        self.facts = {}
        self.table_values = {}
        self.copies = set()
        self.calls = set()
        self.initializers = set()
        self.native_owners = set()
        self.reader_tables = {}
        if (toolchain is None or toolchain.libraries != frozenset(('std', 'alloc', 'core'))
                or model_target(callbacks.target) != toolchain.target
                or callbacks.reviewed_sources is None or not callbacks.reviewed_sources.tables):
            return
        for owner in callbacks.functions:
            adapter = adapter_shape(callbacks, owner)
            if adapter is not None:
                self.bind(adapter)
        from inspect_sensitive_table_access import valid_tables
        allowed = valid_tables(callbacks, self)
        self.facts = {key: value for key, value in self.facts.items()
                      if self.reader_tables[key] <= allowed}

    def bind(self, adapter: Adapter) -> None:
        cb = self.callbacks
        targets, tables, calls, native_owners, initializers = set(), set(), set(), set(), set()
        for native, callback_args in cb.callers.get(adapter.owner, []):
            sites = cb.call_sites.get((adapter.owner, native, tuple(callback_args)), {None})
            possible = [immutable_pointer(cb, native, site) if site is not None else None for site in sites]
            if possible and all(points and ('', adapter.owner, 0) not in points for points in possible):
                continue
            model = native_once_body(cb, native)
            if (model is None or model.poison_offset != adapter.poison_offset
                    or len(callback_args) != 2 or operand(callback_args[0]) != model.capture
                    or operand(callback_args[1]) != model.completion):
                return
            for parent, args in cb.callers.get(native, []):
                header = arguments(cb.functions[native][0])
                capture_index, vtable_index = (1, 2) if len(header) == 3 else (2, 3)
                if len(args) != len(header):
                    return
                vtable = immutable_pointer(cb, parent, operand(args[vtable_index]))
                if not vtable or len(vtable) != 1:
                    return
                frame, name, offset = next(iter(vtable))
                definition = global_definition(cb.globals.get(name, ''))
                if frame or definition is None or definition[0] != 'constant':
                    return
                functions = cb.read_cell(('', name, offset + 4 * cb.pointer_bytes))
                if not functions:
                    return
                if ('', adapter.owner, 0) not in functions:
                    continue
                if functions != frozenset({('', adapter.owner, 0)}):
                    return
                data = operand(args[capture_index])
                outer = initialized_cell(cb, parent, data)
                if outer is None:
                    return
                inner = initialized_cell(cb, parent, outer[1])
                if inner is None:
                    return
                table_points = immutable_pointer(cb, parent, inner[1])
                if not table_points or len(table_points) != 1:
                    return
                table_point = next(iter(table_points))
                table = table_layout(cb, table_point)
                if (table is None or table.name.split('$module$', 1)[0] not in cb.reviewed_sources.tables
                        or table.length != adapter.length or table.state_bytes != model.state_bytes
                        or immutable_pointer(cb, parent, operand(args[0])) != frozenset({('', table.name, table.length)})):
                    return
                native_source = cb.contexts.get(native, native)
                found = [line.strip() for line in cb.functions[parent][1].splitlines()
                         if re.search(rf'\b(?:call|invoke)\b[^@]*@{re.escape(native_source)}\(', line)
                         and arguments(line) == args]
                if len(found) != 1:
                    return
                call = found[0]
                if (not private_uses(cb, parent, data, {outer[0], call})
                        or not private_uses(cb, parent, outer[1], {inner[0], outer[0]})
                        or not before_call(cb.functions[parent][1], outer[0], call)
                        or not before_call(cb.functions[parent][1], inner[0], call)):
                    return
                targets.add(('', table.initializer, 0))
                tables.add(('', table.name, 0))
                calls.add((parent, call))
                initializers.add((parent, inner[0]))
                native_owners.add(native)
        if targets:
            self.facts[adapter.owner, adapter.reader] = frozenset(targets)
            self.reader_tables[adapter.owner, adapter.reader] = {name for _frame, name, _offset in tables}
            self.table_values[adapter.owner, adapter.table] = frozenset(tables)
            self.copies.add((adapter.owner, adapter.copy))
            self.calls.update(calls)
            self.initializers.update(initializers)
            self.native_owners.update(native_owners)
