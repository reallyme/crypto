# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind single-threaded LazyLock callbacks to closed, registry-backed tables."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL, OPERAND, arguments, operand
from prove_sensitive_native_captures import before_call, initialized_cell, private_uses
from prove_sensitive_native_once import table_layout
from prove_sensitive_stack_cleanup import blocks, requires_block, requires_edge
from sensitive_stack_symbols import origin


class WasmCaptures:
    def __init__(self, callbacks, toolchain):
        self.facts, self.table_values = {}, {}
        self.native_owners, self.initializers, self.copies, self.calls = set(), set(), set(), set()
        cb = callbacks
        if (cb.target != 'wasm32-unknown-unknown' or cb.pointer_bytes != 4
                or toolchain.target != cb.target
                or toolchain.libraries != frozenset(('std', 'alloc', 'core'))
                or cb.reviewed_sources is None or not cb.reviewed_sources.tables):
            return
        for owner, (header, body) in cb.functions.items():
            source = cb.contexts.get(owner, owner)
            if (origin(source) != 'std' or '3sys4sync4once10no_threads' not in source
                    or '9lazy_lock' not in source or len(arguments(header)) != 1):
                continue
            capture = cb.parameters[owner][0]
            stores = [(line.strip(), match[1]) for line in body.splitlines()
                      if (match := re.match(rf'\s*store i8 2, ptr getelementptr(?: inbounds| nuw| nusw)* '
                                           rf'\(i8, ptr @({SYMBOL}), i32 \d+\)', line))]
            if len(stores) != 1:
                continue
            table = table_layout(cb, ('', stores[0][1], 0))
            if (table is None or table.state_bytes != 1
                    or table.name not in cb.reviewed_sources.tables):
                continue
            model = self.protocol(cb, owner, capture, table)
            if model is None:
                continue
            inner, reader, copy = model
            rows = cb.callers.get(owner, [])
            if not rows or owner in cb.roots:
                continue
            initializers, calls = set(), set()
            for parent, actual in rows:
                cell = operand(actual[0]) if len(actual) == 1 else None
                initial = initialized_cell(cb, parent, cell) if cell else None
                if initial is None or initial[1] != '@' + table.name:
                    break
                matches = [line.strip() for line in cb.functions[parent][1].splitlines()
                           if '@' + source + '(' in line and arguments(line) == actual]
                if (len(matches) != 1 or not before_call(cb.functions[parent][1], initial[0], matches[0])
                        or not private_uses(cb, parent, cell, {initial[0], matches[0]})):
                    break
                initializers.add((parent, initial[0]))
                calls.add((parent, matches[0]))
            else:
                self.facts[owner, reader] = frozenset({('', table.initializer, 0)})
                self.table_values[owner, inner] = frozenset({('', table.name, 0)})
                self.native_owners.update({owner, source})
                self.initializers.update(initializers)
                self.calls.update(calls)
                self.copies.add((owner, copy))
        from inspect_sensitive_table_access import valid_tables
        valid = valid_tables(cb, self)
        rejected = {owner for (owner, _value), points in self.table_values.items()
                    if any(name not in valid for _frame, name, _offset in points)}
        self.facts = {key: value for key, value in self.facts.items() if key[0] not in rejected}

    @staticmethod
    def protocol(cb, owner, capture, table):
        body = cb.functions[owner][1]
        values = cb.values[owner]
        scratch = [value for value, expr in values.items()
                   if re.fullmatch(rf'alloca \[{table.length} x i8\], align \d+(?:,.*)?', expr)]
        if len(scratch) != 1:
            return None
        inner = [value for value, expr in values.items()
                 if re.match(rf'load ptr, ptr {re.escape(capture)}(?:,|$)', expr)]
        if len(inner) != 1:
            return None
        readers = [value for value, expr in values.items()
                   if re.match(rf'load ptr, ptr {re.escape(inner[0])}(?:,|$)', expr)]
        if len(readers) != 1:
            return None
        address = (rf'getelementptr(?: inbounds| nuw| nusw)* \(i8, ptr @{re.escape(table.name)}, '
                   rf'i32 {table.length}\)')
        tags = [value for value, expr in values.items() if re.match(rf'load i8, ptr {address}(?:,|$)', expr)]
        if len(tags) != 1:
            return None
        tests = {value for value, expr in values.items()
                 if re.match(rf'icmp eq (?:ptr {re.escape(inner[0])}, null|i8 {re.escape(tags[0])}, 1)(?:,|$)', expr)}
        if len(tests) != 2 or set(values) != {scratch[0], inner[0], readers[0], tags[0]} | tests:
            return None
        body_blocks, edges = blocks(body)
        switch = re.search(rf'switch i8 {re.escape(tags[0])}, label %({SYMBOL}) \[([^]]+)\]', body)
        if switch is None:
            return None
        cases = re.findall(rf'i8 (\d+), label %({SYMBOL})', switch[2])
        if len(cases) != 4 or {value for value, _target in cases} != {'0', '1', '2', '3'}:
            return None
        targets = dict(cases)
        if targets['0'] != targets['1']:
            return None
        entry = next(iter(body_blocks))
        call, copy, reset, running, complete = [], [], [], [], []
        lifetimes = {}
        for block, lines in body_blocks.items():
            for line in lines:
                if re.match(rf'call void {re.escape(readers[0])}\(', line):
                    actual = arguments(line)
                    if (len(actual) != 1 or operand(actual[0]) != scratch[0]
                            or f'sret([{table.length} x i8])' not in actual[0]):
                        return None
                    call.append((block, line))
                elif '@llvm.memcpy.' in line:
                    actual = arguments(line)
                    if (len(actual) != 4 or operand(actual[0]) != inner[0]
                            or operand(actual[1]) != scratch[0]
                            or actual[2:] != [f'i32 {table.length}', 'i1 false']):
                        return None
                    copy.append((block, line))
                elif re.match(rf'store ptr null, ptr {re.escape(capture)}(?:,|$)', line):
                    reset.append(line)
                elif re.match(rf'store i8 2, ptr {address}(?:,|$)', line):
                    running.append((block, line))
                elif re.match(rf'store i8 3, ptr {address}(?:,|$)', line):
                    complete.append((block, line))
                elif (re.match(rf'%{SYMBOL} = ', line) or line.startswith(('switch ', 'i8 ', ']', 'br '))
                      or line in {'ret void', 'unreachable'}):
                    continue
                else:
                    called = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', line)
                    actual = arguments(line)
                    if called and called[1] in ('llvm.lifetime.start.p0', 'llvm.lifetime.end.p0'):
                        if (len(actual) == 1 and operand(actual[0]) == scratch[0]
                                and called[1] not in lifetimes):
                            lifetimes[called[1]] = line
                            continue
                    if (called and origin(called[1]) in {'core', 'std'}
                            and all(('@' in item or 'inttoptr' in item) and '@' + table.name not in item
                                    for item in actual)):
                        # Only the standard poisoned/reentrant/null-capture
                        # failure blocks may call out; none receives this table.
                        if (called[1].endswith('9lazy_lock14panic_poisoned')
                                or '6option13unwrap_failed' in called[1]
                                or '9panicking9panic_fmt' in called[1]):
                            continue
                    return None
        if any(len(items) != 1 for items in (call, copy, reset, running, complete)):
            return None
        for test in tests:
            guards = [(block, branch) for block, lines in body_blocks.items()
                      if (branch := re.search(rf'br i1 {re.escape(test)}, label %({SYMBOL}), '
                                              rf'label %({SYMBOL})', '\n'.join(lines)))
                      and requires_edge(body_blocks, edges, call[0][0], block, branch[2])]
            if len(guards) != 1:
                return None
        if (set(lifetimes) != {'llvm.lifetime.start.p0', 'llvm.lifetime.end.p0'}
                or not before_call(body, lifetimes['llvm.lifetime.start.p0'], call[0][1])
                or not before_call(body, copy[0][1], lifetimes['llvm.lifetime.end.p0'])):
            return None
        if (call[0][0] != copy[0][0] or copy[0][0] != complete[0][0]
                or not before_call(body, reset[0], call[0][1])
                or not before_call(body, call[0][1], copy[0][1])
                or not before_call(body, copy[0][1], complete[0][1])
                or not requires_edge(body_blocks, edges, call[0][0], entry, targets['0'])
                or not requires_block(body_blocks, edges, call[0][0], running[0][0])):
            return None
        waiting, seen = list(edges[copy[0][0]]), set()
        while waiting:
            block = waiting.pop()
            if block == copy[0][0] or block not in body_blocks:
                return None
            if block not in seen:
                seen.add(block)
                waiting.extend(edges[block])
        return inner[0], readers[0], copy[0][1]
