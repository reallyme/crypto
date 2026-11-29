# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Remove only paths contradicted by scalar facts from every known caller."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL
from prove_sensitive_stack_cleanup import blocks
from resolve_sensitive_integer_bits import IntegerBits

MAX_SWITCH_UNKNOWN_BITS = 8


class ActivePaths:
    def __init__(self, callbacks, scope=None):
        self.callbacks = callbacks
        self.scope = scope
        self.bits = IntegerBits(callbacks, scope)
        self.cache = {}
        self.pending = set()

    def body(self, owner):
        if self.scope is not None and owner not in self.scope:
            return self.callbacks.functions[owner][1]
        if owner in self.pending:
            return self.callbacks.functions[owner][1]
        if owner not in self.cache:
            self.pending.add(owner)
            try:
                self.cache[owner] = self.build(owner)
            finally:
                self.pending.remove(owner)
        return self.cache[owner]

    def build(self, owner):
        original = getattr(self.callbacks, 'analysis_bodies', {}).get(
            owner, self.callbacks.functions[owner][1])
        body_blocks, _edges = blocks(original)
        if not body_blocks:
            return original
        rewritten, synthetic = {}, {}
        names = set(re.findall(rf'%({SYMBOL})', original)) | body_blocks.keys()
        for name, lines in body_blocks.items():
            output, index = [], 0
            while index < len(lines):
                line = lines[index]
                branch = re.fullmatch(rf'br i1 (%{SYMBOL}|true|false), label %({SYMBOL}), label %({SYMBOL})(?:, ![\w.-]+ !\d+)*', line)
                if branch:
                    truth = self.bits.get(owner, branch[1], 1).exact
                    if truth is not None:
                        line = 'br label %' + branch[2 if truth else 3]
                switch = re.match(rf'switch i(\d+) (.*?), label %({SYMBOL}) \[', line)
                if switch:
                    last = index
                    while last < len(lines) and ']' not in lines[last]:
                        last += 1
                    if last == len(lines):
                        return original
                    chunk = '\n'.join(lines[index:last + 1])
                    inside = chunk[chunk.index('[') + 1:chunk.rfind(']')]
                    pattern = rf'i{switch[1]} (-?\d+), label %({SYMBOL})'
                    cases = re.findall(pattern, inside)
                    if re.sub(pattern, '', inside).strip():
                        return original
                    fact = self.bits.get(owner, switch[2], int(switch[1]))
                    if fact.exact is not None:
                        chosen = next((target for value, target in cases
                                       if int(value) & fact.mask == fact.exact), switch[3])
                        output.append('br label %' + chosen)
                    else:
                        possible = [(value, target) for value, target in cases
                                    if (int(value) ^ fact.value) & fact.known == 0]
                        default = switch[3]
                        unknown = fact.width - fact.known.bit_count()
                        if unknown <= MAX_SWITCH_UNKNOWN_BITS and len({int(value) & fact.mask for value, _target in possible}) == 1 << unknown:
                            count = len(synthetic)
                            default = f'.unreachable_switch_{count}'
                            while default in names:
                                count += 1
                                default = f'.unreachable_switch_{count}'
                            synthetic[default] = ['unreachable']
                            names.add(default)
                        output.append(f'switch i{switch[1]} {switch[2]}, label %{default} [')
                        output.extend(f'  i{switch[1]} {value}, label %{target}' for value, target in possible)
                        output.append(']')
                    index = last + 1
                    continue
                output.append(line)
                index += 1
            rewritten[name] = output
        rewritten.update(synthetic)
        reachable, pending = set(), [next(iter(body_blocks))]
        while pending:
            name = pending.pop()
            if name in reachable:
                continue
            if name not in rewritten:
                return original
            reachable.add(name)
            pending.extend(re.findall(rf'label %({SYMBOL})', '\n'.join(rewritten[name])))
        result = []
        first = next(iter(body_blocks))
        implicit = first == 'entry' and not re.match(r'\s*entry:', original)
        for name, lines in rewritten.items():
            if name not in reachable:
                continue
            if name != first or not implicit:
                result.append(name + ':')
            result.extend(lines)
        return '\n'.join(result)
