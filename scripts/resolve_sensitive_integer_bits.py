# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Derive conservative scalar facts without discarding unknown caller values."""

from __future__ import annotations

from dataclasses import dataclass
import re

from parse_sensitive_calls import SYMBOL, packed_fields, operand
from parse_sensitive_signatures import signature
from sensitive_stack_error import require

MAX_INTEGER_BITS = 4096
MAX_EXPRESSION_DEPTH = 96


def scalar_operand(argument):
    literal = re.fullmatch(r'i\d+(?: noundef| zeroext| signext| inreg| range\([^()]*\))* '
                           rf'(-?\d+|true|false|%{SYMBOL})', argument)
    return literal[1] if literal else operand(argument)


@dataclass(frozen=True)
class Bits:
    width: int
    known: int = 0
    value: int = 0

    def __post_init__(self):
        require(1 <= self.width <= MAX_INTEGER_BITS, 'STACK_INTEGER_WIDTH_UNREVIEWED')
        require(self.known & ~self.mask == 0 and self.value & ~self.known == 0,
                'STACK_INTEGER_FACT_INVALID')

    @property
    def mask(self):
        return (1 << self.width) - 1

    @property
    def exact(self):
        return self.value if self.known == self.mask else None

    @classmethod
    def constant(cls, width, value):
        require(1 <= width <= MAX_INTEGER_BITS, 'STACK_INTEGER_WIDTH_UNREVIEWED')
        mask = (1 << width) - 1
        return cls(width, mask, value & mask)


def common_bits(values, width):
    if not values:
        return Bits(width)
    known, value = values[0].known, values[0].value
    for item in values[1:]:
        require(item.width == width, 'STACK_INTEGER_FACT_INVALID')
        known &= item.known & ~(value ^ item.value)
        value &= known
    return Bits(width, known, value)


class IntegerBits:
    def __init__(self, callbacks, scope=None):
        self.callbacks = callbacks
        self.scope = scope
        self.noncustom_cells = frozenset()
        self.cache = {}
        self.pending = set()

    def get(self, owner, value, width):
        key = owner, value, width
        if key in self.pending or value is None or len(self.pending) >= MAX_EXPRESSION_DEPTH:
            return Bits(width)
        if key not in self.cache:
            self.pending.add(key)
            try:
                self.cache[key] = self.evaluate(owner, value, width)
            finally:
                self.pending.remove(key)
        return self.cache[key]

    def evaluate(self, owner, value, width):
        cb = self.callbacks
        if value in ('null', 'false', 'true') or re.fullmatch(r'-?\d+', value):
            return Bits.constant(width, 1 if value == 'true' else 0 if value in ('null', 'false') else int(value))
        literal = re.fullmatch(r'inttoptr \(i(\d+) (-?\d+) to ptr\)', value)
        if literal:
            source_width = int(literal[1])
            require(1 <= source_width <= MAX_INTEGER_BITS, 'STACK_INTEGER_WIDTH_UNREVIEWED')
            return Bits.constant(width, int(literal[2]) & ((1 << source_width) - 1))
        if value.startswith('@'):
            source = re.sub(r'"(?:\\.|[^"\\])*"', '""', cb.globals.get(value[1:], ''))
            aligned = re.search(r'(?:^|,) align (\d+)(?:,|$)', source)
            if aligned and int(aligned[1]) > 0 and int(aligned[1]) & (int(aligned[1]) - 1) == 0:
                return Bits(width, min(int(aligned[1]) - 1, (1 << width) - 1), 0)
            return Bits(width)
        expression = cb.values.get(owner, {}).get(value, '')
        load = re.match(r'load ptr, ptr (.*?)(?:,|$)', expression)
        if load and self.noncustom_cells and width == cb.pointer_bytes * 8:
            points = cb.pointer(owner, load[1])
            if points and points <= self.noncustom_cells:
                return Bits(width, 1, 0)
        if not expression and value in cb.parameters.get(owner, []):
            if owner in cb.roots:
                return Bits(width)
            from resolve_immutable_stack_pointers import parameter_inputs
            rows = parameter_inputs(cb, owner, cb.parameters[owner].index(value), read_operand=scalar_operand)
            if self.scope is not None:
                if owner not in self.scope:
                    return Bits(width)
                rows = [(frame, source) for frame, source in rows if frame in self.scope]
            return common_bits([self.get(frame, source, width) for frame, source in rows], width)
        clean = re.sub(r', ![\w.-]+ !\d+', '', expression)
        binary = re.fullmatch(r'(and|or|xor|add|sub|mul|shl|lshr|ashr)(?: disjoint| nuw| nsw| exact)* i(\d+) (.*)', clean)
        fields = packed_fields(binary[3]) if binary else None
        if binary and int(binary[2]) == width and fields and len(fields) == 2:
            left = self.get(owner, fields[0], width)
            right = self.get(owner, fields[1], width)
            mask = left.mask
            if binary[1] == 'and':
                known = (left.known & right.known) | (left.known & ~left.value) | (right.known & ~right.value)
                return Bits(width, known & mask, left.value & right.value)
            if binary[1] == 'or':
                known = (left.known & right.known) | left.value | right.value
                return Bits(width, known & mask, (left.value | right.value) & known)
            if binary[1] == 'xor':
                known = left.known & right.known
                return Bits(width, known, (left.value ^ right.value) & known)
            if binary[1] in ('add', 'sub', 'mul'):
                shared = left.known & right.known
                known = ((shared + 1) ^ shared) >> 1
                result = left.value + right.value if binary[1] == 'add' else left.value - right.value if binary[1] == 'sub' else left.value * right.value
                return Bits(width, known, result & known)
            shift = right.exact
            if shift is not None and 0 <= shift < width:
                if binary[1] == 'shl':
                    known = ((left.known << shift) | ((1 << shift) - 1)) & mask
                    return Bits(width, known, (left.value << shift) & known)
                known, result = left.known >> shift, left.value >> shift
                high = mask ^ (mask >> shift)
                if binary[1] == 'lshr':
                    known |= high
                elif left.known & (1 << (width - 1)):
                    known |= high
                    if left.value & (1 << (width - 1)):
                        result |= high
                return Bits(width, known, result & known)
        cast = re.match(r'(zext|sext|trunc|ptrtoint|inttoptr)(?: nuw| nsw| nneg)* (ptr|i\d+) (.*?) to (?:ptr|i\d+)(?:,|$)', expression)
        if cast:
            previous_width = cb.pointer_bytes * 8 if cast[2] == 'ptr' else int(cast[2][1:])
            source = self.get(owner, cast[3], previous_width)
            mask = (1 << width) - 1
            known, result = source.known & mask, source.value & mask
            high = mask & ~source.mask
            if cast[1] in ('zext', 'ptrtoint', 'inttoptr'):
                known |= high
            elif cast[1] == 'sext' and source.known & (1 << (previous_width - 1)):
                known |= high
                if source.value & (1 << (previous_width - 1)):
                    result |= high
            return Bits(width, known, result & known)
        if clean.startswith(('phi ptr ', f'phi i{width} ')):
            arms = packed_fields(re.sub(r'^phi (?:ptr|i\d+) ', '', clean))
            inputs = []
            for arm in arms or []:
                if not arm.startswith('[') or not arm.endswith(']'):
                    return Bits(width)
                pair = packed_fields(arm[1:-1])
                if pair is None or len(pair) != 2 or re.fullmatch(rf'%{SYMBOL}', pair[1]) is None:
                    return Bits(width)
                inputs.append(self.get(owner, pair[0], width))
            return common_bits(inputs, width)
        selected = re.fullmatch(r'select i1 (.*)', clean)
        fields = packed_fields(selected[1]) if selected else None
        if fields and len(fields) == 3:
            choices = [re.fullmatch(r'(?:ptr|i\d+) (.*)', item) for item in fields[1:]]
            if all(choices):
                condition = self.get(owner, fields[0], 1).exact
                if condition is not None:
                    return self.get(owner, choices[0 if condition else 1][1], width)
                return common_bits([self.get(owner, item[1], width) for item in choices], width)
        comparison = re.fullmatch(r'icmp (eq|ne) (ptr|i\d+) (.*)', clean)
        fields = packed_fields(comparison[3]) if comparison else None
        if comparison and width == 1 and fields and len(fields) == 2:
            size = cb.pointer_bytes * 8 if comparison[2] == 'ptr' else int(comparison[2][1:])
            left = self.get(owner, fields[0], size)
            right = self.get(owner, fields[1], size)
            unequal = (left.value ^ right.value) & left.known & right.known != 0
            if unequal:
                return Bits.constant(1, comparison[1] == 'ne')
            if left.exact is not None and right.exact is not None:
                return Bits.constant(1, (left.exact == right.exact) == (comparison[1] == 'eq'))
        called = re.search(rf'\b(?:call|invoke)\b[^@]*@({SYMBOL})\(', expression)
        if called and called[1] in cb.functions and signature(expression) == signature(cb.functions[called[1]][0]):
            declared = signature(cb.functions[called[1]][0])[0]
            if declared != ('ptr' if width == cb.pointer_bytes * 8 and ' ptr ' in expression[:called.start(1)] else f'i{width}'):
                return Bits(width)
            returned = re.findall(r'^\s*ret (?:ptr|i\d+) ([^\n]+)', cb.functions[called[1]][1], re.M)
            return common_bits([self.get(called[1], re.sub(r', !.*$', '', item), width) for item in returned], width)
        return Bits(width)
