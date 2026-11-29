# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Establish the initializer phase of a registry-backed native LazyLock."""

from __future__ import annotations

from dataclasses import dataclass
import re

from parse_sensitive_calls import SYMBOL, arguments, packed_fields
from parse_sensitive_globals import global_definition
from sensitive_stack_symbols import origin


@dataclass(frozen=True)
class Table:
    name: str
    initializer: str
    length: int
    state_bytes: int


def table_layout(callbacks, location) -> Table | None:
    frame, name, offset = location
    sources = callbacks.reviewed_sources
    if (frame or offset or sources is None or origin(name) not in {'p256', 'p384', 'p521'}
            or not {origin(name), 'primefield', 'primeorder'} <= sources.packages
            or '10arithmetic6tables15BASEPOINT_TABLE' not in name):
        return None
    definition = global_definition(callbacks.globals.get(name, ''))
    if definition is None or definition[0] != 'global' or not definition[1].startswith('<{'):
        return None
    packed = definition[1].split('}> <{', 1)
    fields = packed_fields(packed[1].split('}>', 1)[0]) if len(packed) == 2 else None
    if fields is None or len(fields) not in {3, 4}:
        return None
    target = re.fullmatch(rf'ptr @({SYMBOL})', fields[0])
    padding = re.fullmatch(r'\[(\d+) x i8\] undef', fields[1])
    state = re.fullmatch(r'\[(4|8) x i8\] c"(\\03(?:\\00){3,7})"', fields[2])
    wasm = callbacks.target == 'wasm32-unknown-unknown' and fields[2] == '[1 x i8] zeroinitializer'
    if target is None or padding is None or (state is None and not wasm) or target[1] not in callbacks.functions:
        return None
    initializer = target[1]
    curve = origin(name)
    if (origin(initializer) != 'primeorder' or '14BasepointTable' not in initializer
            or 'new10init_table' not in initializer or f'4{curve}8NistP{curve[1:]}' not in initializer):
        return None
    size = 1 if wasm else int(state[1])
    if ((not wasm and len(state[2]) != size * 3)
            or len(fields) == 4 and fields[3] != ('[7 x i8] undef' if wasm else '[4 x i8] undef')):
        return None
    length = int(padding[1]) + callbacks.pointer_bytes
    params = arguments(callbacks.functions[initializer][0])
    if len(params) != 1 or f'sret([{length} x i8])' not in params[0]:
        return None
    return Table(name, initializer, length, size)
