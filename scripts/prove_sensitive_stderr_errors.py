# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prove the private error slot used by a literal Stderr write is non-custom."""

from __future__ import annotations

import re

from inspect_sensitive_once_bodies import body_key, external_bindings_match, model_target
from parse_sensitive_calls import SYMBOL, arguments, operand
from parse_sensitive_globals import global_definition
from resolve_immutable_stack_pointers import immutable_pointer

# These complete Rust 1.100.1 bodies initialize a private Adapter error slot to
# None. On the literal-format path, only its write_str method can change that
# slot, and it stores exactly Stderr::write_all's result (also on unwind).
# write_all returns None, aligned static errors, or the OS-error tag 0b10;
# none has the custom-error tag 0b01. No destructor is omitted by name: the
# fact applies only to this owned slot, with the actual immutable vtable bound.
REVIEWED_STDERR_BODIES = {
    'aarch64-apple-ios-sim': {
        'format': 'bc03c7a6fa6d302fdc48c586afcc0e88241cb606dbc5f7228f4f1375d699d7d3',
        'write': '089f89d40257c5c1d6526c185ce971b94cde12521f1af316913736537cdf96a1',
        'adapter': 'f9ad80b12fb31f22a450232024189558ec45feb20941d78321379b4eeab077cf',
    },
    'x86_64-apple-ios': {
        'format': '293e9ff4704e5cbc0e327919c5c085c7c9eb8f7a0c12d112d7114332823ea09f',
        'write': 'e8012efda875a633d8e19dfea3ad6ed61ff777251f8a64c0e7917cde34e1ac3b',
        'adapter': '815376a4fc6aceed1f8ddd4e61e4e789ae7923a7984dd754d057788b8aa24dc2',
    },
    'x86_64-apple-darwin': {
        'format': '4ad538dbb8f604f1e680cb745d2026ccb93bf9f0e3fd2b57a87cdc492c6126e1',
        'write': 'dd2b950e0dbba0c975ad1454c3f3c25e6099bbe58b3c69cdbb206a72f7f9311b',
        'adapter': 'beb93633fde817ee5c56cc5b06c48a4d87b021a915c0fde25727675d91c68b8b',
    },
    'aarch64-apple-darwin': {
        'format': 'bbe4077f772dbe93b909eadf263c22d4bbb6ef42db85892453e31a12b4dbc4c7',
        'write': '421049a7696f246a91b3113b9c8206a2e74a6f7df1538c3c263dcd41cc59dac3',
        'adapter': 'df39243153109d85cc05707da314016ef734d275c4c59119697c3ad4acb40946',
    },
    'aarch64-apple-ios': {
        'format': '5772d16f3824d8b7272e05275a1fb61e689ab631305482f20f50a8111fee4584',
        'write': '935c651ac129e5ae649e94ca97b60c1f0a7ed84d9aec04826eb11a0773b8bb18',
        'adapter': 'bc1cec40c46c50abd36ac377116b2b637ebc5cecd085f84937980753e007f875',
    },
}
LITERAL_FORMAT_BODY = '507ff5ba8b835dac91887024826468e5e3c614743c7e67cf36a4138b8b91746a'
ADAPTER_DROP_BODY = 'ae0eee81c93e54e9621ca68831db6d01a753c31bbe7f322771bc611285a65bac'


def literal_stderr_cells(callbacks, paths, toolchain):
    cb = callbacks
    target = model_target(cb.target)
    if (toolchain is None or toolchain.target != target or cb.pointer_bytes != 8
            or toolchain.libraries != frozenset(('std', 'alloc', 'core'))
            or target not in REVIEWED_STDERR_BODIES):
        return frozenset()
    expected = REVIEWED_STDERR_BODIES[target]
    roles = {}
    for name, (header, body) in cb.functions.items():
        if '$context$' in name:
            continue
        key = body_key(header, body)
        role = next((role for role, value in expected.items() if key == value), None)
        if role is not None:
            if role in roles or not external_bindings_match(cb, body):
                return frozenset()
            roles[role] = name
    if roles.keys() != expected.keys():
        return frozenset()
    owner = roles['format']
    header, body = cb.functions[owner]
    allocations = [(value, expr) for value, expr in cb.values[owner].items()
                   if re.fullmatch(r'alloca \[16 x i8\], align 8(?:,.*)?', expr)]
    if len(allocations) != 1:
        return frozenset()
    base = allocations[0][0]
    calls = [(called[1], arguments(line)) for line in body.splitlines()
             if (called := re.search(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', line))
             and called[1].endswith('3fmt5write')]
    if len(calls) != 1:
        return frozenset()
    formatter, args = calls[0]
    if (formatter not in cb.functions or len(args) != 4 or operand(args[0]) != base
            or body_key(*cb.functions[formatter]) != LITERAL_FORMAT_BODY):
        return frozenset()
    if len(cb.parameters.get(formatter, ())) != 4:
        return frozenset()
    encoded = cb.parameters[formatter][3]
    fact = paths.bits.get(formatter, encoded, 64)
    if fact.known & 1 == 0 or fact.value & 1 == 0:
        return frozenset()
    tables = immutable_pointer(cb, owner, operand(args[1]))
    if not tables or len(tables) != 1:
        return frozenset()
    frame, table, offset = next(iter(tables))
    definition = global_definition(cb.globals.get(table, ''))
    if (frame or definition is None or definition[0] != 'constant'
            or cb.read_cell(('', table, offset + 24)) != frozenset({('', roles['adapter'], 0)})):
        return frozenset()
    drop = cb.read_cell(('', table, offset))
    if (not drop or len(drop) != 1 or next(iter(drop))[0] or next(iter(drop))[2]
            or next(iter(drop))[1] not in cb.functions
            or body_key(*cb.functions[next(iter(drop))[1]]) != ADAPTER_DROP_BODY):
        return frozenset()
    returned = re.findall(r'^\s*ret ptr ([^,\n]+)', cb.functions[roles['write']][1], re.M)
    if not returned or any(paths.bits.get(roles['write'], value, 64).known & 1 == 0
                           or paths.bits.get(roles['write'], value, 64).value & 1
                           for value in returned):
        return frozenset()
    return frozenset({(owner, base, 8)})
