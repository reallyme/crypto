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

# These complete Rust 1.100 bodies initialize a private Adapter error slot to
# None. On the literal-format path, only its write_str method can change that
# slot, and it stores exactly Stderr::write_all's result (also on unwind).
# write_all returns None, aligned static errors, or the OS-error tag 0b10;
# none has the custom-error tag 0b01. No destructor is omitted by name: the
# fact applies only to this owned slot, with the actual immutable vtable bound.
REVIEWED_STDERR_BODIES = {
    'aarch64-apple-ios-sim': {
        'format': 'c87d052b67b007818e166e88aa3415413f1e2edfbdb724a949c1cfaac57a28d5',
        'write': '3084aeb939722f199a426c1cdcec8139a7a8142d80ed55fb733874c82e5e4dfa',
        'adapter': 'e2ced4451a6f2fea7e6f3003de097eb1e09f7f1b04e4da313a70095131e80730',
    },
    'x86_64-apple-ios': {
        'format': 'cd26cc1259205730c9438dab07250ff1c9e8cc5a25dd1904f9ce1153066ceea7',
        'write': '49786ca299f1417fdbb8bd2fae2c10525c28e45d1d9e5f63a418b047e9717001',
        'adapter': '273594974ea6d698dc8d3d197708802af77df213bd4ba7f8f64890bc0f3ed357',
    },
    'x86_64-apple-darwin': {
        'format': '4d279ee09a9d20c6f2635ac55281b4401245d79ccb5db1cb47ebb0929f0a7b89',
        'write': '5cf347336a335afd968efef5caa1ce56831d15a80f33c2c8e3a74d0f5e1e8fe5',
        'adapter': '1a487f099ab0bab0ed8789dce1f9fc218c59dfaf9116aeedf7b9de2c9b4e9107',
    },
    'aarch64-apple-darwin': {
        'format': '1b3e11cf70911e8ccfabdd51e49ee1fb058f08ed69efd62756598550bfa675d9',
        'write': '7ff8f722e8de70485268c53e0b6f5b9c17f8930566a1aed3d9bc092da45c424d',
        'adapter': '25ca1a3e2cfcaed792d72c2c8e92f8f044edd23547962872a1101cded1cf9542',
    },
    'aarch64-apple-ios': {
        'format': '91912a2a643fb2f763c63e5713d6bcf4a335717ffe566c1b5615b54de17017c2',
        'write': '633e219bdebdc522a4c558a37eea0f5fd65c35c1b73c29b7d45be44142fc9ba8',
        'adapter': '717d99cb279bc9911198cb8dfbacffce044267ec1d42a38aa67cfb192278365f',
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
