# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Distinguish fresh thread-local OnceLocks from shared queue wait paths."""

from __future__ import annotations

from inspect_sensitive_once_bodies import (
    body_key, external_bindings_match, model_target, native_once_body,
)
from parse_sensitive_calls import arguments, operand
from parse_sensitive_globals import global_definition
from resolve_immutable_stack_pointers import immutable_pointer
from sensitive_stack_symbols import origin

# These Rust 1.100.1 bodies allocate Arc<Inner, System>, initialize its OS-ID
# OnceLock to UNINIT, and do not share that new instance with another thread.
# Its first try_insert cannot enter the shared Once wait path. The constructor
# uses platform allocation/semaphore APIs with no Rust callback arguments.
# Every real frame and every other initialization/unwind call remains charged.
# Unknown bodies, changed constructor/capture bindings, and shared instances
# receive no such fact.
REVIEWED_THREAD_BODIES = {
    'aarch64-apple-ios-sim': {
        'current': 'ca6d6506ea96366c0e20295ff4ef10653d5db7ea48af5b9436db9aa1b1edaabd',
        'initialize': 'df68f70acbb158d42f34aa548f18da819514f153983016b9e96b86ac8f8c5978',
        'construct': 'c7119514a94c078843fb581a75b8bc3fca8241d28b961c3e57a37967458c19e1',
        'os_id': '8d61195fd6c93a58446bbacbbf96ae7354d56a91a3c4759947c278e58e772b6f',
    },
    'x86_64-apple-ios': {
        'current': 'b23dd2a4990bd1cc68aa7684071cc9a1cf5821fcf1df942e4ebcdcf94ca62826',
        'initialize': '1a9ededc948092588a548089d7992a3b3e9ee5a0dd8cde6604c543465cccb3ef',
        'construct': 'a86498d9d8f73bd0117565d5843f3854cbf3cb55ce888e150b73db0b9a72dfd5',
        'os_id': '05584153f04690553b21415e60880d4507bbae0699abcd0e6da1634fca9bb5b9',
    },
    'x86_64-apple-darwin': {
        'current': 'c3e444f206352efcce1a16b57a156e2ca8c667f7af187e345b0c8560c17301ab',
        'initialize': 'ae965df6de5a23fee8d6edb248563c6c612f2c3b8476eaea154c95155616e81d',
        'construct': '9b7936760ce819fbb097901603014b7d59a7afcc62794264f37b6e15cb12b3b7',
        'os_id': '3dcbaa2f1cbe0825ea5ea8d859d7f074bbcc8bec704973072c9e0f3dfd220f02',
    },
    'aarch64-apple-darwin': {
        'current': '8e46a9a7584c45f1923355bc24706a48376222e7a44bacb8b5465db7edebde54',
        'initialize': 'e83e327fbfde550d5d59d38ed6a44e93131a2fa0dc6c12ebd3d61146cfad22f9',
        'construct': '32769e06959d56e505137aafb0b7a9bc77d962a9420724761adf02b36acaa9ea',
        'os_id': 'f01dfcc3ee74b6d4995edbd01ce0534c79c74f5838e9b83e79badb233b9f18d7',
    },
    'aarch64-apple-ios': {
        'current': 'ae1807f447ba2d6fe382ad0abcbf95aea18f5691fffcb554a33d9ae7ccb895ed',
        'initialize': 'ea72ba84b37cb673eea89b3ea21868fa860bd7d20bbbd2be8790866ed0bd8656',
        'construct': '3c3fbb8d39251ffce88a91fda00c3f5b75cb1729a8e84096257f77097ed8648b',
        'os_id': 'af957b63d112223a3bbe2ca6712e38c2cf9853a369971f40cebfb4585a712782',
    },
}


def fresh_thread_once_calls(callbacks, toolchain) -> dict[str, frozenset[str]]:
    cb = callbacks
    target = model_target(cb.target)
    if (toolchain is None or toolchain.target != target
            or toolchain.libraries != frozenset(('std', 'alloc', 'core'))
            or target not in REVIEWED_THREAD_BODIES):
        return {}
    expected = REVIEWED_THREAD_BODIES[target]
    roles = {}
    for name, definition in cb.functions.items():
        if origin(name) != 'std' or '$context$' in name:
            continue
        if name.endswith('6thread7current18current_or_unnamed'):
            role = 'current'
        elif name.endswith('6thread7current12init_current'):
            role = 'initialize'
        elif '6thread6thread' in name and name.endswith('3new'):
            role = 'construct'
        elif '9once_lock' in name and '15call_once_force' in name and name.startswith('_RNC'):
            role = 'os_id'
        else:
            continue
        if body_key(*definition) == expected[role] and external_bindings_match(cb, definition[1]):
            if role in roles:
                return {}
            roles[role] = name
    if roles.keys() != expected.keys():
        return {}
    result = {}
    for parent in (roles['current'], roles['initialize']):
        if '@' + roles['construct'] + '(' not in cb.functions[parent][1]:
            return {}
        for child in cb.edges.get(parent, set()):
            if child not in cb.contexts or not cb.contexts[child].endswith('4Once4call'):
                continue
            model = native_once_body(cb, child)
            rows = cb.callers.get(child, [])
            if model is None or model.kind != 'queue' or len(rows) != 1 or rows[0][0] != parent:
                return {}
            actual = rows[0][1]
            index = 2 if len(arguments(cb.functions[child][0])) == 3 else 3
            if index >= len(actual):
                return {}
            vtable = immutable_pointer(cb, parent, operand(actual[index]))
            if not vtable or len(vtable) != 1:
                return {}
            frame, table, offset = next(iter(vtable))
            definition = global_definition(cb.globals.get(table, ''))
            if definition is None or definition[0] != 'constant':
                return {}
            if frame or cb.read_cell(('', table, offset + 4 * cb.pointer_bytes)) != frozenset({('', roles['os_id'], 0)}):
                return {}
            result[child] = frozenset({roles['current']})
    return result
