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

# These Rust 1.100 bodies allocate Arc<Inner, System>, initialize its OS-ID
# OnceLock to UNINIT, and do not share that new instance with another thread.
# Its first try_insert cannot enter the shared Once wait path. The constructor
# uses platform allocation/semaphore APIs with no Rust callback arguments.
# Every real frame and every other initialization/unwind call remains charged.
# Unknown bodies, changed constructor/capture bindings, and shared instances
# receive no such fact.
REVIEWED_THREAD_BODIES = {
    'aarch64-apple-ios-sim': {
        'current': '42284d2e3f4cd9d82f4cb9d2c02887049902f900b77074d436a3934057bcbe5c',
        'initialize': 'c16e209edfd0aaec51ce3f58df5f6829af125030b2c7ed84b667c28c1a1a24d3',
        'construct': '20fce42e87604e89e9a7f6fa22e75ae53ee0f0f5db638b38bb983a5ecf316a4a',
        'os_id': '384c302a86cb5ff77312f93e9c2e6a36ef3f2c8e41145be73194bf369d6d1c94',
    },
    'x86_64-apple-ios': {
        'current': 'd6e28066ea395d6e98168869eb15eeb80a4a33aaa8d91cca0d9185dfadb49d06',
        'initialize': '3043d8c0253f6e82aac0f95a30e4535ab32c81dc7b4900d57aa7edfabdfd6dfb',
        'construct': 'dfc843de09be2787a68f5fca63ad4efbc036dbfb4574c883f9cbcef5f8f24ddf',
        'os_id': '091cabdd83774fe5aa5986ad35a759335fe4f236f26d7060819642971c4ccd6e',
    },
    'x86_64-apple-darwin': {
        'current': 'd5316848e98e447d1156709febc537e018efd538587c2eef37c6d573bbcbca5f',
        'initialize': 'c1c6184fb9c6d1e8a587ea767810a94cf7ef531f7bd111c882f940939ea73642',
        'construct': 'e87e0d5eac1b550c71318586dc22eb47b730803d017bc2b3db33a7dd4ebf9700',
        'os_id': 'af04daf046ed16ffd649891c2aaee490e82b81af974188387f0823238bab4ab5',
    },
    'aarch64-apple-darwin': {
        'current': 'f996bf3020d93cae285c4a84e058df173ac5fe7a9ae3613fd8e9888062ee32c7',
        'initialize': '448ff50ac958eeb28294db6673a79eb54a0d5a51f894730fb373d554fcca5beb',
        'construct': '169d41c46070d8440163cc94cf0e9fcb3581f59820130be07d2e96df5800d82b',
        'os_id': '52e29ec6f2b7df6648df2226acaac89c67a02168516ef0f8c39144f7a51b2da2',
    },
    'aarch64-apple-ios': {
        'current': 'e98cedcade53e96f7b2758cd0e5d03d1233f3b6e6b8678bc3869623c9ce9a4da',
        'initialize': '8ac64191cc9ca26097888cb207f9cae1831b83d95198614f193d0e171bf7fcc6',
        'construct': '2d2ab69012524985f7e21c4bd0748fe8e5918273eb0bea2d85049ad902bee6a7',
        'os_id': '75e1f593f2a2e130be8626c5051676b6cf584d9be271bab86cab1ce434ce8035',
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
