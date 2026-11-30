# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep a fresh-instance fact scoped to reviewed code and immutable captures."""

from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_once_bodies import body_key
from inspect_sensitive_stack_depth import definitions, signature
from prove_sensitive_thread_once import fresh_thread_once_calls
from resolve_sensitive_stack_calls import ClosedCallbacks
from verify_sensitive_toolchain import ReviewedToolchain

TARGET = 'aarch64-apple-darwin'
CURRENT = '_RNvCs1_3std6thread7current18current_or_unnamed'
INITIALIZE = '_RNvCs1_3std6thread7current12init_current'
CONSTRUCT = '_RNvCs1_3std6thread6thread3new'
CALLBACK = '_RNCs1_3std9once_lock15call_once_force'
ONCE = '_RNvCs1_3std4Once4call'


def fixture():
    source = f'''target triple = "arm64-apple-macosx11.0.0"
@vtable = private constant <{{ [32 x i8], ptr }}> <{{ [32 x i8] zeroinitializer, ptr @{CALLBACK} }}>
define ptr @{CONSTRUCT}() {{
%heap = call noalias ptr @malloc(i64 64)
%state = getelementptr i8, ptr %heap, i64 40
store i64 3, ptr %state
ret ptr %heap
}}
define void @{CALLBACK}(ptr %capture, ptr %completion) {{
%result = load ptr, ptr %capture
store i64 0, ptr %result
ret void
}}
define void @{ONCE}(ptr %state, ptr %capture, ptr %vtable) {{
ret void
}}
'''
    for owner in (CURRENT, INITIALIZE):
        source += f'''define void @{owner}() {{
%capture = alloca ptr
%thread = call ptr @{CONSTRUCT}()
%state = getelementptr i8, ptr %thread, i64 40
call void @{ONCE}(ptr %state, ptr %capture, ptr @vtable)
ret void
}}
'''
    functions, _attrs = definitions(source)
    contexts = {ONCE + '$context$0': ONCE, ONCE + '$context$1': ONCE}
    edges = {CURRENT: {ONCE + '$context$0'}, INITIALIZE: {ONCE + '$context$1'}}
    for name in contexts:
        functions[name] = functions[ONCE]
    callbacks = ClosedCallbacks(source, functions, edges, contexts, 8, signature,
                                roots={CURRENT, INITIALIZE})
    # Unit inputs stand in for the separately reviewed compiler bodies. The
    # integration gate binds real inputs to the official toolchain archives.
    expected = {role: body_key(*functions[name]) for role, name in (
        ('current', CURRENT), ('initialize', INITIALIZE),
        ('construct', CONSTRUCT), ('os_id', CALLBACK))}
    return callbacks, expected


class FreshThreadOnceTests(unittest.TestCase):
    def check(self, callbacks, expected, toolchain=None):
        if toolchain is None:
            toolchain = ReviewedToolchain(TARGET, frozenset(('std', 'alloc', 'core')))
        with patch('prove_sensitive_thread_once.REVIEWED_THREAD_BODIES', {TARGET: expected}), \
                patch('prove_sensitive_thread_once.native_once_body', return_value=SimpleNamespace(kind='queue')):
            return fresh_thread_once_calls(callbacks, toolchain)

    def test_each_private_instance_keeps_its_own_context(self) -> None:
        callbacks, expected = fixture()
        actual = self.check(callbacks, expected)
        self.assertEqual(set(actual), {ONCE + '$context$0', ONCE + '$context$1'})
        self.assertTrue(all(children == frozenset({CURRENT}) for children in actual.values()))

    def test_unknown_toolchain_or_changed_body_gets_no_fact(self) -> None:
        callbacks, expected = fixture()
        self.assertEqual(fresh_thread_once_calls(callbacks, None), {})
        for token in (ReviewedToolchain(TARGET, frozenset({'std'})),
                      ReviewedToolchain('aarch64-apple-ios', frozenset(('std', 'alloc', 'core')))):
            self.assertEqual(self.check(callbacks, expected, token), {})
        header, body = callbacks.functions[CONSTRUCT]
        callbacks.functions[CONSTRUCT] = header, body.replace('store i64 3', 'store i64 0')
        self.assertEqual(self.check(callbacks, expected), {})

    def test_shared_context_or_mutable_vtable_cannot_inherit_the_fact(self) -> None:
        for mutation in ('shared', 'mutable', 'callback'):
            callbacks, expected = fixture()
            if mutation == 'shared':
                rows = callbacks.callers[ONCE + '$context$0']
                rows.append(('foreign', rows[0][1]))
            elif mutation == 'mutable':
                callbacks.globals['vtable'] = callbacks.globals['vtable'].replace('constant', 'global')
            else:
                callbacks.globals['vtable'] = callbacks.globals['vtable'].replace(CALLBACK, CONSTRUCT)
            with self.subTest(mutation=mutation):
                self.assertEqual(self.check(callbacks, expected), {})


if __name__ == '__main__':
    unittest.main()
