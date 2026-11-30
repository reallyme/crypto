# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject unresolved callback effects even when depth traversal omits a call."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, signature, inspect_depth
from resolve_sensitive_stack_calls import ClosedCallbacks
from resolve_immutable_stack_pointers import immutable_pointer
from sensitive_stack_error import StackCheckError


def function(name: str, body: str, parameters: str = '') -> str:
    return f'define void @{name}({parameters}) {{\n{body}\n}}\n'


class CallbackEffectsTests(unittest.TestCase):
    def test_initializer_bytes_cannot_change_storage_mutability(self) -> None:
        ir = ('@table = private global <{ ptr, [10 x i8] }> '
              '<{ ptr @small, [10 x i8] c" constant " }>\n'
              + function('small', 'ret void')
              + function('root', 'store ptr %unknown, ptr @table\n'
                         '%callback = load ptr, ptr @table\nret void', 'ptr %unknown'))
        functions, _attrs = definitions(ir)
        callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature)
        self.assertFalse(callbacks.closed('root', '%callback'))
        self.assertIsNone(immutable_pointer(callbacks, 'root', '%callback'))

    def test_immutable_vtables_bind_only_their_own_capture(self) -> None:
        once = '_RNvCs1_3std4Once4call'
        for storage, mutates, closed in (('constant', False, True), ('global', False, False),
                                        ('constant', True, False)):
            ir = ('@good = constant ptr @small\n'
                  + f'@other = private {storage} <{{ ptr, [10 x i8] }}> '
                    '<{ ptr @large, [10 x i8] c" constant " }>\n'
                  + function('leaf', 'ret void')
                  + function('small', ('store i64 7, ptr %arg\n' if mutates else '')
                             + '%callback = load ptr, ptr %arg\nret void', 'ptr %arg')
                  + function('large', 'ret void', 'ptr %arg')
                  + function(once, '%fn = load ptr, ptr %vtable\n'
                             'call void %fn(ptr %data)\nret void', 'ptr %data, ptr %vtable')
                  + function('first', '%h = alloca ptr\nstore ptr @leaf, ptr %h\n'
                             f'call void @{once}(ptr %h, ptr @good)\nret void')
                  + function('second', '%h = alloca ptr\nstore ptr %unknown, ptr %h\n'
                             f'call void @{once}(ptr %h, ptr @other)\nret void', 'ptr %unknown')
                  + function('root', 'call void @first()\ncall void @second(ptr %unknown)\nret void',
                             'ptr %unknown'))
            functions, _attrs = definitions(ir)
            contexts = {once + '$context$0': once, once + '$context$1': once}
            for context in contexts:
                functions[context] = functions[once]
            edges = {'root': {'first', 'second'}, 'first': {once + '$context$0'},
                     'second': {once + '$context$1'}}
            edges.update({context: {'small', 'large'} for context in contexts})
            callbacks = ClosedCallbacks(ir, functions, edges, contexts, 8, signature, roots={'root'})
            with self.subTest(storage=storage, mutates=mutates):
                self.assertEqual(callbacks.closed('small', '%callback'), closed)

    def test_runtime_names_do_not_exempt_a_body_from_depth_or_alias_checks(self) -> None:
        name = '_RNvCs1_3std6thread7current18current_or_unnamed'
        ir = (function(name, 'ret void')
              + function('root', f'call void @{name}()\nret void'))
        sizes = f'Functions: [root]\n Size: 8\nFunctions: [{name}]\n Size: 4096'
        with self.assertRaisesRegex(StackCheckError, 'STACK_CLEARING_BUDGET_EXCEEDED'):
            inspect_depth(ir, '', 'x86_64-unknown-linux-gnu', {'root': 512}, elf_sizes=sizes)
        ir = ('define ptr @' + name + '(ptr %arg) {\nret ptr %arg\n}\n'
              + function('small', 'ret void')
              + function('root', '%cell = alloca ptr\nstore ptr @small, ptr %cell\n'
                         f'%handle = call ptr @{name}(ptr %unknown)\n'
                         'store i64 7, ptr %handle\n%callback = load ptr, ptr %cell\nret void',
                         'ptr %unknown'))
        functions, _attrs = definitions(ir)
        callbacks = ClosedCallbacks(ir, functions, {'root': {name}}, {}, 8, signature)
        self.assertFalse(callbacks.closed('root', '%callback'))

    def test_defined_callees_omitted_from_depth_edges_still_need_effect_checks(self) -> None:
        for body, expected in (
            ('%local = alloca ptr\nstore ptr %arg, ptr %local\nret void', True),
            ('store i64 7, ptr %arg\nret void', False),
            ('call void @external(ptr %arg)\nret void', False),
        ):
            ir = (function('small', 'ret void')
                  + function('effect', body, 'ptr %arg')
                  + function('root', '%cell = alloca ptr\nstore ptr @small, ptr %cell\n'
                             'call void @effect(ptr %unknown)\n'
                             '%callback = load ptr, ptr %cell\nret void', 'ptr %unknown'))
            functions, _attrs = definitions(ir)
            callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature)
            with self.subTest(body=body):
                self.assertEqual(callbacks.closed('root', '%callback'), expected)

    def test_readonly_capture_does_not_make_its_loaded_pointer_readonly(self) -> None:
        for qualifier in ('readonly ', ''):
            ir = (function('small', 'ret void')
                  + function('effect', '%target = load ptr, ptr %capture\n'
                             'store i64 42, ptr %target\nret void', f'ptr {qualifier}%capture')
                  + function('root', '%cell = alloca ptr\n%capture = alloca ptr\n'
                             'store ptr @small, ptr %cell\nstore ptr %cell, ptr %capture\n'
                             f'call void @effect(ptr {qualifier}%capture)\n'
                             '%callback = load ptr, ptr %cell\nret void'))
            functions, _attrs = definitions(ir)
            callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature, roots={'root'})
            with self.subTest(qualifier=qualifier):
                self.assertFalse(callbacks.closed('root', '%callback'))

    def test_joint_capture_cycles_reject_an_uninitialized_sibling(self) -> None:
        for initialized in (True, False):
            stores = '\n'.join(f'store ptr @small, ptr %h{index}'
                               for index in range(3 if initialized else 2))
            ir = (function('small', 'ret void')
                  + function('take', '%callback = load ptr, ptr %handle\n'
                             'store ptr null, ptr %handle\nret void', 'ptr %handle')
                  + function('root', '\n'.join(f'%h{index} = alloca ptr' for index in range(3))
                             + '\n' + stores + '\n'
                             + '\n'.join(f'call void @take(ptr %h{index})' for index in range(3))
                             + '\nret void'))
            functions, _attrs = definitions(ir)
            context = 'take$context$0'
            functions[context] = functions['take']
            callbacks = ClosedCallbacks(ir, functions, {'root': {context}}, {context: 'take'},
                                        8, signature, roots={'root'})
            with self.subTest(initialized=initialized):
                self.assertEqual(callbacks.closed(context, '%callback'), initialized)


if __name__ == '__main__':
    unittest.main()
