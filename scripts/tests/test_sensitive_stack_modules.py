# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prevent separately compiled code from disappearing from the depth graph."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from collect_sensitive_stack_modules import MachineModule, collect_modules, rewrite_tokens
from inspect_sensitive_stack_depth import definitions, direct_calls, signature
from resolve_sensitive_stack_calls import ClosedCallbacks
from sensitive_stack_error import StackCheckError
from inspect_sensitive_archive_modules import disassembly_source
from inspect_sensitive_atomic_helpers import inspect_atomic_leaf
from parse_sensitive_calls import arguments, has_attribute
from verify_sensitive_linked_symbols import linked_functions, emitted_functions


def module(header: str, body: str = 'ret void', attributes: str = '') -> MachineModule:
    return MachineModule(header + '\n' + body + '\n}\n' + attributes, 'helper:\nret\n')


class ModuleCollectionTests(unittest.TestCase):
    def test_atomic_helper_must_be_stackless_and_closed(self) -> None:
        code = ('00000000 <atomic>:\n 0: bti c\n 4: mov w16, w0\n'
                ' 8: ldaxr w0, [x2]\n c: cbnz w0, 0x8 <atomic+0x8>\n 10: ret\n')
        self.assertEqual(inspect_atomic_leaf(code, 'atomic'), 0)
        for bad in ('sub sp, sp, #16', 'bl helper', 'blr x0', 'mov x19, x0',
                    'b 0x100 <outside>'):
            with self.subTest(bad=bad), self.assertRaises(StackCheckError):
                inspect_atomic_leaf(code.replace('mov w16, w0', bad), 'atomic')

    def test_object_branch_relocations_preserve_real_callees(self) -> None:
        x86 = ('00000000 <root>:\n 0: callq 0x5 <root+0x5>\n'
               ' 1: R_X86_64_PLT32 helper-0x4\n')
        self.assertIn('callq helper\n', disassembly_source(x86) + '\n')
        arm = ('00000000 <root>:\n 0: bl 0x0 <root>\n'
               ' 0: R_AARCH64_CALL26 helper\n')
        self.assertIn('bl helper\n', disassembly_source(arm) + '\n')
        with self.assertRaises(StackCheckError):
            disassembly_source(arm.replace('R_AARCH64_CALL26', 'R_AARCH64_UNKNOWN26'))
        with self.assertRaises(StackCheckError):
            disassembly_source(x86.replace('helper-0x4', 'helper-0x8'))

    def test_section_relocations_require_a_real_zero_offset_function(self) -> None:
        source = ('Disassembly of section .text.unlikely.helper:\n\n'
                  '00000000 <helper>:\n 0: retq\n'
                  'Disassembly of section .text.root:\n\n'
                  '00000000 <root>:\n 0: callq 0x5 <root+0x5>\n'
                  ' 1: R_X86_64_PLT32 .text.unlikely.helper-0x4\n')
        self.assertIn('callq helper', disassembly_source(source))
        self.assertIn('callq .text.unlikely.helper',
                      disassembly_source(source.replace('00000000 <helper>', '00000001 <helper>')))
        for kind in ('R_X86_64_GOTPCREL', 'R_X86_64_GOTPCRELX', 'R_X86_64_REX_GOTPCRELX'):
            with self.subTest(relocation=kind):
                self.assertIn('callq helper', disassembly_source(source.replace('R_X86_64_PLT32', kind)))

    def test_call_arguments_preserve_vectors_and_quoted_attributes(self) -> None:
        self.assertEqual(arguments('call void @f(<2 x i32> <i32 1, i32 2>, ptr %p)'),
                         ['<2 x i32> <i32 1, i32 2>', 'ptr %p'])
        self.assertEqual(arguments('call void @f(ptr "hint"="a,b)" %p)'),
                         ['ptr "hint"="a,b)" %p'])
        for invalid in ('call void @f(ptr %p', 'call void @f([2 x i8} %p)', 'call void @f(,ptr %p)'):
            with self.subTest(invalid=invalid), self.assertRaises(StackCheckError):
                arguments(invalid)
        self.assertFalse(has_attribute('ptr "hint"=" readonly " %p', 'readonly'))
        self.assertTrue(has_attribute('ptr readonly "hint"="value" %p', 'readonly'))

    def test_archive_inventory_requires_real_emission_not_an_inline_hint(self) -> None:
        inputs = [module('define void @real() {'),
                  module('define available_externally void @hint() {')]
        self.assertEqual(emitted_functions(inputs), {'real'})
        self.assertEqual(linked_functions('real T 0 20\ndata D 0 8\nweak W 10 2',
                                          'x86_64-unknown-linux-gnu'), {'real', 'weak'})
        self.assertFalse(linked_functions('missing T 0 20', 'x86_64-unknown-linux-gnu')
                         <= emitted_functions(inputs))
        self.assertEqual(linked_functions('_real T 0 20\n__private T 10 2',
                                          'x86_64-apple-darwin'), {'real', '_private'})
        for bad in ('real T unknown 20', 'real T 0 20 extra', 'real T'):
            with self.subTest(bad=bad), self.assertRaises(StackCheckError):
                linked_functions(bad, 'x86_64-unknown-linux-gnu')
        with self.assertRaises(StackCheckError):
            linked_functions('real T 0 20', 'x86_64-apple-darwin')

    def test_private_names_and_metadata_do_not_collide(self) -> None:
        source = ('@table = private constant [1 x ptr] [ptr @helper]\n'
                  'define internal void @helper() #0 {\nret void\n}\n'
                  'attributes #0 = { noinline }\n!0 = !{}\n')
        result = collect_modules([MachineModule(source, 'helper:\nret\n')] * 2,
                                 'x86_64-unknown-linux-gnu')
        functions, attrs = definitions(result.ir)
        self.assertEqual(set(functions), {'helper$module$0', 'helper$module$1'})
        self.assertEqual(set(attrs), {'0', '1'})
        self.assertIn('@table$module$1', result.ir)
        self.assertIn('!1 = !{}', result.ir)

    def test_string_bytes_are_preserved_when_symbols_are_renamed(self) -> None:
        source = '@local = private constant [8 x i8] c"@local!0"\n'
        actual = rewrite_tokens(source, {'local': 'renamed'}, {}, 1, 1)
        self.assertIn('@renamed =', actual)
        self.assertIn('c"@local!0"', actual)

    def test_all_weak_bodies_are_retained(self) -> None:
        header = 'define linkonce_odr void @helper(ptr %input) {'
        result = collect_modules([module(header, 'call void @small()\nret void'),
                                  module(header, 'call void @large()\nret void')],
                                 'x86_64-unknown-linux-gnu')
        functions, _attrs = definitions(result.ir)
        self.assertEqual(direct_calls(functions['helper'][1]), {'helper$variant$0', 'helper$variant$1'})
        self.assertIn('@large()', functions['helper$variant$1'][1])
        self.assertEqual(result.synthetic_frames, frozenset({'helper'}))

    def test_weak_pointer_returns_keep_every_linker_choice(self) -> None:
        header = 'define linkonce_odr ptr @helper(ptr %input) {'
        first = module(header, 'ret ptr @first')
        second = module(header, 'ret ptr @second')
        result = collect_modules([first, second], 'x86_64-unknown-linux-gnu')
        source = result.ir + '\ndefine ptr @root() {\n%output = call ptr @helper(ptr null)\nret ptr %output\n}\n'
        functions, _attrs = definitions(source)
        callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature)
        self.assertEqual(callbacks.pointer('root', '%output'),
                         frozenset({('', 'first', 0), ('', 'second', 0)}))

    def test_weak_return_unknown_sibling_is_not_dropped(self) -> None:
        header = 'define linkonce_odr ptr @helper(ptr %input) {'
        result = collect_modules([module(header, 'ret ptr @known'),
                                  module(header, '%unknown = call ptr @external()\nret ptr %unknown')],
                                 'x86_64-unknown-linux-gnu')
        source = result.ir + '\ndefine ptr @root() {\n%output = call ptr @helper(ptr null)\nret ptr %output\n}\n'
        functions, _attrs = definitions(source)
        callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature)
        self.assertIsNone(callbacks.pointer('root', '%output'))

    def test_weak_returns_keep_fast_calling_convention(self) -> None:
        header = 'define linkonce_odr fastcc i64 @helper(ptr %input) {'
        result = collect_modules([module(header, 'ret i64 1'), module(header, 'ret i64 2')],
                                 'x86_64-unknown-linux-gnu')
        functions, _attrs = definitions(result.ir)
        self.assertIn('call fastcc i64 @helper$variant$0', functions['helper'][1])
        self.assertIn('ret i64 %choice1_result', functions['helper'][1])

    def test_weak_aggregate_returns_keep_the_complete_type(self) -> None:
        for aggregate in ('{ i64, ptr }', '<2 x i64>', '[2 x i64]'):
            header = f'define linkonce_odr {aggregate} @helper() {{'
            with self.subTest(aggregate=aggregate):
                result = collect_modules([module(header, f'ret {aggregate} zeroinitializer')] * 2,
                                         'x86_64-unknown-linux-gnu')
                functions, _attrs = definitions(result.ir)
                result_type = signature(header)[0]
                self.assertIn(f'call {result_type} @helper$variant$0', functions['helper'][1])
                self.assertIn(f'ret {result_type} %choice1_result', functions['helper'][1])

    def test_callback_signatures_do_not_collapse_distinct_aggregate_abis(self) -> None:
        types = ('i64', 'ptr', '{ i64, ptr }', '{ ptr, i64 }', '<2 x i64>', '[2 x i64]')
        results = {signature(f'define {kind} @helper() {{') for kind in types}
        parameters = {signature(f'define void @helper({kind} %arg) {{') for kind in types}
        self.assertEqual(len(results), len(types))
        self.assertEqual(len(parameters), len(types))
        self.assertNotEqual(signature('define void @helper(ptr %arg) {'),
                            signature('define void @helper(ptr byval([8 x i8]) %arg) {'))
        self.assertNotEqual(signature('define coldcc void @helper() {'),
                            signature('define void @helper() {'))

    def test_strong_conflicts_and_nonemitted_hints_fail_closed(self) -> None:
        strong = module('define void @helper() {')
        with self.assertRaisesRegex(StackCheckError, 'STACK_MODULE_STRONG_DEFINITION_CONFLICT'):
            collect_modules([strong, strong], 'x86_64-unknown-linux-gnu')
        hint = module('define available_externally void @helper() {')
        functions, _attrs = definitions(collect_modules([hint], 'x86_64-unknown-linux-gnu').ir)
        self.assertNotIn('helper', functions)

    def test_weak_dispatch_cannot_inherit_one_sided_proof_attributes(self) -> None:
        for first, second in (
            ('define linkonce_odr void @helper(ptr %input) #0 {', 'define linkonce_odr void @helper(ptr %input) #1 {'),
            ('define linkonce_odr void @helper(ptr readonly %input) {', 'define linkonce_odr void @helper(ptr %input) {'),
        ):
            with self.subTest(first=first), self.assertRaisesRegex(StackCheckError, 'STACK_MODULE_WEAK_CONTRACT_CONFLICT'):
                collect_modules([module(first, attributes='attributes #0 = { noreturn }\n'),
                                 module(second, attributes='attributes #1 = { nounwind }\n')],
                                'x86_64-unknown-linux-gnu')


if __name__ == '__main__':
    unittest.main()
