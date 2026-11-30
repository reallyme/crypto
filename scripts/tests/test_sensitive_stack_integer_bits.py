# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check scalar facts against concrete values and keep unknown merges unknown."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, signature
from resolve_sensitive_integer_bits import Bits, IntegerBits, MAX_INTEGER_BITS
from resolve_sensitive_stack_calls import ClosedCallbacks
from sensitive_stack_error import StackCheckError
from prune_sensitive_known_branches import ActivePaths


def analysis(body, prefix=''):
    source = prefix + '\ndefine void @root(i8 %x, i8 %y) {\n' + body + '\nret void\n}\n'
    functions, _attrs = definitions(source)
    return IntegerBits(ClosedCallbacks(source, functions, {}, {}, 8, signature, roots={'root'}))


class IntegerBitsTests(unittest.TestCase):
    def test_binary_facts_hold_for_every_matching_concrete_byte(self) -> None:
        cases = ((Bits(8, 0x0f, 2), Bits(8, 0xf0, 0xa0)),
                 (Bits(8, 0xff, 0), Bits(8)), (Bits(8, 0xf3, 0xa2), Bits(8, 0x0f, 3)),
                 (Bits.constant(8, 255), Bits.constant(8, 2)))
        operations = {'and': lambda a, b: a & b, 'or': lambda a, b: a | b,
                      'xor': lambda a, b: a ^ b, 'add': lambda a, b: a + b,
                      'sub': lambda a, b: a - b, 'mul': lambda a, b: a * b}
        for opcode, operation in operations.items():
            for left, right in cases:
                model = analysis(f'%result = {opcode} i8 %x, %y')
                model.cache['root', '%x', 8] = left
                model.cache['root', '%y', 8] = right
                fact = model.get('root', '%result', 8)
                for a in range(256):
                    if a & left.known != left.value:
                        continue
                    for b in range(256):
                        if b & right.known == right.value:
                            with self.subTest(opcode=opcode, a=a, b=b):
                                self.assertEqual(operation(a, b) & fact.known, fact.value)

    def test_shift_extension_and_pointer_conversion_preserve_widths(self) -> None:
        model = analysis('%wide = sext i8 %x to i64\n%shifted = shl i64 %wide, 32\n'
                         '%tagged = or i64 %shifted, 2\n%pointer = inttoptr i64 %tagged to ptr\n'
                         '%mask = ptrtoint ptr %pointer to i64\n%tag = and i64 %mask, 3\n'
                         '%custom = icmp eq i64 %tag, 1\n%narrow = inttoptr i8 -1 to ptr')
        self.assertEqual(model.get('root', '%custom', 1).exact, 0)
        self.assertEqual(model.get('root', '%narrow', 64).exact, 255)
        self.assertEqual(model.get('root', 'inttoptr (i8 -1 to ptr)', 64).exact, 255)
        for opcode in ('shl', 'lshr', 'ashr'):
            for shift in (0, 1, 7):
                model = analysis(f'%result = {opcode} i8 %x, {shift}')
                model.cache['root', '%x', 8] = Bits(8, 0xa0, 0x80)
                fact = model.get('root', '%result', 8)
                for value in range(256):
                    if value & 0xa0 != 0x80:
                        continue
                    signed = value - 256 if value & 128 else value
                    expected = value << shift if opcode == 'shl' else signed >> shift if opcode == 'ashr' else value >> shift
                    self.assertEqual(expected & fact.known, fact.value)

    def test_complex_unknown_phi_arms_and_selects_are_not_dropped(self) -> None:
        model = analysis('%merge = phi ptr [ null, %a ], [ getelementptr (i8, ptr %p, i64 1), %b ]\n'
                         '%choose = select i1 false, ptr getelementptr (i8, ptr @aligned, i64 1), ptr null',
                         '@aligned = private constant [8 x i8] zeroinitializer, align 8\n')
        self.assertEqual(model.get('root', '%merge', 64).known, 0)
        self.assertEqual(model.get('root', '%choose', 64).exact, 0)
        self.assertEqual(model.get('root', '@aligned', 64).known, 7)

    def test_only_proven_switch_cases_and_branches_are_removed(self) -> None:
        model = analysis('entry:\n%tag = and i8 %x, 2\n'
            'switch i8 %tag, label %bad [\n i8 0, label %zero\n i8 1, label %bad\n i8 2, label %two\n]\n'
            'zero:\ncall void @zero()\nret void\n'
            'two:\ncall void @two()\nret void\n'
            'bad:\ncall void @bad()\nret void')
        active = ActivePaths(model.callbacks).body('root')
        self.assertIn('@zero()', active)
        self.assertIn('@two()', active)
        self.assertNotIn('@bad()', active)
        unknown = analysis('entry:\nswitch i8 %x, label %bad [\ni8 0, label %zero\n]\n'
            'zero:\ncall void @zero()\nret void\nbad:\ncall void @bad()\nret void')
        self.assertIn('@bad()', ActivePaths(unknown.callbacks).body('root'))
        literal = analysis('entry:\nbr i1 false, label %bad, label %done\n'
            'bad:\ncall void @bad()\nret void\ndone:\nret void')
        self.assertNotIn('@bad()', ActivePaths(literal.callbacks).body('root'))

    def test_cycles_abi_mismatches_and_unreviewed_widths_fail_closed(self) -> None:
        model = analysis('%cycle = phi i8 [ %cycle, %again ], [ %x, %entry ]\n'
                         '%wrong = call i64 @small()', 'define i8 @small() {\nret i8 1\n}\n')
        self.assertEqual(model.get('root', '%cycle', 8).known, 0)
        self.assertEqual(model.get('root', '%wrong', 64).known, 0)
        with self.assertRaisesRegex(StackCheckError, 'STACK_INTEGER_WIDTH_UNREVIEWED'):
            Bits(MAX_INTEGER_BITS + 1)
        with self.assertRaisesRegex(StackCheckError, 'STACK_INTEGER_FACT_INVALID'):
            Bits(8, 0, 1)

    def test_scoped_callers_keep_unknown_reachable_and_root_arguments(self) -> None:
        source = '''define i8 @child(i8 %value) {
ret i8 %value
}
define void @root() {
%known = call i8 @child(i8 2)
ret void
}
define void @other(i8 %unknown) {
%uncertain = call i8 @child(i8 %unknown)
ret void
}
'''
        functions, _attrs = definitions(source)
        callbacks = ClosedCallbacks(source, functions, {'root': {'child'}, 'other': {'child'}},
                                    {}, 8, signature)
        callbacks.roots = frozenset({'root'})
        limited = IntegerBits(callbacks, frozenset({'root', 'child'}))
        self.assertEqual(limited.get('child', '%value', 8).exact, 2)
        expanded = IntegerBits(callbacks, frozenset({'root', 'child', 'other'}))
        self.assertEqual(expanded.get('child', '%value', 8).known, 0)
        callbacks.roots = frozenset({'root', 'child'})
        self.assertEqual(IntegerBits(callbacks, frozenset(functions)).get('child', '%value', 8).known, 0)


if __name__ == '__main__':
    unittest.main()
