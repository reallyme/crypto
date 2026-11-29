# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Atomic function tables require a closed, immutable address inventory."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, signature
from prove_sensitive_atomic_globals import atomic_pointer_values
from resolve_sensitive_stack_calls import ClosedCallbacks

SOURCE = '''@first = private constant ptr @callback
@second = private constant ptr @other
@cell = internal global ptr @first, align 8
define void @root() {
%before = load atomic ptr, ptr @cell monotonic, align 8
store atomic ptr @second, ptr @cell release, align 8
ret void
}
define void @callback() {
ret void
}
define void @other() {
ret void
}
'''


def closed(source):
    functions, _attrs = definitions(source)
    cb = ClosedCallbacks(source, functions, {}, {}, 8, signature)
    return atomic_pointer_values(cb, 'cell')


class AtomicGlobalTests(unittest.TestCase):
    def test_all_initializers_and_atomic_stores_remain_possible(self):
        self.assertEqual(closed(SOURCE), frozenset({('', 'first', 0), ('', 'second', 0)}))

    def test_exported_storage_escape_unknown_store_or_mutable_table_rejects(self):
        for source in (
            SOURCE.replace('internal global', 'global'),
            SOURCE.replace('@second = private constant', '@second = private global'),
            SOURCE.replace('store atomic ptr @second', 'store atomic ptr %unknown'),
            SOURCE.replace('ret void\n}', 'call void @escape(ptr @cell)\nret void\n}', 1),
            '@alias = private global ptr @cell\n' + SOURCE,
            'module asm "mov cell, %rax"\n' + SOURCE,
            'module asm "mov c\\65ll, %rax"\n' + SOURCE,
            SOURCE.replace('ret void\n}', 'call void asm sideeffect "nop; mov @cell", ""()\nret void\n}', 1),
            SOURCE.replace('store atomic ptr @second, ptr @cell release, align 8',
                           '%alias = getelementptr i8, ptr @cell, i64 0\nstore ptr @second, ptr %alias'),
        ):
            with self.subTest(source=source):
                self.assertIsNone(closed(source))


if __name__ == '__main__':
    unittest.main()
