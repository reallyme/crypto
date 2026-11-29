# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject custom-error facts unless the full literal-write protocol is bound."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from contextualize_sensitive_destructors import contextualize_destructors
from inspect_sensitive_stack_depth import definitions, signature, call_graph
from prove_sensitive_stderr_errors import literal_stderr_cells
from prune_sensitive_known_branches import ActivePaths
from resolve_sensitive_stack_calls import ClosedCallbacks
from verify_sensitive_toolchain import ReviewedToolchain

FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures/native_once/darwin_stderr.ll'
TOKEN = ReviewedToolchain('aarch64-apple-darwin', frozenset(('std', 'alloc', 'core')))


def fixture(mutate=lambda text: text, encoded='inttoptr (i64 3 to ptr)'):
    source = FIXTURE.read_text()
    functions, _attrs = definitions(source)
    writer = next(name for name in functions if name.endswith('9write_fmtBa_'))
    source += f'''\ndefine ptr @root(ptr %sink, ptr %text, ptr %unknown) {{
%result = call ptr @{writer}(ptr %sink, ptr %text, ptr {encoded})
ret ptr %result
}}
'''
    source = mutate(source)
    functions, attrs = definitions(source)
    edges, _unresolved, contexts = call_graph(source, functions, attrs, 8, {'root'})
    cb = ClosedCallbacks(source, functions, edges, contexts, 8, signature, roots={'root'})
    contextualize_destructors(cb)
    cb.parameter_scope = frozenset(functions)
    paths = ActivePaths(cb, cb.parameter_scope)
    cb.active_paths = paths
    return cb, paths, writer


class StderrErrorTests(unittest.TestCase):
    def test_literal_output_keeps_owned_errors_noncustom(self):
        cb, paths, writer = fixture()
        cells = literal_stderr_cells(cb, paths, TOKEN)
        self.assertEqual(cells, frozenset({(writer, '%4', 8)}))
        paths.bits.noncustom_cells = cells
        paths.bits.cache.clear()
        self.assertEqual(paths.bits.get(writer, '%18', 64).known & 1, 1)
        self.assertEqual(paths.bits.get(writer, '%18', 64).value & 1, 0)
        paths.cache.clear()
        self.assertNotIn('call void %32(', paths.body(writer))
        self.assertIn('9write_all', paths.body(writer))

    def test_changed_initialization_writer_or_vtable_rejects(self):
        for mutate in (
            lambda source: source.replace('store ptr null, ptr %13', 'store ptr inttoptr (i64 1 to ptr), ptr %13'),
            lambda source: source.replace('%24 = or disjoint i64 %23, 2', '%24 = or disjoint i64 %23, 1'),
            lambda source: source.replace('store ptr %4, ptr %7', 'store ptr inttoptr (i64 1 to ptr), ptr %7'),
            lambda source: source.replace('constant <{ ptr, [16 x i8], ptr, ptr, ptr }>', 'global <{ ptr, [16 x i8], ptr, ptr, ptr }>'),
        ):
            cb, paths, _writer = fixture(mutate)
            self.assertFalse(literal_stderr_cells(cb, paths, TOKEN))

    def test_unknown_format_input_or_toolchain_has_no_fact(self):
        cb, paths, _writer = fixture(encoded='%unknown')
        self.assertFalse(literal_stderr_cells(cb, paths, TOKEN))
        cb, paths, _writer = fixture()
        for token in (None, ReviewedToolchain('aarch64-apple-darwin', frozenset({'std'})),
                      ReviewedToolchain('aarch64-apple-ios', TOKEN.libraries)):
            self.assertFalse(literal_stderr_cells(cb, paths, token))


if __name__ == '__main__':
    unittest.main()
