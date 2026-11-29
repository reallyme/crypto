# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check ownership, state ordering and escapes in WASM table initialization."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, signature, call_graph
from resolve_sensitive_stack_calls import ClosedCallbacks
from verify_sensitive_backend_sources import ReviewedSources, REVIEWED_PACKAGES
from verify_sensitive_toolchain import ReviewedToolchain

TABLE = '_RNvCs1_4p38410arithmetic6tables15BASEPOINT_TABLE'
INIT = '_RNvCs2_10primeorder14BasepointTablenew10init_table4p3848NistP384'
ONCE = '_RNvCs3_3std3sys4sync4once10no_threads4Once4call9lazy_lock'
TAG = f'getelementptr (i8, ptr @{TABLE}, i32 64)'
TOKEN = ReviewedToolchain('wasm32-unknown-unknown', frozenset(('std', 'alloc', 'core')))
SOURCE = f'''target triple = "wasm32-unknown-unknown"
@{TABLE} = internal global <{{ ptr, [60 x i8], [1 x i8], [7 x i8] }}> <{{ ptr @{INIT}, [60 x i8] undef, [1 x i8] zeroinitializer, [7 x i8] undef }}>, align 8
define void @{INIT}(ptr sret([64 x i8]) %result) {{
ret void
}}
define void @root() {{
%capture = alloca [4 x i8], align 4
store ptr @{TABLE}, ptr %capture
call void @{ONCE}(ptr %capture)
ret void
}}
define void @{ONCE}(ptr %capture) {{
%scratch = alloca [64 x i8], align 8
%tag = load i8, ptr {TAG}
switch i8 %tag, label %invalid [
i8 0, label %start
i8 1, label %start
i8 2, label %invalid
i8 3, label %done
]
invalid:
unreachable
start:
store i8 2, ptr {TAG}
%inner = load ptr, ptr %capture
store ptr null, ptr %capture
%null = icmp eq ptr %inner, null
br i1 %null, label %invalid, label %poison
poison:
%poisoned = icmp eq i8 %tag, 1
br i1 %poisoned, label %invalid, label %initialize
initialize:
%reader = load ptr, ptr %inner
call void @llvm.lifetime.start.p0(ptr %scratch)
call void %reader(ptr sret([64 x i8]) %scratch)
call void @llvm.memcpy.p0.p0.i32(ptr %inner, ptr %scratch, i32 64, i1 false)
call void @llvm.lifetime.end.p0(ptr %scratch)
store i8 3, ptr {TAG}
br label %done
done:
ret void
}}
'''


def proof(source=SOURCE, *, tables=frozenset({TABLE}), token=TOKEN):
    functions, attrs = definitions(source)
    edges, _unknown, contexts = call_graph(source, functions, attrs, 4, {'root'})
    cb = ClosedCallbacks(source, functions, edges, contexts, 4, signature, roots={'root'},
                         reviewed_sources=ReviewedSources(frozenset(REVIEWED_PACKAGES), tables),
                         reviewed_toolchain=token)
    return cb, cb.native_captures.facts if cb.native_captures else {}


class WasmCaptureTests(unittest.TestCase):
    def test_only_pre_overwrite_callback_receives_the_registry_initializer(self):
        cb, facts = proof()
        self.assertTrue(facts)
        for (owner, reader), targets in facts.items():
            self.assertEqual(targets, frozenset({('', INIT, 0)}))
            self.assertEqual(cb.pointer(owner, reader), targets)

    def test_unknown_sources_capture_escape_or_state_mutation_rejects(self):
        self.assertFalse(proof(tables=frozenset())[1])
        for source in (
            SOURCE.replace('store i8 3', 'store i8 0'),
            SOURCE.replace('store i8 2', 'store i8 3'),
            SOURCE.replace('ptr %capture)\nret void', 'ptr %capture)\ncall void @escape(ptr %capture)\nret void'),
            SOURCE.replace('i32 64, i1 false', 'i32 63, i1 false'),
            SOURCE.replace('call void %reader', 'call void @opaque()\ncall void %reader'),
            SOURCE.replace('br i1 %null, label %invalid, label %poison', 'br i1 %null, label %poison, label %invalid'),
            SOURCE.replace('br i1 %poisoned, label %invalid, label %initialize',
                           'br i1 %poisoned, label %initialize, label %invalid'),
            SOURCE.replace('br label %done\ndone:', 'br label %initialize\ndone:'),
            SOURCE.replace('ret void\n}', f'store i8 0, ptr {TAG}\nret void\n}}', 1),
            SOURCE + f'\n@escape = global ptr @{TABLE}\n',
        ):
            with self.subTest(source=source):
                self.assertFalse(proof(source)[1])


if __name__ == '__main__':
    unittest.main()
