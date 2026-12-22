# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check pinned native Once bodies and reject changes to their protocol."""

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_once_bodies import body_key, native_once_body, model_target
from inspect_sensitive_table_access import no_write_capture
from inspect_sensitive_stack_depth import definitions, signature, call_graph
from resolve_sensitive_stack_calls import ClosedCallbacks
from verify_sensitive_backend_sources import ReviewedSources, REVIEWED_PACKAGES
from verify_sensitive_toolchain import ReviewedToolchain

FIXTURES = Path(__file__).resolve().parents[1] / 'fixtures/native_once'


def model(source: str):
    functions, _attrs = definitions(source)
    owner = next(name for name in functions if '4Once4call' in name)
    callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature)
    return native_once_body(callbacks, owner)


class NativeOnceBodyTests(unittest.TestCase):
    def test_reviewed_llvm_target_spellings_map_to_their_rust_targets(self) -> None:
        self.assertEqual(model_target('arm64-apple-macosx11.0.0'), 'aarch64-apple-darwin')
        for llvm, rust in (('arm64-apple-ios18.0.0', 'aarch64-apple-ios'),
                           ('arm64-apple-ios18.0.0-simulator', 'aarch64-apple-ios-sim'),
                           ('x86_64-apple-ios10.0.0-simulator', 'x86_64-apple-ios'),
                           ('x86_64-apple-macosx10.12.0', 'x86_64-apple-darwin'),
                           ('aarch64-unknown-linux-android', 'aarch64-linux-android'),
                           ('arm-none-linux-android', 'armv7-linux-androideabi')):
            self.assertEqual(model_target(llvm), rust)
        for target in ('arm64-apple-tvos18.0.0',
                       'arm64-apple-macosx', 'aarch64-unknown-linux-gnu', None):
            with self.subTest(target=target):
                self.assertEqual(model_target(target), target)

    def test_actual_linux_and_windows_bodies_bind_distinct_unwind_protocols(self) -> None:
        for name in ('futex_linux64.ll', 'futex_windows64.ll'):
            with self.subTest(fixture=name):
                result = model((FIXTURES / name).read_text())
                self.assertIsNotNone(result)
                self.assertEqual(result.poison_offset, 4)
                self.assertEqual(result.state_bytes, 4)
                self.assertEqual(result.kind, 'futex')

    def test_protocol_changes_cannot_inherit_a_body_summary(self) -> None:
        for name in ('futex_linux64.ll', 'futex_windows64.ll'):
            source = (FIXTURES / name).read_text()
            changes = (
                source.replace('i32 0, label', 'i32 3, label', 1),
                source.replace('store i32 0,', 'store i32 3,', 1),
                source.replace('i32 2 release', 'i32 3 release', 1),
                source.replace('i64 32', 'i64 24', 1),
                source.replace('i32 3, label', 'i32 0, label', 1),
                source.replace('or disjoint i32', 'xor i32', 1),
                source.replace('release, align 4', 'monotonic, align 4', 1),
            )
            for changed in changes:
                with self.subTest(fixture=name, changed=changed != source):
                    self.assertNotEqual(changed, source)
                    self.assertIsNone(model(changed))

    def test_platform_functions_must_retain_external_linkage(self) -> None:
        source = (FIXTURES / 'futex_linux64.ll').read_text()
        self.assertIsNone(model(source + '\ndefine i64 @syscall(i64 %arg, ...) {\nret i64 0\n}\n'))
        self.assertIsNone(model(source + '\n@syscall = alias i64 (i64, ...), ptr @replacement\n'))
        renamed = source.replace('@syscall(', '@syscall$module$9(')
        self.assertIsNone(model(renamed + '\ndefine i64 @syscall$module$9(i64 %arg, ...) {\nret i64 0\n}\n'))
        self.assertIsNone(model(renamed + '\n@syscall$module$9 = alias i64 (i64, ...), ptr @replacement\n'))

    def test_unwind_personality_identity_cannot_be_replaced(self) -> None:
        for name, personality in (('futex_linux64.ll', 'rust_eh_personality'),
                                  ('futex_windows64.ll', '__CxxFrameHandler3')):
            source = (FIXTURES / name).read_text()
            with self.subTest(fixture=name):
                self.assertIsNone(model(source.replace('@' + personality, '@unexpected_personality')))
                self.assertIsNone(model(source + f'\n@{personality} = alias ptr, ptr @unexpected\n'))
                self.assertIsNone(model(source + f'\ndefine i32 @{personality}() {{\nret i32 0\n}}\n'))

    def test_personality_callees_keep_their_real_external_identity(self) -> None:
        source = (FIXTURES / 'futex_linux64.ll').read_text()
        stock = (FIXTURES / 'rust_personality_linux64.ll').read_text()
        self.assertIsNotNone(model(source + stock))
        substituted = stock.replace('@_Unwind_GetIPInfo(', '@_Unwind_GetIPInfo$module$9(')
        substitute = '\ndefine i64 @_Unwind_GetIPInfo$module$9(ptr %arg, ptr %out) {\nret i64 0\n}\n'
        self.assertIsNone(model(source + substituted + substitute))
        self.assertIsNone(model(source + stock.replace('personality ptr @rust_eh_personality',
                                                      'personality ptr @unexpected_personality')))

    def test_metadata_numbering_does_not_change_protocol_identity(self) -> None:
        header = 'define void @example() {'
        body = 'call void @llvm.experimental.noalias.scope.decl(metadata !123)\nret void'
        self.assertEqual(body_key(header, body), body_key(header, body.replace('!123', '!456')))
        self.assertNotEqual(body_key(header, body), body_key(header, body.replace('ret void', 'unreachable')))
        semantic = 'call i1 @llvm.type.test(ptr %value, metadata !123)\nret void'
        self.assertNotEqual(body_key(header, semantic),
                            body_key(header, semantic.replace('!123', '!456')))

    def test_target_binding_and_local_name_normalization(self) -> None:
        source = (FIXTURES / 'futex_linux64.ll').read_text()
        self.assertIsNone(model(source.replace('aarch64-unknown-linux-gnu', 'aarch64-apple-darwin')))
        functions, _attrs = definitions(source)
        header, body = next(iter(functions.values()))
        changed_header = re.sub(r'%(\d+)', r'%n\1', header)
        changed_body = re.sub(r'%(\d+)', r'%n\1', body)
        changed_body = re.sub(r'^(\d+):', r'n\1:', changed_body, flags=re.M)
        self.assertEqual(body_key(header, body), body_key(changed_header, changed_body))


TABLE = '_RNvCs1_4p38410arithmetic6tables15BASEPOINT_TABLE'
ADAPTER = '_RNCNvCs1_3std15call_once_force9lazy_lock5force'
INITIALIZER = '_RINvCs1_10primeorder14BasepointTable3new10init_tableNtCs1_4p3848NistP384'


def native_fixture() -> str:
    source = (FIXTURES / 'futex_linux64.ll').read_text()
    functions, _attrs = definitions(source)
    once = next(iter(functions))
    return source + f'''
@{TABLE} = internal global <{{ ptr, [8 x i8], [4 x i8], [4 x i8] }}> <{{ ptr @{INITIALIZER}, [8 x i8] undef, [4 x i8] c"\\03\\00\\00\\00", [4 x i8] undef }}>, align 8
@vtable = constant <{{ ptr, [24 x i8], ptr }}> <{{ ptr null, [24 x i8] zeroinitializer, ptr @{ADAPTER} }}>
define void @{INITIALIZER}(ptr sret([16 x i8]) %out) {{
  store i64 7, ptr %out
  ret void
}}
define void @{ADAPTER}(ptr readonly %data, ptr readonly %p) {{
  %out = alloca [16 x i8], align 8
  %handle = load ptr, ptr %data
  %table = load ptr, ptr %handle
  store ptr null, ptr %handle
  %poison = getelementptr i8, ptr %p, i64 4
  %flag = load i8, ptr %poison
  %bad = trunc i8 %flag to i1
  br i1 %bad, label %poisoned, label %initialize
poisoned:
  unreachable
initialize:
  %fn = load ptr, ptr %table
  call void %fn(ptr sret([16 x i8]) %out)
  call void @llvm.memcpy.p0.p0.i64(ptr %table, ptr %out, i64 16, i1 false)
  ret void
}}
define void @root() {{
  %handle = alloca ptr
  %data = alloca ptr
  store ptr @{TABLE}, ptr %handle
  store ptr %handle, ptr %data
  call fastcc void @{once}(ptr getelementptr (i8, ptr @{TABLE}, i64 16), ptr %data, ptr @vtable)
  ret void
}}
'''


def fixture_callbacks(source: str, *, reviewed: bool = True):
    functions, attributes = definitions(source)
    edges, _unresolved, contexts = call_graph(source, functions, attributes, 8, {'root'})
    return ClosedCallbacks(source, functions, edges, contexts, 8, signature, roots={'root'},
                           reviewed_sources=ReviewedSources(frozenset(REVIEWED_PACKAGES), frozenset({TABLE})) if reviewed else None,
                           reviewed_toolchain=ReviewedToolchain('aarch64-unknown-linux-gnu',
                               frozenset(('std', 'alloc', 'core'))) if reviewed else None)


class NativeInitializerTests(unittest.TestCase):
    def test_read_only_capture_requires_positive_attribute_evidence(self) -> None:
        for arg in ("ptr nocapture %table", "ptr captures(none) %table",
                    "ptr captures(address, read_provenance) %table"):
            with self.subTest(arg=arg):
                self.assertTrue(no_write_capture(arg))
        for arg in ("ptr readonly %table", "ptr %nocapture", 'ptr %"captures(none)"',
                    "ptr captures(provenance) %table", "ptr captures(address, provenance) %table"):
            with self.subTest(arg=arg):
                self.assertFalse(no_write_capture(arg))

    def test_first_initialization_uses_only_the_registry_initializer(self) -> None:
        callbacks = fixture_callbacks(native_fixture())
        self.assertTrue(callbacks.closed(ADAPTER, '%fn'))
        self.assertFalse(fixture_callbacks(native_fixture(), reviewed=False).closed(ADAPTER, '%fn'))

    def test_state_reset_poison_guard_and_copy_changes_reject(self) -> None:
        source = native_fixture()
        changed = (
            source.replace('br i1 %bad, label %poisoned, label %initialize',
                           'br i1 %bad, label %initialize, label %poisoned'),
            source.replace('i64 16, i1 false', 'i64 8, i1 false'),
            source.replace('store ptr %handle, ptr %data', 'store ptr null, ptr %data'),
            source + f'\ndefine void @reset() {{\nstore i32 3, ptr getelementptr (i8, ptr @{TABLE}, i64 16)\nret void\n}}\n',
            source.replace('%fn = load ptr, ptr %table', '%fn = load ptr, ptr %table\nstore i32 3, ptr %p'),
        )
        for item in changed:
            with self.subTest(changed=item != source):
                self.assertNotEqual(item, source)
                self.assertFalse(fixture_callbacks(item).closed(ADAPTER, '%fn'))

    def test_write_capable_pointer_escapes_reject(self) -> None:
        source = native_fixture()
        mutations = (
            source.replace('%fn = load ptr, ptr %table',
                           '%fn = load ptr, ptr %table\nstore ptr %table, ptr @sink')
                + '\n@sink = global ptr null\n',
            source.replace('%fn = load ptr, ptr %table',
                           '%fn = load ptr, ptr %table\ncall void @capture(ptr readonly %table)'),
            source + f'\ndefine ptr @expose() {{\nret ptr @{TABLE}\n}}\n',
            source.replace('store ptr %handle, ptr %data',
                           'store ptr %handle, ptr %data\n%heap = call ptr @__rust_alloc(i64 8, i64 8)\n'
                           f'store ptr @{TABLE}, ptr %heap'),
            source.replace('store ptr %handle, ptr %data',
                           'store ptr %handle, ptr %data\n%heap = call ptr @__rust_alloc(i64 8, i64 8)\n'
                           'call void @llvm.memcpy.p0.p0.i64(ptr %heap, ptr %data, i64 8, i1 false)'),
        )
        for changed in mutations:
            with self.subTest(changed=changed != source):
                self.assertFalse(fixture_callbacks(changed).closed(ADAPTER, '%fn'))

    def test_unreviewed_observer_cannot_extend_the_initializer_adapter(self) -> None:
        source = native_fixture().replace('%fn = load ptr, ptr %table',
            '%fn = load ptr, ptr %table\ncall void @observe(ptr readonly captures(address, read_provenance) %table)')
        self.assertFalse(fixture_callbacks(source).closed(ADAPTER, '%fn'))

    def test_capture_aliases_and_early_lifetime_end_reject(self) -> None:
        source = native_fixture()
        for changed in (
            source.replace('store ptr %handle, ptr %data',
                           'store ptr %handle, ptr %data\n%alias = freeze ptr %data'),
            source.replace('call void %fn', 'call void @llvm.lifetime.end.p0(ptr %out)\n  call void %fn'),
            source.replace('%fn = load ptr, ptr %table',
                           '%isnull = icmp eq ptr %table, null\ncall void @llvm.assume(i1 %isnull)\n'
                           '  %fn = load ptr, ptr %table'),
            source.replace('store ptr null, ptr %handle', '').replace('call void %fn',
                           'store ptr null, ptr %handle\n  call void %fn').replace(
                           'call void @llvm.memcpy', 'store ptr null, ptr %handle\n  call void @llvm.memcpy'),
        ):
            with self.subTest(changed=changed != source):
                self.assertFalse(fixture_callbacks(changed).closed(ADAPTER, '%fn'))

    def test_nonreturning_helpers_do_not_hide_capture_effects(self) -> None:
        source = native_fixture()
        helper = ('\n@sink = global ptr null\n'
                  'define void @leak(ptr %value) #123 {\n'
                  'store ptr %value, ptr @sink\ncall void @throws()\nunreachable\n}\n'
                  'attributes #123 = { noreturn }\n')
        direct = source.replace('%fn = load ptr, ptr %table',
                                '%fn = load ptr, ptr %table\ncall void @leak(ptr readonly %table)')
        indirect = source.replace('%fn = load ptr, ptr %table',
            '%fn = load ptr, ptr %table\n%leak = load ptr, ptr @leak_vtable\n'
            'call void %leak(ptr readonly %table)') + '\n@leak_vtable = constant ptr @leak\n'
        for candidate in (direct, indirect):
            with self.subTest(indirect=candidate == indirect):
                self.assertFalse(fixture_callbacks(candidate + helper).closed(ADAPTER, '%fn'))


if __name__ == '__main__':
    unittest.main()
