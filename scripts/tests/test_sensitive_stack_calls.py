# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise callback provenance and path-sensitive error-cleanup proofs."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, direct_calls, inspect_depth, signature, wasm_stack_frame
from prove_sensitive_stack_cleanup import null_error_returns, slot_null_before, store_destination
from resolve_sensitive_stack_calls import ClosedCallbacks
from sensitive_stack_error import StackCheckError


def function(name: str, body: str, parameters: str = "") -> str:
    return f"define void @{name}({parameters}) {{\n{body}\n}}\n"


def sizes(**frames: int) -> str:
    return "\n".join(f"Functions: [{name}]\n Size: {size}" for name, size in frames.items())


def constructor(width: int = 8) -> tuple[str, str]:
    bits = width * 8
    header = "define void @construct(ptr noalias captures(none) %out, i1 %choice) {"
    body = f"""entry:
  %payload = getelementptr i8, ptr %out, i{bits} {width}
  br i1 %choice, label %error, label %success
error:
  store ptr null, ptr %payload
  store i{bits} 1, ptr %out
  br label %done
success:
  store i{bits} 42, ptr %payload
  store i{bits} 0, ptr %out
  br label %done
done:
  ret void"""
    return header, body


def error_cleanup(width: int = 8) -> str:
    bits = width * 8
    root = f"""entry:
  %object = alloca [24 x i8]
  %decoy = load ptr, ptr @known
  call void @construct(ptr %object, i1 %choice)
  %tag = load i{bits}, ptr %object
  %iserror = trunc i{bits} %tag to i1
  br i1 %iserror, label %error, label %done
error:
  %data_slot = getelementptr i8, ptr %object, i{bits} {width}
  %data = load ptr, ptr %data_slot
  %isnull = icmp eq ptr %data, null
  br i1 %isnull, label %done, label %cleanup
cleanup:
  %vtable_slot = getelementptr i8, ptr %object, i{bits} {2 * width}
  %vtable = load ptr, ptr %vtable_slot
  %callback = load ptr, ptr %vtable
  call void %callback(ptr %data)
  br label %done
done:
  ret void"""
    header, body = constructor(width)
    return ("@known = constant ptr @small\n" + function("small", "ret void", "ptr %data")
            + function("root", root, "i1 %choice") + header + "\n" + body + "\n}\n")


class CallbackSourceTests(unittest.TestCase):
    def test_helper_payload_is_disjoint_only_at_the_proven_call_site(self) -> None:
        for offset, extra, allowed in ((8, "", True), (7, "", False),
                                       (8, "call void @write(ptr %cell)", False)):
            for displacement in (0, 16, -8, 18446744073709551608):
                store = "store <2 x i64> zeroinitializer, ptr %arg"
                if displacement:
                    store = (f"%at = getelementptr inbounds nuw i8, ptr %arg, i64 {displacement}\n"
                             "store <2 x i64> zeroinitializer, ptr %at")
                ir = (function("small", "ret void")
                      + function("write", store + "\nret void", "ptr %arg")
                      + function("other", "call void @write(ptr %unknown)\nret void", "ptr %unknown")
                      + function("root", "%cell = alloca [48 x i8]\nstore ptr @small, ptr %cell\n"
                                 f"%tail = getelementptr inbounds nuw i8, ptr %cell, i64 {offset}\n"
                                 f"call void @write(ptr %tail)\n{extra}\n"
                                 "%callback = load ptr, ptr %cell\ncall void %callback()\nret void"))
                functions, _attrs = definitions(ir)
                edges = {name: direct_calls(body) for name, (_, body) in functions.items()}
                callbacks = ClosedCallbacks(ir, functions, edges, {}, 8, signature)
                with self.subTest(offset=offset, extra=extra, displacement=displacement):
                    self.assertEqual(callbacks.closed("root", "%callback"), allowed and displacement in (0, 16))

    def test_argument_slots_cannot_supply_a_pointer_to_a_fresh_local_cell(self) -> None:
        for attributes, disjoint in (("noalias readonly", True), ("readonly", False),
                                     ("noalias", False), ("", False)):
            for offset in ("", "%slot = getelementptr inbounds i8, ptr %arg, i64 16\n"):
                slot = "%slot" if offset else "%arg"
                body = ("%cell = alloca ptr\nstore ptr @small, ptr %cell\n"
                        + offset + f"%out = load ptr, ptr {slot}\n"
                        "call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr %src, i64 512, i1 false)\n"
                        "%callback = load ptr, ptr %cell\ncall void %callback()\nret void")
                ir = function("small", "ret void") + function("root", body, f"ptr {attributes} %arg, ptr %src")
                functions, _attrs = definitions(ir)
                callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature, roots={"root"})
                with self.subTest(attributes=attributes, slot=slot):
                    self.assertEqual(callbacks.closed("root", "%callback"), disjoint)
                    self.assertFalse(callbacks.closed("root", "%out"))
                    self.assertTrue(callbacks.may_write_cell("root", "%out", ("", "global", 0), 512))
                    self.assertTrue(callbacks.may_write_cell("root", "%cell", ("root", "%cell", 0), 1))

    def test_allocator_spelling_cannot_create_an_ownership_fact(self) -> None:
        for name in ('__rust_alloc', 'pretend__rust_realloc'):
            source = (function(name, 'ret ptr %input', 'ptr %input')
                      .replace('define void', 'define ptr')
                      + function('root', f'%allocated = call ptr @{name}(ptr %input)\nret void', 'ptr %input'))
            functions, _attrs = definitions(source)
            callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature, roots={'root'})
            with self.subTest(name=name):
                self.assertIsNone(callbacks.pointer('root', '%allocated'))

    def test_only_return_noalias_proves_an_independent_allocation(self) -> None:
        for contract in ('declare noalias ptr @allocate(ptr %input)',
                         'declare ptr @allocate(ptr noalias %input)'):
            source = contract + '\n' + function('root', '%allocated = call ptr @allocate(ptr null)\nret void')
            functions, _attrs = definitions(source)
            callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature)
            with self.subTest(contract=contract):
                actual = callbacks.pointer('root', '%allocated')
                if contract.startswith('declare noalias'):
                    self.assertEqual(actual, frozenset({('root', '%allocated', 0)}))
                else:
                    self.assertIsNone(actual)

    def test_allocator_named_alias_cannot_hide_a_callback_overwrite(self) -> None:
        source = ('@cell = private global ptr @small\n'
                  + function('small', 'ret void')
                  + 'define ptr @__rust_alloc(ptr %input) {\nret ptr %input\n}\n'
                  + function('root', '%destination = call ptr @__rust_alloc(ptr @cell)\n'
                             'store ptr %unknown, ptr %destination\n'
                             '%callback = load ptr, ptr @cell\ncall void %callback()\nret void',
                             'ptr %unknown'))
        functions, _attrs = definitions(source)
        callbacks = ClosedCallbacks(source, functions, {}, {}, 8, signature, roots={'root'})
        self.assertFalse(callbacks.closed('root', '%callback'))

    def check(self, ir: str, frames: dict | None = None) -> tuple[int, int]:
        return inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 4096},
                             elf_sizes=sizes(**(frames or {"root": 24, "small": 0, "relay": 0,
                                                          "construct": 24})))

    def test_unrelated_matching_abi_does_not_prove_a_callback_parameter(self) -> None:
        ir = ("@known = constant ptr @small\n" + function("small", "ret void")
              + function("root", "%unused = load ptr, ptr @known\ncall void %callback()\nret void",
                         "ptr %callback"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_unknown_source_cannot_hide_behind_a_known_select_arm(self) -> None:
        ir = ("@known = constant ptr @small\n" + function("small", "ret void")
              + function("root", "%callback = select i1 %choice, ptr @small, ptr %unknown\n"
                         "call void %callback()\nret void", "i1 %choice, ptr %unknown"))
        with self.assertRaises(StackCheckError):
            self.check(ir)

    def test_unknown_parameter_remains_unknown_through_an_internal_call(self) -> None:
        ir = ("@known = constant ptr @small\n" + function("small", "ret void")
              + function("relay", "call void %callback()\nret void", "ptr %callback")
              + function("root", "%unused = load ptr, ptr @known\ncall void @relay(ptr %unknown)\nret void",
                         "ptr %unknown"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_an_unknown_store_invalidates_a_local_callback_cell(self) -> None:
        ir = ("@known = constant ptr @small\n" + function("small", "ret void")
              + function("root", "%cell = alloca ptr\nstore ptr @small, ptr %cell\n"
                         "store ptr %unknown, ptr %cell\n%callback = load ptr, ptr %cell\n"
                         "call void %callback()\nret void", "ptr %unknown"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_exported_mutable_callback_storage_is_not_closed_world(self) -> None:
        ir = ("@known = global ptr @small\n" + function("small", "ret void")
              + function("root", "%callback = load ptr, ptr @known\ncall void %callback()\nret void"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_mixed_known_unknown_store_cannot_preserve_a_callback_fact(self) -> None:
        ir = ("@cell = private global ptr @small\n" + function("small", "ret void")
              + function("root", "%destination = select i1 %choice, ptr @cell, ptr %unknown\n"
                         "store ptr %evil, ptr %destination\n%callback = load ptr, ptr @cell\n"
                         "call void %callback()\nret void", "i1 %choice, ptr %unknown, ptr %evil"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_all_mutation_families_invalidate_may_alias_callback_cells(self) -> None:
        mutations = (
            'store i64 7, ptr %destination',
            'store [8 x i8] zeroinitializer, ptr %destination',
            '%old = atomicrmw xchg ptr %destination, ptr %evil seq_cst',
            '%old = cmpxchg ptr %destination, ptr @small, ptr %evil seq_cst seq_cst',
            'call void @llvm.memcpy.p0.p0.i64(ptr %destination, ptr %source, i64 8, i1 false)',
            'call void @llvm.memmove.p0.p0.i64(ptr %destination, ptr %source, i64 8, i1 false)',
            'call void @llvm.memset.p0.i64(ptr @cell, i8 -1, i64 8, i1 false)',
            'call void @memcpy(ptr %destination, ptr %source, i64 8)',
            'call void @memmove(ptr %destination, ptr %source, i64 8)',
            'call void @memset(ptr @cell, i32 -1, i64 8)',
            'call void @mutate(ptr %destination)',
            'call void %mutator(ptr %destination)',
        )
        for mutation in mutations:
            ir = ('@cell = private global ptr @small\n' + function('small', 'ret void')
                  + function('mutate', 'store i64 7, ptr %destination\nret void', 'ptr %destination')
                  + function('root', '%destination = select i1 %choice, ptr @cell, ptr %unknown\n'
                             + mutation + '\n%callback = load ptr, ptr @cell\ncall void %callback()\nret void',
                             'i1 %choice, ptr %unknown, ptr %evil, ptr %source, ptr %mutator'))
            functions, _attrs = definitions(ir)
            edges = {name: direct_calls(body) for name, (_header, body) in functions.items()}
            callbacks = ClosedCallbacks(ir, functions, edges, {}, 8, signature, roots={"root"})
            with self.subTest(mutation=mutation):
                self.assertFalse(callbacks.closed("root", "%callback"))

    def test_ungrounded_cell_cycles_cannot_disappear_into_known_targets(self) -> None:
        for initial in ('%x = load ptr, ptr %cell\nstore ptr %x, ptr %cell',
                        '%x = load ptr, ptr %cell\nstore ptr null, ptr %cell'):
            ir = ('@known = private global ptr @small\n' + function('small', 'ret void')
                  + function('root', '%cell = alloca ptr\n' + initial + '\nstore ptr %x, ptr @known\n'
                             '%callback = load ptr, ptr @known\ncall void %callback()\nret void'))
            functions, _attrs = definitions(ir)
            callbacks = ClosedCallbacks(ir, functions, {'root': set(), 'small': set()}, {}, 8, signature)
            with self.subTest(initial=initial):
                self.assertFalse(callbacks.closed('root', '%callback'))
        ir = function('root', '%cell = alloca ptr\nstore ptr null, ptr %cell\n'
                      '%x = load ptr, ptr %cell\nret void')
        functions, _attrs = definitions(ir)
        callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature)
        self.assertEqual(callbacks.pointer('root', '%x'), frozenset())

    def test_unknown_inbounds_index_preserves_disjoint_allocation_identity(self) -> None:
        for inbounds, allowed in (('inbounds ', True), ('', False)):
            ir = (function('small', 'ret void')
                  + function('root', '%cell = alloca ptr\n%bytes = alloca [97 x i8]\n'
                             'store ptr @small, ptr %cell\n%out = getelementptr ' + inbounds
                             + 'i8, ptr %bytes, i64 %index\nstore i8 7, ptr %out\n'
                             '%callback = load ptr, ptr %cell\ncall void %callback()\nret void', 'i64 %index'))
            functions, _attrs = definitions(ir)
            callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature)
            with self.subTest(inbounds=inbounds):
                self.assertEqual(callbacks.closed('root', '%callback'), allowed)

    def test_unknown_writes_invalidate_private_mutable_callback_storage(self) -> None:
        ir = ("@known = private global ptr @small\n" + function("small", "ret void")
              + function("root", "store ptr %unknown, ptr @known\n%callback = load ptr, ptr @known\n"
                         "call void %callback()\nret void", "ptr %unknown"))
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_sret_initialized_callback_cell_includes_the_real_target_frame(self) -> None:
        ir = (function("small", "ret void")
              + function("construct", "store ptr @small, ptr %out\nret void", "ptr %out")
              + function("root", "%cell = alloca ptr\ncall void @construct(ptr %cell)\n"
                         "%callback = load ptr, ptr %cell\ncall void %callback()\nret void"))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            self.check(ir, {"root": 24, "construct": 0, "small": 4096})

    def test_parameter_names_cannot_impersonate_readonly_attributes(self) -> None:
        ir = (function("small", "ret void")
              + function("relay", "store ptr %unknown, ptr %readonly\nret void",
                         "ptr %readonly, ptr %unknown")
              + function("root", "%cell = alloca ptr\nstore ptr @small, ptr %cell\n"
                         "call void @relay(ptr %cell, ptr %unknown)\n"
                         "%callback = load ptr, ptr %cell\ncall void %callback()\nret void",
                         "ptr %unknown"))
        with self.assertRaises(StackCheckError):
            self.check(ir)

    def test_personality_names_cannot_impersonate_readonly_attributes(self) -> None:
        ir = (function('small', 'ret void')
              + 'define void @mutate(ptr %destination) personality ptr @readonly {\n'
                'store i64 7, ptr %destination\nret void\n}\n'
              + 'declare i32 @readonly(...)\n'
              + function('root', '%cell = alloca ptr\nstore ptr @small, ptr %cell\n'
                         'call void @mutate(ptr %cell)\n%callback = load ptr, ptr %cell\nret void'))
        functions, _attrs = definitions(ir)
        callbacks = ClosedCallbacks(ir, functions, {'root': {'mutate'}}, {}, 8, signature)
        self.assertFalse(callbacks.closed('root', '%callback'))

    def test_literal_integer_addresses_do_not_gain_alloca_provenance(self) -> None:
        for address, closed in (('inttoptr (i64 113 to ptr)', True), ('%unknown', False)):
            ir = (function('small', 'ret void')
                  + function('root', '%cell = alloca ptr\nstore ptr @small, ptr %cell\n'
                             f'call void @external(ptr {address})\n'
                             '%callback = load ptr, ptr %cell\nret void', 'ptr %unknown'))
            functions, _attrs = definitions(ir)
            callbacks = ClosedCallbacks(ir, functions, {}, {}, 8, signature)
            with self.subTest(address=address):
                self.assertEqual(callbacks.closed('root', '%callback'), closed)
                self.assertFalse(callbacks.closed('root', address))

    def test_unknown_atomic_stores_invalidate_a_callback_cell(self) -> None:
        for storage, cell in (("@known = private global ptr @small\n", "@known"),
                              ("", "%cell")):
            allocation = "%cell = alloca ptr\nstore ptr @small, ptr %cell\n" if not storage else ""
            for mutation in (f"store atomic ptr %unknown, ptr {cell} release, align 8",
                             f"%old = atomicrmw xchg ptr {cell}, ptr %unknown seq_cst",
                             f"%old = cmpxchg ptr {cell}, ptr @small, ptr %unknown seq_cst seq_cst"):
                ir = (storage + function("small", "ret void")
                      + function("root", allocation + mutation + f"\n%callback = load ptr, ptr {cell}\n"
                                 "call void %callback()\nret void", "ptr %unknown"))
                with self.subTest(storage=storage, mutation=mutation), self.assertRaises(StackCheckError):
                    self.check(ir)

    def test_partial_or_unknown_memcpy_cannot_initialize_a_callback_cell(self) -> None:
        for length in ("i64 4", "i64 %length"):
            ir = ("@known = constant ptr @small\n" + function("small", "ret void")
                  + function("root", "%cell = alloca ptr\nstore ptr @small, ptr %cell\n"
                             f"call void @llvm.memcpy.p0.p0.i64(ptr %cell, ptr @known, {length}, i1 false)\n"
                             "%callback = load ptr, ptr %cell\ncall void %callback()\nret void",
                             "i64 %length"))
            with self.subTest(length=length), self.assertRaises(StackCheckError):
                self.check(ir)

    def test_integer_overwrite_invalidates_a_local_callback_cell(self) -> None:
        ir = (function("small", "ret void")
              + function("root", "%cell = alloca ptr\nstore ptr @small, ptr %cell\n"
                         "store i32 42, ptr %cell\n%callback = load ptr, ptr %cell\n"
                         "call void %callback()\nret void"))
        with self.assertRaises(StackCheckError):
            self.check(ir)

    def test_unknown_writes_invalidate_mutable_packed_initializers(self) -> None:
        ir = ("@known = private global <{ ptr, [8 x i8] }> <{ ptr @small, [8 x i8] zeroinitializer }>\n"
              + function("small", "ret void")
              + function("root", "store ptr %unknown, ptr @known\n%callback = load ptr, ptr @known\n"
                         "call void %callback()\nret void", "ptr %unknown"))
        with self.assertRaises(StackCheckError):
            self.check(ir)

    def test_null_error_cleanup_is_proven_from_variant_and_null_guards(self) -> None:
        self.check(error_cleanup())
        for width in (4, 8):
            self.assertTrue(null_error_returns(*constructor(width), width))

    def test_register_select_preserves_only_an_existing_null_fact(self) -> None:
        header, body = constructor(8)
        for bits, instructions in (
            (64, r"xor ${0:q}, ${3:q}\0Acmovnz ${1:q}, ${5:q}"),
            (32, r"xor ${0:k}, ${3:k}\0Acmovnz ${1:k}, ${5:k}"),
            (16, r"xor ${0:w}, ${3:w}\0Acmovz ${1:k}, ${5:k}"),
        ):
            select = (f'%sel = tail call {{ i{bits}, i16 }} asm inteldialect "{instructions}", '
                      f'"=&r,=r,0,r,1,r,~{{dirflag}},~{{fpsr}},~{{flags}}"(i{bits} 0, i{bits} 1, i16 0, i16 1) #121')
            case = body.replace("store i64 1", select + "\n  store i64 1")
            with self.subTest(bits=bits):
                self.assertTrue(null_error_returns(header, case, 8))
                for changed in (case.replace("store ptr null", "store ptr @payload"),
                                case.replace("xor ", "mov "),
                                case.replace("~{flags}", "~{memory}"),
                                case.replace("cmov", r"call bad\0Acmov")):
                    self.assertFalse(null_error_returns(header, changed, 8))

    def test_empty_barrier_requires_independent_integer_scratch(self) -> None:
        header, body = constructor(4)
        barrier = 'call void asm sideeffect "", "r,~{memory}"(ptr nonnull %scratch) #71, !noalias !123'
        for size in (4, 8):
            case = body.replace("entry:", f"entry:\n  %scratch = alloca [{size} x i8], align {size}")
            case = case.replace("store i32 1", barrier + "\n  store i32 1")
            self.assertTrue(null_error_returns(header, case, 4))
            for changed in (case.replace("nonnull %scratch", "nonnull %out"),
                            case.replace("nonnull %scratch", "nonnull %payload"),
                            case.replace('""', '"memory.fill"'),
                            case.replace("store ptr null", "store ptr @payload")):
                self.assertFalse(null_error_returns(header, changed, 4))

    def test_armv7_mask_is_register_only(self) -> None:
        header, body = constructor(4)
        mask = (r'%mask = tail call i32 asm sideeffect "rsbs ${0}, ${1}, #0\0Asbcs ${0}, ${0}, ${0}", '
                r'"=r,r,~{cc}"(i32 %input) #138, !noalias !99')
        case = body.replace("store i32 1", mask + "\n  store i32 1")
        self.assertTrue(null_error_returns(header, case, 4))
        for changed in (case.replace("sbcs", "str"), case.replace("~{cc}", "~{memory}"),
                        case.replace("store ptr null", "store ptr @payload")):
            self.assertFalse(null_error_returns(header, changed, 4))

    def test_arm_select_rejects_extra_memory_effects(self) -> None:
        header, body = constructor(8)
        for width, instructions in (
            (64, r"eor ${0:x}, ${2:x}, ${3:x}\0Acmp ${0:x}, 0\0Acsel ${1:x}, ${5:x}, ${6:x}, NE"),
            (16, r"eor ${0:w}, ${2:w}, ${3:w}\0Atst ${0:w}, 0xffff\0Acsel ${1:w}, ${5:w}, ${6:w}, EQ"),
        ):
            select = (f'%sel = tail call {{ i32, i16 }} asm "{instructions}", '
                      f'"=&r,=r,r,r,1,r,r,~{{cc}}"(i{width} %lhs, i{width} 0, i16 1, i16 0, i16 1) #118')
            case = body.replace("store i64 1", select + "\n  store i64 1")
            self.assertTrue(null_error_returns(header, case, 8))
            self.assertFalse(null_error_returns(header, case.replace("csel", "str"), 8))
            self.assertFalse(null_error_returns(header, case.replace("~{cc}", "~{memory}"), 8))

    def test_copying_a_success_payload_does_not_mutate_the_error_source(self) -> None:
        source = error_cleanup().replace('%object = alloca [24 x i8]',
            '%object = alloca [24 x i8]\n  %copy = alloca [16 x i8]').replace('br i1 %iserror, label %error, label %done',
            'br i1 %iserror, label %error, label %success').replace('error:\n  %data_slot',
            'success:\n'
            '  %payload = getelementptr i8, ptr %object, i64 8\n'
            '  call void @llvm.memcpy.p0.p0.i64(ptr %copy, ptr %payload, i64 16, i1 false)\n'
            '  br label %done\nerror:\n  %data_slot')
        self.check(source)
        # Reversing a copy can overwrite the boxed-error slot, so it cannot
        # inherit the source-only exception even on another branch.
        changed = source.replace('ptr %copy, ptr %payload', 'ptr %payload, ptr %copy')
        with self.assertRaisesRegex(StackCheckError, 'STACK_INDIRECT_SOURCE_UNPROVEN'):
            self.check(changed)

    def test_error_variant_cannot_inherit_the_success_variants_payload_facts(self) -> None:
        header, body = constructor()
        self.assertFalse(null_error_returns(header, body.replace("store ptr null", "store ptr @payload"), 8))
        self.assertFalse(null_error_returns(header, body.replace("store ptr null, ptr %payload", ""), 8))

    def test_merged_discriminants_keep_their_incoming_payload_state(self) -> None:
        header, body = constructor()
        source = body.replace('  store i64 1, ptr %out\n', '').replace('  store i64 0, ptr %out\n', '')
        source = source.replace('done:\n', 'done:\n  %tag = phi i64 [ 0, %success ], [ 1, %error ]\n'
                                '  store i64 %tag, ptr %out\n')
        self.assertTrue(null_error_returns(header, source, 8))
        swapped = source.replace('[ 0, %success ], [ 1, %error ]', '[ 1, %success ], [ 0, %error ]')
        self.assertFalse(null_error_returns(header, swapped, 8))

    def test_opaque_discriminants_require_a_proven_null_source(self) -> None:
        header, body = constructor()
        self.assertTrue(null_error_returns(header, body.replace('store i64 1, ptr %out',
                                                               'store i64 %tag, ptr %out'), 8))
        self.assertFalse(null_error_returns(header, body.replace('store i64 0, ptr %out',
                                                                'store i64 %tag, ptr %out'), 8))

    def test_unreachable_cleanup_requires_both_control_flow_guards(self) -> None:
        for ir in (error_cleanup().replace("br i1 %isnull,", "br i1 %choice,"),
                   error_cleanup().replace("br i1 %iserror,", "br i1 %choice,")):
            with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
                self.check(ir)

    def test_a_caller_cannot_mutate_the_proven_error_before_cleanup(self) -> None:
        ir = error_cleanup().replace("%tag = load", "store i64 7, ptr %object\n  %tag = load")
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            self.check(ir)

    def test_unknown_alias_writes_invalidate_constructor_facts(self) -> None:
        header, body = constructor()
        changed = body.replace("store i64 1, ptr %out", "%alias = getelementptr i8, ptr %out, i64 %unknown\n"
                               "  store ptr null, ptr %alias\n  store i64 1, ptr %out")
        self.assertFalse(null_error_returns(header, changed, 8))

    def test_aggregate_stores_use_the_destination_outside_the_aggregate(self) -> None:
        instruction = "store { ptr, i64 } { ptr %other, i64 7 }, ptr %payload, align 8"
        self.assertEqual(store_destination(instruction), "%payload")
        header, body = constructor()
        changed = body.replace("store i64 1, ptr %out", instruction + "\n  store i64 1, ptr %out")
        self.assertFalse(null_error_returns(header, changed, 8))
        self.assertFalse(slot_null_before("entry:\n%payload = getelementptr i8, ptr %out, i64 8\n"
                                         "store ptr null, ptr %payload\n" + instruction + "\nret void",
                                         "%out", 8, "ret void"))

    def test_indirect_mutation_invalidates_an_inlined_null_store(self) -> None:
        body = ("entry:\n%payload = getelementptr i8, ptr %out, i64 8\n"
                "store ptr null, ptr %payload\ncall void %unknown(ptr %out)\nret void")
        self.assertFalse(slot_null_before(body, "%out", 8, "ret void"))


class WasmFrameTests(unittest.TestCase):
    @staticmethod
    def frame(amount: int = 1024) -> str:
        return ("bb.0:\n%0:i32 = GLOBAL_GET_I32 &__stack_pointer\n"
                f"%1:i32 = CONST_I32 {amount}\n$sp32 = SUB_I32 %0:i32, %1:i32\n"
                "GLOBAL_SET_I32 &__stack_pointer, $sp32\n")

    def test_fixed_and_commuted_frames(self) -> None:
        self.assertEqual(wasm_stack_frame(self.frame()), 1024)
        self.assertEqual(wasm_stack_frame(self.frame(-8192).replace(
            "SUB_I32 %0:i32, %1:i32", "ADD_I32 %1:i32, %0:i32")), 8192)

    def test_stackified_assembly_cannot_supply_frame_evidence(self) -> None:
        ir = function("root", "%buf = alloca [1024 x i8], align 16\nret void")
        assembly = ("root:\nglobal.get __stack_pointer\nlocal.set 0\ni32.const -1024\n"
                    "local.get 0\ni32.add\nlocal.set 1\n")
        with self.assertRaisesRegex(StackCheckError, "STACK_WASM_MACHINE_FRAMES_MISSING"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 1})
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 1},
                          wasm_frames={"root": 1024})

    def test_machine_facts_do_not_survive_reassignment(self) -> None:
        for changed in (
            self.frame().replace("$sp32 = SUB", "%1:i32 = LOAD_I32 %9:i32\n$sp32 = SUB"),
            self.frame().replace("$sp32 = SUB", "%0:i32 = LOAD_I32 %9:i32\n$sp32 = SUB"),
            self.frame() + "$sp32 = COPY %unknown:i32\n",
        ):
            with self.subTest(changed=changed), self.assertRaises(StackCheckError):
                wasm_stack_frame(changed)

    def test_branch_join_cannot_hide_larger_stack_adjustment(self) -> None:
        source = ("bb.0:\n%0:i32 = GLOBAL_GET_I32 &__stack_pointer\nBR_IF %bb.1, %cond\n"
                  "bb.1:\n%1:i32 = CONST_I32 1048576\nBR %bb.3\n"
                  "bb.2:\n%1:i32 = CONST_I32 64\nBR %bb.3\n"
                  "bb.3:\n$sp32 = SUB_I32 %0:i32, %1:i32\n"
                  "GLOBAL_SET_I32 &__stack_pointer, $sp32\n")
        with self.assertRaises(StackCheckError):
            wasm_stack_frame(source)

    def test_unrelated_loop_constants_are_not_frozen_prologue_facts(self) -> None:
        leaf = self.frame().replace("GLOBAL_SET_I32 &__stack_pointer, $sp32\n", "")
        leaf += ("%2:i32 = CONST_I32 0\n%3:i32 = LOAD_I32 %input:i32\nbb.1:\n"
                 "%2:i32 = ADD_I32 %2:i32, %3:i32\n")
        self.assertEqual(wasm_stack_frame(leaf), 1024)

    def test_live_top_byte_has_a_known_minus_one_offset(self) -> None:
        # The pinned compiler suppresses the location for a real SP-1 object.
        slot = 'Frame Objects:\nfi#1: size=1, align=1\n'
        self.assertEqual(wasm_stack_frame(slot + self.frame(16)), 16)
        for changed in (slot + 'bb.0:\nRETURN\n',
                        slot.replace('size=1', 'size=2') + self.frame(16),
                        slot.replace('align=1', 'align=2') + self.frame(16)):
            with self.subTest(changed=changed), self.assertRaises(StackCheckError):
                wasm_stack_frame(changed)

    def test_unknown_global_stack_write_and_dynamic_objects_fail(self) -> None:
        for source in (self.frame() + "GLOBAL_SET_I32 &__stack_pointer, %unknown:i32\n",
                       "Frame Objects:\nfi#0: variable sized\n" + self.frame(),
                       "Frame Objects:\nfi#0: size=2048, align=16, at location [SP-2048]\n" + self.frame()):
            with self.assertRaises(StackCheckError):
                wasm_stack_frame(source)


class OnceInitializerTests(unittest.TestCase):
    owner = "_RNv3std3sys4sync4once10no_threads4Once4call"
    address = "getelementptr inbounds (i8, ptr @table, i32 8)"

    def body(self) -> str:
        return f"""entry:
  %state = load i8, ptr {self.address}
  switch i8 %state, label %bad [
    i8 0, label %start
    i8 1, label %start
    i8 2, label %bad
    i8 3, label %done
  ]
start:
  store i8 2, ptr {self.address}
  br label %initialize
initialize:
  %base = getelementptr i8, ptr @table, i32 0
  %callback = load ptr, ptr %base
  call void %callback()
  call void @llvm.memcpy.p0.p0.i32(ptr %base, ptr %scratch, i32 8, i1 false)
  store i8 3, ptr {self.address}
  br label %done
bad:
  unreachable
done:
  ret void"""

    def proven(self, body: str, extra: str = "") -> bool:
        ir = ("@table = private global <{ ptr, [4 x i8], [1 x i8] }> "
              "<{ ptr @small, [4 x i8] undef, [1 x i8] zeroinitializer }>\n"
              + function("small", "ret void")
              + function(self.owner, body, "ptr %scratch") + extra)
        functions, _attributes = definitions(ir)
        callbacks = ClosedCallbacks(ir, functions, {}, {}, 4, signature)
        copy = next(line.strip() for line in body.splitlines() if "call void @llvm.memcpy" in line)
        return callbacks.once_table_overwrite(("", "table", 0), self.owner, copy, 8)

    def resolver(self, body: str, extra: str = "") -> ClosedCallbacks:
        ir = ("@table = private global <{ ptr, [4 x i8], [1 x i8] }> "
              "<{ ptr @small, [4 x i8] undef, [1 x i8] zeroinitializer }>\n"
              + function("small", "ret void")
              + function(self.owner, body, "ptr %scratch") + extra)
        functions, _attrs = definitions(ir)
        return ClosedCallbacks(ir, functions, {}, {}, 4, signature)

    def test_context_handle_cycle_keeps_all_real_writers(self) -> None:
        body = self.body().replace('%base = getelementptr i8, ptr @table, i32 0',
                                   '%base = load ptr, ptr %handle\n  store ptr null, ptr %handle')
        ir = ('@table = private global <{ ptr, [4 x i8], [1 x i8] }> '
              '<{ ptr @small, [4 x i8] undef, [1 x i8] zeroinitializer }>\n'
              + function('small', 'ret void')
              + function(self.owner, body, 'ptr %handle, ptr %scratch')
              + function('root', '%h = alloca ptr\n%s = alloca [8 x i8]\n'
                         'store ptr @table, ptr %h\ncall void @' + self.owner
                         + '(ptr %h, ptr %s)\nret void'))
        def resolved(source: str) -> ClosedCallbacks:
            functions, _attrs = definitions(source)
            context = self.owner + '$context$0'
            functions[context] = functions[self.owner]
            edges = {'root': {context}, self.owner: {'small'}, context: {'small'}, 'small': set()}
            return ClosedCallbacks(source, functions, edges, {context: self.owner}, 4,
                                   signature, roots={'root'})
        self.assertTrue(resolved(ir).closed(self.owner + '$context$0', '%callback'))
        escaped = ir + '@escape = constant ptr @' + self.owner + '\n'
        self.assertFalse(resolved(escaped).closed(self.owner + '$context$0', '%callback'))
        corrupted = ir + function('reset', 'store ptr null, ptr @table\nret void')
        self.assertFalse(resolved(corrupted).closed(self.owner + '$context$0', '%callback'))

    def test_initializer_fact_cannot_leak_to_a_completed_union_read(self) -> None:
        self.assertTrue(self.resolver(self.body()).closed(self.owner, "%callback"))
        changed = self.body().replace('  br label %done',
            '  %again = load ptr, ptr %base\n  call void %again()\n  br label %done')
        self.assertFalse(self.proven(changed))
        self.assertFalse(self.resolver(changed).closed(self.owner, "%again"))
        extra = function("later", "%again = load ptr, ptr @table\ncall void %again()\nret void")
        shared = self.resolver(self.body(), extra)
        self.assertTrue(shared.closed(self.owner, '%callback'))
        self.assertFalse(shared.closed('later', '%again'))

    def test_completed_table_bytes_are_not_reused_as_callback_addresses(self) -> None:
        self.assertTrue(self.proven(self.body()))

    def test_state_resets_through_every_write_family_reject_phase_evidence(self) -> None:
        mutations = (
            'call void @llvm.memset.p0.i32(ptr ' + self.address + ', i8 0, i32 1, i1 false)',
            'call void @llvm.memcpy.p0.p0.i32(ptr ' + self.address + ', ptr %src, i32 1, i1 false)',
            'call void %mutator(ptr ' + self.address + ')',
        )
        for mutation in mutations:
            extra = function('reset', mutation + '\nret void', 'ptr %src, ptr %mutator')
            with self.subTest(mutation=mutation):
                self.assertFalse(self.proven(self.body(), extra))
                self.assertFalse(self.resolver(self.body(), extra).closed(self.owner, '%callback'))

    def test_completion_cannot_reset_or_reenter_initialization(self) -> None:
        for changed in (self.body().replace("i8 3, label %done", "i8 3, label %initialize"),
                        self.body().replace("store i8 3,", "store i8 0,"),
                        self.body().replace("br label %done", "br label %initialize"),
                        self.body().replace("store i8 2,", "store i8 0,")):
            with self.subTest(body=changed):
                self.assertFalse(self.proven(changed))
        self.assertFalse(self.proven(self.body(), function(
            "reset", f"store i8 0, ptr {self.address}\nret void")))
        self.assertFalse(self.proven(self.body(), function(
            "reset", "%tag = getelementptr i8, ptr @table, i32 8\nstore i8 0, ptr %tag\nret void")))


if __name__ == "__main__":
    unittest.main()

