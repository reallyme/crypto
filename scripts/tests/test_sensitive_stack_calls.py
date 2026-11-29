# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise callback provenance and path-sensitive error-cleanup proofs."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_stack_depth import definitions, inspect_depth, signature, wasm_stack_frame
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

    def test_error_variant_cannot_inherit_the_success_variants_payload_facts(self) -> None:
        header, body = constructor()
        self.assertFalse(null_error_returns(header, body.replace("store ptr null", "store ptr @payload"), 8))
        self.assertFalse(null_error_returns(header, body.replace("store ptr null, ptr %payload", ""), 8))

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
    def test_hoisted_leaf_stack_base_is_counted(self) -> None:
        self.assertEqual(wasm_stack_frame("global.get __stack_pointer\nlocal.set 3\n"
                                         "local.get 0\ni32.load 0\ndrop\n"
                                         "local.get 3\ni32.const 16\ni32.sub\nlocal.tee 3\n"), 16)

    def test_negative_addition_is_a_downward_stack_adjustment(self) -> None:
        self.assertEqual(wasm_stack_frame("global.get __stack_pointer\ni32.const -8192\ni32.add\n"), 8192)

    def test_unreviewed_stack_pointer_arithmetic_fails_closed(self) -> None:
        for body in ("global.get __stack_pointer\nlocal.get 0\ni32.sub\n",
                     "global.get __stack_pointer\nlocal.set 3\nlocal.get 3\nlocal.get 0\ni32.sub\n"):
            with self.assertRaisesRegex(StackCheckError, "STACK_WASM_ALLOCATION_UNREVIEWED"):
                wasm_stack_frame(body)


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

    def test_completed_table_bytes_are_not_reused_as_callback_addresses(self) -> None:
        self.assertTrue(self.proven(self.body()))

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

