# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise conservative bounds and fail-closed handling of unknown paths."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_sensitive_stack import StackCheckError
from inspect_sensitive_stack_depth import assembly_frames, definitions, inspect_depth, packed_values, inspect_wasm_multiply


def function(name: str, body: str, parameters: str = "") -> str:
    return f"define void @{name}({parameters}) {{\n{body}\n}}\n"


def wasm_frame(name: str, size: int) -> str:
    return (f"{name}:\n  global.get __stack_pointer\n  i32.const {size}\n"
            "  i32.sub\n  global.set __stack_pointer\n")


def elf_frames(**values: int) -> str:
    return "\n".join(f"Functions: [{name}]\n Size: {size}" for name, size in values.items())


class StackDepthTests(unittest.TestCase):
    def test_nested_frames_are_summed(self) -> None:
        ir = function("root", "call void @child()\nret void") + function("child", "ret void")
        sizes = elf_frames(root=24, child=256)
        self.assertEqual(inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 640},
                                       elf_sizes=sizes), (1, 600))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 599}, elf_sizes=sizes)

    def test_elf_leaf_red_zone_is_included_without_stack_pointer_changes(self) -> None:
        ir = function("root", "ret void")
        self.assertEqual(inspect_depth(ir, "root:\n retq\n", "x86_64-unknown-linux-gnu",
                                       {"root": 160}, elf_sizes=elf_frames(root=0)), (1, 160))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "root:\n retq\n", "x86_64-unknown-linux-gnu",
                          {"root": 159}, elf_sizes=elf_frames(root=0))

    def test_elf_stack_realignment_gap_is_included(self) -> None:
        ir = function("root", "ret void")
        assembly = "root:\n andq $-64, %rsp\n retq\n"
        self.assertEqual(inspect_depth(ir, assembly, "x86_64-unknown-linux-gnu",
                                       {"root": 223}, elf_sizes=elf_frames(root=0)), (1, 223))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "x86_64-unknown-linux-gnu",
                          {"root": 222}, elf_sizes=elf_frames(root=0))

    def test_wasm_c_stack_depth_is_not_confused_with_native_frames(self) -> None:
        ir = function("root", "call void @child()\nret void") + function("child", "ret void")
        assembly = wasm_frame("root", 128) + wasm_frame("child", 16)
        self.assertEqual(inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 144}), (1, 144))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 143})

    def test_unknown_indirect_calls_cannot_be_assumed_stackless(self) -> None:
        ir = function("root", "call void %callback()\nret void", "ptr %callback")
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 512}, elf_sizes=elf_frames(root=8))

    def test_once_callbacks_keep_their_caller_context(self) -> None:
        once = "_RNvCs1_3std4Once4call"
        thread = "_RNvCs1_3std6thread7current"
        thread_init = "_RNvCs1_3std6thread4init"
        curve = "_RNvCs1_10primefield4init"
        ir = (function("root", f"call void @{once}(ptr null, ptr @curve_vtable)\nret void")
              + function(once, f"call void @{thread}()\n"
                               "%slot = getelementptr i8, ptr %vtable, i64 24\n"
                               "%callback = load ptr, ptr %slot\n"
                               "call void %callback(ptr null, ptr null)\nret void", "ptr %data, ptr %vtable")
              + function(thread, f"call void @{once}(ptr null, ptr @thread_vtable)\nret void")
              + function(thread_init, "ret void", "ptr %a, ptr %b")
              + function(curve, "ret void", "ptr %a, ptr %b")
              + f"@curve_vtable = constant <{{ ptr, [16 x i8], ptr }}> <{{ ptr null, [16 x i8] zeroinitializer, ptr @{curve} }}>\n"
              + f"@thread_vtable = constant <{{ ptr, [16 x i8], ptr }}> <{{ ptr null, [16 x i8] zeroinitializer, ptr @{thread_init} }}>\n")
        sizes = elf_frames(**{"root": 8, once: 16, curve: 1000, thread: 8, thread_init: 8})
        self.assertEqual(inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 2048},
                                       elf_sizes=sizes), (1, 1504))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=sizes)

    def test_machine_generated_calls_cannot_be_assumed_stackless(self) -> None:
        ir = function("root", "ret void")
        assembly = "root:\n  call __multi3\n"
        with self.assertRaisesRegex(StackCheckError, "STACK_MACHINE_HELPER_UNREVIEWED"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 512})
        self.assertEqual(inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 512},
                                       helpers={"__multi3": 96}), (1, 96))

    def test_wasm_helper_must_not_allocate_or_call_another_helper(self) -> None:
        body = "00000001 <__multi3>:\n  1: local.get 0\n  2: i64.const 0\n  3: i64.store 0\n  4: i64.store 8\n  5: end\n"
        self.assertEqual(inspect_wasm_multiply(body), 0)
        for operation in ("global.get 0", "call 0", "return_call 0", "i32.store 0"):
            with self.assertRaisesRegex(StackCheckError, "STACK_BUILTIN_UNREVIEWED"):
                inspect_wasm_multiply(body.replace("i64.const 0", operation))

    def test_full_intel_probe_trip_count_is_counted(self) -> None:
        ir = function("root", "ret void")
        functions, _attributes = definitions(ir)
        assembly = """_root:
 pushq %rbp
 pushq %r14
 pushq %rbx
 movq %rsp, %r11
 subq $114688, %r11
Lprobe:
 subq $4096, %rsp
 movq $0, (%rsp)
 cmpq %r11, %rsp
 jne Lprobe
 subq $1088, %rsp
 retq
"""
        frames, _bodies = assembly_frames(assembly, functions, "x86_64-apple-ios")
        self.assertEqual(frames["root"], 115_928)
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "x86_64-apple-ios", {"root": 65_536})

    def test_full_arm_probe_trip_count_is_counted(self) -> None:
        ir = function("root", "ret void")
        functions, _attributes = definitions(ir)
        assembly = """_root:
 stp x20, x19, [sp, #-32]!
 sub x9, sp, #28, lsl #12
Lprobe:
 sub sp, sp, #1, lsl #12
 ldr xzr, [sp]
 cmp sp, x9
 b.ne Lprobe
 sub sp, sp, #1088
 ret
"""
        frames, _bodies = assembly_frames(assembly, functions, "aarch64-apple-ios")
        self.assertEqual(frames["root"], 115_808)
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "aarch64-apple-ios", {"root": 65_536})
        inspect_depth(ir, assembly, "aarch64-apple-ios", {"root": 196_608})

    def test_unbounded_recursion_is_rejected(self) -> None:
        ir = function("root", "call void @root()\nret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_RECURSION_UNBOUNDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_dynamic_allocation_is_rejected(self) -> None:
        ir = function("root", "%buffer = alloca i8, i64 %length\nret void", "i64 %length")
        with self.assertRaisesRegex(StackCheckError, "STACK_DYNAMIC_ALLOCATION_UNBOUNDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_missing_machine_frame_is_rejected(self) -> None:
        ir = function("root", "call void @child()\nret void") + function("child", "ret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_FRAME_SIZE_MISSING"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_std_core_and_drop_symbols_cannot_hide_inlined_backend_frames(self) -> None:
        for name in ("_RNvCs1_3std7generic", "_RNvCs1_4core7generic", "_RNvCs1_10primefield4drop"):
            ir = function("root", f"call void @{name}()\nret void") + function(name, "ret void")
            with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
                inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024},
                              elf_sizes=elf_frames(**{"root": 8, name: 2048}))

    def test_codegen_introduced_tail_helpers_must_be_reviewed(self) -> None:
        ir = function("root", "ret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_MACHINE_HELPER_UNREVIEWED"):
            inspect_depth(ir, "root:\n jmp unreviewed_helper\n", "x86_64-unknown-linux-gnu",
                          {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_codegen_introduced_internal_calls_include_the_callee_frame(self) -> None:
        ir = function("root", "ret void") + function("child", "ret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "root:\n jmp child\nchild:\n retq\n", "x86_64-unknown-linux-gnu",
                          {"root": 1024}, elf_sizes=elf_frames(root=8, child=2048))

    def test_a_machine_body_cannot_disappear_behind_frame_metadata(self) -> None:
        ir = function("root", "call void @child()\nret void") + function("child", "ret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_MACHINE_BODY_MISSING"):
            inspect_depth(ir, "root:\n call child\n", "x86_64-unknown-linux-gnu", {"root": 1024},
                          elf_sizes=elf_frames(root=8, child=8))

    def test_constant_allocations_in_loops_are_not_fixed_entry_frames(self) -> None:
        ir = function("root", "entry:\n br label %loop\nloop:\n"
                      "%buffer = alloca [16 x i8]\n br label %loop")
        with self.assertRaisesRegex(StackCheckError, "STACK_DYNAMIC_ALLOCATION_UNBOUNDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_unknown_external_backend_is_rejected(self) -> None:
        ir = function("root", "call void @unreviewed_backend()\nret void")
        with self.assertRaisesRegex(StackCheckError, "STACK_EXTERNAL_BACKEND_UNREVIEWED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=elf_frames(root=8))

    def test_reachable_function_pointer_target_is_included(self) -> None:
        ir = ("@active = constant ptr @child\n" + function("child", "ret void")
              + function("root", "%callback = load ptr, ptr @active\ncall void %callback()\nret void"))
        inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 768}, elf_sizes=elf_frames(root=8, child=256))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 64}, elf_sizes=elf_frames(root=8, child=256))

    def test_unknown_function_pointer_is_rejected(self) -> None:
        ir = function("root", "call void %callback()\nret void", "ptr %callback")
        with self.assertRaisesRegex(StackCheckError, "STACK_INDIRECT_SOURCE_UNPROVEN"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 512}, elf_sizes=elf_frames(root=8))

    def test_llvm_byte_strings_do_not_split_vtable_slots(self) -> None:
        self.assertEqual(packed_values('ptr @a, [8 x i8] c",abc\\00\\00\\00\\00", ptr @b'),
                         ['ptr @a', ' [8 x i8] c",abc\\00\\00\\00\\00"', ' ptr @b'])


if __name__ == "__main__":
    unittest.main()
