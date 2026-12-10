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
    def test_exception_personality_frames_are_part_of_the_bound(self) -> None:
        ir = ('define void @root() personality ptr @handler {\nret void\n}\n'
              + function('handler', 'ret void'))
        frames = elf_frames(root=8, handler=4096)
        with self.assertRaisesRegex(StackCheckError, 'STACK_CLEARING_BUDGET_EXCEEDED'):
            inspect_depth(ir, '', 'x86_64-unknown-linux-gnu', {'root': 1024}, elf_sizes=frames)
        self.assertEqual(inspect_depth(ir, '', 'x86_64-unknown-linux-gnu', {'root': 8192},
                                       elf_sizes=frames), (1, 4424))
        missing = 'define void @root() personality ptr @unknown {\nret void\n}\n'
        with self.assertRaisesRegex(StackCheckError, 'STACK_PERSONALITY_BODY_MISSING'):
            inspect_depth(missing, '', 'x86_64-unknown-linux-gnu', {'root': 8192},
                          elf_sizes=elf_frames(root=8))

    def test_multiple_windows_epilogues_keep_the_entry_frame_pointer(self) -> None:
        from inspect_sensitive_native_frames import validate_stack_writes
        body = ('pushq %rbp\nsubq $144, %rsp\nleaq 128(%rsp), %rbp\n'
                'leaq 16(%rbp), %rsp\npopq %rbp\n.seh_endepilogue\nretq\n'
                '.Lother:\nleaq 16(%rbp), %rsp\npopq %rbp\nretq\n')
        validate_stack_writes(body, 'x86_64-pc-windows-msvc')
        with self.assertRaisesRegex(StackCheckError, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED'):
            validate_stack_writes(body.replace('.Lother:', '.Lother:\nmovq %rax, %rbp'),
                                  'x86_64-pc-windows-msvc')

    def test_cfi_between_pop_and_return_is_not_another_executable_path(self) -> None:
        from inspect_sensitive_native_frames import validate_stack_writes
        body = ('pushq %rbp\nmovq %rsp, %rbp\nandq $-32, %rsp\nsubq $128, %rsp\n'
                'movq %rbp, %rsp\npopq %rbp\n.cfi_def_cfa %rsp, 8\nretq\n'
                '.Lnext:\nmovq %rbp, %rsp\npopq %rbp\nretq\n')
        validate_stack_writes(body, 'x86_64-linux-android')
        validate_stack_writes(body.replace('.cfi_def_cfa %rsp, 8\n',
                                          '.cfi_def_cfa %rsp, 8\nvzeroupper\n'),
                              'x86_64-apple-darwin')
        for replacement in ('movq %rax, %rbp\n', '.Lentry:\n'):
            with self.assertRaisesRegex(StackCheckError, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED'):
                validate_stack_writes(body.replace('.cfi_def_cfa %rsp, 8\n', replacement),
                                      'x86_64-linux-android')

    def test_predicated_arm_adjustments_must_still_be_fixed(self) -> None:
        from inspect_sensitive_native_frames import validate_stack_writes
        validate_stack_writes('it lo\naddlo sp, #60\n', 'armv7-linux-androideabi')
        for instruction in ('addlo sp, r0', 'sublo sp, sp, r0', 'movlo sp, r7'):
            with self.assertRaisesRegex(StackCheckError, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED'):
                validate_stack_writes(instruction, 'armv7-linux-androideabi')

    def test_arm_alignment_and_saved_frame_restores_remain_bounded(self) -> None:
        from inspect_sensitive_native_frames import validate_stack_writes
        from prove_sensitive_arm_frames import fixed_register_restores
        body = ('push.w {r4, r7, lr}\nadd r7, sp, #4\nsub sp, #108\n'
                'mov r4, sp\nbfc r4, #0, #4\nmov sp, r4\n'
                'mov r4, r0\nsub.w r4, r7, #4\nstr r0, [r1]\n'
                'mov sp, r4\npop.w {r4, r7, pc}\n')
        validate_stack_writes(body, 'armv7-linux-androideabi')
        self.assertEqual(fixed_register_restores(body)[1], 15)
        ir = function('root', 'ret void')
        with self.assertRaisesRegex(StackCheckError, 'STACK_CLEARING_BUDGET_EXCEEDED'):
            inspect_depth(ir, 'root:\n' + body, 'armv7-linux-androideabi', {'root': 170},
                          elf_sizes=elf_frames(root=124))
        for change in (
            body.replace('str r0, [r1]', 'mov r4, r0'),
            body.replace('str r0, [r1]', 'ldrd r3, r4, [r0]'),
            body.replace('str r0, [r1]', 'str r0, [r4], #4'),
            body.replace('str r0, [r1]', 'stm r4!, {r0, r1}'),
            body.replace('str r0, [r1]', 'mov r7, r0'),
            body.replace('str r0, [r1]', 'bne .Lother'),
            body.replace('bfc r4, #0, #4', 'bfc r4, #1, #4'),
            body.replace('sub.w r4, r7, #4', 'sub.w r4, r7, #8'),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(
                    StackCheckError, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED'):
                validate_stack_writes(change, 'armv7-linux-androideabi')
        from prove_sensitive_arm_frames import writes, instructions
        self.assertTrue(writes('ldm r0, {r4-r7}', 'r5'))
        self.assertTrue(writes(instructions('MOV FP, R0')[0][1], 'r11'))

    def test_arm_switch_cannot_bypass_alignment_or_restore_provenance(self) -> None:
        from prove_sensitive_arm_frames import fixed_register_restores
        body = ('push.w {r4, r7, lr}\nadd r7, sp, #4\nsub sp, #108\n'
                'mov r4, sp\nbfc r4, #0, #4\nmov sp, r4\n'
                'cmp r1, #1\nbhi .Ldone\nmovs r0, #0\n.Lbase:\ntbh [pc, r1, lsl #1]\n'
                '.Ltable:\n.short (.Lzero-(.Lbase+4))/2\n.short (.Ldone-(.Lbase+4))/2\n'
                '.Lzero:\nmov r0, #0\n.Ldone:\nsub.w r4, r7, #4\nmov sp, r4\npop.w {r4, r7, pc}\n')
        self.assertEqual(fixed_register_restores(body)[1], 15)
        for malformed in (
            body.replace('cmp r1, #1', 'cmp r1, #2'),
            body.replace('movs r0, #0', 'movs r1, #0'),
            body.replace('.Lzero-(.Lbase+4)', '.Lmissing-(.Lbase+4)'),
            body + '\nb .Lbase\n',
            body.replace('cmp r1, #1', 'cmp r2, #1'),
            body.replace('.short (.Lzero', '.byte (.Lzero'),
        ):
            with self.subTest(malformed=malformed):
                self.assertEqual(fixed_register_restores(malformed), (frozenset(), 0))

    def test_nested_frames_are_summed(self) -> None:
        ir = function("root", "call void @child()\nret void") + function("child", "ret void")
        sizes = elf_frames(root=24, child=256)
        self.assertEqual(inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 640},
                                       elf_sizes=sizes), (1, 600))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 599}, elf_sizes=sizes)

    def test_other_stack_pointer_mutations_cannot_hide_a_frame(self) -> None:
        ir = function("root", "%buf = alloca [4096 x i8], align 16\nret void")
        assembly = "_root:\n leaq -4096(%rsp), %rsp\n addq $4096, %rsp\n retq\n"
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "x86_64-apple-darwin", {"root": 1024})
        based = "_root:\n pushq %rbp\n movq %rsp, %rbp\n leaq -4096(%rbp), %rsp\n retq\n"
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, based, "x86_64-apple-darwin", {"root": 1024})
        for adjustment in ('movq %rax, %rsp', 'xchgq %rsp, %rax', 'decq %rsp',
                           'leaq (%rsp,%rax), %rsp', 'popq %rsp'):
            with self.subTest(adjustment=adjustment), self.assertRaisesRegex(
                    StackCheckError, "STACK_DYNAMIC_ALLOCATION_UNBOUNDED"):
                inspect_depth(ir, '_root:\n ' + adjustment + '\n retq\n',
                              "x86_64-apple-darwin", {"root": 1024})

    def test_assembly_case_cannot_hide_stack_writes(self) -> None:
        from inspect_sensitive_native_frames import validate_stack_writes
        for target, code in (('x86_64-unknown-linux-gnu', 'MOVQ %RAX, %RSP'),
                             ('aarch64-apple-ios', 'MOV SP, X0'),
                             ('armv7-linux-androideabi', 'MOV SP, R0')):
            with self.subTest(target=target), self.assertRaisesRegex(
                    StackCheckError, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED'):
                validate_stack_writes(code, target)
        with self.assertRaisesRegex(StackCheckError, 'STACK_ASSEMBLY_SYNTAX_UNREVIEWED'):
            validate_stack_writes('.intel_syntax noprefix\nmov rsp, rax\n', 'x86_64-unknown-linux-gnu')
        with self.assertRaisesRegex(StackCheckError, 'STACK_INLINE_CALL_UNREVIEWED'):
            validate_stack_writes('#APP\nCALLQ hidden\n#NO_APP\n', 'x86_64-unknown-linux-gnu')
        ir = function('root', 'ret void')
        with self.assertRaisesRegex(StackCheckError, 'STACK_CLEARING_BUDGET_EXCEEDED'):
            inspect_depth(ir, '_root:\n SUBQ $4096, %RSP\n RETQ\n',
                          'x86_64-apple-darwin', {'root': 1024})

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
        self.assertEqual(inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 144},
                                       wasm_frames={"root": 128, "child": 16}), (1, 144))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 143},
                          wasm_frames={"root": 128, "child": 16})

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
              + function(once, "%slot = getelementptr i8, ptr %vtable, i64 24\n"
                               "%callback = load ptr, ptr %slot\n"
                               "call void %callback(ptr null, ptr null)\nret void", "ptr %data, ptr %vtable")
              + function(thread, f"call void @{once}(ptr null, ptr @thread_vtable)\nret void")
              + function(thread_init, "ret void", "ptr %a, ptr %b")
              + function(curve, f"call void @{thread}()\nret void", "ptr %a, ptr %b")
              + f"@curve_vtable = constant <{{ ptr, [16 x i8], ptr }}> <{{ ptr null, [16 x i8] zeroinitializer, ptr @{curve} }}>\n"
              + f"@thread_vtable = constant <{{ ptr, [16 x i8], ptr }}> <{{ ptr null, [16 x i8] zeroinitializer, ptr @{thread_init} }}>\n")
        sizes = elf_frames(**{"root": 8, once: 16, curve: 1000, thread: 8, thread_init: 8})
        self.assertEqual(inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 2048},
                                   elf_sizes=sizes), (1, 2016))
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "", "x86_64-unknown-linux-gnu", {"root": 1024}, elf_sizes=sizes)

    def test_machine_generated_calls_cannot_be_assumed_stackless(self) -> None:
        ir = function("root", "ret void")
        assembly = "root:\n  call __multi3\n"
        with self.assertRaisesRegex(StackCheckError, "STACK_MACHINE_HELPER_UNREVIEWED"):
            inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 512}, wasm_frames={"root": 0})
        self.assertEqual(inspect_depth(ir, assembly, "wasm32-unknown-unknown", {"root": 512},
                                       helpers={"__multi3": 96}, wasm_frames={"root": 0}), (1, 96))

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

    def test_arm_postindexed_allocation_is_part_of_the_frame(self) -> None:
        ir = function("root", "ret void")
        for size in (16, 32, 48, 112, 144, 176, 224, 240, 256):
            assembly = f"_root:\n ldr xzr, [sp], #-{size}\n ret\n"
            self.assertEqual(inspect_depth(ir, assembly, "aarch64-apple-darwin",
                                          {"root": size + 32}), (1, size + 32))
            with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
                inspect_depth(ir, assembly, "aarch64-apple-darwin", {"root": size + 31})
        for bad in ('ldr xzr, [sp], #-143', 'ldr xzr, [sp], x0', 'ldr x0, [sp], #-144'):
            with self.subTest(bad=bad), self.assertRaises(StackCheckError):
                inspect_depth(ir, '_root:\n ' + bad + '\n ret\n',
                              "aarch64-apple-darwin", {"root": 4096})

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
        with self.assertRaisesRegex(StackCheckError, "STACK_CLEARING_BUDGET_EXCEEDED"):
            inspect_depth(ir, "root:\n CALLQ child\nchild:\n retq\n", "x86_64-unknown-linux-gnu",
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

    def test_android_cpu_property_lookup_requires_a_reviewed_ir_call(self) -> None:
        ir = ('@arch = private constant [8 x i8] c"ro.arch\\00"\n'
              + function("root", "%buffer = alloca [92 x i8]\n"
                         "call i32 @__system_property_get(ptr @arch, ptr %buffer)\nret void"))
        assembly = "root:\n bl __system_property_get\n ret\n"
        frames = elf_frames(root=112)
        inspect_depth(ir, assembly, "aarch64-linux-android", {"root": 1024}, elf_sizes=frames)
        for target in ("aarch64-unknown-linux-gnu", "x86_64-linux-android"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(StackCheckError, "STACK_EXTERNAL_BACKEND_UNREVIEWED"):
                    inspect_depth(ir, "", target, {"root": 1024}, elf_sizes=frames)
        with self.assertRaisesRegex(StackCheckError, "STACK_MACHINE_HELPER_UNREVIEWED"):
            inspect_depth(function("root", "ret void"), assembly, "aarch64-linux-android",
                          {"root": 1024}, elf_sizes=frames)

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
