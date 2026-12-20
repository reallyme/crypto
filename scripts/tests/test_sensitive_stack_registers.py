# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check register clearing against ABI corruption and incomplete bank coverage."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_sensitive_registers import check_register_banks, inspect_register_leaves
from inspect_wasm_machine_frames import read_machine_frames, read_machine_report
from sensitive_stack_error import StackCheckError


def arm64_leaf() -> str:
    # Independent ABI contract: x18 is reserved, x19-x30 and v8-v15 low halves
    # are preserved. The fixture deliberately spells the audited bank ranges.
    lines = [f'mov x{i}, xzr' for i in range(18)]
    lines += [f'movi v{i}.16b, #0' for i in list(range(8)) + list(range(16, 32))]
    lines += [f'ins v{i}.d[1], xzr' for i in range(8, 16)]
    return '\n'.join(
        ['module asm "', '"_RN9registers12architecture14clear_volatile:"']
        + [f'"{line}"' for line in lines + ['ret']] + ['".Lfunc_end0:"', '"'])


def armv7_leaves() -> str:
    # Independent ABI contract: r4-r11 and d8-d15 are preserved; d16-d31 are
    # spelled as their A32/T32 words because D16 assemblers reject the names.
    general = [f'mov r{i}, #0' for i in (0, 1, 2, 3, 12)]
    low = [f'.inst 0x{0xec400b10 + i:08x}' for i in range(8)]
    upper = [f'.inst 0x{0xec400b30 + i:08x}' for i in range(16)]
    prefix = '_RN9registers12architecture'
    leaves = {
        '13clear_general': general + ['bx lr'],
        '11clear_vfp16': general + low + ['bx lr'],
        '11clear_vfp32': general + low + upper + ['bx lr'],
        '14clear_selected': ['and r0, r0, #255', 'cmp r0, #2', 'it eq',
                             f'beq {prefix}11clear_vfp32', 'cmp r0, #1', 'it eq',
                             f'beq {prefix}11clear_vfp16', f'b {prefix}13clear_general'],
    }
    lines = ['module asm "']
    for index, (name, body) in enumerate(leaves.items()):
        lines += [f'"{prefix}{name}:"', '".thumb_func"'] + [f'"{line}"' for line in body]
        lines.append(f'".Lfunc_end{index}:"')
    return '\n'.join(lines + ['"'])


class RegisterTests(unittest.TestCase):
    def test_approved_armv7_leaves(self) -> None:
        self.assertEqual(len(inspect_register_leaves(armv7_leaves(), 'armv7-linux-androideabi')), 4)

    def test_armv7_missing_upper_bank_preserved_write_or_branch_range_fails(self) -> None:
        source = armv7_leaves()
        for changed in (source.replace('".inst 0xec400b3f"\n', ''),
                        source.replace('.inst 0xec400b3f', '.inst 0xec400b18'),
                        source.replace('".inst 0xec400b17"', '".inst 0xec400b18"'),
                        source.replace('"it eq"\n"beq _RN9registers12architecture11clear_vfp32"',
                                       '"beq _RN9registers12architecture11clear_vfp32"'),
                        source.replace('"mov r12, #0"', '"mov r4, #0"'),
                        source.replace('_RN9registers12architecture13clear_general:', 'unrelated:')):
            self.assertNotEqual(changed, source)
            with self.subTest(changed=changed), self.assertRaises(StackCheckError):
                inspect_register_leaves(changed, 'armv7-linux-androideabi')

    def test_approved_arm64_leaf(self) -> None:
        self.assertEqual(len(inspect_register_leaves(arm64_leaf(), 'aarch64-apple-darwin')), 1)

    def test_missing_bank_preserved_register_write_or_stack_access_fails(self) -> None:
        for changed in (arm64_leaf().replace('"mov x17, xzr"\n', ''),
                        arm64_leaf().replace('ins v8.d[1], xzr', 'movi v8.16b, #0'),
                        arm64_leaf().replace('"ret"', '"str x0, [sp]"\n"ret"'),
                        arm64_leaf().replace('mov x17, xzr', 'mov x18, xzr')):
            with self.subTest(changed=changed), self.assertRaises(StackCheckError):
                inspect_register_leaves(changed, 'aarch64-apple-darwin')

    def test_unhandled_architectural_state_fails(self) -> None:
        for target, valid, invalid in (
            ('armv7-linux-androideabi', 'vadd.f64 d0, d8, d15', 'vadd.f64 d0, d16, d15'),
            ('aarch64-linux-android', 'eor v0.16b, v0.16b, v1.16b', 'eor z0.d, z0.d, z1.d'),
            ('x86_64-unknown-linux-gnu', 'vpxord %zmm0, %zmm0, %zmm0', 'tilezero %tmm0'),
            ('x86_64-pc-windows-msvc', 'xor %eax, %eax', 'fldt (%rax)'),
        ):
            check_register_banks(valid, target)
            with self.subTest(target=target), self.assertRaisesRegex(StackCheckError, 'STACK_REGISTER_BANK_UNREVIEWED'):
                check_register_banks(invalid, target)

    def test_every_emission_contributes_frames_and_machine_calls(self) -> None:
        def reported(size: int, target: str) -> str:
            return ('# Machine code for function root: NoPHIs\nbb.0:\n'
                    '%0:i32 = GLOBAL_GET_I32 &__stack_pointer\n'
                    f'%1:i32 = CONST_I32 {size}\n$sp32 = SUB_I32 %0:i32, %1:i32\n'
                    f'CALL &{target}\n# End machine code for function root.\n')
        result = read_machine_report(reported(64, 'small') + reported(1048576, 'large'))
        self.assertEqual(result.frames['root'], 1048576)
        self.assertEqual(result.calls['root'], frozenset({'small', 'large'}))

    def test_machine_report_missing_duplicate_and_invalid_frames(self) -> None:
        report = '# Machine code for function root: NoPHIs\nbb.0:\nRETURN\n# End machine code for function root.\n'
        self.assertEqual(read_machine_frames(report), {'root': 0})
        self.assertEqual(read_machine_frames(report + report), {'root': 0})
        with self.assertRaises(StackCheckError):
            read_machine_frames('')
        divergent = report + report.replace('RETURN', '$sp32 = COPY %unknown:i32')
        self.assertIsInstance(read_machine_frames(divergent)['root'], str)
        invalid = report.replace('RETURN', '$sp32 = COPY %unknown:i32')
        self.assertEqual(read_machine_frames(invalid)['root'], 'STACK_WASM_ALLOCATION_UNREVIEWED')


if __name__ == '__main__':
    unittest.main()
