// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::clear_volatile;

// SAFETY: this test preserves the C ABI, including x19/LR and the low
// half of v8. Its 32-byte stack frame stays aligned and is restored on
// every path. All deliberately seeded state is public test data.
#[unsafe(naked)]
extern "C" fn check_abi() -> u64 {
    core::arch::naked_asm!(
        "stp x19, x30, [sp, #-32]!",
        "str d8, [sp, #16]",
        "mov x19, #123",
        "mov x0, #123",
        "mov x17, #123",
        "movi v0.16b, #255",
        "movi v31.16b, #255",
        "movi v8.16b, #255",
        "bl {clear}",
        "orr x9, x0, x17",
        "fmov x10, d0",
        "orr x9, x9, x10",
        "umov x10, v0.d[1]",
        "orr x9, x9, x10",
        "fmov x10, d31",
        "orr x9, x9, x10",
        "umov x10, v31.d[1]",
        "orr x9, x9, x10",
        "umov x10, v8.d[1]",
        "orr x9, x9, x10",
        "cmp x19, #123",
        "cset x10, ne",
        "orr x9, x9, x10",
        "fmov x10, d8",
        "cmn x10, #1",
        "cset x10, ne",
        "orr x0, x9, x10",
        "ldr d8, [sp, #16]",
        "ldp x19, x30, [sp], #32",
        "ret",
        clear = sym clear_volatile,
    );
}

#[test]
fn volatile_banks_clear_and_preserved_halves_survive() {
    assert_eq!(check_abi(), 0);
}
