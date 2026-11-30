// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{clear_selected, RetiredRegisters};

// SAFETY: this System V test preserves rbx, r12 and r13 on every path. Three
// pushes restore 16-byte call alignment; the mode stays in edi for the
// selector. All deliberately seeded state is public test data.
#[unsafe(naked)]
unsafe extern "C" fn check_general_and_xmm(_mode: u8) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "mov ebx, 123",
        "mov r12d, 123",
        "mov r13d, 123",
        "mov eax, 123",
        "mov ecx, 123",
        "mov edx, 123",
        "mov esi, 123",
        "mov r8d, 123",
        "mov r9d, 123",
        "mov r10d, 123",
        "mov r11d, 123",
        "pcmpeqd xmm0, xmm0",
        "pcmpeqd xmm15, xmm15",
        "call {clear}",
        "or rax, rcx",
        "or rax, rdx",
        "or rax, rsi",
        "or rax, rdi",
        "or rax, r8",
        "or rax, r9",
        "or rax, r10",
        "or rax, r11",
        "movq rcx, xmm0",
        "or rax, rcx",
        "punpckhqdq xmm0, xmm0",
        "movq rcx, xmm0",
        "or rax, rcx",
        "movq rcx, xmm15",
        "or rax, rcx",
        "punpckhqdq xmm15, xmm15",
        "movq rcx, xmm15",
        "or rax, rcx",
        "xor ecx, ecx",
        "cmp rbx, 123",
        "setne cl",
        "or rax, rcx",
        "cmp r12, 123",
        "setne cl",
        "or rax, rcx",
        "cmp r13, 123",
        "setne cl",
        "or rax, rcx",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
        clear = sym clear_selected,
    );
}

// SAFETY: callers run this only when the selected mode reports AVX support.
// One push restores call alignment; rbx is preserved. The upper YMM halves are
// seeded with public all-ones data and must be zero after clearing.
#[unsafe(naked)]
unsafe extern "C" fn check_ymm_upper(_mode: u8) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "vxorps ymm0, ymm0, ymm0",
        "vcmpps ymm0, ymm0, ymm0, 0",
        "vxorps ymm15, ymm15, ymm15",
        "vcmpps ymm15, ymm15, ymm15, 0",
        "call {clear}",
        "vextractf128 xmm1, ymm0, 1",
        "vmovq rax, xmm1",
        "vpextrq rcx, xmm1, 1",
        "or rax, rcx",
        "vextractf128 xmm1, ymm15, 1",
        "vmovq rcx, xmm1",
        "or rax, rcx",
        "vpextrq rcx, xmm1, 1",
        "or rax, rcx",
        "vzeroupper",
        "pop rbx",
        "ret",
        clear = sym clear_selected,
    );
}

fn mode(registers: &RetiredRegisters) -> u8 {
    match registers {
        RetiredRegisters::Sse2 => 0,
        RetiredRegisters::Avx => 1,
        RetiredRegisters::Avx512 => 2,
    }
}

#[test]
fn baseline_leaf_clears_volatile_state_and_preserves_callee_saved() {
    // SAFETY: SSE2 is part of the x86-64 baseline.
    assert_eq!(unsafe { check_general_and_xmm(0) }, 0);
}

#[test]
fn detected_leaf_clears_volatile_state_and_preserves_callee_saved() {
    let selected = mode(&RetiredRegisters::detect());
    // SAFETY: the mode was detected from this CPU and operating system.
    assert_eq!(unsafe { check_general_and_xmm(selected) }, 0);
    if selected > 0 {
        // SAFETY: modes above SSE2 are selected only when AVX is enabled.
        assert_eq!(unsafe { check_ymm_upper(selected) }, 0);
    }
}
