// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub(in super::super) struct RetiredRegisters;

impl RetiredRegisters {
    #[inline(always)]
    pub(in super::super) fn detect() -> Self {
        Self
    }

    #[inline(always)]
    pub(in super::super) fn clear(&self) {
        clear_volatile();
    }
}

// SAFETY: this leaf has no pointers, memory accesses or stack allocation. It
// preserves SP, LR, platform-reserved x18 and all callee-saved state. AAPCS64
// preserves only the low 64 bits of v8-v15; their retired upper halves clear
// without making a compiler-generated spill of the still-live lower halves.
#[unsafe(naked)]
extern "C" fn clear_volatile() {
    core::arch::naked_asm!(
        "mov x0, xzr",
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "mov x5, xzr",
        "mov x6, xzr",
        "mov x7, xzr",
        "mov x8, xzr",
        "mov x9, xzr",
        "mov x10, xzr",
        "mov x11, xzr",
        "mov x12, xzr",
        "mov x13, xzr",
        "mov x14, xzr",
        "mov x15, xzr",
        "mov x16, xzr",
        "mov x17, xzr",
        "movi v0.16b, #0",
        "movi v1.16b, #0",
        "movi v2.16b, #0",
        "movi v3.16b, #0",
        "movi v4.16b, #0",
        "movi v5.16b, #0",
        "movi v6.16b, #0",
        "movi v7.16b, #0",
        "movi v16.16b, #0",
        "movi v17.16b, #0",
        "movi v18.16b, #0",
        "movi v19.16b, #0",
        "movi v20.16b, #0",
        "movi v21.16b, #0",
        "movi v22.16b, #0",
        "movi v23.16b, #0",
        "movi v24.16b, #0",
        "movi v25.16b, #0",
        "movi v26.16b, #0",
        "movi v27.16b, #0",
        "movi v28.16b, #0",
        "movi v29.16b, #0",
        "movi v30.16b, #0",
        "movi v31.16b, #0",
        "ins v8.d[1], xzr",
        "ins v9.d[1], xzr",
        "ins v10.d[1], xzr",
        "ins v11.d[1], xzr",
        "ins v12.d[1], xzr",
        "ins v13.d[1], xzr",
        "ins v14.d[1], xzr",
        "ins v15.d[1], xzr",
        "ret",
    );
}

#[cfg(test)]
#[path = "aarch64_tests.rs"]
mod tests;
