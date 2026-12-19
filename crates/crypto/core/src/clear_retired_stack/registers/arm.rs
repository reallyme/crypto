// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ffi::c_ulong;
use core::sync::atomic::{AtomicU8, Ordering};

// Stable Rust does not expose ARM FPU features to `cfg`, and C libraries may
// use the wider NEON bank even when Rust code does not. Linux and Android
// report the register file actually present through the auxiliary vector.
const AT_HWCAP: c_ulong = 16;
const HWCAP_VFP: c_ulong = 1 << 6;
const HWCAP_NEON: c_ulong = 1 << 12;
const HWCAP_VFPD32: c_ulong = 1 << 19;

const MODE_UNINITIALIZED: u8 = 0;
const MODE_GENERAL: u8 = 1;
const MODE_VFP_D16: u8 = 2;
const MODE_VFP_D32: u8 = 3;

static CACHED_MODE: AtomicU8 = AtomicU8::new(MODE_UNINITIALIZED);

unsafe extern "C" {
    // SAFETY: getauxval takes its key by value, has no pointer arguments and
    // only reads the process auxiliary vector. Bionic and glibc provide it on
    // every supported Linux and Android ARM target.
    safe fn getauxval(kind: c_ulong) -> c_ulong;
}

pub(in super::super) enum RetiredRegisters {
    General,
    VfpD16,
    VfpD32,
}

impl RetiredRegisters {
    #[inline(never)]
    pub(in super::super) fn detect() -> Self {
        let cached = CACHED_MODE.load(Ordering::Relaxed);
        let mode = if cached != MODE_UNINITIALIZED {
            cached
        } else {
            let capabilities = getauxval(AT_HWCAP);
            let detected = if capabilities & HWCAP_VFP == 0 {
                MODE_GENERAL
            } else if capabilities & (HWCAP_VFPD32 | HWCAP_NEON) != 0 {
                // Kernels that predate HWCAP_VFPD32 still report NEON, which
                // requires all 32 doubleword registers.
                MODE_VFP_D32
            } else {
                MODE_VFP_D16
            };
            CACHED_MODE.store(detected, Ordering::Relaxed);
            detected
        };
        match mode {
            MODE_VFP_D32 => Self::VfpD32,
            MODE_VFP_D16 => Self::VfpD16,
            _ => Self::General,
        }
    }

    #[inline(always)]
    pub(in super::super) fn clear(&self) {
        let mode = match self {
            Self::General => 0,
            Self::VfpD16 => 1,
            Self::VfpD32 => 2,
        };
        // SAFETY: this private state was selected from the kernel-reported
        // register file before the backend ran. The selector reads only its
        // by-value mode, preserves the AAPCS callee-saved state and tail-jumps
        // to a stackless routine that touches only registers present.
        unsafe { clear_selected(mode) }
    }
}

// These naked leaves have no memory accesses, allocation or stack frame. They
// preserve SP, LR, r4-r11 and the AAPCS-preserved d8-d15 bank, and clear the
// volatile core registers plus every volatile VFP/NEON register present.
// Floating-point control state remains unchanged.

#[unsafe(naked)]
extern "C" fn clear_general() {
    core::arch::naked_asm!(
        "mov r0, #0",
        "mov r1, #0",
        "mov r2, #0",
        "mov r3, #0",
        "mov r12, #0",
        "bx lr",
    );
}

// Encode VFP doubleword moves directly so soft-float ARM targets without an
// assembler FPU directive still assemble cleanly. Each word is the A32/T32
// `vmov d<n>, r0, r0` encoding (0xec400b10 | D:Vm, with D set for d16-d31);
// both instruction sets use the same 32-bit value.
#[unsafe(naked)]
unsafe extern "C" fn clear_vfp16() {
    core::arch::naked_asm!(
        "mov r0, #0",
        "mov r1, #0",
        "mov r2, #0",
        "mov r3, #0",
        "mov r12, #0",
        ".inst 0xec400b10", // vmov d0, r0, r0
        ".inst 0xec400b11", // vmov d1, r0, r0
        ".inst 0xec400b12", // vmov d2, r0, r0
        ".inst 0xec400b13", // vmov d3, r0, r0
        ".inst 0xec400b14", // vmov d4, r0, r0
        ".inst 0xec400b15", // vmov d5, r0, r0
        ".inst 0xec400b16", // vmov d6, r0, r0
        ".inst 0xec400b17", // vmov d7, r0, r0
        "bx lr",
    );
}

#[unsafe(naked)]
unsafe extern "C" fn clear_vfp32() {
    core::arch::naked_asm!(
        "mov r0, #0",
        "mov r1, #0",
        "mov r2, #0",
        "mov r3, #0",
        "mov r12, #0",
        ".inst 0xec400b10", // vmov d0, r0, r0
        ".inst 0xec400b11", // vmov d1, r0, r0
        ".inst 0xec400b12", // vmov d2, r0, r0
        ".inst 0xec400b13", // vmov d3, r0, r0
        ".inst 0xec400b14", // vmov d4, r0, r0
        ".inst 0xec400b15", // vmov d5, r0, r0
        ".inst 0xec400b16", // vmov d6, r0, r0
        ".inst 0xec400b17", // vmov d7, r0, r0
        ".inst 0xec400b30", // vmov d16, r0, r0
        ".inst 0xec400b31", // vmov d17, r0, r0
        ".inst 0xec400b32", // vmov d18, r0, r0
        ".inst 0xec400b33", // vmov d19, r0, r0
        ".inst 0xec400b34", // vmov d20, r0, r0
        ".inst 0xec400b35", // vmov d21, r0, r0
        ".inst 0xec400b36", // vmov d22, r0, r0
        ".inst 0xec400b37", // vmov d23, r0, r0
        ".inst 0xec400b38", // vmov d24, r0, r0
        ".inst 0xec400b39", // vmov d25, r0, r0
        ".inst 0xec400b3a", // vmov d26, r0, r0
        ".inst 0xec400b3b", // vmov d27, r0, r0
        ".inst 0xec400b3c", // vmov d28, r0, r0
        ".inst 0xec400b3d", // vmov d29, r0, r0
        ".inst 0xec400b3e", // vmov d30, r0, r0
        ".inst 0xec400b3f", // vmov d31, r0, r0
        "bx lr",
    );
}

// Unconditional and IT-predicated branches use veneer-capable JUMP24
// relocations in both ARM and Thumb state; a bare Thumb `beq` would be limited
// to +/-1 MiB. ARM state assembles the IT instructions to no code.
#[unsafe(naked)]
unsafe extern "C" fn clear_selected(_mode: u8) {
    core::arch::naked_asm!(
        "and r0, r0, #255",
        "cmp r0, #2",
        "it eq",
        "beq {vfp32}",
        "cmp r0, #1",
        "it eq",
        "beq {vfp16}",
        "b {general}",
        vfp32 = sym clear_vfp32,
        vfp16 = sym clear_vfp16,
        general = sym clear_general,
    );
}
