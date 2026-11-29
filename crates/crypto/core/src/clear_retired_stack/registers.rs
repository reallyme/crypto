// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Use leaf C-ABI routines so clearing volatile registers does not make the
// compiler spill preserved caller registers into a new, uncleared stack frame.
#[cfg(target_arch = "aarch64")]
#[path = "registers/aarch64.rs"]
mod architecture;
#[cfg(all(target_arch = "arm", any(target_os = "linux", target_os = "android")))]
#[path = "registers/arm.rs"]
mod architecture;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[path = "registers/x86.rs"]
mod architecture;

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", any(target_os = "linux", target_os = "android")),
    target_arch = "x86",
    target_arch = "x86_64"
))]
pub(super) use architecture::RetiredRegisters;

// The WASM engine owns native registers; linear-memory erasure remains
// observable, while this crate cannot enforce a host CPU-register policy.
// Other ARM operating systems have no reviewed way to detect the FPU register
// file, so they retain stack clearing without register clearing.
#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "arm", any(target_os = "linux", target_os = "android")),
    target_arch = "x86",
    target_arch = "x86_64"
)))]
pub(super) struct RetiredRegisters;

#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "arm", any(target_os = "linux", target_os = "android")),
    target_arch = "x86",
    target_arch = "x86_64"
)))]
impl RetiredRegisters {
    #[inline(always)]
    pub(super) fn detect() -> Self {
        Self
    }
    #[inline(always)]
    pub(super) fn clear(&self) {}
}
