// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

cpufeatures::new!(has_avx, "avx");
cpufeatures::new!(has_avx512, "avx512f");
// Targets built without baseline SSE2 can still run on CPUs that have it, and
// their C libraries may then use XMM registers.
#[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
cpufeatures::new!(has_sse2, "sse2");

pub(in super::super) enum RetiredRegisters {
    #[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
    General,
    Sse2,
    Avx,
    Avx512,
}

impl RetiredRegisters {
    #[inline(never)]
    pub(in super::super) fn detect() -> Self {
        #[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
        if !has_sse2::get() {
            return Self::General;
        }
        if has_avx512::get() {
            Self::Avx512
        } else if has_avx::get() {
            Self::Avx
        } else {
            Self::Sse2
        }
    }

    #[inline(always)]
    pub(in super::super) fn clear(&self) {
        let mode = match self {
            #[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
            Self::General => 3,
            Self::Sse2 => 0,
            Self::Avx => 1,
            Self::Avx512 => 2,
        };
        // SAFETY: this private state was selected from CPU/OS support before
        // the backend ran. The selector reads only its by-value mode, preserves
        // the C ABI and tail-jumps to a stackless, supported clearing routine.
        unsafe { clear_selected(mode) }
    }
}

// These naked leaves preserve every callee-saved register and have no memory
// accesses, allocation or stack frame. On x86-64, UEFI and Cygwin use the
// Windows calling convention for `extern "C"`. They clear only the volatile register
// banks used by supported integer/SIMD backends; floating-point control state
// remains unchanged. New register classes require a matching codegen review.

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
extern "C" fn clear_sse2() {
    core::arch::naked_asm!(
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "pxor xmm6, xmm6",
        "pxor xmm7, xmm7",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "ret",
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx() {
    core::arch::naked_asm!(
        "vzeroall",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "ret",
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx512() {
    core::arch::naked_asm!(
        "vpxord zmm0, zmm0, zmm0",
        "vpxord zmm1, zmm1, zmm1",
        "vpxord zmm2, zmm2, zmm2",
        "vpxord zmm3, zmm3, zmm3",
        "vpxord zmm4, zmm4, zmm4",
        "vpxord zmm5, zmm5, zmm5",
        "vpxord zmm6, zmm6, zmm6",
        "vpxord zmm7, zmm7, zmm7",
        "kxorw k0, k0, k0",
        "kxorw k1, k1, k1",
        "kxorw k2, k2, k2",
        "kxorw k3, k3, k3",
        "kxorw k4, k4, k4",
        "kxorw k5, k5, k5",
        "kxorw k6, k6, k6",
        "kxorw k7, k7, k7",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "windows", target_os = "uefi", target_os = "cygwin"))
))]
#[unsafe(naked)]
extern "C" fn clear_sse2() {
    core::arch::naked_asm!(
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "pxor xmm6, xmm6",
        "pxor xmm7, xmm7",
        "pxor xmm8, xmm8",
        "pxor xmm9, xmm9",
        "pxor xmm10, xmm10",
        "pxor xmm11, xmm11",
        "pxor xmm12, xmm12",
        "pxor xmm13, xmm13",
        "pxor xmm14, xmm14",
        "pxor xmm15, xmm15",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "windows", target_os = "uefi", target_os = "cygwin"))
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx() {
    core::arch::naked_asm!(
        "vzeroall",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "windows", target_os = "uefi", target_os = "cygwin"))
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx512() {
    core::arch::naked_asm!(
        "vpxord zmm0, zmm0, zmm0",
        "vpxord zmm1, zmm1, zmm1",
        "vpxord zmm2, zmm2, zmm2",
        "vpxord zmm3, zmm3, zmm3",
        "vpxord zmm4, zmm4, zmm4",
        "vpxord zmm5, zmm5, zmm5",
        "vpxord zmm6, zmm6, zmm6",
        "vpxord zmm7, zmm7, zmm7",
        "vpxord zmm8, zmm8, zmm8",
        "vpxord zmm9, zmm9, zmm9",
        "vpxord zmm10, zmm10, zmm10",
        "vpxord zmm11, zmm11, zmm11",
        "vpxord zmm12, zmm12, zmm12",
        "vpxord zmm13, zmm13, zmm13",
        "vpxord zmm14, zmm14, zmm14",
        "vpxord zmm15, zmm15, zmm15",
        "vpxord zmm16, zmm16, zmm16",
        "vpxord zmm17, zmm17, zmm17",
        "vpxord zmm18, zmm18, zmm18",
        "vpxord zmm19, zmm19, zmm19",
        "vpxord zmm20, zmm20, zmm20",
        "vpxord zmm21, zmm21, zmm21",
        "vpxord zmm22, zmm22, zmm22",
        "vpxord zmm23, zmm23, zmm23",
        "vpxord zmm24, zmm24, zmm24",
        "vpxord zmm25, zmm25, zmm25",
        "vpxord zmm26, zmm26, zmm26",
        "vpxord zmm27, zmm27, zmm27",
        "vpxord zmm28, zmm28, zmm28",
        "vpxord zmm29, zmm29, zmm29",
        "vpxord zmm30, zmm30, zmm30",
        "vpxord zmm31, zmm31, zmm31",
        "kxorw k0, k0, k0",
        "kxorw k1, k1, k1",
        "kxorw k2, k2, k2",
        "kxorw k3, k3, k3",
        "kxorw k4, k4, k4",
        "kxorw k5, k5, k5",
        "kxorw k6, k6, k6",
        "kxorw k7, k7, k7",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "windows", target_os = "uefi", target_os = "cygwin")
))]
#[unsafe(naked)]
extern "C" fn clear_sse2() {
    core::arch::naked_asm!(
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "windows", target_os = "uefi", target_os = "cygwin")
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx() {
    core::arch::naked_asm!(
        "vzeroupper",
        "vxorps xmm0, xmm0, xmm0",
        "vxorps xmm1, xmm1, xmm1",
        "vxorps xmm2, xmm2, xmm2",
        "vxorps xmm3, xmm3, xmm3",
        "vxorps xmm4, xmm4, xmm4",
        "vxorps xmm5, xmm5, xmm5",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "windows", target_os = "uefi", target_os = "cygwin")
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_avx512() {
    core::arch::naked_asm!(
        "mov eax, 15",
        "kmovw k1, eax",
        "vmovdqa32 zmm6{{k1}}{{z}}, zmm6",
        "vmovdqa32 zmm7{{k1}}{{z}}, zmm7",
        "vmovdqa32 zmm8{{k1}}{{z}}, zmm8",
        "vmovdqa32 zmm9{{k1}}{{z}}, zmm9",
        "vmovdqa32 zmm10{{k1}}{{z}}, zmm10",
        "vmovdqa32 zmm11{{k1}}{{z}}, zmm11",
        "vmovdqa32 zmm12{{k1}}{{z}}, zmm12",
        "vmovdqa32 zmm13{{k1}}{{z}}, zmm13",
        "vmovdqa32 zmm14{{k1}}{{z}}, zmm14",
        "vmovdqa32 zmm15{{k1}}{{z}}, zmm15",
        "vpxord zmm0, zmm0, zmm0",
        "vpxord zmm1, zmm1, zmm1",
        "vpxord zmm2, zmm2, zmm2",
        "vpxord zmm3, zmm3, zmm3",
        "vpxord zmm4, zmm4, zmm4",
        "vpxord zmm5, zmm5, zmm5",
        "vpxord zmm16, zmm16, zmm16",
        "vpxord zmm17, zmm17, zmm17",
        "vpxord zmm18, zmm18, zmm18",
        "vpxord zmm19, zmm19, zmm19",
        "vpxord zmm20, zmm20, zmm20",
        "vpxord zmm21, zmm21, zmm21",
        "vpxord zmm22, zmm22, zmm22",
        "vpxord zmm23, zmm23, zmm23",
        "vpxord zmm24, zmm24, zmm24",
        "vpxord zmm25, zmm25, zmm25",
        "vpxord zmm26, zmm26, zmm26",
        "vpxord zmm27, zmm27, zmm27",
        "vpxord zmm28, zmm28, zmm28",
        "vpxord zmm29, zmm29, zmm29",
        "vpxord zmm30, zmm30, zmm30",
        "vpxord zmm31, zmm31, zmm31",
        "kxorw k0, k0, k0",
        "kxorw k1, k1, k1",
        "kxorw k2, k2, k2",
        "kxorw k3, k3, k3",
        "kxorw k4, k4, k4",
        "kxorw k5, k5, k5",
        "kxorw k6, k6, k6",
        "kxorw k7, k7, k7",
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "ret",
    );
}

#[cfg(all(target_arch = "x86", target_feature = "sse2"))]
#[unsafe(naked)]
unsafe extern "C" fn clear_selected(_mode: u8) {
    core::arch::naked_asm!(
        "cmp byte ptr [esp + 4], 2",
        "je {avx512}",
        "cmp byte ptr [esp + 4], 1",
        "je {avx}",
        "jmp {sse2}",
        avx512 = sym clear_avx512,
        avx = sym clear_avx,
        sse2 = sym clear_sse2,
    );
}

#[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
#[unsafe(naked)]
extern "C" fn clear_general() {
    core::arch::naked_asm!("xor eax, eax", "xor ecx, ecx", "xor edx, edx", "ret");
}

#[cfg(all(target_arch = "x86", not(target_feature = "sse2")))]
#[unsafe(naked)]
unsafe extern "C" fn clear_selected(_mode: u8) {
    core::arch::naked_asm!(
        "cmp byte ptr [esp + 4], 3",
        "je {general}",
        "cmp byte ptr [esp + 4], 2",
        "je {avx512}",
        "cmp byte ptr [esp + 4], 1",
        "je {avx}",
        "jmp {sse2}",
        general = sym clear_general,
        avx512 = sym clear_avx512,
        avx = sym clear_avx,
        sse2 = sym clear_sse2,
    );
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "windows", target_os = "uefi", target_os = "cygwin"))
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_selected(_mode: u8) {
    core::arch::naked_asm!(
        "cmp dil, 2",
        "je {avx512}",
        "cmp dil, 1",
        "je {avx}",
        "jmp {sse2}",
        avx512 = sym clear_avx512,
        avx = sym clear_avx,
        sse2 = sym clear_sse2,
    );
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "windows", target_os = "uefi", target_os = "cygwin")
))]
#[unsafe(naked)]
unsafe extern "C" fn clear_selected(_mode: u8) {
    core::arch::naked_asm!(
        "cmp cl, 2",
        "je {avx512}",
        "cmp cl, 1",
        "je {avx}",
        "jmp {sse2}",
        avx512 = sym clear_avx512,
        avx = sym clear_avx,
        sse2 = sym clear_sse2,
    );
}

#[cfg(test)]
#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "windows", target_os = "uefi", target_os = "cygwin"))
))]
#[path = "x86_64_tests.rs"]
mod tests;
