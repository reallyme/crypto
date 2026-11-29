// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// This is a stack-use budget, not a key or field width. Backend and compiler
// changes require checking the optimized call paths against this budget.
#[cfg(not(target_arch = "wasm32"))]
const SENSITIVE_STACK_BYTES: usize = 65_536;
// The WASM backend retains larger software-arithmetic and initialization frames.
#[cfg(target_arch = "wasm32")]
const SENSITIVE_STACK_BYTES: usize = 196_608;
// Larger curves retain public table-initialization frames; hybrid KEMs also
// retain post-quantum frames. Both need the larger backend budget.
const SENSITIVE_LARGE_STACK_BYTES: usize = 196_608;

/// Execute a bounded synchronous backend operation, then clear retired stack.
///
/// Inputs should be borrowed and secret outputs must retain their clearing
/// owners. This supplements owner-based cleanup; it does not clear live caller
/// frames, heap allocations, registers, other threads, or aborted computations.
/// Stack coverage is best effort and requires optimized-code and stack-depth
/// verification for the target, compiler, profile, and backend being shipped.
/// Unwinding attempts cleanup but can copy values into runtime frames and
/// exception state outside this region; it does not guarantee panic-time erasure.
/// Clearing reserves 64 KiB on native targets and 192 KiB on WASM below this
/// frame after the backend returns. Callers must provision additional space
/// for their live frames and backend work.
#[inline(never)]
pub fn with_sensitive_stack<R>(operation: impl FnOnce() -> R) -> R {
    with_stack::<SENSITIVE_STACK_BYTES, R>(operation)
}

/// Execute a bounded synchronous operation with larger backend frames,
/// then clear retired stack. The coverage limits of [`with_sensitive_stack`] apply here as well.
/// Clearing reserves 192 KiB below this frame after the backend returns.
#[inline(never)]
pub fn with_sensitive_large_stack<R>(operation: impl FnOnce() -> R) -> R {
    with_stack::<SENSITIVE_LARGE_STACK_BYTES, R>(operation)
}

#[inline(never)]
fn with_stack<const BYTES: usize, R>(operation: impl FnOnce() -> R) -> R {
    // Drop also attempts clearing after the backend's frames unwind. An abort
    // cannot run destructors; neither path promises complete panic-time erasure.
    let cleanup = RetiredStack::<BYTES>;
    let result = invoke(operation);
    drop(cleanup);
    result
}

#[inline(never)]
fn invoke<R>(operation: impl FnOnce() -> R) -> R {
    // Inlining the computation into with_sensitive_stack would leave its
    // temporaries in a live frame, outside zeroize_stack's clearing region.
    operation()
}

struct RetiredStack<const BYTES: usize>;

impl<const BYTES: usize> Drop for RetiredStack<BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        zeroize::zeroize_stack::<BYTES>();
    }
}

#[cfg(test)]
#[path = "clear_retired_stack/tests.rs"]
mod tests;
