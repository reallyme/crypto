// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Register routines have a fixed leaf ABI and do not read caller memory.
#[allow(unsafe_code)]
#[path = "clear_retired_stack/registers.rs"]
mod registers;

include!("gen/stack.rs");

#[inline(never)]
fn with_stack<const BYTES: usize, R>(operation: impl FnOnce() -> R) -> R {
    // Drop also clears after the backend's frames unwind. An abort cannot run
    // destructors; handling process termination belongs to the embedding host.
    let cleanup = RetiredStack::<BYTES> {
        registers: registers::RetiredRegisters::detect(),
    };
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

struct RetiredStack<const BYTES: usize> {
    registers: registers::RetiredRegisters,
}

impl<const BYTES: usize> Drop for RetiredStack<BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        zeroize::zeroize_stack::<BYTES>();
        self.registers.clear();
    }
}

#[cfg(test)]
#[path = "clear_retired_stack/tests.rs"]
mod tests;
