// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use zeroize::Zeroizing;

use super::{with_sensitive_large_stack, with_sensitive_stack};
use crate::CryptoError;

#[test]
fn both_boundaries_preserve_the_original_panic_payload() {
    struct Payload(u32);
    const SENTINEL: u32 = 0x3456_789a;
    for large in [false, true] {
        let operation = || std::panic::resume_unwind(Box::new(Payload(SENTINEL)));
        let result = std::panic::catch_unwind(|| {
            if large {
                with_sensitive_large_stack(operation);
            } else {
                with_sensitive_stack(operation);
            }
        });
        let Err(payload) = result else {
            assert!(result.is_err());
            continue;
        };
        assert_eq!(
            payload.downcast_ref::<Payload>().map(|value| value.0),
            Some(SENTINEL)
        );
    }
}

#[test]
fn preserves_owned_secret_results_and_borrowed_inputs() {
    let input = Zeroizing::new([0x39; 66]);
    let output = with_sensitive_stack(|| Zeroizing::new(*input));
    assert_eq!(*output, *input);
}

#[test]
fn large_boundary_preserves_owned_secret_results() {
    let input = Zeroizing::new([0x57; 72]);
    let output = with_sensitive_large_stack(|| Zeroizing::new(*input));
    assert_eq!(*output, *input);
}

#[test]
fn preserves_typed_errors_after_partial_work() {
    let calls = Cell::new(0);
    let result: Result<(), CryptoError> = with_sensitive_stack(|| {
        let _scratch = Zeroizing::new([0x63; 72]);
        calls.set(calls.get() + 1);
        Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY)
    });
    assert_eq!(result, Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY));
    assert_eq!(calls.get(), 1);
}

#[test]
fn drops_backend_owners_before_returning() {
    struct Owner<'a>(&'a Cell<bool>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let dropped = Cell::new(false);
    with_sensitive_stack(|| {
        let _owner = Owner(&dropped);
    });
    assert!(dropped.get());
}

#[test]
fn unwinding_drops_backend_owners() {
    struct Owner<'a>(&'a Cell<bool>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let dropped = Cell::new(false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_sensitive_stack(|| {
            let _owner = Owner(&dropped);
            std::panic::resume_unwind(Box::new(()));
        });
    }));
    assert!(result.is_err());
    assert!(dropped.get());
}

#[test]
fn sensitive_boundaries_fit_documented_worker_thread_stacks() {
    let standard = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            let input = Zeroizing::new([0x21u8; 64]);
            let output = with_sensitive_stack(|| Zeroizing::new(*input));
            assert_eq!(*output, *input);
        });
    assert!(standard.is_ok());
    if let Ok(handle) = standard {
        assert!(handle.join().is_ok());
    }

    let large = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let input = Zeroizing::new([0x42u8; 64]);
            let output = with_sensitive_large_stack(|| Zeroizing::new(*input));
            assert_eq!(*output, *input);
        });
    assert!(large.is_ok());
    if let Ok(handle) = large {
        assert!(handle.join().is_ok());
    }
}
