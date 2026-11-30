// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::ffi_guard;
use crate::status::{CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_ARGUMENT, CRYPTO_OK};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
#[allow(clippy::panic)]
fn panic_is_mapped_to_internal_error_in_unwind_capable_builds() {
    let status = ffi_guard(|| panic!("test-only panic firewall probe"));

    assert_eq!(status, CRYPTO_INTERNAL_ERROR);
}

#[test]
fn owned_secret_in_live_caller_storage_is_cleared_on_each_exit() {
    struct BorrowedSecret<'a>(&'a mut [u8; 32]);

    impl Drop for BorrowedSecret<'_> {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    impl ZeroizeOnDrop for BorrowedSecret<'_> {}

    enum Exit {
        Success,
        Error,
        Unwind,
    }

    for exit in [Exit::Success, Exit::Error, Exit::Unwind] {
        // The buffer remains in this live caller frame, outside any retired
        // stack wipe. Its clearing owner must handle every recoverable exit.
        // This tests owner cleanup, not erasure of every compiler/runtime copy.
        let mut caller_storage = [0x67; 32];
        let expected = match exit {
            Exit::Success => CRYPTO_OK,
            Exit::Error => CRYPTO_INVALID_ARGUMENT,
            Exit::Unwind => CRYPTO_INTERNAL_ERROR,
        };
        let status = ffi_guard(|| {
            let secret = BorrowedSecret(&mut caller_storage);
            zeroize::optimization_barrier(&*secret.0);
            match exit {
                Exit::Success => CRYPTO_OK,
                Exit::Error => CRYPTO_INVALID_ARGUMENT,
                Exit::Unwind => std::panic::resume_unwind(Box::new(())),
            }
        });
        assert_eq!(status, expected);
        assert_eq!(caller_storage, [0; 32]);
    }
}
