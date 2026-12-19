// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_work_factor;
use crypto_core::CryptoError;

#[test]
fn work_factor_accepts_exact_limit_and_rejects_next_evaluation() {
    assert_eq!(validate_work_factor(10_000_000, 2), Ok(()));
    assert!(matches!(
        validate_work_factor(10_000_000, 3),
        Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
    ));
    assert!(matches!(
        validate_work_factor(u32::MAX, usize::MAX),
        Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
    ));
}

#[test]
fn first_byte_of_a_third_block_is_charged_before_provider_dispatch() {
    use super::{
        derive_with, Pbkdf2Iterations, Pbkdf2Password, Pbkdf2Prf, Pbkdf2Request, Pbkdf2Salt,
    };

    for (prf, width) in [(Pbkdf2Prf::HmacSha256, 32), (Pbkdf2Prf::HmacSha512, 64)] {
        let password = Pbkdf2Password::from_slice(b"password", prf).unwrap();
        let salt = Pbkdf2Salt::from_slice(b"salt", prf).unwrap();
        let mut request = Pbkdf2Request {
            prf,
            password: &password,
            salt: &salt,
            iterations: Pbkdf2Iterations::from_u32_modern(crate::PBKDF2_MAX_ITERATIONS, prf)
                .unwrap(),
            output_len: 2 * width,
        };
        // Exercise the exact budget without performing millions of hashes.
        let mut calls = 0;
        let exact = derive_with(&request, width, |_, _, _, output| {
            calls += 1;
            assert_eq!(output.len(), 2 * width);
        });
        assert!(exact.is_ok());
        request.output_len += 1;
        for block_width in [width, 0] {
            let exceeded = derive_with(&request, block_width, |_, _, _, _| calls += 1);
            assert!(matches!(
                exceeded,
                Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
            ));
        }
        assert_eq!(calls, 1);
    }
}
