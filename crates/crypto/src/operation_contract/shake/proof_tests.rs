// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoErrorReason, CryptoShakeExpandRequest, ShakeAlgorithm,
};

use super::{admit_output_length, expand_request, SHAKE_EXPAND_MAX_OUTPUT_LENGTH};

#[kani::proof]
fn shake_admission_preserves_presence_and_exact_bounded_width() {
    let requested: Option<u32> = if kani::any() { Some(kani::any()) } else { None };
    let actual = admit_output_length(requested);
    match requested {
        None => assert_eq!(
            actual.err().map(|error| error.reason()),
            Some(CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER),
        ),
        Some(length) => match usize::try_from(length) {
            Ok(expected) if expected <= SHAKE_EXPAND_MAX_OUTPUT_LENGTH => {
                assert_eq!(actual, Ok(expected));
            }
            _ => assert_eq!(
                actual.err().map(|error| error.reason()),
                Some(CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED),
            ),
        },
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn shake_rejects_missing_and_oversized_output_before_expansion() {
    let requested: Option<u32> = if kani::any() {
        let width: u32 = kani::any();
        kani::assume(
            !usize::try_from(width).is_ok_and(|width| width <= SHAKE_EXPAND_MAX_OUTPUT_LENGTH),
        );
        Some(width)
    } else {
        None
    };
    let expected = if requested.is_some() {
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED
    } else {
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER
    };
    let request = CryptoShakeExpandRequest {
        algorithm: ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE128.into(),
        input: crypto_proto::SecretBytes::default(),
        output_length: requested,
    };
    let result = expand_request(&request, |_, _| {
        kani::assert(false, "unadmitted output width reached the XOF backend");
    });
    assert_eq!(result.err().map(|error| error.reason()), Some(expected));
}
