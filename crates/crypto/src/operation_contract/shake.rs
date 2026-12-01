// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::contract_constants::sha3::SHAKE_EXPAND_MAX_OUTPUT_LENGTH;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoShakeExpandRequest, CryptoShakeExpandResult, ShakeAlgorithm,
};
use crypto_proto::wire::CryptoWireError;
use crypto_proto::SecretBytes;

use super::wire_error::{invalid_parameter, unsupported_algorithm};

#[cfg(kani)]
#[path = "shake/proof_tests.rs"]
mod proof_tests;

pub(super) fn process_shake_expand(
    request: &CryptoShakeExpandRequest,
) -> Result<CryptoShakeExpandResult, CryptoWireError> {
    match request.algorithm.as_known() {
        Some(ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE128) => {
            expand_request(request, crate::operations::hash::shake128_expand_into)
        }
        Some(ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE256) => {
            expand_request(request, crate::operations::hash::shake256_expand_into)
        }
        _ => Err(unsupported_algorithm()),
    }
}

fn expand_request(
    request: &CryptoShakeExpandRequest,
    expand: impl FnOnce(&[u8], &mut [u8]),
) -> Result<CryptoShakeExpandResult, CryptoWireError> {
    // Admit the untrusted length before allocating. The generated response's
    // clearing owner holds the output from its first write through encoding.
    let length = admit_output_length(request.output_length)?;
    let mut output = SecretBytes::default();
    output.resize(length, 0).map_err(CryptoWireError::from)?;
    expand(&request.input, output.as_mut_slice());
    Ok(CryptoShakeExpandResult {
        algorithm: request.algorithm,
        output,
    })
}

fn admit_output_length(requested: Option<u32>) -> Result<usize, CryptoWireError> {
    let requested = requested.ok_or_else(invalid_parameter)?;
    let resource_limit = || CryptoWireError::from(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED);
    let length = usize::try_from(requested).map_err(|_| resource_limit())?;
    if length > SHAKE_EXPAND_MAX_OUTPUT_LENGTH {
        return Err(resource_limit());
    }
    Ok(length)
}
