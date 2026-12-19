// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::copy_inputs::{copy_text, read_algorithm};
use crate::AlgorithmError;
use crypto_core::Algorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoVerificationMethodMultikeyRequest, CryptoVerificationMethodMultikeyResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("../gen/validation_inputs.rs");

fn validate_result(
    algorithm: Algorithm,
    binding_type: &str,
    public_key_multibase: &str,
) -> Result<CryptoVerificationMethodMultikeyResult, AlgorithmError> {
    crate::validate_verification_method_multikey(algorithm, binding_type, public_key_multibase)?;
    Ok(CryptoVerificationMethodMultikeyResult::default())
}

impl TryFrom<&CryptoVerificationMethodMultikeyRequest> for VerificationMethodMultikeyInputs {
    type Error = AlgorithmError;

    fn try_from(value: &CryptoVerificationMethodMultikeyRequest) -> Result<Self, Self::Error> {
        let algorithm = read_algorithm(value.algorithm.as_option())?;
        // The native helper rejects disabled algorithms before parsing. Reuse
        // that same policy before even decoding untrusted UTF-8 metadata.
        crate::validation::expected_public_key_len(algorithm)?;
        Ok(Self {
            algorithm,
            binding_type: copy_text(&value.binding_type)?,
            public_key_multibase: copy_text(&value.public_key_multibase)?,
        })
    }
}
