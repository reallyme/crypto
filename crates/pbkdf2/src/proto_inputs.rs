// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected standards-level PBKDF2 input; modern execution policy is unchanged.

use crate::{Pbkdf2Iterations, Pbkdf2Output, Pbkdf2Password, Pbkdf2Prf, Pbkdf2Request, Pbkdf2Salt};
use buffa::MessageField;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    CryptoKdfDeriveKeyResult, CryptoPbkdf2StandardsDeriveRequest, KdfAlgorithm,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("gen/standards.rs");

impl TryFrom<&CryptoPbkdf2StandardsDeriveRequest> for StandardsDeriveInputs {
    type Error = CryptoError;
    fn try_from(request: &CryptoPbkdf2StandardsDeriveRequest) -> Result<Self, Self::Error> {
        let prf = Pbkdf2Prf::try_from(
            request
                .prf
                .as_option()
                .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        let password = Pbkdf2Password::from_slice(&request.password, prf)?;
        let salt = Pbkdf2Salt::from_slice(&request.salt, prf)?;
        let iterations = Pbkdf2Iterations::from_u32_conformance_only(request.iterations, prf)?;
        let output_len = usize::try_from(request.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        crate::types::validate_output_len(output_len)?;
        Ok(Self {
            prf,
            password,
            salt,
            iterations,
            output_len,
        })
    }
}
