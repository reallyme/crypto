// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone schema adapters for the native const-generic HKDF operation.

use crate::proto_options::HkdfDeriveInputs;
use crate::{DeriveRequest, HkdfOutput};
use buffa::MessageField;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHkdfNativeDeriveRequest, CryptoHkdfNativeDeriveResult, CryptoHkdfSuiteIdentifier,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("gen/native_inputs.rs");

impl<const N: usize> TryFrom<&CryptoHkdfNativeDeriveRequest> for HkdfNativeDeriveInputs<N> {
    type Error = CryptoError;

    fn try_from(request: &CryptoHkdfNativeDeriveRequest) -> Result<Self, Self::Error> {
        let output_length = usize::try_from(request.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        if output_length != N {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        }
        let inputs = request
            .inputs
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
        Ok(Self {
            inputs: HkdfDeriveInputs::try_from(inputs)?,
        })
    }
}
