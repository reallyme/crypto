// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected comparison inputs retain the native equality and error semantics.

use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoConstantTimeCompareRequest, CryptoConstantTimeCompareResult,
    CryptoConstantTimeRequireEqualResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("gen/inputs.rs");

impl TryFrom<&CryptoConstantTimeCompareRequest> for ConstantTimeInputs {
    type Error = CryptoError;
    fn try_from(value: &CryptoConstantTimeCompareRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            left: copy_bytes(&value.left)?,
            right: copy_bytes(&value.right)?,
            live: true,
        })
    }
}
fn copy_bytes(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    u32::try_from(bytes.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.extend_from_slice(bytes);
    Ok(output)
}
