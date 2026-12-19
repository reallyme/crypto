// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random requests borrow a native entropy provider; providers are not wire data.

use crate::rng::fill_guarded;
use crate::{
    AeadNonce12, Aes256GcmKeyMaterial, Argon2Salt16, Argon2Salt32, MlDsa87Seed, MlKem1024Seed,
    RandomBytes, SecureRandom,
};
use crypto_core::{CryptoError, RngOutputKind};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoRandomBytesRequest, CryptoRandomBytesResult, RngOutputKind as ProtoKind,
};

include!("gen/proto_helpers_requests.rs");

impl TryFrom<&CryptoRandomBytesRequest> for RandomBytesRequest {
    type Error = CryptoError;
    fn try_from(value: &CryptoRandomBytesRequest) -> Result<Self, Self::Error> {
        let purpose = RngOutputKind::try_from(value.purpose)?;
        let output_length = usize::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        purpose.validate_length(output_length)?;
        Ok(Self {
            purpose,
            output_length,
        })
    }
}
impl TryFrom<RandomBytesRequest> for CryptoRandomBytesRequest {
    type Error = CryptoError;
    fn try_from(value: RandomBytesRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            purpose: ProtoKind::from(value.purpose).into(),
            output_length: u64::try_from(value.output_length)
                .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?,
        })
    }
}
fn random_result(
    purpose: RngOutputKind,
    bytes: &[u8],
) -> Result<CryptoRandomBytesResult, CryptoError> {
    u64::try_from(bytes.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
    let mut output = CryptoRandomBytesResult {
        purpose: ProtoKind::from(purpose).into(),
        value: Default::default(),
    };
    output
        .value
        .try_reserve_exact(bytes.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.value.extend_from_slice(bytes)?;
    Ok(output)
}

include!("gen/random_outputs.rs");
