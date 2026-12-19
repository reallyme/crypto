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

impl RandomBytesRequest {
    /// Returns the exact native purpose selector.
    pub fn purpose(&self) -> RngOutputKind {
        self.purpose
    }
    /// Returns the requested byte count.
    pub fn output_length(&self) -> usize {
        self.output_length
    }
    /// Fills caller-owned storage through the explicitly borrowed provider.
    /// A length mismatch leaves storage untouched. Once generation starts,
    /// the output is cleared on failure and the caller clears it on success.
    pub fn fill(&self, rng: &mut impl SecureRandom, output: &mut [u8]) -> Result<(), CryptoError> {
        if output.len() != self.output_length {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        }
        fill_guarded(output, |bytes| rng.fill_secure(bytes, self.purpose))
    }
    /// Uses the existing const-generic generator and its protected result owner.
    pub fn generate<const N: usize>(
        &self,
        rng: &mut impl SecureRandom,
    ) -> Result<RandomBytes<N>, CryptoError> {
        if N != self.output_length {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        }
        crate::generate_bytes::<N>(rng, self.purpose)
    }
    /// Exports a matching generated owner without importing caller bytes as entropy.
    pub fn to_result<const N: usize>(
        &self,
        value: &RandomBytes<N>,
    ) -> Result<CryptoRandomBytesResult, CryptoError> {
        if N != self.output_length {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        }
        if value.purpose() != Some(self.purpose) {
            return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }
        random_result(self.purpose, value.as_bytes())
    }
}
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
