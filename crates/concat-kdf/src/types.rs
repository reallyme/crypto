// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// The digest output is a Copy array without automatic cleanup. Keep a local
// clearing owner independent of optional upstream array feature unification.
struct FinalizedSha256Output {
    bytes: sha2::digest::Output<Sha256>,
}

impl Zeroize for FinalizedSha256Output {
    fn zeroize(&mut self) {
        self.bytes[..].zeroize();
    }
}

impl Drop for FinalizedSha256Output {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for FinalizedSha256Output {}

/// Maximum accepted AlgorithmID, PartyUInfo, or PartyVInfo byte length.
pub use crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_MAX_INFO_LENGTH;
/// Maximum accepted ECDH shared-secret length.
pub use crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_MAX_SHARED_SECRET_LENGTH;
/// SHA-256 digest length in bytes for the JWA Concat KDF profile.
pub use crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH;

include!("gen/owners.rs");

fn copy_bytes(input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(input.len())
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    bytes.extend_from_slice(input);
    Ok(bytes)
}

impl JwaSharedSecret {
    /// Constructs a shared-secret input for JWA Concat KDF.
    fn checked(input: &[u8]) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        Ok(Self {
            bytes: Zeroizing::new(copy_bytes(input)?),
        })
    }

    fn validate(input: &[u8]) -> Result<(), CryptoError> {
        if !(crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_MIN_SHARED_SECRET_LENGTH
            ..=JWA_CONCAT_KDF_MAX_SHARED_SECRET_LENGTH)
            .contains(&input.len())
        {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SHARED_SECRET);
        }

        Ok(())
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl JwaAlgorithmId {
    /// Constructs an AlgorithmID from its ASCII/UTF-8 bytes, such as `A128GCM`.
    fn checked(input: &[u8]) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        Ok(Self {
            bytes: copy_bytes(input)?,
        })
    }

    fn validate(input: &[u8]) -> Result<(), CryptoError> {
        if !(crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_MIN_ALGORITHM_ID_LENGTH
            ..=JWA_CONCAT_KDF_MAX_INFO_LENGTH)
            .contains(&input.len())
        {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }

        Ok(())
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for JwaAlgorithmId {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("JwaAlgorithmId(<redacted>)")
    }
}

impl JwaPartyInfo {
    /// Constructs a PartyUInfo or PartyVInfo value. Empty values are valid.
    fn checked(input: &[u8]) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        Ok(Self {
            bytes: Zeroizing::new(copy_bytes(input)?),
        })
    }

    fn validate(input: &[u8]) -> Result<(), CryptoError> {
        if input.len() > JWA_CONCAT_KDF_MAX_INFO_LENGTH {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }

        Ok(())
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

include!("gen/types_requests.rs");

/// Derives a fixed-size key using the JWA ECDH-ES Concat KDF SHA-256 profile.
fn derive_checked<const N: usize>(
    request: &JwaConcatKdfRequest<'_>,
) -> Result<JwaConcatKdfOutput<N>, CryptoError> {
    if N < crypto_core::contract_constants::concat_kdf::JWA_CONCAT_KDF_MIN_OUTPUT_LENGTH {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    let output_bits = N
        .checked_mul(8)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH)?;

    // A caller can explicitly wipe either owner after construction. Never
    // derive under an empty secret or silently drop the algorithm binding.
    JwaSharedSecret::validate(request.shared_secret.as_bytes())?;
    JwaAlgorithmId::validate(request.algorithm_id.as_bytes())?;

    // Feed each length-prefixed OtherInfo field directly to the hash. Write
    // only the requested prefix of the final digest into the clearing owner.
    let mut output = JwaConcatKdfOutput { bytes: [0u8; N] };
    for (index, chunk) in output
        .bytes
        .chunks_mut(JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH)
        .enumerate()
    {
        let counter = u32::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let mut hasher = Sha256::new();
        hasher.update(counter.to_be_bytes());
        hasher.update(request.shared_secret.as_bytes());
        for field in [
            request.algorithm_id.as_bytes(),
            request.party_u_info.as_bytes(),
            request.party_v_info.as_bytes(),
        ] {
            let len =
                u32::try_from(field.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
            hasher.update(len.to_be_bytes());
            hasher.update(field);
        }
        hasher.update(output_bits.to_be_bytes());
        let digest = FinalizedSha256Output {
            bytes: hasher.finalize(),
        };
        chunk.copy_from_slice(
            digest
                .bytes
                .get(..chunk.len())
                .ok_or(CryptoError::BACKEND_INTERNAL)?,
        );
    }
    Ok(output)
}

#[cfg(test)]
#[path = "output_ownership_tests.rs"]
mod output_ownership_tests;

#[cfg(test)]
#[path = "algorithm_id_privacy_tests.rs"]
mod algorithm_id_privacy_tests;
