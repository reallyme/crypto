// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("gen/hkdf_hash.rs");
include!("gen/domain_key_purpose.rs");

impl DomainKeyPurpose {
    pub(crate) const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::AeadContentKey => b"aead_content_key",
            Self::AeadWrapKey => b"aead_wrap_key",
            Self::AuthProofKey => b"auth_proof_key",
            Self::ManifestCommitmentKey => b"manifest_commitment_key",
        }
    }
}

/// Validated domain-separation tag appended to derived-key `info`.
///
/// A tag may identify a tenant, account, or protocol scope. It is therefore
/// redacted in diagnostics and clears its owned bytes on drop.
#[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct DomainTag {
    bytes: Vec<u8>,
}

impl core::fmt::Debug for DomainTag {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DomainTag(<redacted>)")
    }
}

impl DomainTag {
    /// Build a domain tag, requiring 1..=48 bytes drawn only from lowercase
    /// ASCII letters, digits, and `/`, `_`, or `-`; otherwise returns an error.
    pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        bytes.extend_from_slice(input);
        Ok(Self { bytes })
    }

    pub(crate) fn validate(input: &[u8]) -> Result<(), CryptoError> {
        if !(crypto_core::contract_constants::hkdf::HKDF_DOMAIN_TAG_MIN_LENGTH
            ..=crypto_core::contract_constants::hkdf::HKDF_DOMAIN_TAG_MAX_LENGTH)
            .contains(&input.len())
        {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
        }

        for byte in input {
            let is_lower_alpha = byte.is_ascii_lowercase();
            let is_digit = byte.is_ascii_digit();
            let is_punctuation = matches!(*byte, b'/' | b'_' | b'-');
            if !(is_lower_alpha || is_digit || is_punctuation) {
                return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_ENCODING);
            }
        }

        Ok(())
    }

    /// Borrow the domain tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
