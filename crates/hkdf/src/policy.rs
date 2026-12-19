// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("gen/hkdf_hash.rs");
include!("gen/domain_key_purpose.rs");

include!("gen/domain_tag.rs");

impl core::fmt::Debug for DomainTag {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DomainTag(<redacted>)")
    }
}

impl DomainTag {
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
}
