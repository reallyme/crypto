// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, MacAlgorithm};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum accepted HMAC key length in bytes.
///
/// HMAC itself permits arbitrary-length keys, but the public API caps accepted
/// key material so boundary callers cannot force unbounded allocation. Long
/// keys above the SHA-512 block size are already hashed by HMAC internally.
pub use crypto_core::contract_constants::hmac::HMAC_MAX_KEY_LENGTH;
/// Length in bytes of an HMAC-SHA-256 tag.
pub use crypto_core::contract_constants::hmac::HMAC_SHA256_TAG_LENGTH;
/// Length in bytes of an HMAC-SHA-384 tag.
pub use crypto_core::contract_constants::hmac::HMAC_SHA384_TAG_LENGTH;
/// Length in bytes of an HMAC-SHA-512 tag.
pub use crypto_core::contract_constants::hmac::HMAC_SHA512_TAG_LENGTH;

use crypto_core::contract_constants::hmac::HMAC_MIN_KEY_LENGTH;

include!("gen/inputs.rs");

/// HMAC authentication tag bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HmacTag {
    bytes: [u8; HMAC_SHA512_TAG_LENGTH],
    len: usize,
}

impl PartialEq for HmacTag {
    fn eq(&self, other: &Self) -> bool {
        // Compare the complete fixed-capacity representation as well as the
        // public tag length so `==` cannot become a prefix timing oracle for
        // downstream callers that compare computed and received MACs.
        bool::from(self.bytes.ct_eq(&other.bytes) & self.len.ct_eq(&other.len))
    }
}

impl Eq for HmacTag {}

impl HmacTag {
    /// Constructs a tag from fixed-size bytes for `algorithm`.
    pub fn from_slice(algorithm: MacAlgorithm, input: &[u8]) -> Result<Self, CryptoError> {
        let expected = tag_length(algorithm);
        if input.len() != expected {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_TAG);
        }

        let mut bytes = [0u8; HMAC_SHA512_TAG_LENGTH];
        bytes[..expected].copy_from_slice(input);
        Ok(Self {
            bytes,
            len: expected,
        })
    }

    /// Borrows the tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns the tag length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether this tag contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Consumes the tag and returns the owned tag bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl core::fmt::Debug for HmacTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HmacTag(len={})", self.len)
    }
}

include!("gen/tag_length.rs");
