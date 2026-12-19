// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! KMAC256 implementation and typed secret-material owners.

#[cfg(any(feature = "native", feature = "wasm"))]
use crate::compute_kmac256::compute_kmac256;
use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Minimum KMAC256 key length required by its 256-bit security-strength
/// instantiation.
pub use crypto_core::contract_constants::kmac::KMAC256_MIN_KEY_LENGTH;

/// Maximum KMAC256 key length accepted by the public primitive.
///
/// Key-derivation keys are compact cryptographic material. The cap prevents
/// attacker-controlled allocation when a boundary copies the key into its
/// zeroizing owner.
pub use crypto_core::contract_constants::kmac::KMAC256_MAX_KEY_LENGTH;

/// Maximum protocol context length accepted by the public primitive.
pub use crypto_core::contract_constants::kmac::KMAC256_MAX_CONTEXT_LENGTH;

/// Maximum KMAC customization-string length accepted by the public primitive.
pub use crypto_core::contract_constants::kmac::KMAC256_MAX_CUSTOMIZATION_LENGTH;

/// Maximum output accepted by the public primitive.
///
/// Protocols normally derive compact traffic or wrapping keys. Bounding the
/// output prevents attacker-controlled allocation when this API is used behind
/// an FFI or protobuf adapter.
pub use crypto_core::contract_constants::kmac::KMAC256_MAX_OUTPUT_LENGTH;

include!("gen/inputs.rs");

/// Output from KMAC256 key derivation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Kmac256Output {
    bytes: Zeroizing<Vec<u8>>,
}

impl From<Kmac256Output> for Zeroizing<Vec<u8>> {
    fn from(mut output: Kmac256Output) -> Self {
        core::mem::take(&mut output.bytes)
    }
}

impl Kmac256Output {
    /// Borrows the derived key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the derived-key length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns whether the output is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Derives `output_length` bytes with KMAC256.
///
/// `context` is the SP 800-185 KMAC input string `X`; `customization` is the
/// customization string `S`. Protocols must construct and serialize their
/// context deterministically before calling this primitive. This API is not
/// the separately specified SP 800-108 KMAC-based key-derivation construction.
///
/// # Errors
///
/// Returns a typed KDF error for an empty or oversized output request or when
/// the context or customization exceeds its size limit.
#[cfg(any(feature = "native", feature = "wasm"))]
pub fn derive_kmac256(
    key: &Kmac256Key,
    context: &[u8],
    customization: &[u8],
    output_length: usize,
) -> Result<Kmac256Output, CryptoError> {
    if !(crypto_core::contract_constants::kmac::KMAC256_MIN_OUTPUT_LENGTH
        ..=KMAC256_MAX_OUTPUT_LENGTH)
        .contains(&output_length)
    {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    if context.len() > KMAC256_MAX_CONTEXT_LENGTH
        || customization.len() > KMAC256_MAX_CUSTOMIZATION_LENGTH
    {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }

    let key = key.checked_bytes()?;
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(output_length)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    output.resize(output_length, 0);
    compute_kmac256(key, context, customization, &mut output)?;
    Ok(Kmac256Output { bytes: output })
}
