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

// Keep the destination under its clearing owner even if computation fails.
#[cfg(any(feature = "native", feature = "wasm"))]
fn allocate_output(output_length: usize) -> Result<Kmac256Output, CryptoError> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(output_length)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    output.resize(output_length, 0);
    Ok(Kmac256Output { bytes: output })
}
