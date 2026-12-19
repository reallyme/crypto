// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ECDSA with explicit hash, input semantics and encoding.
//!
//! Certificate callers supply exact validated TBS bytes and select the hash
//! from the signature OID. Curve selection never implies a hash. Protocol
//! restrictions on curve/hash combinations belong to the calling protocol.
//! Verification accepts mathematically valid high-S signatures; low-S
//! canonicalization remains an explicit policy in the existing P-256 APIs.

#[cfg(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))]
mod brainpool;
mod constants;
mod digest;
mod encode;
#[cfg(feature = "operation-response")]
pub mod format_contract;
#[cfg(feature = "operation-response")]
mod identity;
mod key;
#[cfg(all(
    feature = "brainpool",
    not(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))
))]
mod portable_brainpool;
mod sign;
mod verify;

#[cfg(feature = "operation-response")]
pub mod contract;

use crypto_core::CryptoError;

pub use encode::{der_to_fixed, fixed_to_der};
pub use key::EcdsaKey;
pub use sign::{sign_with_provider, OpaqueEcdsaSigner};
pub use verify::{validate_public_key, verify};

include!("gen/operations/ecdsa_curve.rs");

include!("gen/operations/ecdsa_hash.rs");

include!("gen/ecdsa_inputs.rs");

include!("gen/operations/ecdsa_encoding.rs");

impl EcdsaCurve {
    pub(super) fn scalar_len(self) -> Result<usize, CryptoError> {
        #[cfg(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))]
        if matches!(
            self,
            Self::BrainpoolP256r1
                | Self::BrainpoolP320r1
                | Self::BrainpoolP384r1
                | Self::BrainpoolP512r1
        ) && !crate::native_provider::is_available()
        {
            return Err(CryptoError::PROVIDER_UNSUPPORTED_BACKEND);
        }
        match self {
            Self::P256 => Ok(constants::P256_SCALAR_LEN),
            Self::P384 => Ok(constants::P384_SCALAR_LEN),
            Self::P521 => Ok(constants::P521_SCALAR_LEN),
            #[cfg(any(
                feature = "brainpool",
                all(feature = "brainpool-openssl", not(target_arch = "wasm32"))
            ))]
            Self::BrainpoolP256r1 => Ok(constants::BRAINPOOL_P256_SCALAR_LEN),
            #[cfg(any(
                feature = "brainpool",
                all(feature = "brainpool-openssl", not(target_arch = "wasm32"))
            ))]
            Self::BrainpoolP320r1 => Ok(constants::BRAINPOOL_P320_SCALAR_LEN),
            #[cfg(any(
                feature = "brainpool",
                all(feature = "brainpool-openssl", not(target_arch = "wasm32"))
            ))]
            Self::BrainpoolP384r1 => Ok(constants::BRAINPOOL_P384_SCALAR_LEN),
            #[cfg(any(
                feature = "brainpool",
                all(feature = "brainpool-openssl", not(target_arch = "wasm32"))
            ))]
            Self::BrainpoolP512r1 => Ok(constants::BRAINPOOL_P512_SCALAR_LEN),
            #[cfg(not(any(
                feature = "brainpool",
                all(feature = "brainpool-openssl", not(target_arch = "wasm32"))
            )))]
            _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
        }
    }
}
