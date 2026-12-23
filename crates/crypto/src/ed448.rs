// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "ed448")]

//! Ordinary RFC 8032 Ed448 with empty context.
//!
//! The portable owner protects seeds, expanded material and signing scalars.
//! The optional native provider selects verification explicitly; it never
//! changes the ownership of software signing keys.

mod key;
mod scalar;
mod transcript;
mod verify;

#[cfg(feature = "operation-response")]
pub mod contract;

use crypto_core::CryptoError;
pub use key::Ed448Key;
pub use verify::verify;

/// RFC 8032 Ed448 public-key length.
pub use crypto_core::contract_constants::ed448::PUBLIC_KEY_LEN;
/// RFC 8032 private seed length.
pub use crypto_core::contract_constants::ed448::SEED_LEN;
/// RFC 8032 Ed448 signature length.
pub use crypto_core::contract_constants::ed448::SIGNATURE_LEN;

include!("gen/operations/ed448.rs");

/// Check an operation before advertising it to a caller.
pub fn require_support(operation: Ed448Operation) -> Result<(), CryptoError> {
    match operation {
        Ed448Operation::SoftwareKeyGeneration | Ed448Operation::SoftwareKeyImport => Ok(()),
        Ed448Operation::Verify | Ed448Operation::OpaqueSign => {
            #[cfg(all(feature = "ed448-openssl", not(target_arch = "wasm32")))]
            if !crate::native_provider::is_available() {
                return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
            }
            Ok(())
        }
    }
}

include!("gen/ed448_provider.rs");

fn verified_signature(
    provider: &impl OpaqueEd448Signer,
    message: &[u8],
) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
    let public = provider.public_key();
    // A failed provider may have returned arbitrary bytes. Keep the local
    // buffer guarded until the message and public key have been verified.
    let signature = zeroize::Zeroizing::new(provider.sign_message(message)?);
    verify(public, message, signature.as_ref())?;
    Ok(*signature)
}
