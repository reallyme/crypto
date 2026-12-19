// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for raw key-agreement operations.

use crypto_core::Algorithm;
use zeroize::Zeroizing;

use crate::operations::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/key_agreement_keypair.rs");

include!("../gen/key_agreement_signatures.rs");

/// Derives the raw Diffie-Hellman shared secret.
///
/// This operation intentionally returns the primitive shared-secret output
/// without applying a KDF. Protocol layers must bind algorithm, transcript,
/// party, and application context in their own extract/expand step.
pub fn derive_shared_secret(
    algorithm: Algorithm,
    secret_key: &[u8],
    public_key: &[u8],
) -> DeriveSharedSecretResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::KeyAgreementSharedSecret);
    ensure_key_agreement_algorithm(algorithm)?;
    crypto_dispatch::derive_shared_secret(algorithm, secret_key, public_key)
}

fn ensure_key_agreement_algorithm(algorithm: Algorithm) -> Result<(), OperationError> {
    if algorithm.is_key_agreement() {
        Ok(())
    } else {
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}
