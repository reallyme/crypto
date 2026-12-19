// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashSigner;
use p384::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha384};

use crate::constants::P384_SECRET_KEY_LEN;

include!("gen/sign.rs");

/// Sign `message` with P-384 ECDSA using SHA-384 prehashing.
///
/// The returned signature is DER-encoded because DER is the common X.509/PKI
/// boundary format for P-384 signatures. Verifiers accept both S forms because
/// ECDSA validity is not tied to a unique signature representation here.
pub fn sign_p384_sha384_message_der(
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    crypto_core::with_sensitive_large_stack(|| {
        if secret_key.len() != P384_SECRET_KEY_LEN {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }

        let signing_key =
            SigningKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        let digest = Sha384::digest(message);
        let signature: Signature = signing_key
            .sign_prehash(&digest)
            .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;

        copy_der(&signature)
    })
}
