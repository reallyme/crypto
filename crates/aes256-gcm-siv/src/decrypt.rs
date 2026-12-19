// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use aes_gcm_siv::aead::{AeadInOut, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag};
use crypto_core::CryptoError;
use zeroize::Zeroizing;

use crate::types::DecryptRequest;

/// Decrypts AES-256-GCM-SIV and owns plaintext in a buffer wiped on drop.
pub(crate) fn decrypt(request: &DecryptRequest<'_>) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key_material = Zeroizing::new(*request.key.as_bytes());
    let cipher = Aes256GcmSiv::new_from_slice(&*key_material)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    let nonce = Nonce::from(*request.nonce.as_bytes());
    crypto_core::open_record::aes_gcm_siv(request.ciphertext.as_bytes(), |output, tag| {
        cipher
            .decrypt_inout_detached(&nonce, request.aad, output.into(), &Tag::from(*tag))
            .map_err(|_| CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
    })
}
