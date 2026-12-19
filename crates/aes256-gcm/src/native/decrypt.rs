// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce, Tag};
use crypto_core::CryptoError;
use zeroize::Zeroizing;

use crate::{Aes128GcmDecryptRequest, Aes192GcmDecryptRequest, DecryptRequest};

type Aes192Gcm = AesGcm<aes::Aes192, U12>;

/// Decrypts AES-128-GCM and owns plaintext in a buffer wiped on drop.
pub(crate) fn decrypt_aes128_gcm(
    request: &Aes128GcmDecryptRequest<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key_material = Zeroizing::new(*request.key.as_bytes());
    let cipher = Aes128Gcm::new_from_slice(&*key_material)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    open_ciphertext(
        &cipher,
        &(*request.nonce.as_bytes()).into(),
        request.aad,
        request.ciphertext.as_bytes(),
    )
}

/// Decrypts AES-192-GCM and owns plaintext in a buffer wiped on drop.
pub(crate) fn decrypt_aes192_gcm(
    request: &Aes192GcmDecryptRequest<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key_material = Zeroizing::new(*request.key.as_bytes());
    let cipher = Aes192Gcm::new_from_slice(&*key_material)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    open_ciphertext(
        &cipher,
        &(*request.nonce.as_bytes()).into(),
        request.aad,
        request.ciphertext.as_bytes(),
    )
}

/// Decrypts AES-256-GCM and owns plaintext in a buffer wiped on drop.
pub(crate) fn decrypt(request: &DecryptRequest<'_>) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key_material = Zeroizing::new(*request.key.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&*key_material)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    open_ciphertext(
        &cipher,
        &(*request.nonce.as_bytes()).into(),
        request.aad,
        request.ciphertext.as_bytes(),
    )
}

fn open_ciphertext(
    cipher: &impl AeadInOut<NonceSize = U12, TagSize = U16>,
    nonce: &Nonce<U12>,
    aad: &[u8],
    record: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    crypto_core::open_record::aes_gcm(record, |output, tag| {
        cipher
            .decrypt_inout_detached(nonce, aad, output.into(), &Tag::from(*tag))
            .map_err(|_| CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
    })
}
