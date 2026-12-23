// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected standalone retained-record compatibility operation.
#![cfg(feature = "operation-response")]

//! Protected standalone retained-record decryption boundary.

use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoLegacyAes256SivOpenRequest, CryptoLegacyAes256SivOpenResult,
};

/// Executes the protected standalone compatibility contract through the same
/// semantic owner used by native callers. No seal or algorithm fallback exists.
pub fn open(
    request: &CryptoLegacyAes256SivOpenRequest,
) -> Result<CryptoLegacyAes256SivOpenResult, CryptoError> {
    let plaintext = crate::operations::aead::open_legacy_aes256_siv(
        &request.secret_key,
        &request.nonce,
        &request.associated_data,
        &request.ciphertext,
    )?;
    Ok(CryptoLegacyAes256SivOpenResult {
        plaintext: plaintext.into(),
    })
}

include!("gen/legacy_aead_contract.rs");
