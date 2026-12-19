// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::material::{
    HkdfInfo, HkdfInputKeyMaterial, HkdfOutput, HkdfSalt, HkdfSha384Prk, HKDF_SHA384_PRK_LENGTH,
};

/// Maximum output length permitted by RFC 5869 for HKDF-SHA384.
pub use crypto_core::contract_constants::hkdf::HKDF_SHA384_MAX_OUTPUT_LENGTH;

include!("gen/sha384.rs");

fn extract(
    salt: Option<&HkdfSalt>,
    ikm: &HkdfInputKeyMaterial,
) -> Result<HkdfSha384Prk, CryptoError> {
    let (prk, _) = Hkdf::<Sha384>::extract(salt.map(HkdfSalt::as_bytes), ikm.as_bytes());
    // Extract returns a separate PRK copy in addition to the HMAC state.
    // Wipe that copy after transferring it to the typed secret owner.
    let prk = Zeroizing::new(prk);
    HkdfSha384Prk::import(prk.as_ref())
}

fn expand<const N: usize>(
    prk: &HkdfSha384Prk,
    info: &HkdfInfo,
) -> Result<HkdfOutput<N>, CryptoError> {
    let hkdf = Hkdf::<Sha384>::from_prk(prk.as_bytes())
        .map_err(|_| crypto_core::CryptoError::PRIMITIVE_INVALID_KEY)?;
    HkdfOutput::try_fill(|output| {
        hkdf.expand(info.as_bytes(), output)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
    })
}
