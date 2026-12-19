// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Existing multikey transforms with protected identifiers and JWK owners.

use buffa::MessageField;
use crypto_core::CryptoError;
#[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
use crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::public_jwk::Key;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoJwkToMultikeyRequest, CryptoJwkToMultikeyResult, CryptoMultikeyToJwkRequest,
    CryptoMultikeyToJwkResult, PublicJwk,
};
use envelopes_jwk::{proto_options::ProtectedJwk, JwkOptions};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("gen/transforms.rs");

fn encode_multikey(jwk: &envelopes_jwk::Jwk) -> Result<CryptoJwkToMultikeyResult, CryptoError> {
    let mut encoded = Zeroizing::new(crate::jwk_to_multikey(jwk)?);
    u32::try_from(encoded.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
    Ok(CryptoJwkToMultikeyResult {
        multikey: core::mem::take(&mut *encoded).into_bytes().into(),
    })
}

impl TryFrom<&CryptoJwkToMultikeyRequest> for JwkToMultikeyInputs {
    type Error = CryptoError;
    fn try_from(value: &CryptoJwkToMultikeyRequest) -> Result<Self, Self::Error> {
        let jwk = value
            .jwk
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        if matches!(jwk.key.as_ref(), Some(Key::Ec(_))) {
            // Keep this adapter's own native gate even if a sibling enables
            // the JWK dependency's backend through Cargo feature unification.
            return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
        }
        Ok(Self {
            jwk: ProtectedJwk::try_from(jwk)?,
        })
    }
}

impl<'a> TryFrom<&'a CryptoMultikeyToJwkRequest> for MultikeyToJwkInputs<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoMultikeyToJwkRequest) -> Result<Self, Self::Error> {
        u32::try_from(value.multikey.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let text = core::str::from_utf8(&value.multikey)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_ENCODING)?;
        let options = JwkOptions::try_from(
            value
                .options
                .as_option()
                .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        Ok(Self {
            multikey: text,
            options,
        })
    }
}
