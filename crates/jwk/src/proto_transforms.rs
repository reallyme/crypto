// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Existing raw-key encoders with protected metadata and result ownership.

use crate::proto_options::ProtectedJwk;
use crate::{Jwk, JwkOptions};
use buffa::MessageField;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPublicKeyToJcsResult, CryptoPublicKeyToJwkRequest, CryptoPublicKeyToJwkResult,
    KeyAlgorithm, PublicJwk,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

include!("gen/transforms.rs");

fn encode_jcs(jwk: &Jwk) -> Result<CryptoPublicKeyToJcsResult, CryptoError> {
    let mut canonical = Zeroizing::new(crate::canonicalize_jwk::canonicalize_jwk(jwk)?);
    u32::try_from(canonical.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
    Ok(CryptoPublicKeyToJcsResult {
        canonical_jcs: core::mem::take(&mut *canonical).into_bytes().into(),
    })
}

impl<'a> TryFrom<&'a CryptoPublicKeyToJwkRequest> for PublicKeyToJwkInputs<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoPublicKeyToJwkRequest) -> Result<Self, Self::Error> {
        let algorithm = value
            .algorithm
            .as_known()
            .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
        let encode = encoder(algorithm)?;
        u32::try_from(value.public_key.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let options = JwkOptions::try_from(
            value
                .options
                .as_option()
                .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        Ok(Self {
            encode,
            public_key: &value.public_key,
            options,
        })
    }
}
