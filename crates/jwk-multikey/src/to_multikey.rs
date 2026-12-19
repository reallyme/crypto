// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_multikey::encode_multikey;
use envelopes_jwk::Jwk;
use zeroize::Zeroizing;

use crate::JwkMultikeyError;

include!("gen/encode_key.rs");

/// Encode the validated public-key bytes using their registered multicodec.
/// Optional JOSE metadata is not carried by the multikey representation.
pub fn jwk_to_multikey(jwk: &Jwk) -> JwkToMultikeyResult {
    let codec_name = codec_name(jwk)?;

    // The JWK crate owns key-shape, metadata, length, and exact-coordinate
    // validation. Reusing that boundary prevents this adapter from drifting
    // into a second envelope parser with weaker policy.
    let public_key = Zeroizing::new(jwk.public_key_bytes()?);
    // The codec receives a fixed reviewed name and already validated public
    // bytes. A rejection here is a trusted table/output invariant failure.
    encode_multikey(codec_name, &public_key).map_err(|_| JwkMultikeyError::BACKEND_INTERNAL)
}
