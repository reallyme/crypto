// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;

/// Length in bytes of an ES256 JOSE signature (`r || s`).
pub use crypto_core::contract_constants::p256::P256_ECDSA_JOSE_SIGNATURE_LEN;

pub(crate) const SCALAR_LEN: usize = crypto_core::contract_constants::p256::P256_SECRET_KEY_LEN;

// The P-256 subgroup order from FIPS 186-5. JOSE transcoding remains available
// without a native provider feature, so scalar validation cannot depend on the
// optional `p256` backend. Signature scalars are public, making an ordinary
// big-endian comparison appropriate here.
pub(crate) const P256_CURVE_ORDER: [u8; SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

include!("gen/signature_transcode.rs");

pub(crate) fn signature_encoding_error() -> CryptoError {
    crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE
}

pub(crate) fn validate_scalar(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() != SCALAR_LEN
        || bytes.iter().all(|byte| *byte == 0)
        || bytes >= P256_CURVE_ORDER.as_slice()
    {
        return Err(signature_encoding_error());
    }
    Ok(())
}
