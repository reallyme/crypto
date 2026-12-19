// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;

/// Length in bytes of an ES256K JOSE signature (`r || s`).
pub use crypto_core::contract_constants::secp256k1::SECP256K1_ECDSA_JOSE_SIGNATURE_LEN;

const SCALAR_LEN: usize = crypto_core::contract_constants::secp256k1::SECP256K1_SECRET_KEY_LEN;

// The secp256k1 subgroup order from SEC 2. JOSE transcoding remains available
// without a native provider feature, so scalar validation cannot depend on the
// optional `k256` backend. Signature scalars are public, making an ordinary
// big-endian comparison appropriate here.
const SECP256K1_CURVE_ORDER: [u8; SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

include!("gen/signature_transcode.rs");

fn signature_encoding_error() -> CryptoError {
    crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE
}

fn validate_scalar(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() != SCALAR_LEN
        || bytes.iter().all(|byte| *byte == 0)
        || bytes >= SECP256K1_CURVE_ORDER.as_slice()
    {
        return Err(signature_encoding_error());
    }
    Ok(())
}
