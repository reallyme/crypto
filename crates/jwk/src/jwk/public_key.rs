// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation and extraction of canonical public-key bytes from JWK values.

use codec_base64url::base64url_to_bytes;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use crypto_p256::decompress_public_key as decompress_p256_public_key;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use crypto_secp256k1::decompress_public_key as decompress_secp256k1_public_key;
use zeroize::Zeroizing;

use super::{EcJwk, Jwk, OkpJwk};
use crate::pq::slh_dsa_algorithm;
use crate::JwtError;

const BASE64URL_LEN_32_BYTES: usize = 43;

/// Extract the canonical ReallyMe public-key bytes from a supported JWK.
pub fn public_key_bytes_from_jwk(jwk: &Jwk) -> Result<Vec<u8>, JwtError> {
    match jwk {
        Jwk::Okp(okp) => okp_public_key_bytes(okp),
        Jwk::Ec(ec) => ec_public_key_bytes(ec),
        Jwk::Akp(akp) => {
            if akp.kty != "AKP" {
                return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
            }
            decode_akp_public_key(&akp.alg, akp.use_.as_deref(), &akp.public_key)
        }
    }
}

fn okp_public_key_bytes(okp: &OkpJwk) -> Result<Vec<u8>, JwtError> {
    if okp.kty != "OKP" {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    let (invalid_error, expected_alg, expected_use) = match okp.crv.as_str() {
        "Ed25519" => (JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, "EdDSA", "sig"),
        "X25519" => (JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, "ECDH-ES", "enc"),
        _ => return Err(JwtError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    if okp
        .alg
        .as_deref()
        .is_some_and(|value| value != expected_alg)
    {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    if okp
        .use_
        .as_deref()
        .is_some_and(|value| value != expected_use)
    {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    let mut public_key = Zeroizing::new(decode_fixed_public_key(
        &okp.x,
        BASE64URL_LEN_32_BYTES,
        32,
        invalid_error,
    )?);
    if okp.crv == "Ed25519" {
        crypto_ed25519::validate_public_key_identity(&public_key)
            .map_err(crate::error::public_key_error)?;
    }
    if okp.crv == "X25519" && !crate::x25519::is_canonical_identity(&public_key) {
        return Err(JwtError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }
    Ok(core::mem::take(&mut *public_key))
}

fn ec_public_key_bytes(ec: &EcJwk) -> Result<Vec<u8>, JwtError> {
    if ec.kty != "EC" {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    let (invalid_error, alg) = match ec.crv.as_str() {
        "P-256" => (JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, "ES256"),
        "secp256k1" => (JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, "ES256K"),
        _ => return Err(JwtError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    if ec.alg.as_deref().is_some_and(|value| value != alg) {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    if ec.use_.as_deref().is_some_and(|value| value != "sig") {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    let x = Zeroizing::new(decode_fixed_public_key(
        &ec.x,
        BASE64URL_LEN_32_BYTES,
        32,
        invalid_error,
    )?);
    let y = Zeroizing::new(decode_fixed_public_key(
        &ec.y,
        BASE64URL_LEN_32_BYTES,
        32,
        invalid_error,
    )?);
    let last_y = y.last().copied().ok_or(invalid_error)?;
    let prefix = if last_y & 1 == 0 { 0x02 } else { 0x03 };
    let mut compressed = Zeroizing::new(Vec::with_capacity(33));
    compressed.push(prefix);
    compressed.extend_from_slice(&x);

    #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
    {
        let _ = compressed;
        return Err(JwtError::PROVIDER_UNSUPPORTED_BACKEND);
    }

    #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
    {
        match ec.crv.as_str() {
            "P-256" => {
                let validated_sec1 = Zeroizing::new(
                    decompress_p256_public_key(&compressed)
                        .map_err(crate::error::public_key_error)?,
                );
                if validated_sec1.len() != 65
                    || validated_sec1.first().copied() != Some(0x04)
                    || validated_sec1.get(1..33) != Some(x.as_slice())
                    || validated_sec1.get(33..65) != Some(y.as_slice())
                {
                    return Err(invalid_error);
                }
            }
            "secp256k1" => {
                let (validated_x, validated_y) = decompress_secp256k1_public_key(&compressed)
                    .map_err(crate::error::public_key_error)?;
                let validated_x = Zeroizing::new(validated_x);
                let validated_y = Zeroizing::new(validated_y);
                if validated_x.as_slice() != x.as_slice() || validated_y.as_slice() != y.as_slice()
                {
                    return Err(invalid_error);
                }
            }
            _ => return Err(JwtError::PROVIDER_UNSUPPORTED_ALGORITHM),
        };
        Ok(core::mem::take(&mut *compressed))
    }
}

pub(crate) fn decode_akp_public_key(
    alg: &str,
    usage: Option<&str>,
    encoded: &str,
) -> Result<Vec<u8>, JwtError> {
    let (expected_len, expected_use) = match alg {
        "ML-DSA-44" => (1312, "sig"),
        "ML-DSA-65" => (1952, "sig"),
        "ML-DSA-87" => (2592, "sig"),
        "ML-KEM-512" => (800, "enc"),
        "ML-KEM-768" => (1184, "enc"),
        "ML-KEM-1024" => (1568, "enc"),
        "X-Wing-768" => (1216, "enc"),
        label => {
            let sizes = slh_dsa_algorithm(label)
                .and_then(crypto_core::Algorithm::slh_dsa_sizes)
                .ok_or(JwtError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
            (sizes.public_key, "sig")
        }
    };
    if usage.is_some_and(|value| value != expected_use) {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    // Unpadded base64url takes ceil(4 * bytes / 3) characters.
    let expected_encoded_len = expected_len
        .checked_mul(4)
        .and_then(|len| len.checked_add(2))
        .ok_or(JwtError::PRIMITIVE_INVALID_LENGTH)?
        / 3;
    decode_fixed_public_key(
        encoded,
        expected_encoded_len,
        expected_len,
        JwtError::PRIMITIVE_INVALID_PUBLIC_KEY,
    )
}

fn decode_fixed_public_key(
    encoded: &str,
    expected_encoded_len: usize,
    expected_decoded_len: usize,
    invalid_error: JwtError,
) -> Result<Vec<u8>, JwtError> {
    // Reject before decoding so an oversized public member cannot trigger a
    // second attacker-proportional allocation in the codec boundary.
    if encoded.len() != expected_encoded_len {
        return Err(invalid_error);
    }
    let mut public_key = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| invalid_error)?);
    if public_key.len() != expected_decoded_len {
        return Err(invalid_error);
    }
    Ok(core::mem::take(&mut *public_key))
}
