// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation and extraction of canonical public-key bytes from JWK values.

use codec_base64url::base64url_to_bytes;
#[cfg(any(feature = "native", feature = "wasm"))]
use crypto_p256::decompress_public_key as decompress_p256_public_key;
#[cfg(any(feature = "native", feature = "wasm"))]
use crypto_secp256k1::decompress_secp256k1_public_key;
use zeroize::Zeroizing;

use super::{AkpJwk, EcJwk, OkpJwk};
use crate::pq::slh_dsa_algorithm;
use crate::CryptoError;

include!("../gen/key_profiles.rs");

const BASE64URL_LEN_32_BYTES: usize = 43;

pub(super) fn akp_public_key_bytes(akp: &AkpJwk) -> Result<Vec<u8>, CryptoError> {
    if akp.kty != "AKP" {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    decode_akp_public_key(&akp.alg, akp.use_.as_deref(), &akp.public_key)
}

pub(super) fn okp_public_key_bytes(okp: &OkpJwk) -> Result<Vec<u8>, CryptoError> {
    if okp.kty != "OKP" {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    let invalid_error = CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY;
    let (expected_alg, expected_use) =
        okp_profile(&okp.crv).ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if okp
        .alg
        .as_deref()
        .is_some_and(|value| value != expected_alg)
    {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    if okp
        .use_
        .as_deref()
        .is_some_and(|value| value != expected_use)
    {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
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
        return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }
    Ok(core::mem::take(&mut *public_key))
}

pub(super) fn ec_public_key_bytes(ec: &EcJwk) -> Result<Vec<u8>, CryptoError> {
    if ec.kty != "EC" {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    let invalid_error = CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY;
    let (alg, expected_use) =
        ec_profile(&ec.crv).ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if ec.alg.as_deref().is_some_and(|value| value != alg) {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    if ec
        .use_
        .as_deref()
        .is_some_and(|value| value != expected_use)
    {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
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

    #[cfg(not(any(feature = "native", feature = "wasm")))]
    {
        let _ = compressed;
        return Err(CryptoError::PROVIDER_UNSUPPORTED_BACKEND);
    }

    #[cfg(any(feature = "native", feature = "wasm"))]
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
            _ => return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
        };
        Ok(core::mem::take(&mut *compressed))
    }
}

pub(crate) fn decode_akp_public_key(
    alg: &str,
    usage: Option<&str>,
    encoded: &str,
) -> Result<Vec<u8>, CryptoError> {
    let (expected_len, expected_use) = akp_profile(alg)
        .or_else(|| {
            slh_dsa_algorithm(alg)
                .and_then(crypto_core::Algorithm::slh_dsa_sizes)
                .map(|sizes| (sizes.public_key, "sig"))
        })
        .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if usage.is_some_and(|value| value != expected_use) {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    // Unpadded base64url takes ceil(4 * bytes / 3) characters.
    let expected_encoded_len = expected_len
        .checked_mul(4)
        .and_then(|len| len.checked_add(2))
        .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?
        / 3;
    let bytes = decode_fixed_public_key(
        encoded,
        expected_encoded_len,
        expected_len,
        CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY,
    )?;
    validate_akp_public_key(alg, &bytes)?;
    Ok(bytes)
}

const ML_KEM_MODULUS: u16 = 3329;
const ML_KEM_POLYNOMIAL_BYTES: usize = 384;

fn is_valid_ml_kem_encapsulation_key(bytes: &[u8], rank: usize) -> bool {
    let Some(t_bytes_len) = rank.checked_mul(ML_KEM_POLYNOMIAL_BYTES) else {
        return false;
    };
    let Some(t_bytes) = bytes.get(..t_bytes_len) else {
        return false;
    };
    // FIPS 203 §7.2 encapsulation key modulus check: every 12-bit coefficient
    // in ByteDecode_12(ek[..384*k]) must be strictly less than q = 3329.
    let (chunks, remainder) = t_bytes.as_chunks::<3>();
    remainder.is_empty()
        && chunks.iter().all(|&[b0, b1, b2]| {
            let low = u16::from(b0) | ((u16::from(b1) & 0x0f) << 8);
            let high = (u16::from(b1) >> 4) | (u16::from(b2) << 4);
            low < ML_KEM_MODULUS && high < ML_KEM_MODULUS
        })
}

pub(crate) fn validate_akp_public_key(alg: &str, bytes: &[u8]) -> Result<(), CryptoError> {
    let valid = match alg {
        "ML-KEM-512" => is_valid_ml_kem_encapsulation_key(bytes, 2),
        "ML-KEM-768" => is_valid_ml_kem_encapsulation_key(bytes, 3),
        "ML-KEM-1024" => is_valid_ml_kem_encapsulation_key(bytes, 4),
        "X-Wing-768" => {
            bytes.len() == 1216
                && is_valid_ml_kem_encapsulation_key(&bytes[..1184], 3)
                && crate::x25519::is_canonical_identity(&bytes[1184..1216])
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    }
}

fn decode_fixed_public_key(
    encoded: &str,
    expected_encoded_len: usize,
    expected_decoded_len: usize,
    invalid_error: CryptoError,
) -> Result<Vec<u8>, CryptoError> {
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
