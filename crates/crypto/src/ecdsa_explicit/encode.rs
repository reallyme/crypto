// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{CryptoError, EcdsaCurve, EcdsaEncoding};

// Two sign octets, two INTEGER headers and the widest SEQUENCE length header.
const MAX_DER_OVERHEAD: usize = crypto_core::contract_constants::ecdsa_explicit::MAX_DER_OVERHEAD;
const DER_PAIR_DEPTH: usize = crypto_core::contract_constants::ecdsa_explicit::DER_PAIR_DEPTH;
const DER_PAIR_ELEMENTS: usize = crypto_core::contract_constants::ecdsa_explicit::DER_PAIR_ELEMENTS;

// Codec admits canonical syntax. The selected backend then validates
// both magnitudes without normalizing S or allocating a second encoding.
pub(super) fn decode_der(curve: EcdsaCurve, signature: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let SignatureLengths {
        width,
        fixed: output_len,
        maximum,
    } = validate_length(curve, signature, EcdsaEncoding::Der)?;
    let limits = codec_der::der::DerLimits::new(maximum, DER_PAIR_DEPTH, DER_PAIR_ELEMENTS, width)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    let pair = codec_der::der::decode_unsigned_integer_pair(signature, limits)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    let mut fixed = Vec::new();
    fixed
        .try_reserve_exact(output_len)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    fixed.resize(output_len, 0);
    for (end, magnitude) in [(width, pair.first()), (output_len, pair.second())] {
        let start = end
            .checked_sub(magnitude.len())
            .ok_or(CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
        fixed
            .get_mut(start..end)
            .ok_or(CryptoError::PRIMITIVE_INVALID_SIGNATURE)?
            .copy_from_slice(magnitude);
    }
    Ok(fixed)
}

pub(super) fn copy_der(bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

pub(super) struct SignatureLengths {
    width: usize,
    fixed: usize,
    maximum: usize,
}

pub(super) fn validate_length(
    curve: EcdsaCurve,
    bytes: &[u8],
    encoding: EcdsaEncoding,
) -> Result<SignatureLengths, CryptoError> {
    const MIN_DER_SIGNATURE_LEN: usize = 8;
    let width = curve.scalar_len()?;
    let fixed = width
        .checked_mul(2)
        .ok_or(CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    let maximum = fixed
        .checked_add(MAX_DER_OVERHEAD)
        .ok_or(CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    let valid = match encoding {
        EcdsaEncoding::FixedWidth => bytes.len() == fixed,
        EcdsaEncoding::Der => (MIN_DER_SIGNATURE_LEN..=maximum).contains(&bytes.len()),
    };
    if !valid {
        return Err(CryptoError::PRIMITIVE_INVALID_SIGNATURE);
    }
    Ok(SignatureLengths {
        width,
        fixed,
        maximum,
    })
}

pub(super) fn encode(
    curve: EcdsaCurve,
    der: Vec<u8>,
    encoding: EcdsaEncoding,
) -> Result<Vec<u8>, CryptoError> {
    match encoding {
        EcdsaEncoding::Der => Ok(der),
        EcdsaEncoding::FixedWidth => super::der_to_fixed(curve, &der),
    }
}
