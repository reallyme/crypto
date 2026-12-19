// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use hkdf::Hkdf;
#[cfg(feature = "sha3")]
use hkdf::SimpleHkdf;
use sha2::{Sha256, Sha384, Sha512};
#[cfg(feature = "sha3")]
use sha3::Sha3_256;

use crate::material::{HkdfInfo, HkdfInputKeyMaterial, HkdfOutput, HkdfSalt};
use crate::policy::{DomainKeyPurpose, DomainTag, HkdfSuite};

include!("gen/derive_requests.rs");

include!("gen/provider.rs");

fn validate_request<const N: usize>(request: &DeriveRequest<'_>) -> Result<(), CryptoError> {
    request.ikm.validate()?;
    if request.ikm.as_bytes().is_empty() {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }

    request.info.validate()?;
    if let Some(salt) = request.salt {
        salt.validate()?;
    }
    if N < crypto_core::contract_constants::hkdf::HKDF_MIN_OUTPUT_LENGTH {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    Ok(())
}

fn derive_checked<const N: usize>(
    request: &DeriveRequest<'_>,
    block_length: usize,
    expand: impl FnOnce(&DeriveRequest<'_>, &mut [u8]) -> Result<(), CryptoError>,
) -> Result<HkdfOutput<N>, CryptoError> {
    // The counter is one octet. Reject impossible lengths before extracting
    // any key material, including on backends that only check at expansion.
    let maximum = block_length
        .checked_mul(usize::from(u8::MAX))
        .ok_or(CryptoError::BACKEND_INTERNAL)?;
    if N > maximum {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    let mut output = HkdfOutput::from_array([0u8; N]);
    expand(request, output.as_mut_bytes())?;
    Ok(output)
}

fn expand_sha2_256(request: &DeriveRequest<'_>, output: &mut [u8]) -> Result<(), CryptoError> {
    Hkdf::<Sha256>::new(request.salt.map(HkdfSalt::as_bytes), request.ikm.as_bytes())
        .expand(request.info.as_bytes(), output)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}

fn expand_sha2_384(request: &DeriveRequest<'_>, output: &mut [u8]) -> Result<(), CryptoError> {
    Hkdf::<Sha384>::new(request.salt.map(HkdfSalt::as_bytes), request.ikm.as_bytes())
        .expand(request.info.as_bytes(), output)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}

#[cfg(feature = "sha3")]
fn expand_sha3_256(request: &DeriveRequest<'_>, output: &mut [u8]) -> Result<(), CryptoError> {
    SimpleHkdf::<Sha3_256>::new(request.salt.map(HkdfSalt::as_bytes), request.ikm.as_bytes())
        .expand(request.info.as_bytes(), output)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}

/// Derive a 32-byte domain-separated key using SHA3-256 HKDF.
///
/// Builds the `info` as `reallyme/crypto/hkdf/v1/<purpose>/<domain_tag>` and
/// expands it; errors on length overflow or an underlying HKDF failure.
/// Returns [`CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM`] unless the crate's `sha3` feature is
/// enabled.
pub fn derive_domain_key_32(
    ikm: &HkdfInputKeyMaterial,
    salt: Option<&HkdfSalt>,
    purpose: DomainKeyPurpose,
    domain_tag: &DomainTag,
) -> Result<
    HkdfOutput<{ crypto_core::contract_constants::hkdf::HKDF_DOMAIN_KEY_LENGTH }>,
    CryptoError,
> {
    const PREFIX: &[u8] = b"reallyme/crypto/hkdf/v1/";
    const SEPARATOR: &[u8] = b"/";

    // An explicitly cleared tag must never select an unscoped key.
    DomainTag::validate(domain_tag.as_bytes())?;
    let capacity = PREFIX
        .len()
        .checked_add(purpose.as_bytes().len())
        .and_then(|value| value.checked_add(SEPARATOR.len()))
        .and_then(|value| value.checked_add(domain_tag.as_bytes().len()))
        .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;

    let mut info = Vec::new();
    info.try_reserve_exact(capacity)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    info.extend_from_slice(PREFIX);
    info.extend_from_slice(purpose.as_bytes());
    info.extend_from_slice(SEPARATOR);
    info.extend_from_slice(domain_tag.as_bytes());

    let hkdf_info = HkdfInfo::from_vec(info);
    derive::<{ crypto_core::contract_constants::hkdf::HKDF_DOMAIN_KEY_LENGTH }>(&DeriveRequest {
        suite: HkdfSuite::Sha3_256,
        ikm,
        salt,
        info: &hkdf_info,
    })
}

#[cfg(test)]
#[path = "derive_tests.rs"]
mod tests;
