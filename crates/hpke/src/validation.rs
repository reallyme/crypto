// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "backend-native")]
use crate::constants::{HPKE_KEY_SCHEDULE_LABEL_OVERHEAD, HPKE_LABELED_CONTEXT_LIMIT};
#[cfg(feature = "backend-native")]
use crate::identifiers::{HpkeAeadId, HpkeKdfId};
use crate::identifiers::{HpkeComponentSupport, HpkeKemId, HpkeSuite};
use crate::CryptoError;

include!("gen/kem_parameters.rs");

pub(crate) fn require_executable_suite(suite: HpkeSuite) -> Result<(), CryptoError> {
    if suite.kem.support() != HpkeComponentSupport::Executable {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }

    if suite.kdf.support() != HpkeComponentSupport::Executable {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }

    if suite.aead.support() != HpkeComponentSupport::Executable {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }

    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn require_sealing_suite(suite: HpkeSuite) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    if suite.aead == HpkeAeadId::ExportOnly {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn require_export_suite(suite: HpkeSuite) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    // hpke 0.14's one-stage key schedule uses a fixed internal buffer that is
    // too small for the export-only AEAD's synthetic nonce. Reject this
    // provider combination before setup so untrusted input cannot reach its
    // documented panic path.
    if suite.kdf == HpkeKdfId::Shake256 && suite.aead == HpkeAeadId::ExportOnly {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_public_key(suite: HpkeSuite, public_key: &[u8]) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    if public_key.len() != kem_parameters(suite.kem)?.public_key_len {
        return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }
    #[cfg(any(feature = "kem-x25519", feature = "kem-x448"))]
    if !crate::validate_dh_public_key::has_contributory_dh_public_key(suite.kem, public_key) {
        return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_private_key(
    suite: HpkeSuite,
    private_key: &[u8],
) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    if private_key.len() != kem_parameters(suite.kem)?.private_key_len {
        return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_encapsulated_key(
    suite: HpkeSuite,
    encapsulated_key: &[u8],
) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    if encapsulated_key.len() != kem_parameters(suite.kem)?.encapsulated_key_len {
        return Err(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT);
    }
    #[cfg(any(feature = "kem-x25519", feature = "kem-x448"))]
    if !crate::validate_dh_public_key::has_contributory_dh_public_key(suite.kem, encapsulated_key) {
        return Err(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_ciphertext(suite: HpkeSuite, ciphertext: &[u8]) -> Result<(), CryptoError> {
    require_sealing_suite(suite)?;
    if ciphertext.len() < suite.tag_len() {
        return Err(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_key_schedule_inputs(
    kdf: HpkeKdfId,
    info: &[u8],
    psk_id: &[u8],
) -> Result<(), CryptoError> {
    match kdf {
        // HKDF hashes these inputs independently with LabeledExtract. Applying
        // the one-stage KDF's context bound here rejects valid MLS Welcomes
        // with large inline ratchet trees and is not required by RFC 9180.
        HpkeKdfId::HkdfSha256 | HpkeKdfId::HkdfSha384 | HpkeKdfId::HkdfSha512 => {
            return Ok(());
        }
        HpkeKdfId::Shake256 => {}
        HpkeKdfId::Shake128 | HpkeKdfId::TurboShake128 | HpkeKdfId::TurboShake256 => {
            return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
        }
    }
    // Preserve the backend's documented one-stage key-schedule input bound
    // before it performs infallible 16-bit length conversions.
    let encoded_len = info
        .len()
        .checked_add(psk_id.len())
        .and_then(|length| length.checked_add(HPKE_KEY_SCHEDULE_LABEL_OVERHEAD))
        .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;
    if encoded_len >= HPKE_LABELED_CONTEXT_LIMIT {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    Ok(())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_psk_schedule(
    kdf: HpkeKdfId,
    info: &[u8],
    psk: &crate::HpkePskRef<'_>,
    psk_id: &crate::HpkePskIdRef<'_>,
) -> Result<(), CryptoError> {
    // The one-stage schedule also length-prefixes the PSK itself. Check it
    // separately: it is not included in the info/identifier context budget.
    if kdf == HpkeKdfId::Shake256 && u16::try_from(psk.as_slice().len()).is_err() {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    validate_key_schedule_inputs(kdf, info, psk_id.as_slice())
}

#[cfg(feature = "backend-native")]
pub(crate) fn validate_export_length(
    suite: HpkeSuite,
    output_length: usize,
) -> Result<(), CryptoError> {
    require_executable_suite(suite)?;
    let maximum = match suite.kdf {
        HpkeKdfId::HkdfSha256 => 32_usize
            .checked_mul(255)
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?,
        HpkeKdfId::HkdfSha384 => 48_usize
            .checked_mul(255)
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?,
        HpkeKdfId::HkdfSha512 => 64_usize
            .checked_mul(255)
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?,
        HpkeKdfId::Shake256 => HPKE_LABELED_CONTEXT_LIMIT
            .checked_sub(1)
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?,
        HpkeKdfId::Shake128 | HpkeKdfId::TurboShake128 | HpkeKdfId::TurboShake256 => {
            return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
        }
    };
    if output_length == 0 || output_length > maximum {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    Ok(())
}
