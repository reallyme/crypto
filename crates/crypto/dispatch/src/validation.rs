// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::CryptoError;
use codec_multikey::{parse_multikey, validate_key_binding, KeyBindingInput};
use crypto_core::Algorithm;

pub(crate) fn expected_public_key_len(algorithm: Algorithm) -> Result<usize, CryptoError> {
    match algorithm {
        Algorithm::Ed25519 => {
            #[cfg(feature = "ed25519")]
            {
                Ok(32)
            }
            #[cfg(not(feature = "ed25519"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::X25519 => {
            #[cfg(feature = "x25519")]
            {
                Ok(32)
            }
            #[cfg(not(feature = "x25519"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P256 => {
            #[cfg(feature = "p256")]
            {
                Ok(33)
            }
            #[cfg(not(feature = "p256"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P384 => {
            #[cfg(feature = "p384")]
            {
                Ok(crypto_p384::P384_PUBLIC_KEY_COMPRESSED_LEN)
            }
            #[cfg(not(feature = "p384"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P521 => {
            #[cfg(feature = "p521")]
            {
                Ok(crypto_p521::P521_PUBLIC_KEY_COMPRESSED_LEN)
            }
            #[cfg(not(feature = "p521"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::Secp256k1 => {
            #[cfg(feature = "secp256k1")]
            {
                Ok(33)
            }
            #[cfg(not(feature = "secp256k1"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa44 => {
            #[cfg(feature = "ml-dsa-44")]
            {
                Ok(1312)
            }
            #[cfg(not(feature = "ml-dsa-44"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa65 => {
            #[cfg(feature = "ml-dsa-65")]
            {
                Ok(1952)
            }
            #[cfg(not(feature = "ml-dsa-65"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa87 => {
            #[cfg(feature = "ml-dsa-87")]
            {
                Ok(2592)
            }
            #[cfg(not(feature = "ml-dsa-87"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::SlhDsaSha2_128s
        | Algorithm::SlhDsaSha2_128f
        | Algorithm::SlhDsaSha2_192s
        | Algorithm::SlhDsaSha2_192f
        | Algorithm::SlhDsaSha2_256s
        | Algorithm::SlhDsaSha2_256f
        | Algorithm::SlhDsaShake128s
        | Algorithm::SlhDsaShake128f
        | Algorithm::SlhDsaShake192s
        | Algorithm::SlhDsaShake192f
        | Algorithm::SlhDsaShake256s
        | Algorithm::SlhDsaShake256f => {
            #[cfg(feature = "slh-dsa")]
            {
                algorithm
                    .slh_dsa_sizes()
                    .map(|sizes| sizes.public_key)
                    .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlKem512 => {
            #[cfg(feature = "ml-kem-512")]
            {
                Ok(800)
            }
            #[cfg(not(feature = "ml-kem-512"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlKem768 => {
            #[cfg(feature = "ml-kem-768")]
            {
                Ok(1184)
            }
            #[cfg(not(feature = "ml-kem-768"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlKem1024 => {
            #[cfg(feature = "ml-kem-1024")]
            {
                Ok(1568)
            }
            #[cfg(not(feature = "ml-kem-1024"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::XWing768 => {
            #[cfg(feature = "x-wing")]
            {
                Ok(crypto_x_wing::X_WING_768_PUBLIC_KEY_LEN)
            }
            #[cfg(not(feature = "x-wing"))]
            {
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
    }
}

/// Structural validation of a typed public-key binding.
///
/// This performs NO cryptography.
/// It checks:
/// - multikey encoding
/// - codec ↔ algorithm match
/// - key length
pub fn validate_verification_method_multikey(
    algorithm: Algorithm,
    binding_type: &str,
    public_key_multibase: &str,
) -> Result<(), CryptoError> {
    // Check the compiled policy first so disabled algorithms return a stable
    // unsupported error instead of leaking parser-specific validation details.
    let expected_len = expected_public_key_len(algorithm)?;

    let parsed =
        parse_multikey(public_key_multibase).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

    // Validate that the declared binding label is compatible with the key algorithm.
    validate_key_binding(
        KeyBindingInput {
            binding_type,
            algorithm: Some(algorithm.as_str()),
        },
        &parsed,
    )
    .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

    if parsed.public_key().len() != expected_len {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    crate::sec1_identity::validate_compressed_public_key(algorithm, parsed.public_key())?;
    #[cfg(feature = "ed25519")]
    if algorithm == Algorithm::Ed25519
        && crypto_ed25519::validate_public_key_identity(parsed.public_key()).is_err()
    {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    #[cfg(feature = "x25519")]
    if algorithm == Algorithm::X25519 && !crate::x25519_identity::is_canonical(parsed.public_key())
    {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }

    Ok(())
}

include!("gen/validation.rs");
