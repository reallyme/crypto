// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::provider::ProviderOperation;
#[cfg(any(
    feature = "ed25519",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
))]
use crate::traits::SignatureAlgorithm;
use crate::AlgorithmError;
use crypto_core::Algorithm;

/// Sign `msg` with `secret` under the selected signature algorithm,
/// returning the detached signature bytes.
///
/// The crate README contains the compile-checked signature example so test
/// code remains separate from this production implementation.
pub fn sign(alg: Algorithm, secret: &[u8], msg: &[u8]) -> SignatureResult {
    let _decision = crate::provider::require_provider(ProviderOperation::Sign, alg)?;
    #[cfg(not(any(
        feature = "ed25519",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "secp256k1",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87"
    )))]
    let _ = (secret, msg);

    match alg {
        Algorithm::Ed25519 => {
            #[cfg(feature = "ed25519")]
            {
                crate::algorithms::ed25519::Ed25519Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "ed25519"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P256 => {
            #[cfg(feature = "p256")]
            {
                crate::algorithms::p256::P256Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "p256"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P384 => {
            #[cfg(feature = "p384")]
            {
                crate::algorithms::p384::P384Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "p384"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P521 => {
            #[cfg(feature = "p521")]
            {
                crate::algorithms::p521::P521Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "p521"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::Secp256k1 => {
            #[cfg(feature = "secp256k1")]
            {
                crate::algorithms::secp256k1::Secp256k1Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "secp256k1"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa44 => {
            #[cfg(feature = "ml-dsa-44")]
            {
                crate::algorithms::ml_dsa_44::MlDsa44Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "ml-dsa-44"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa65 => {
            #[cfg(feature = "ml-dsa-65")]
            {
                crate::algorithms::ml_dsa_65::MlDsa65Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "ml-dsa-65"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa87 => {
            #[cfg(feature = "ml-dsa-87")]
            {
                crate::algorithms::ml_dsa_87::MlDsa87Algo::sign(secret, msg)
            }
            #[cfg(not(feature = "ml-dsa-87"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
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
            #[cfg(all(feature = "slh-dsa", any(feature = "native", feature = "wasm")))]
            {
                crypto_slh_dsa::sign(alg, secret, msg)
            }
            #[cfg(not(all(feature = "slh-dsa", any(feature = "native", feature = "wasm"))))]
            {
                let _ = (secret, msg);
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        _ => Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

/// Verify a detached signature.
///
/// Fails closed: a signature that does not verify is an
/// [`AlgorithmError::PRIMITIVE_INVALID_SIGNATURE`] error, never a boolean, so a
/// forgotten result check cannot be mistaken for success.
///
/// The crate README contains the compile-checked fail-closed verification
/// example so test code remains separate from this production implementation.
pub fn verify(alg: Algorithm, public: &[u8], msg: &[u8], sig: &[u8]) -> VerificationResult {
    let _decision = crate::provider::require_provider(ProviderOperation::Verify, alg)?;
    #[cfg(not(any(
        feature = "ed25519",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "secp256k1",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87"
    )))]
    let _ = (public, msg, sig);

    match alg {
        Algorithm::Ed25519 => {
            #[cfg(feature = "ed25519")]
            {
                crate::algorithms::ed25519::Ed25519Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "ed25519"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P256 => {
            #[cfg(feature = "p256")]
            {
                crate::algorithms::p256::P256Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "p256"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P384 => {
            #[cfg(feature = "p384")]
            {
                crate::algorithms::p384::P384Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "p384"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::P521 => {
            #[cfg(feature = "p521")]
            {
                crate::algorithms::p521::P521Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "p521"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::Secp256k1 => {
            #[cfg(feature = "secp256k1")]
            {
                crate::algorithms::secp256k1::Secp256k1Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "secp256k1"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa44 => {
            #[cfg(feature = "ml-dsa-44")]
            {
                crate::algorithms::ml_dsa_44::MlDsa44Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "ml-dsa-44"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa65 => {
            #[cfg(feature = "ml-dsa-65")]
            {
                crate::algorithms::ml_dsa_65::MlDsa65Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "ml-dsa-65"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        Algorithm::MlDsa87 => {
            #[cfg(feature = "ml-dsa-87")]
            {
                crate::algorithms::ml_dsa_87::MlDsa87Algo::verify(public, msg, sig)
            }
            #[cfg(not(feature = "ml-dsa-87"))]
            {
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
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
            #[cfg(all(feature = "slh-dsa", any(feature = "native", feature = "wasm")))]
            {
                crypto_slh_dsa::verify(alg, public, msg, sig)
            }
            #[cfg(not(all(feature = "slh-dsa", any(feature = "native", feature = "wasm"))))]
            {
                let _ = (public, msg, sig);
                Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
            }
        }
        _ => Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

include!("../gen/signature.rs");
