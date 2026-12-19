// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for raw-key signature operations.

use crypto_core::Algorithm;
use zeroize::Zeroizing;

use crate::operations::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/signature_keypair.rs");

include!("../gen/signature_signatures.rs");

/// Signs `message` with raw secret material.
pub fn sign(algorithm: Algorithm, secret_key: &[u8], message: &[u8]) -> SignResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureSign);
    ensure_supported_signature_algorithm(algorithm)?;
    crypto_dispatch::sign(algorithm, secret_key, message)
}

/// Verifies `signature` against `message` and `public_key`.
pub fn verify(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> VerifyResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureVerify);
    ensure_supported_signature_algorithm(algorithm)?;
    crypto_dispatch::verify(algorithm, public_key, message, signature)
}

/// Normalizes a canonical DER-encoded P-256 signature to low-S form.
#[cfg(feature = "p256")]
pub fn normalize_p256_ecdsa_der_low_s(signature: &[u8]) -> NormalizeP256EcdsaDerLowSResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureEncoding);
    crypto_p256::normalize_p256_ecdsa_der_low_s(signature)
}

/// Normalizes an exact 64-byte P-256 JOSE `r || s` signature to low-S form.
#[cfg(feature = "p256")]
pub fn normalize_p256_ecdsa_jose_low_s(signature: &[u8]) -> NormalizeP256EcdsaJoseLowSResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureEncoding);
    crypto_p256::normalize_p256_ecdsa_jose_signature_low_s(signature)
}

/// Generates a BIP-340 keypair with an x-only public key.
pub fn generate_bip340_key_pair() -> GenerateBip340KeyPairResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureKeyGeneration);
    #[cfg(all(feature = "secp256k1", any(feature = "native", feature = "wasm")))]
    {
        let key_pair = generate_key_pair(Algorithm::Secp256k1)?;
        let public_key = derive_bip340_public_key(&key_pair.secret_key)?;
        Ok(SignatureKeyPair {
            public_key,
            secret_key: key_pair.secret_key,
        })
    }

    #[cfg(not(all(feature = "secp256k1", any(feature = "native", feature = "wasm"))))]
    {
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

/// Reconstructs a BIP-340 keypair from a validated secp256k1 secret scalar.
pub fn derive_bip340_key_pair(secret_key: &[u8]) -> DeriveBip340KeyPairResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureKeyDerivation);
    let public_key = derive_bip340_public_key(secret_key)?;
    let mut owned = Zeroizing::new(Vec::new());
    owned
        .try_reserve_exact(secret_key.len())
        .map_err(|_| OperationError::BACKEND_INTERNAL)?;
    owned.extend_from_slice(secret_key);
    Ok(SignatureKeyPair {
        public_key,
        secret_key: owned,
    })
}

/// Derives a BIP-340 x-only public key from a secp256k1 secret scalar.
pub fn derive_bip340_public_key(secret_key: &[u8]) -> DeriveBip340PublicKeyResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureKeyDerivation);
    #[cfg(all(feature = "secp256k1", any(feature = "native", feature = "wasm")))]
    {
        crypto_secp256k1::derive_bip340_schnorr_public_key(secret_key)
    }

    #[cfg(not(all(feature = "secp256k1", any(feature = "native", feature = "wasm"))))]
    {
        let _ = secret_key;
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

/// Signs a 32-byte BIP-340 message with explicit 32-byte auxiliary randomness.
pub fn sign_bip340(secret_key: &[u8], message32: &[u8], aux_rand32: &[u8]) -> SignBip340Result {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureSign);
    #[cfg(all(feature = "secp256k1", any(feature = "native", feature = "wasm")))]
    {
        crypto_secp256k1::sign_bip340_schnorr(secret_key, message32, aux_rand32)
    }

    #[cfg(not(all(feature = "secp256k1", any(feature = "native", feature = "wasm"))))]
    {
        let _ = (secret_key, message32, aux_rand32);
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

/// Verifies a BIP-340 Schnorr signature over a 32-byte message.
pub fn verify_bip340(
    signature: &[u8],
    message32: &[u8],
    public_key_xonly: &[u8],
) -> VerifyBip340Result {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureVerify);
    #[cfg(all(feature = "secp256k1", any(feature = "native", feature = "wasm")))]
    {
        crypto_secp256k1::verify_bip340_schnorr(signature, message32, public_key_xonly)
    }

    #[cfg(not(all(feature = "secp256k1", any(feature = "native", feature = "wasm"))))]
    {
        let _ = (signature, message32, public_key_xonly);
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

include!("../gen/rsa_verification.rs");

fn ensure_supported_signature_algorithm(algorithm: Algorithm) -> Result<(), OperationError> {
    if algorithm.is_signature() {
        Ok(())
    } else {
        Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

/// Verifies DER ECDSA over an externally selected SHA-256/384/512 digest with
/// PKI high-S interoperability. Device low-S verification remains a separate API.
pub fn verify_ecdsa_digest_der(
    algorithm: Algorithm,
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> VerifyEcdsaDigestDerResult {
    let _policy = bind_operation_policy(SecretMaterialOperation::SignatureVerify);
    match algorithm {
        #[cfg(all(feature = "p256", any(feature = "native", feature = "wasm")))]
        Algorithm::P256 => {
            crypto_p256::verify_p256_digest_der_interoperable(public_key, digest, signature)
        }
        #[cfg(all(feature = "p384", any(feature = "native", feature = "wasm")))]
        Algorithm::P384 => {
            crypto_p384::verify_p384_digest_der_interoperable(public_key, digest, signature)
        }
        _ => {
            let _ = (public_key, digest, signature);
            Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }
}
