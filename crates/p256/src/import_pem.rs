// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_pem::{decode_pem, PemDecodePolicy, PemLabel};
use crypto_core::{sec1_encodings, CryptoError};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::der::Decode;
use p256::pkcs8::spki::SubjectPublicKeyInfoRef;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use p256::{PublicKey, SecretKey};
use zeroize::Zeroizing;

const P256_SECRET_KEY_LEN: usize = crypto_core::contract_constants::p256::P256_SECRET_KEY_LEN;
const P256_PUBLIC_KEY_COMPRESSED_LEN: usize =
    crypto_core::contract_constants::p256::P256_PUBLIC_KEY_COMPRESSED_LEN;
const P256_MAX_KEY_DER_LEN: usize = crypto_core::contract_constants::p256::P256_MAX_KEY_DER_LEN;
const P256_MAX_KEY_PEM_LEN: usize = crypto_core::contract_constants::p256::P256_MAX_KEY_PEM_LEN;

include!("gen/container_signatures.rs");

/// Import a P-256 private scalar from PKCS#8 DER.
pub fn private_key_from_pkcs8_der(der: &[u8]) -> Result<ImportedScalar, CryptoError> {
    crypto_core::with_sensitive_stack(|| {
        validate_der_input(der)?;
        let secret_key =
            SecretKey::from_pkcs8_der(der).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        secret_key_to_scalar(secret_key)
    })
}

/// Import a P-256 private scalar from SEC1 ECPrivateKey DER.
pub fn private_key_from_sec1_der(der: &[u8]) -> Result<ImportedScalar, CryptoError> {
    crypto_core::with_sensitive_stack(|| {
        validate_der_input(der)?;
        let secret_key =
            SecretKey::from_sec1_der(der).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        secret_key_to_scalar(secret_key)
    })
}

/// Import a compressed P-256 SEC1 public key from SPKI DER.
pub fn public_key_from_spki_der(
    der: &[u8],
) -> Result<[u8; P256_PUBLIC_KEY_COMPRESSED_LEN], CryptoError> {
    validate_der_input(der)?;
    let spki =
        SubjectPublicKeyInfoRef::from_der(der).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    if !sec1_encodings::p256(spki.subject_public_key.raw_bytes()) {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    let public_key =
        PublicKey::from_public_key_der(der).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    public_key_to_compressed(public_key)
}

/// Import a P-256 private scalar from a PKCS#8 `PRIVATE KEY` PEM document.
pub fn private_key_from_pkcs8_pem(pem: &str) -> Result<ImportedScalar, CryptoError> {
    private_pem(pem, &[PemLabel::PrivateKey])
}

/// Import a P-256 private scalar from a SEC1 `EC PRIVATE KEY` PEM document.
pub fn private_key_from_sec1_pem(pem: &str) -> Result<ImportedScalar, CryptoError> {
    private_pem(pem, &[PemLabel::EcPrivateKey])
}

/// Import a P-256 private scalar from either PKCS#8 or SEC1 PEM.
pub fn private_key_from_pem(pem: &str) -> Result<ImportedScalar, CryptoError> {
    private_pem(pem, &[PemLabel::PrivateKey, PemLabel::EcPrivateKey])
}

fn private_pem(pem: &str, allowed: &[PemLabel]) -> Result<ImportedScalar, CryptoError> {
    let document =
        decode_pem(pem, pem_policy(allowed)).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

    match document.label {
        PemLabel::PrivateKey => private_key_from_pkcs8_der(document.der.as_slice()),
        PemLabel::EcPrivateKey => private_key_from_sec1_der(document.der.as_slice()),
        // Codec deliberately leaves this enum open for new PEM labels. A new
        // label must never be reinterpreted as a private-key container merely
        // because the decoder learns how to parse it.
        _ => Err(CryptoError::PRIMITIVE_INVALID_KEY),
    }
}

/// Import a compressed P-256 SEC1 public key from a SPKI `PUBLIC KEY` PEM document.
pub fn public_key_from_spki_pem(
    pem: &str,
) -> Result<[u8; P256_PUBLIC_KEY_COMPRESSED_LEN], CryptoError> {
    let document = decode_pem(pem, pem_policy(&[PemLabel::PublicKey]))
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    public_key_from_spki_der(document.der.as_slice())
}

/// Derive the compressed SEC1 P-256 public key for a private scalar.
pub fn compressed_public_key_from_private_key(
    secret_key: &[u8; P256_SECRET_KEY_LEN],
) -> Result<[u8; P256_PUBLIC_KEY_COMPRESSED_LEN], CryptoError> {
    crypto_core::with_sensitive_stack(|| {
        let secret =
            SecretKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        public_key_to_compressed(secret.public_key())
    })
}

fn pem_policy(allowed_labels: &[PemLabel]) -> PemDecodePolicy<'_> {
    PemDecodePolicy {
        allowed_labels,
        max_input_len: P256_MAX_KEY_PEM_LEN,
        max_der_len: P256_MAX_KEY_DER_LEN,
    }
}

fn validate_der_input(der: &[u8]) -> Result<(), CryptoError> {
    // Direct DER entrypoints must enforce the same resource boundary as PEM
    // imports. Otherwise callers can bypass the PEM decoder's size policy and
    // hand an unbounded attacker-controlled document to the ASN.1 parser.
    if !(crypto_core::contract_constants::p256::P256_MIN_KEY_DER_LEN..=P256_MAX_KEY_DER_LEN)
        .contains(&der.len())
    {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    Ok(())
}

fn secret_key_to_scalar(secret_key: SecretKey) -> Result<ImportedScalar, CryptoError> {
    // The serialized scalar is sensitive independently of SecretKey. Install
    // its clearing owner before validation/copy so every return path is covered.
    let bytes = Zeroizing::new(secret_key.to_bytes());
    if bytes.len() != P256_SECRET_KEY_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }

    let mut scalar = Zeroizing::new([0u8; P256_SECRET_KEY_LEN]);
    scalar.copy_from_slice(bytes.as_slice());
    Ok(scalar)
}

fn public_key_to_compressed(
    public_key: PublicKey,
) -> Result<[u8; P256_PUBLIC_KEY_COMPRESSED_LEN], CryptoError> {
    let encoded = public_key.to_sec1_point(true);
    if encoded.as_bytes().len() != P256_PUBLIC_KEY_COMPRESSED_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }

    let mut compressed = [0u8; P256_PUBLIC_KEY_COMPRESSED_LEN];
    compressed.copy_from_slice(encoded.as_bytes());
    Ok(compressed)
}
