// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::needless_return)]

use crate::AlgorithmError;
#[cfg(any(
    feature = "ed25519",
    feature = "x25519",
    feature = "secp256k1",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87",
    feature = "ml-kem-512",
    feature = "ml-kem-768",
    feature = "ml-kem-1024"
))]
use codec_multikey::encode_multikey;
use crypto_core::Algorithm;

#[cfg(feature = "p256")]
fn compress_p256_public_key(input: &[u8]) -> Result<Vec<u8>, AlgorithmError> {
    #[cfg(all(
        feature = "p256",
        feature = "native",
        not(all(feature = "wasm", target_arch = "wasm32"))
    ))]
    {
        return crypto_p256::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(all(feature = "p256", feature = "wasm", target_arch = "wasm32"))]
    {
        return crypto_p256::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(not(any(
        all(
            feature = "p256",
            feature = "native",
            not(all(feature = "wasm", target_arch = "wasm32"))
        ),
        all(feature = "p256", feature = "wasm", target_arch = "wasm32")
    )))]
    {
        let _ = input;
        Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

#[cfg(feature = "p384")]
fn compress_p384_public_key(input: &[u8]) -> Result<Vec<u8>, AlgorithmError> {
    #[cfg(all(
        feature = "p384",
        feature = "native",
        not(all(feature = "wasm", target_arch = "wasm32"))
    ))]
    {
        return crypto_p384::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(all(feature = "p384", feature = "wasm", target_arch = "wasm32"))]
    {
        return crypto_p384::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(not(any(
        all(
            feature = "p384",
            feature = "native",
            not(all(feature = "wasm", target_arch = "wasm32"))
        ),
        all(feature = "p384", feature = "wasm", target_arch = "wasm32")
    )))]
    {
        let _ = input;
        Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

#[cfg(feature = "p521")]
fn compress_p521_public_key(input: &[u8]) -> Result<Vec<u8>, AlgorithmError> {
    #[cfg(all(
        feature = "p521",
        feature = "native",
        not(all(feature = "wasm", target_arch = "wasm32"))
    ))]
    {
        return crypto_p521::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(all(feature = "p521", feature = "wasm", target_arch = "wasm32"))]
    {
        return crypto_p521::compress_public_key(input)
            .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY);
    }

    #[cfg(not(any(
        all(
            feature = "p521",
            feature = "native",
            not(all(feature = "wasm", target_arch = "wasm32"))
        ),
        all(feature = "p521", feature = "wasm", target_arch = "wasm32")
    )))]
    {
        let _ = input;
        Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn canonicalize_sec1_public_key(
    alg: Algorithm,
    public_key: &[u8],
    compressed_len: usize,
    uncompressed_len: usize,
    raw_len: usize,
    compress: fn(&[u8]) -> Result<Vec<u8>, AlgorithmError>,
) -> Result<Vec<u8>, AlgorithmError> {
    match public_key.len() {
        len if len == compressed_len => {
            crate::sec1_identity::validate_compressed_public_key(alg, public_key)?;
            Ok(public_key.to_vec())
        }
        len if len == uncompressed_len => compress(public_key),
        len if len == raw_len => {
            let capacity = raw_len
                .checked_add(1)
                .ok_or(AlgorithmError::PRIMITIVE_INVALID_KEY)?;
            let mut sec1 = Vec::with_capacity(capacity);
            sec1.push(0x04);
            sec1.extend_from_slice(public_key);
            compress(&sec1)
        }
        _ => Err(AlgorithmError::PRIMITIVE_INVALID_KEY),
    }
}

/// Multicodec/multikey-encode a public key, canonicalizing P-256 to its
/// compressed SEC1 form. Returns the `z`-prefixed multikey string.
pub fn public_key_to_multikey(alg: Algorithm, public_key: &[u8]) -> Result<String, AlgorithmError> {
    #[cfg(not(any(
        feature = "ed25519",
        feature = "x25519",
        feature = "secp256k1",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87",
        feature = "ml-kem-512",
        feature = "ml-kem-768",
        feature = "ml-kem-1024"
    )))]
    {
        let _ = public_key;
        let _ = alg;
        Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }

    #[cfg(any(
        feature = "ed25519",
        feature = "x25519",
        feature = "secp256k1",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87",
        feature = "ml-kem-512",
        feature = "ml-kem-768",
        feature = "ml-kem-1024"
    ))]
    {
        let (codec, key_bytes) = match alg {
            Algorithm::Ed25519 => {
                #[cfg(feature = "ed25519")]
                {
                    crypto_ed25519::validate_public_key_identity(public_key)
                        .map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY)?;
                    ("ed25519-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ed25519"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::X25519 => {
                #[cfg(feature = "x25519")]
                {
                    if !crate::x25519_identity::is_canonical(public_key) {
                        return Err(AlgorithmError::PRIMITIVE_INVALID_KEY);
                    }
                    ("x25519-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "x25519"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::Secp256k1 => {
                #[cfg(feature = "secp256k1")]
                {
                    crate::sec1_identity::validate_compressed_public_key(alg, public_key)?;
                    ("secp256k1-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "secp256k1"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::P384 => {
                #[cfg(feature = "p384")]
                {
                    (
                        "p384-pub",
                        canonicalize_sec1_public_key(
                            alg,
                            public_key,
                            crypto_p384::P384_PUBLIC_KEY_COMPRESSED_LEN,
                            crypto_p384::P384_PUBLIC_KEY_UNCOMPRESSED_LEN,
                            crypto_p384::P384_PUBLIC_KEY_RAW_LEN,
                            compress_p384_public_key,
                        )?,
                    )
                }
                #[cfg(not(feature = "p384"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::P521 => {
                #[cfg(feature = "p521")]
                {
                    (
                        "p521-pub",
                        canonicalize_sec1_public_key(
                            alg,
                            public_key,
                            crypto_p521::P521_PUBLIC_KEY_COMPRESSED_LEN,
                            crypto_p521::P521_PUBLIC_KEY_UNCOMPRESSED_LEN,
                            crypto_p521::P521_PUBLIC_KEY_RAW_LEN,
                            compress_p521_public_key,
                        )?,
                    )
                }
                #[cfg(not(feature = "p521"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::MlDsa44 => {
                #[cfg(feature = "ml-dsa-44")]
                {
                    ("mldsa-44-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-dsa-44"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::MlDsa65 => {
                #[cfg(feature = "ml-dsa-65")]
                {
                    ("mldsa-65-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-dsa-65"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::MlDsa87 => {
                #[cfg(feature = "ml-dsa-87")]
                {
                    ("mldsa-87-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-dsa-87"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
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
                return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
            }
            Algorithm::MlKem512 => {
                #[cfg(feature = "ml-kem-512")]
                {
                    ("mlkem-512-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-kem-512"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::MlKem768 => {
                #[cfg(feature = "ml-kem-768")]
                {
                    ("mlkem-768-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-kem-768"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::MlKem1024 => {
                #[cfg(feature = "ml-kem-1024")]
                {
                    ("mlkem-1024-pub", public_key.to_vec())
                }
                #[cfg(not(feature = "ml-kem-1024"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }
            }
            Algorithm::XWing768 => {
                return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
            }

            // Canonicalization step: P-256 must be compressed
            Algorithm::P256 => {
                #[cfg(not(feature = "p256"))]
                {
                    return Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM);
                }

                #[cfg(feature = "p256")]
                {
                    let compressed = canonicalize_sec1_public_key(
                        alg,
                        public_key,
                        33,
                        65,
                        64,
                        compress_p256_public_key,
                    )?;

                    ("p256-pub", compressed)
                }
            }
        };

        encode_multikey(codec, &key_bytes).map_err(|_| AlgorithmError::PRIMITIVE_INVALID_KEY)
    }
}

include!("gen/multikey.rs");
