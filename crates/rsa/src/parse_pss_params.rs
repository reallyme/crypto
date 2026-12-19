// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{RsaHash, RsaPssParams};
use const_oid::AssociatedOid;
use crypto_core::CryptoError;
use rsa_backend::pkcs8::der::{
    asn1::{AnyRef, ContextSpecific, UintRef},
    Decode, Encode, Reader, SliceReader, TagMode, TagNumber,
};
use spki::AlgorithmIdentifierRef;

/// Imports complete canonical SHA-2 PSS parameters without tolerating trailing
/// fields, unknown MGF algorithms, or non-NULL hash parameters. Supports full
/// RFC 8017 salt lengths up to `MAX_MODULUS_BYTES` (including values > 255).
/// Path/profile policy still decides whether independent hashes and salt
/// lengths are allowed.
pub fn parse_rsa_pss_sha2_params(der: &[u8]) -> Result<RsaPssParams, CryptoError> {
    const MAX_PSS_PARAMS_BYTES: usize = 512;
    const DEFAULT_SALT_LEN: usize = 20;
    const MAX_SALT_LEN: usize = 1024;
    if der.len() > MAX_PSS_PARAMS_BYTES {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }

    let mut reader = SliceReader::new(der).map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let (hash_alg, mgf_alg, salt_field, salt_len) = reader
        .sequence(|seq| {
            let hash_field =
                ContextSpecific::<AlgorithmIdentifierRef<'_>>::decode_explicit(seq, TagNumber(0))?
                    .ok_or_else(|| seq.error(rsa_backend::pkcs8::der::ErrorKind::Failed))?;
            let mgf_field =
                ContextSpecific::<AlgorithmIdentifierRef<'_>>::decode_explicit(seq, TagNumber(1))?
                    .ok_or_else(|| seq.error(rsa_backend::pkcs8::der::ErrorKind::Failed))?;
            let salt_field = ContextSpecific::<UintRef<'_>>::decode_explicit(seq, TagNumber(2))?;
            // trailerField [3] DEFAULT 1: in canonical DER, default 1 must be omitted,
            // and RFC 8017 defines no other trailer field value.
            if !seq.is_finished() {
                return Err(seq.error(rsa_backend::pkcs8::der::ErrorKind::TrailingData {
                    decoded: seq.position(),
                    remaining: seq.remaining_len(),
                }));
            }
            let salt_len = match &salt_field {
                Some(field) => {
                    let bytes = field.value.as_bytes();
                    let value = match bytes {
                        [] => 0usize,
                        [b0] => usize::from(*b0),
                        [b0, b1] => (usize::from(*b0) << 8) | usize::from(*b1),
                        _ => {
                            return Err(seq.error(rsa_backend::pkcs8::der::ErrorKind::Value {
                                tag: rsa_backend::pkcs8::der::Tag::Integer,
                            }))
                        }
                    };
                    if value == DEFAULT_SALT_LEN || value > MAX_SALT_LEN {
                        return Err(seq.error(rsa_backend::pkcs8::der::ErrorKind::Value {
                            tag: rsa_backend::pkcs8::der::Tag::Integer,
                        }));
                    }
                    value
                }
                None => DEFAULT_SALT_LEN,
            };
            Ok((hash_field, mgf_field, salt_field, salt_len))
        })
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    if !reader.is_finished() {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }

    // Re-encode the parsed structure and require byte-for-byte DER equality.
    let mut canonical = Vec::new();
    let hash_bytes = hash_alg
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let mgf_bytes = mgf_alg
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let salt_bytes = match &salt_field {
        Some(field) => Some(
            ContextSpecific {
                tag_number: TagNumber(2),
                tag_mode: TagMode::Explicit,
                value: field.value,
            }
            .to_der()
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        ),
        None => None,
    };
    let inner_len = hash_bytes
        .len()
        .checked_add(mgf_bytes.len())
        .and_then(|n| n.checked_add(salt_bytes.as_ref().map_or(0, Vec::len)))
        .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let header = rsa_backend::pkcs8::der::Header::new(
        rsa_backend::pkcs8::der::Tag::Sequence,
        rsa_backend::pkcs8::der::Length::try_from(inner_len)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
    );
    header
        .encode_to_vec(&mut canonical)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    canonical.extend_from_slice(&hash_bytes);
    canonical.extend_from_slice(&mgf_bytes);
    if let Some(bytes) = &salt_bytes {
        canonical.extend_from_slice(bytes);
    }
    if canonical.as_slice() != der {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }

    if mgf_alg.value.oid != const_oid::db::rfc5912::ID_MGF_1 {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    let mgf_param: AnyRef<'_> = mgf_alg
        .value
        .parameters
        .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let mgf_param_der = mgf_param
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let mgf_hash = AlgorithmIdentifierRef::from_der(&mgf_param_der)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    if hash_alg
        .value
        .parameters
        .is_some_and(|value| !value.is_null())
        || mgf_hash.parameters.is_some_and(|value| !value.is_null())
    {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    Ok(RsaPssParams {
        message_hash: sha2_hash(hash_alg.value.oid)?,
        mgf1_hash: sha2_hash(mgf_hash.oid)?,
        salt_len,
    })
}

fn sha2_hash(oid: const_oid::ObjectIdentifier) -> Result<RsaHash, CryptoError> {
    if oid == sha2::Sha256::OID {
        Ok(RsaHash::Sha256)
    } else if oid == sha2::Sha384::OID {
        Ok(RsaHash::Sha384)
    } else if oid == sha2::Sha512::OID {
        Ok(RsaHash::Sha512)
    } else {
        Err(CryptoError::PRIMITIVE_INVALID_PARAMETER)
    }
}

include!("gen/pss_parameters.rs");

#[cfg(test)]
#[path = "parse_pss_params_tests.rs"]
mod tests;
