// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parse_rsa_pss_sha2_params;
use crate::{RsaHash, RsaPssParams};
use crypto_core::CryptoError;
use rsa_backend::pkcs8::der::Encode;
#[test]
fn strict_pss_import_rejects_trailing_unknown_and_sha1_defaults() -> Result<(), CryptoError> {
    let source = rsa_backend::pkcs1::RsaPssParamsRef::new::<sha2::Sha256>(32);
    let mut der = source
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    assert_eq!(
        parse_rsa_pss_sha2_params(&der)?,
        RsaPssParams {
            message_hash: RsaHash::Sha256,
            mgf1_hash: RsaHash::Sha256,
            salt_len: 32
        }
    );
    let mut inner_trailing = der.clone();
    inner_trailing[1] += 2;
    inner_trailing.extend_from_slice(&[5, 0]);
    assert!(parse_rsa_pss_sha2_params(&inner_trailing).is_err());
    der.push(0);
    assert!(parse_rsa_pss_sha2_params(&der).is_err());
    assert!(parse_rsa_pss_sha2_params(&[0x30, 0]).is_err());
    assert!(parse_rsa_pss_sha2_params(&[0; 513]).is_err());

    // RFC 8017 saltLength > 255 (e.g., 446 = 0x01be for 4096-bit RSA + SHA-512)
    // must parse cleanly without u8 truncation, while default 20 omitted yields 20.
    let mut sha256_default = rsa_backend::pkcs1::RsaPssParamsRef::new::<sha2::Sha256>(20)
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    assert_eq!(
        parse_rsa_pss_sha2_params(&sha256_default)?,
        RsaPssParams {
            message_hash: RsaHash::Sha256,
            mgf1_hash: RsaHash::Sha256,
            salt_len: 20,
        }
    );
    // Append explicit [2] INTEGER 446 (0xa2 0x04 0x02 0x02 0x01 0xbe) to the
    // default-omitted SEQUENCE body and update the outer SEQUENCE length.
    let salt_446: &[u8] = &[0xa2, 0x04, 0x02, 0x02, 0x01, 0xbe];
    let body_len = usize::from(sha256_default[1]) + salt_446.len();
    sha256_default[1] =
        u8::try_from(body_len).map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    sha256_default.extend_from_slice(salt_446);
    assert_eq!(
        parse_rsa_pss_sha2_params(&sha256_default)?,
        RsaPssParams {
            message_hash: RsaHash::Sha256,
            mgf1_hash: RsaHash::Sha256,
            salt_len: 446,
        }
    );

    // Exhaustive saltLength boundary checks: 0, 128 (sign-padded 0x00 0x80),
    // 1024 accepted; explicit default 20, 1025, negative -1, and explicit
    // trailerField [3] (both default 1 and non-default 2) rejected.
    let base_default = rsa_backend::pkcs1::RsaPssParamsRef::new::<sha2::Sha256>(20)
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    let with_suffix = |suffix: &[u8]| -> Result<Vec<u8>, CryptoError> {
        let mut out = base_default.clone();
        let new_len = usize::from(out[1]) + suffix.len();
        out[1] = u8::try_from(new_len).map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
        out.extend_from_slice(suffix);
        Ok(out)
    };
    for (suffix, expected_salt) in [
        (&[0xa2u8, 0x03, 0x02, 0x01, 0x00][..], 0usize),
        (&[0xa2u8, 0x04, 0x02, 0x02, 0x00, 0x80][..], 128usize),
        (&[0xa2u8, 0x04, 0x02, 0x02, 0x04, 0x00][..], 1024usize),
    ] {
        let parsed = parse_rsa_pss_sha2_params(&with_suffix(suffix)?)?;
        assert_eq!(parsed.salt_len, expected_salt);
    }
    for rejected in [
        &[0xa2u8, 0x03, 0x02, 0x01, 0x14][..], // explicit default saltLength = 20
        &[0xa2u8, 0x04, 0x02, 0x02, 0x04, 0x01][..], // saltLength = 1025 (> MAX_SALT_LEN)
        &[0xa2u8, 0x03, 0x02, 0x01, 0xff][..], // negative saltLength = -1
        &[0xa3u8, 0x03, 0x02, 0x01, 0x01][..], // explicit default trailerField = 1
        &[0xa3u8, 0x03, 0x02, 0x01, 0x02][..], // unsupported trailerField = 2
    ] {
        assert_eq!(
            parse_rsa_pss_sha2_params(&with_suffix(rejected)?).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
    }

    // SHA-384 and SHA-512 parameter sets parse cleanly.
    let sha384_der = rsa_backend::pkcs1::RsaPssParamsRef::new::<sha2::Sha384>(48)
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    assert_eq!(
        parse_rsa_pss_sha2_params(&sha384_der)?,
        RsaPssParams {
            message_hash: RsaHash::Sha384,
            mgf1_hash: RsaHash::Sha384,
            salt_len: 48,
        }
    );
    let sha512_der = rsa_backend::pkcs1::RsaPssParamsRef::new::<sha2::Sha512>(64)
        .to_der()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    assert_eq!(
        parse_rsa_pss_sha2_params(&sha512_der)?,
        RsaPssParams {
            message_hash: RsaHash::Sha512,
            mgf1_hash: RsaHash::Sha512,
            salt_len: 64,
        }
    );
    Ok(())
}
