// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzz the RSA DER parsers and verification/representative boundaries.
//! Property: parsing untrusted PKCS#1/SPKI/PKCS#8/PSS-params DER and
//! caller-supplied signatures must never panic — invalid inputs fail closed
//! with a typed error.

#![no_main]

use crypto_rsa::{
    parse_rsa_pss_sha2_params, rsa_public_representatives, verify_rsa_pkcs1v15, verify_rsa_pss,
    RsaHash, RsaPssParams, RsaPublicKeyDerEncoding, RsaSigningKey,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let encoding = if selector & 1 == 0 {
        RsaPublicKeyDerEncoding::Pkcs1
    } else {
        RsaPublicKeyDerEncoding::Spki
    };
    let hash = match (selector >> 1) & 0b11 {
        0 => RsaHash::Sha1,
        1 => RsaHash::Sha256,
        2 => RsaHash::Sha384,
        _ => RsaHash::Sha512,
    };

    // Exercise standalone DER parsers directly on the untrusted payload.
    let _ = parse_rsa_pss_sha2_params(rest);
    let _ = RsaSigningKey::from_pkcs8_der(rest);

    // Split payload into (der, caller_signature) using a fuzzed split point so
    // both public-key DER parsing and signature parsing/padding are fuzzed.
    let (der, signature) = match rest.split_first() {
        Some((&split_hint, body)) => {
            let split_at = usize::from(split_hint).min(body.len());
            body.split_at(split_at)
        }
        None => (rest, &[][..]),
    };

    let _ = verify_rsa_pkcs1v15(der, encoding, hash, b"reallyme-fuzz", signature);
    let pss = RsaPssParams {
        message_hash: hash,
        mgf1_hash: hash,
        salt_len: usize::from((selector >> 3) & 0x1f),
    };
    let _ = verify_rsa_pss(der, encoding, pss, b"reallyme-fuzz", signature);
    let _ = rsa_public_representatives(der, encoding, signature);
});
