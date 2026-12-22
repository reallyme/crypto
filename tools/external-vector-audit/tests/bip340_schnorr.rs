// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! BIP-340 Schnorr verification audit adapter.
//!
//! Executes the official BIP-340 `test-vectors.csv` against the public
//! verifier, covering the standard positive cases and the malleability /
//! invalid-point negative cases. The four variable-length extension vectors
//! must fail at the public boundary, which accepts exactly 32-byte messages.
//! Vendored via
//! `scripts/vendor_external_vectors.mjs`; ignored by default.

#![forbid(unsafe_code)]

pub mod support;

use crypto_secp256k1::{
    verify_bip340_schnorr, BIP340_SCHNORR_MESSAGE_LEN, BIP340_SCHNORR_PUBLIC_KEY_LEN,
    BIP340_SCHNORR_SIGNATURE_LEN,
};
use support::{hex_bytes, load_text, AuditError};

#[test]
#[ignore = "vendored BIP-340 corpus; run via the external-vectors audit workflow after vendoring"]
fn bip340_schnorr_verification_vectors_execute_against_public_api() -> Result<(), AuditError> {
    let csv = load_text("bip340/test-vectors.csv")?;
    let mut executed = 0usize;
    let mut rejected_extension_vectors = 0usize;

    for line in csv.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        // index,secret key,public key,aux_rand,message,signature,result,comment
        let public_key_hex = fields.get(2).ok_or(AuditError::Shape)?.trim();
        let message_hex = fields.get(4).ok_or(AuditError::Shape)?.trim();
        let signature_hex = fields.get(5).ok_or(AuditError::Shape)?.trim();
        let expected = match fields.get(6).map(|value| value.trim().to_ascii_uppercase()) {
            Some(ref value) if value == "TRUE" => true,
            Some(ref value) if value == "FALSE" => false,
            _ => return Err(AuditError::Shape),
        };

        let public_key = hex_bytes(public_key_hex)?;
        let message = hex_bytes(message_hex)?;
        let signature = hex_bytes(signature_hex)?;

        if public_key.len() != BIP340_SCHNORR_PUBLIC_KEY_LEN
            || signature.len() != BIP340_SCHNORR_SIGNATURE_LEN
        {
            return Err(AuditError::Shape);
        }
        if message.len() != BIP340_SCHNORR_MESSAGE_LEN {
            if verify_bip340_schnorr(&signature, &message, &public_key).is_ok() {
                return Err(AuditError::Mismatch);
            }
            rejected_extension_vectors = rejected_extension_vectors
                .checked_add(1)
                .ok_or(AuditError::NoExecutableVectors)?;
            continue;
        }

        let accepted = verify_bip340_schnorr(&signature, &message, &public_key).is_ok();
        if accepted != expected {
            return Err(AuditError::Mismatch);
        }
        executed = executed
            .checked_add(1)
            .ok_or(AuditError::NoExecutableVectors)?;
    }

    if executed == 0 || rejected_extension_vectors != 4 {
        return Err(AuditError::NoExecutableVectors);
    }
    Ok(())
}
