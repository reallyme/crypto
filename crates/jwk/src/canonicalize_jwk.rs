// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical JSON output from programmatically constructed public JWK values.

use crate::jwk::PublicKeyJson;
use crate::CryptoError;
use codec_jcs::{canonicalize_json_text, JcsError};

pub(crate) fn canonicalize_jwk(jwk: &impl PublicKeyJson) -> Result<String, CryptoError> {
    // The generated JWK serializers own the field mapping. Guard the output
    // before writing so even a partial serialization is wiped on failure.
    let mut encoded = zeroize::Zeroizing::new(Vec::new());
    jwk.write_json(&mut *encoded)?;
    let text = core::str::from_utf8(&encoded).map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    canonicalize_json_text(text).map_err(|error| match error {
        // Optional caller metadata can carry an I-JSON-forbidden noncharacter.
        // Preserve this real input rejection instead of calling it internal.
        JcsError::Noncharacter => CryptoError::PRIMITIVE_INVALID_ENCODING,
        _ => CryptoError::BACKEND_INTERNAL,
    })
}

#[cfg(test)]
#[path = "canonicalize_jwk_tests.rs"]
mod tests;
