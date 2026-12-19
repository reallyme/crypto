// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{public_key_error, CryptoError};

#[test]
fn public_key_context_preserves_canonical_provider_and_backend_reasons() {
    assert_eq!(
        public_key_error(CryptoError::PRIMITIVE_INVALID_KEY),
        CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY
    );
    for error in [
        CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY,
        CryptoError::PRIMITIVE_INVALID_PARAMETER,
        CryptoError::PROVIDER_UNSUPPORTED_BACKEND,
        CryptoError::PROVIDER_UNAVAILABLE,
        CryptoError::BACKEND_INTERNAL,
    ] {
        assert_eq!(public_key_error(error), error);
    }
}
