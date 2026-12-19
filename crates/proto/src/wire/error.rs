// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::limits::CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT;
use crate::error_types::CryptoError;

include!("../generated/wire_error.rs");

impl CryptoWireError {
    /// Deterministic primitive boundary error used when an error envelope is malformed.
    pub const fn malformed_protobuf() -> Self {
        Self::from_native(CryptoError::PRIMITIVE_MALFORMED_PROTOBUF)
    }

    // Only validated schema errors enter here. No caller supplies the branch.
    pub(crate) const fn from_native(error: CryptoError) -> Self {
        match error.reason().branch() {
            Some(branch) => Self {
                branch,
                reason_code: error.code(),
            },
            None => Self {
                branch: CryptoWireErrorBranch::Backend,
                reason_code: CryptoError::BACKEND_INTERNAL.code(),
            },
        }
    }

    /// Decodes a bounded, known-field envelope and validates its owning branch.
    pub fn decode(bytes: &[u8]) -> Result<Self, Self> {
        let error = super::codec::decode_protobuf_with_limit::<ProtoCryptoError>(
            bytes,
            CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT,
        )
        .map_err(|_| Self::malformed_protobuf())?;
        Self::try_from(&error)
    }
}
