// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error_types::CryptoError;
use buffa::EnumValue;

use crate::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_error::Error as CryptoErrorBranch, CryptoBackendError,
    CryptoError as ProtoCryptoError, CryptoErrorReason, CryptoPrimitiveError, CryptoProviderError,
};

use super::limits::{
    BACKEND_REASON_CODE_RANGE, CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT,
    PRIMITIVE_REASON_CODE_RANGE, PROVIDER_REASON_CODE_RANGE,
};

/// Schema-defined owning branch of a protobuf crypto failure.
pub use crate::error_types::CryptoErrorBranch as CryptoWireErrorBranch;

/// Lossless, non-secret representation of a protobuf crypto failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoWireError {
    /// Owning branch of the protobuf error.
    branch: CryptoWireErrorBranch,
    /// Exact numeric protobuf reason code received or emitted on the wire.
    reason_code: i32,
}

/// Schema-defined failure returned for an invalid error envelope.
pub use crate::error_types::CryptoError as CryptoWireErrorValidationError;

impl CryptoWireError {
    /// Constructs a public wire error after validating branch/reason pairing.
    pub fn try_new(
        branch: CryptoWireErrorBranch,
        reason: CryptoErrorReason,
    ) -> Result<Self, CryptoWireErrorValidationError> {
        Self::try_from_reason_code(branch, reason.code())
    }

    /// Constructs a wire error from its exact protobuf numeric reason code.
    ///
    /// Unknown values are retained when they are inside the numeric range
    /// reserved for the selected branch. This is the protobuf-compatible path
    /// for forwarding a newer peer's error without weakening branch ownership.
    pub fn try_from_reason_code(
        branch: CryptoWireErrorBranch,
        reason_code: i32,
    ) -> Result<Self, CryptoWireErrorValidationError> {
        if !reason_code_matches_branch(branch, reason_code)
            || CryptoErrorReason::from_code(reason_code)
                .is_some_and(|reason| reason.branch() != Some(branch))
        {
            return Err(CryptoWireErrorValidationError::PRIMITIVE_MALFORMED_PROTOBUF);
        }
        Ok(Self {
            branch,
            reason_code,
        })
    }

    /// Owning branch of the protobuf error.
    pub const fn branch(self) -> CryptoWireErrorBranch {
        self.branch
    }

    /// Known public protobuf reason code.
    pub fn reason(self) -> CryptoErrorReason {
        match self.known_reason() {
            Some(reason) => reason,
            None => CryptoErrorReason::CRYPTO_ERROR_REASON_UNSPECIFIED,
        }
    }

    /// Returns the known reason, or `None` for a forward-compatible code.
    pub const fn known_reason(self) -> Option<CryptoErrorReason> {
        CryptoErrorReason::from_code(self.reason_code)
    }

    /// Exact numeric protobuf reason code carried on the wire.
    pub const fn reason_code(self) -> i32 {
        self.reason_code
    }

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

    /// Converts this lossless wrapper into the generated protobuf message.
    pub fn to_proto(self) -> ProtoCryptoError {
        match self.branch {
            CryptoWireErrorBranch::Primitive => ProtoCryptoError {
                error: Some(CryptoErrorBranch::Primitive(Box::new(
                    CryptoPrimitiveError {
                        reason: EnumValue::from(self.reason_code),
                    },
                ))),
            },
            CryptoWireErrorBranch::Provider => ProtoCryptoError {
                error: Some(CryptoErrorBranch::Provider(Box::new(CryptoProviderError {
                    reason: EnumValue::from(self.reason_code),
                }))),
            },
            CryptoWireErrorBranch::Backend => ProtoCryptoError {
                error: Some(CryptoErrorBranch::Backend(Box::new(CryptoBackendError {
                    reason: EnumValue::from(self.reason_code),
                }))),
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

impl TryFrom<&ProtoCryptoError> for CryptoWireError {
    type Error = Self;

    fn try_from(value: &ProtoCryptoError) -> Result<Self, Self::Error> {
        let (branch, reason) = match &value.error {
            Some(CryptoErrorBranch::Primitive(error)) => {
                (CryptoWireErrorBranch::Primitive, error.reason)
            }
            Some(CryptoErrorBranch::Provider(error)) => {
                (CryptoWireErrorBranch::Provider, error.reason)
            }
            Some(CryptoErrorBranch::Backend(error)) => {
                (CryptoWireErrorBranch::Backend, error.reason)
            }
            None => return Err(Self::malformed_protobuf()),
        };
        Self::try_from_reason_code(branch, reason.to_i32()).map_err(|_| Self::malformed_protobuf())
    }
}

fn reason_code_matches_branch(branch: CryptoWireErrorBranch, reason_code: i32) -> bool {
    match branch {
        CryptoWireErrorBranch::Primitive => PRIMITIVE_REASON_CODE_RANGE.contains(&reason_code),
        CryptoWireErrorBranch::Provider => PROVIDER_REASON_CODE_RANGE.contains(&reason_code),
        CryptoWireErrorBranch::Backend => BACKEND_REASON_CODE_RANGE.contains(&reason_code),
    }
}
