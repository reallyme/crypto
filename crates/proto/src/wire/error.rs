// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error_types::CryptoError;

include!("../generated/wire_error.rs");

impl CryptoWireError {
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
}
