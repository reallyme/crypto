// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, Sha3_256Digest, SHA3_256_DIGEST_LENGTH};

include!("gen/incremental.rs");

struct Backend {
    state: Option<Sha3_256>,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            state: Some(Sha3_256::new()),
        }
    }
}

impl Backend {
    fn active_state(&mut self) -> Result<&mut Sha3_256, CryptoError> {
        self.state
            .as_mut()
            .ok_or(CryptoError::BACKEND_INVALID_STATE)
    }

    fn finish(&mut self, _processed_bytes: u64) -> Result<Sha3_256Digest, CryptoError> {
        let state = self
            .state
            .take()
            .ok_or(CryptoError::BACKEND_INVALID_STATE)?;
        let mut digest = Sha3_256Digest {
            bytes: [0; SHA3_256_DIGEST_LENGTH],
        };
        state.finalize_into((&mut digest.bytes).into());
        Ok(digest)
    }
}

impl Zeroize for Backend {
    fn zeroize(&mut self) {
        // Dropping the sponge wipes its state and cursor via sha3's zeroize feature.
        self.state = None;
    }
}

#[cfg(test)]
#[path = "incremental_tests.rs"]
mod tests;
