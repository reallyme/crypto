// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, RngOutputKind};
use getrandom::{rand_core::TryRng, SysRng};
use zeroize::Zeroize;

/// A source of cryptographically secure random bytes.
pub trait SecureRandom {
    /// Fills `output` with secure random bytes, tagging any error with `kind`.
    /// Returns an error if entropy is unavailable.
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError>;
}

/// [`SecureRandom`] implementation backed by the operating system's CSPRNG.
#[derive(Default)]
pub struct OsSecureRandom;

impl SecureRandom for OsSecureRandom {
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError> {
        kind.validate_length(output.len())?;
        fill_guarded(output, |bytes| {
            SysRng
                .try_fill_bytes(bytes)
                .map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
        })
    }
}

// The provider borrows caller storage, so the ordinary owned result
// cannot wipe a partial write if the provider returns early or unwinds.
struct PendingFill<'a> {
    output: &'a mut [u8],
    complete: bool,
}

impl Drop for PendingFill<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.output.zeroize();
        }
    }
}

pub(crate) fn fill_guarded(
    output: &mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<(), CryptoError> {
    let mut pending = PendingFill {
        output,
        complete: false,
    };
    fill(pending.output)?;
    pending.complete = true;
    Ok(())
}
