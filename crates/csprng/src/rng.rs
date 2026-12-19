// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, RngOutputKind};
use getrandom::{rand_core::TryRng, SysRng};
use zeroize::Zeroize;

include!("gen/random_provider.rs");

fn fill_os(bytes: &mut [u8]) -> Result<(), CryptoError> {
    SysRng
        .try_fill_bytes(bytes)
        .map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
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
