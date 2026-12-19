// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, write_fixed};
use crate::status::CryptoStatus;

// Keep the digest in its native owner through the copy. The array reference
// makes the compiler check its width against the generated ABI constant.
pub(super) unsafe fn digest<D, const N: usize>(
    hash: fn(&[u8]) -> D,
    as_bytes: fn(&D) -> &[u8; N],
    (message, message_len): (*const u8, usize),
    (output, capacity): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The caller retains initialized, immutable input for this call.
    // The pointer helper bounds the length and registers the borrowed range.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let digest = hash(message);
    // SAFETY: The caller retains a writable region of the declared capacity.
    // The write helper rejects short outputs and overlap with the input.
    unsafe { write_fixed(output, capacity, as_bytes(&digest)) }
}
