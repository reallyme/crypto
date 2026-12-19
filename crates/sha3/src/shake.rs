// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use shake::digest::ExtendableOutput;
use zeroize::ZeroizeOnDrop;

include!("gen/shake.rs");

// Composite algorithms absorb secret seeds. Require a clearing sponge even
// when the caller owns the output and no intermediate buffer is allocated.
fn expand<H: Default + ExtendableOutput + ZeroizeOnDrop>(input: &[u8], output: &mut [u8]) {
    let mut hasher = H::default();
    hasher.update(input);
    hasher.finalize_xof_into(output);
}
