// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for Ed25519 signing, verification, and key encoding.
#![allow(unsafe_code)]

include!("gen/ed25519_widths.rs");
include!("gen/ed25519.rs");
