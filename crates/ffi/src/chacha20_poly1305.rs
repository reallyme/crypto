// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for ChaCha20-Poly1305 and XChaCha20-Poly1305.
#![allow(unsafe_code)]

include!("gen/chacha20_poly1305_widths.rs");

include!("gen/chacha20_poly1305.rs");
