// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for AES-256-GCM authenticated encryption.
#![allow(unsafe_code)]

//! C ABI surface for AES-128/192/256-GCM authenticated encryption.

include!("../gen/aes256_gcm_widths.rs");

include!("../gen/aes256_gcm.rs");
