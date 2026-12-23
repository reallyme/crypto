// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for AES-256-GCM-SIV authenticated encryption.
#![allow(unsafe_code)]

include!("gen/aes256_gcm_siv_widths.rs");

include!("gen/aes256_gcm_siv.rs");
