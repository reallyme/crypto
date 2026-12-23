// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "ecdsa-explicit", feature = "ed448"))]

//! Fallible entropy injection for protected key generation.

pub use crypto_core::RngOutputKind;
pub use crypto_csprng::{OsSecureRandom, SecureRandom};
