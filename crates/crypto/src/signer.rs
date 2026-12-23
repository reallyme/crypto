// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signer/verifier traits and dispatch-backed implementations for producing and
//! checking detached signatures.
#![cfg(feature = "signer")]

pub use crypto_signer::{DispatchSigner, DispatchVerifier, Signer, Verifier};
