// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Crypto signer abstraction.
//!
//! Responsible for exposing signer traits and in-process signer adapters.
//! Not responsible for defining algorithm primitives or custody policy.
//! Assumes callers pass already validated key material for the chosen algorithm.
//! Guarantees signer-owned secret bytes are stored in zeroizing secret wrappers.

mod dispatch_signer;
mod dispatch_verifier;

pub use crypto_core::CryptoError;
pub use dispatch_signer::{DispatchSigner, Signer};
pub use dispatch_verifier::{DispatchVerifier, Verifier};
