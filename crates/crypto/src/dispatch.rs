// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Algorithm-selected dispatch: keygen, sign/verify, key agreement, KEM, AEAD,
//! hashing, and multikey binding routed by an [`crate::core::Algorithm`] selector.
#![cfg(feature = "dispatch")]

//! Root dispatch facade.

use crypto_core::{AeadAlgorithm, HashAlgorithm, MacAlgorithm};
use zeroize::Zeroizing;

pub use crypto_dispatch::{
    derive_keypair, derive_shared_secret, generate_keypair, generate_multikey_keypair,
    kem_decapsulate, kem_encapsulate, provider_decision, public_key_to_multikey, sign,
    validate_verification_method_multikey, verify, CryptoError, FallbackPolicy, GeneratedKeypair,
    KeyCopyBoundary, KeyResidency, ProviderDecision, ProviderDisposition, ProviderKind,
    ProviderLane, ProviderOperation, ProviderOutputPolicy, ProviderPolicyReason,
};

include!("gen/dispatch_requests.rs");
