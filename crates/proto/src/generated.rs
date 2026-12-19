// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Buffa code boundary.

/// Generated Buffa protobuf message and view types.
#[allow(missing_docs)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/mod.rs"]
pub(crate) mod raw;

/// Public message contracts and protected view owners.
///
/// Owned views are exposed only through schema-specific aliases. A foreign
/// view cannot select its own decoder or clearing implementation.
///
/// ```compile_fail
/// use reallyme_crypto_proto::GuardedOwnedView;
/// ```
///
/// Owned views omit `Clone`. Callers must explicitly admit a new
/// owner rather than duplicating access to secret-bearing wire storage.
///
/// ```compile_fail
/// use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoOperationRequestOwnedView;
/// fn duplicate(view: &CryptoOperationRequestOwnedView) -> CryptoOperationRequestOwnedView {
///     (*view).clone()
/// }
/// ```
///
/// The raw Buffa associated handle is also unavailable for private messages:
///
/// ```compile_fail
/// use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoOperationRequest;
/// type Raw = <CryptoOperationRequest as buffa::HasMessageView>::ViewHandle;
/// fn duplicate(view: &Raw) -> Raw { (*view).clone() }
/// ```
/// Scalar-only messages retain the same clearing-owner boundary:
///
/// ```compile_fail
/// use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::Argon2CapsOwnedView;
/// fn duplicate(view: &Argon2CapsOwnedView) -> Argon2CapsOwnedView {
///     (*view).clone()
/// }
/// ```
#[allow(missing_docs)]
#[cfg(feature = "generated")]
#[path = "generated/public.rs"]
pub mod proto;
