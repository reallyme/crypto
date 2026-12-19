// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Length in bytes of a compressed SEC1 P-521 public key.
pub use crypto_core::contract_constants::p521::P521_PUBLIC_KEY_COMPRESSED_LEN;
/// Length in bytes of a raw `X || Y` P-521 public key.
pub use crypto_core::contract_constants::p521::P521_PUBLIC_KEY_RAW_LEN;
/// Length in bytes of an uncompressed SEC1 P-521 public key.
pub use crypto_core::contract_constants::p521::P521_PUBLIC_KEY_UNCOMPRESSED_LEN;
/// Length in bytes of a raw P-521 scalar.
pub use crypto_core::contract_constants::p521::P521_SECRET_KEY_LEN;
/// Length in bytes of the SEC 1 ECDH x-coordinate for P-521.
pub use crypto_core::contract_constants::p521::P521_SHARED_SECRET_LEN;
/// Conservative maximum length for a DER-encoded P-521 ECDSA signature.
pub use crypto_core::contract_constants::p521::P521_SIGNATURE_DER_MAX_LEN;
