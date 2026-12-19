// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Length in bytes of BIP-340 auxiliary signing randomness.
pub use crypto_core::contract_constants::secp256k1::BIP340_SCHNORR_AUX_RAND_LEN;
/// Length in bytes of a BIP-340 message digest.
pub use crypto_core::contract_constants::secp256k1::BIP340_SCHNORR_MESSAGE_LEN;
/// Length in bytes of a BIP-340 x-only secp256k1 public key.
pub use crypto_core::contract_constants::secp256k1::BIP340_SCHNORR_PUBLIC_KEY_LEN;
/// Length in bytes of a BIP-340 Schnorr signature.
pub use crypto_core::contract_constants::secp256k1::BIP340_SCHNORR_SIGNATURE_LEN;
/// Length in bytes of a secp256k1 secret scalar.
pub use crypto_core::contract_constants::secp256k1::SECP256K1_SECRET_KEY_LEN;
