// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for AEAD seal and open operations.

mod aes_gcm;
mod legacy_aes_siv;
pub use legacy_aes_siv::open_legacy_aes256_siv;
mod aes_gcm_siv;
mod chacha20_poly1305;
use crypto_core::AeadAlgorithm;
use zeroize::Zeroizing;

use super::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/aead_operations.rs");
