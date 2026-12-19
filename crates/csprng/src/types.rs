// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::rng::SecureRandom;
use crypto_core::{CryptoError, RngOutputKind};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    AEAD_NONCE_12_LENGTH, AES_256_GCM_KEY_LENGTH, ARGON2_SALT_16_LENGTH, ARGON2_SALT_32_LENGTH,
    ML_DSA_87_SEED_LENGTH, ML_KEM_1024_SEED_LENGTH,
};

include!("gen/random_products.rs");

#[cfg(feature = "proto")]
impl<const N: usize> RandomBytes<N> {
    pub(crate) fn purpose(&self) -> Option<RngOutputKind> {
        self.purpose
    }
}

// Cleared bytes no longer represent a successful entropy request.
impl<const N: usize> Zeroize for RandomBytes<N> {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.purpose = None;
    }
}
