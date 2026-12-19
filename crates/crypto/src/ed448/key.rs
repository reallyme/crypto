// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ed448_goldilocks::EdwardsPoint;
use secrecy::{ExposeSecret, SecretSlice};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{scalar, transcript, CryptoError, PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
use crate::key_random::{OsSecureRandom, SecureRandom};

use crate::key_storage::secret_copy;
include!("../gen/ed448_key.rs");

impl Ed448Key {
    #[allow(clippy::op_ref)] // Borrow the protected scalar during public derivation.
    fn derive_public(seed: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], CryptoError> {
        let expanded = transcript::expand(seed);
        let scalar = scalar::reduce(&expanded[..SEED_LEN])?;
        let point = Zeroizing::new(&EdwardsPoint::GENERATOR * &*scalar);
        Ok(point.to_affine().compress().to_bytes())
    }

    #[allow(clippy::op_ref)] // Keep scalar operands borrowed from their clearing owners.
    fn sign_live(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        let expanded = transcript::expand(self.seed.expose_secret());
        let private = scalar::reduce(&expanded[..SEED_LEN])?;
        let nonce_hash = transcript::hash(&[transcript::DOMAIN, &expanded[SEED_LEN..], message]);
        let nonce = scalar::reduce(nonce_hash.as_ref())?;
        let nonce_point = Zeroizing::new(&EdwardsPoint::GENERATOR * &*nonce);
        // R and S become public only as components of the returned signature.
        let encoded_r = nonce_point.to_affine().compress().to_bytes();
        let challenge_hash =
            transcript::hash(&[transcript::DOMAIN, &encoded_r, &self.public, message]);
        let challenge = scalar::reduce(challenge_hash.as_ref())?;
        let product = Zeroizing::new(&*challenge * &*private);
        let s = Zeroizing::new(&*nonce + &*product);
        let encoded_s = Zeroizing::new(s.to_bytes_rfc_8032());
        let mut signature = Zeroizing::new([0; SIGNATURE_LEN]);
        signature[..PUBLIC_KEY_LEN].copy_from_slice(&encoded_r);
        signature[PUBLIC_KEY_LEN..].copy_from_slice(encoded_s.as_ref());
        // Check the exact output against the bound public key before exposing
        // it, including when an explicitly selected native verifier is used.
        super::verify(&self.public, message, signature.as_ref())?;
        Ok(*signature)
    }
}

impl Zeroize for Ed448Key {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.public.zeroize();
        // An all-zero seed is itself valid, so erased owners must not be
        // accidentally reused as a different, valid signing key.
        self.destroyed = true;
    }
}

impl ZeroizeOnDrop for Ed448Key {}

impl Drop for Ed448Key {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod tests;
