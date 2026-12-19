// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice};
use zeroize::ZeroizeOnDrop;

use crate::key_random::SecureRandom;

use super::{dh, ec, field, secret, CryptoError, GroupElement, PrimeGroup};

const MAX_RANDOM_ATTEMPTS: usize =
    crypto_core::contract_constants::prime_groups::MAX_RANDOM_ATTEMPTS;

include!("../gen/prime_group_scalar.rs");

impl PrimeGroup {
    fn validate_scalar(self, bytes: &[u8]) -> Result<(), CryptoError> {
        let order = field::params(self.order())?;
        let value = field::integer(bytes, order.bits_precision())?;
        if bool::from(value.is_zero()) || *value >= **order.modulus() {
            return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY);
        }
        Ok(())
    }

    fn sample_scalar(self, rng: &mut impl SecureRandom) -> Result<GroupScalar, CryptoError> {
        let mut candidate = secret::zeros(self.scalar_len())?;
        let leading = self
            .order()
            .first()
            .ok_or(CryptoError::BACKEND_INTERNAL)?
            .leading_zeros();
        let mask = u8::MAX
            .checked_shr(leading)
            .ok_or(CryptoError::BACKEND_INTERNAL)?;
        for _ in 0..MAX_RANDOM_ATTEMPTS {
            rng.fill_secure(
                candidate.expose_secret_mut(),
                crypto_core::RngOutputKind::Generic,
            )?;
            let first = candidate
                .expose_secret_mut()
                .first_mut()
                .ok_or(CryptoError::BACKEND_INTERNAL)?;
            *first &= mask;
            match self.scalar(candidate.expose_secret()) {
                Ok(scalar) => return Ok(scalar),
                Err(error) if error == CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY => (),
                Err(error) => return Err(error),
            }
        }
        Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

impl GroupScalar {
    // The element owner constructs the result. Scalar storage never leaves this module.
    pub(super) fn product(&self, base: &GroupElement) -> Result<SecretSlice<u8>, CryptoError> {
        if self.group != base.group() {
            return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }
        if self.group.is_elliptic_curve() {
            ec::scalar_multiply(self.group, base.encoding(), self.bytes.expose_secret())
        } else {
            dh::scalar_multiply(self.group, base.encoding(), self.bytes.expose_secret())
        }
    }
}
