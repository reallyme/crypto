// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::ZeroizeOnDrop;

use super::{dh, ec, field, secret, CryptoError, GroupScalar, PrimeGroup};

include!("../gen/prime_group_element.rs");

impl PrimeGroup {
    fn validate_element(self, bytes: &[u8]) -> Result<(), CryptoError> {
        if self.is_elliptic_curve() {
            ec::validate(self, bytes)
        } else {
            dh::validate(self, bytes)
        }
    }

    fn combine_elements(
        self,
        n: &[u8],
        base: &GroupElement,
        offset: &GroupElement,
    ) -> Result<SecretSlice<u8>, CryptoError> {
        let params = field::params(self.order())?;
        let reduced = field::reduce(n, &params)?;
        let scalar = field::encode(&reduced, self.scalar_len())?;
        if self.is_elliptic_curve() {
            ec::combine(
                self,
                base.encoding(),
                scalar.expose_secret(),
                offset.encoding(),
            )
        } else {
            dh::combine(
                self,
                base.encoding(),
                scalar.expose_secret(),
                offset.encoding(),
            )
        }
    }
}

impl GroupElement {
    // Borrow the exact agreement encoding so a protobuf caller needs only
    // the final clearing allocation. Preserve leading zeroes in both domains.
    pub(super) fn agreement_bytes(&self) -> Result<&[u8], CryptoError> {
        let bytes = if self.group.is_elliptic_curve() {
            let end = self
                .group
                .field_len()
                .checked_add(1)
                .ok_or(CryptoError::BACKEND_INTERNAL)?;
            self.encoding()
                .get(1..end)
                .ok_or(CryptoError::BACKEND_INTERNAL)?
        } else {
            self.encoding()
        };
        Ok(bytes)
    }
}

#[cfg(test)]
#[path = "element_tests.rs"]
mod tests;
