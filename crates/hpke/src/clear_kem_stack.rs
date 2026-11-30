// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{HpkeError, HpkeKemId};

pub(crate) fn with_kem_stack<Kem: hpke::Kem, R>(
    operation: impl FnOnce() -> Result<R, HpkeError>,
) -> Result<R, HpkeError> {
    // Bind the budget to the selected backend type. A runtime suite identifier
    // would retain unreachable small-budget branches for larger KEM instances.
    match HpkeKemId::try_from(Kem::KEM_ID)? {
        HpkeKemId::DhKemP256HkdfSha256 | HpkeKemId::DhKemCp256HkdfSha256 => {
            crypto_core::with_sensitive_stack(operation)
        }
        HpkeKemId::DhKemP384HkdfSha384
        | HpkeKemId::DhKemP521HkdfSha512
        | HpkeKemId::DhKemCp384HkdfSha384
        | HpkeKemId::DhKemCp521HkdfSha512 => crypto_core::with_sensitive_large_stack(operation),
        HpkeKemId::MlKem768P256 | HpkeKemId::MlKem1024P384 => {
            crypto_core::with_sensitive_large_stack(operation)
        }
        HpkeKemId::DhKemSecp256k1HkdfSha256
        | HpkeKemId::DhKemX25519HkdfSha256
        | HpkeKemId::DhKemX448HkdfSha512
        | HpkeKemId::DhKemX25519ElligatorHkdfSha256
        | HpkeKemId::X25519Kyber768Draft00
        | HpkeKemId::MlKem512
        | HpkeKemId::MlKem768
        | HpkeKemId::MlKem1024
        | HpkeKemId::XWing => operation(),
    }
}
