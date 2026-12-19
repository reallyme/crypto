// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// X-Wing encapsulation seed length, in bytes.
pub use crypto_core::contract_constants::x_wing::X_WING_ENCAPS_SEED_LEN;
/// X-Wing private key seed length, in bytes.
pub use crypto_core::contract_constants::x_wing::X_WING_SECRET_KEY_LEN;
/// X-Wing shared secret length, in bytes.
pub use crypto_core::contract_constants::x_wing::X_WING_SHARED_SECRET_LEN;

pub(crate) use crypto_core::contract_constants::ml_kem_768::{
    ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPS_RANDOMNESS_LEN as ML_KEM_RANDOMNESS_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN, ML_KEM_768_SECRET_KEY_LEN as ML_KEM_SECRET_SEED_LEN,
    ML_KEM_768_SHARED_SECRET_LEN as ML_KEM_SHARED_SECRET_LEN,
};
pub(crate) use crypto_core::contract_constants::x25519::X25519_PUBLIC_KEY_LEN as X25519_KEY_LEN;

pub(crate) const X_WING_LABEL: &[u8; 6] = b"\\.//^\\";
pub(crate) const X_WING_EXPANDED_SECRET_LEN: usize = 96;
/// X-Wing ciphertext length for the standard ML-KEM-768 suite.
pub use crypto_core::contract_constants::x_wing::X_WING_768_CIPHERTEXT_LEN;
/// X-Wing public key length for the standard ML-KEM-768 suite.
pub use crypto_core::contract_constants::x_wing::X_WING_768_PUBLIC_KEY_LEN;
#[derive(Clone, Copy)]
pub(crate) enum XWingSuite {
    MlKem768,
}

impl XWingSuite {
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            XWingSuite::MlKem768 => X_WING_768_PUBLIC_KEY_LEN,
        }
    }

    pub(crate) fn ciphertext_len(self) -> usize {
        match self {
            XWingSuite::MlKem768 => X_WING_768_CIPHERTEXT_LEN,
        }
    }

    pub(crate) fn ml_kem_public_key_len(self) -> usize {
        match self {
            XWingSuite::MlKem768 => ML_KEM_768_PUBLIC_KEY_LEN,
        }
    }

    pub(crate) fn ml_kem_ciphertext_len(self) -> usize {
        match self {
            XWingSuite::MlKem768 => ML_KEM_768_CIPHERTEXT_LEN,
        }
    }
}

// Every split and fixed-width copy depends on these component widths. A
// descriptor change must fail compilation before it can change a boundary.
use crypto_core::contract_constants::x25519::{X25519_PRIVATE_KEY_LEN, X25519_SHARED_SECRET_LEN};

const _: [(); X25519_KEY_LEN] = [(); X25519_PRIVATE_KEY_LEN];
const _: [(); X25519_KEY_LEN] = [(); X25519_SHARED_SECRET_LEN];
const _: [(); X_WING_EXPANDED_SECRET_LEN] = [(); ML_KEM_SECRET_SEED_LEN + X25519_PRIVATE_KEY_LEN];
const _: [(); X_WING_ENCAPS_SEED_LEN] = [(); ML_KEM_RANDOMNESS_LEN + X25519_PRIVATE_KEY_LEN];
const _: [(); X_WING_768_PUBLIC_KEY_LEN] = [(); ML_KEM_768_PUBLIC_KEY_LEN + X25519_KEY_LEN];
const _: [(); X_WING_768_CIPHERTEXT_LEN] = [(); ML_KEM_768_CIPHERTEXT_LEN + X25519_KEY_LEN];
const _: [(); X_WING_SHARED_SECRET_LEN] = [(); crypto_sha3_256::SHA3_256_DIGEST_LENGTH];
