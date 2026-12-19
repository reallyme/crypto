// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::Zeroizing;

use crate::multikey;
use crate::registry;
use crate::AlgorithmError;
use crypto_core::Algorithm;

include!("gen/keypair.rs");

/// Generate a keypair and multikey-encode the public key
pub fn generate_multikey_keypair(alg: Algorithm) -> Result<GeneratedKeypair, AlgorithmError> {
    let (public, secret) = registry::generate_keypair(alg)?;
    let mut public = Zeroizing::new(public);
    let multikey = multikey::public_key_to_multikey(alg, &public)?;

    Ok(GeneratedKeypair {
        public_key: core::mem::take(&mut *public),
        secret_key: secret,
        public_key_multikey: multikey,
    })
}
