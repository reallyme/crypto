// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    digest::with_digest, verify, CryptoError, EcdsaCurve, EcdsaEncoding, EcdsaHash, EcdsaInput,
};

include!("../gen/ecdsa_provider.rs");

fn verified_signature(
    provider: &impl OpaqueEcdsaSigner,
    input: EcdsaInput<'_>,
    encoding: EcdsaEncoding,
) -> Result<Vec<u8>, CryptoError> {
    let curve = provider.curve();
    let public = provider.public_key();
    super::verify::validate_public_key(curve, public)?;
    with_digest(input, |hash, bytes| {
        // Rejected output is untrusted provider data. Clear it on every failure
        // and transfer the original allocation only after verification.
        let mut signature = zeroize::Zeroizing::new(provider.sign_prehash(hash, bytes, encoding)?);
        verify(
            curve,
            public,
            EcdsaInput::Prehash { hash, bytes },
            &signature,
            encoding,
        )?;
        Ok(core::mem::take(&mut *signature))
    })
}
