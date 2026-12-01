// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::contract_constants::sha2::SHA2_512_DIGEST_LENGTH;
use crypto_core::{with_sensitive_stack, CryptoError};
use hkdf::hmac::digest::{FixedOutput, Output};
use hkdf::hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::derive::DeriveRequest;
use crate::material::HkdfSalt;

type HmacSha512 = Hmac<Sha512>;

#[inline(never)]
pub(super) fn derive_into(
    request: &DeriveRequest<'_>,
    output: &mut [u8],
) -> Result<(), CryptoError> {
    // RFC 5869 encodes the block number in one octet. Check the full
    // length before extracting a key or writing any derived material.
    let maximum = SHA2_512_DIGEST_LENGTH
        .checked_mul(usize::from(u8::MAX))
        .ok_or(CryptoError::BACKEND_INTERNAL)?;
    if output.len() > maximum {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    // Explicit owners wipe the HKDF intermediates. The stack boundary also
    // clears the RustCrypto HMAC backend's retired frames for key padding
    // and inner digests, which the backend does not expose to the caller.
    with_sensitive_stack(|| {
        let default_salt = [0_u8; SHA2_512_DIGEST_LENGTH];
        let salt = request
            .salt
            .map_or(default_salt.as_slice(), HkdfSalt::as_bytes);
        let mut extract =
            HmacSha512::new_from_slice(salt).map_err(|_| CryptoError::BACKEND_INTERNAL)?;
        extract.update(request.ikm.as_bytes());
        let mut prk = Zeroizing::new(Output::<HmacSha512>::default());
        extract.finalize_into(&mut prk);
        let keyed = HmacSha512::new_from_slice(prk.as_slice())
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
        drop(prk);

        // Use one clearing buffer throughout expansion. Each HMAC has consumed
        // the previous block before finalization overwrites that same buffer.
        let mut previous = Zeroizing::new(Output::<HmacSha512>::default());
        for (index, block) in output.chunks_mut(SHA2_512_DIGEST_LENGTH).enumerate() {
            let counter = index
                .checked_add(1)
                .and_then(|number| u8::try_from(number).ok())
                .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;
            let mut expand = keyed.clone();
            if index != 0 {
                expand.update(previous.as_slice());
            }
            expand.update(request.info.as_bytes());
            expand.update(&[counter]);
            expand.finalize_into(&mut previous);
            let prefix = previous
                .get(..block.len())
                .ok_or(CryptoError::BACKEND_INTERNAL)?;
            block.copy_from_slice(prefix);
        }
        Ok(())
    })
}
