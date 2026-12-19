// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed, write_fixed_pair};
use crate::signature_status::{key_management_status, sign_status, verify_status};
use crate::status::{
    CryptoStatus, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_KEY, CRYPTO_INVALID_SIGNATURE, CRYPTO_OK,
};
use crypto_core::{convert::slh_dsa_algorithm_from_proto, CryptoError};
use zeroize::Zeroizing;

/// Length in bytes of each FIPS 205 keygen seed component for SHA2-128s (16).
pub use crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN;
/// Length in bytes of an SLH-DSA-SHA2-128s public key (32).
pub use crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN;
/// Length in bytes of an SLH-DSA-SHA2-128s serialized secret key (64).
pub use crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_SECRET_KEY_LEN;
/// Length in bytes of an SLH-DSA-SHA2-128s detached signature (7856).
pub use crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_SIGNATURE_LEN;
const SLH_DSA_KEYGEN_SEED_PART_COUNT: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_KEYGEN_SEED_PART_COUNT;

include!("gen/slh_dsa.rs");

unsafe fn slh_dsa_generate_keypair(
    suite: i32,
    (public_out, public_out_len): (*mut u8, usize),
    (secret_key_out, secret_key_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return key_management_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    let output_status = validate_disjoint_output_pair(
        public_out,
        public_out_len,
        secret_key_out,
        secret_key_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    let key_pair = match reallyme_crypto::operations::signature::generate_key_pair(algorithm) {
        Ok(value) => value,
        Err(error) => return key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_key_out,
            secret_key_out_len,
            &key_pair.secret_key,
        )
    }
}

unsafe fn slh_dsa_derive_keypair(
    suite: i32,
    (sk_seed, sk_seed_len): (*const u8, usize),
    (sk_prf, sk_prf_len): (*const u8, usize),
    (pk_seed, pk_seed_len): (*const u8, usize),
    (public_out, public_out_len): (*mut u8, usize),
    (secret_key_out, secret_key_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return key_management_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    let Some(sizes) = algorithm.slh_dsa_sizes() else {
        return CRYPTO_INTERNAL_ERROR;
    };
    let output_status = validate_disjoint_output_pair(
        public_out,
        public_out_len,
        secret_key_out,
        secret_key_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let sk_seed = match unsafe { read_slice(sk_seed, sk_seed_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let sk_prf = match unsafe { read_slice(sk_prf, sk_prf_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let pk_seed = match unsafe { read_slice(pk_seed, pk_seed_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if sk_seed.len() != sizes.seed || sk_prf.len() != sizes.seed || pk_seed.len() != sizes.seed {
        return CRYPTO_INVALID_KEY;
    }

    let seed_material_capacity = match sizes.seed.checked_mul(SLH_DSA_KEYGEN_SEED_PART_COUNT) {
        Some(capacity) => capacity,
        None => return CRYPTO_INTERNAL_ERROR,
    };
    let mut seed_material = Zeroizing::new(Vec::new());
    if seed_material
        .try_reserve_exact(seed_material_capacity)
        .is_err()
    {
        return CRYPTO_INTERNAL_ERROR;
    }
    seed_material.extend_from_slice(sk_seed);
    seed_material.extend_from_slice(sk_prf);
    seed_material.extend_from_slice(pk_seed);
    let key_pair =
        match reallyme_crypto::operations::signature::derive_key_pair(algorithm, &seed_material) {
            Ok(value) => value,
            Err(error) => return key_management_status(error),
        };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_key_out,
            secret_key_out_len,
            &key_pair.secret_key,
        )
    }
}

unsafe fn slh_dsa_sign(
    suite: i32,
    (secret_key, secret_key_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (signature_out, signature_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return sign_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    let Some(sizes) = algorithm.slh_dsa_sizes() else {
        return CRYPTO_INTERNAL_ERROR;
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if secret_key.len() != sizes.secret_key {
        return CRYPTO_INVALID_KEY;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    match reallyme_crypto::operations::signature::sign(algorithm, secret_key, message) {
        // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
        // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
        Ok(signature) => unsafe { write_fixed(signature_out, signature_out_len, &signature) },
        Err(error) => sign_status(error),
    }
}

unsafe fn slh_dsa_verify(
    suite: i32,
    (public_key, public_key_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (signature, signature_len): (*const u8, usize),
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return verify_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    let Some(sizes) = algorithm.slh_dsa_sizes() else {
        return CRYPTO_INTERNAL_ERROR;
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if public_key.len() != sizes.public_key {
        return CRYPTO_INVALID_KEY;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if signature.len() != sizes.signature {
        return CRYPTO_INVALID_SIGNATURE;
    }
    match reallyme_crypto::operations::signature::verify(algorithm, public_key, message, signature)
    {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}

unsafe fn copy_public_key(
    suite: i32,
    (public_key, public_key_len): (*const u8, usize),
    (out, out_len): (*mut u8, usize),
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return key_management_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    // SAFETY: Both borrowed regions remain valid and disjoint for the
    // stated lengths. The caller owns them throughout this guarded call.
    unsafe {
        crate::key_buffers::copy_public_key(
            |key| {
                reallyme_crypto::operations::key_encoding::validate_slh_dsa_public_key(
                    algorithm, key,
                )
            },
            (public_key, public_key_len),
            (out, out_len),
        )
    }
}
