// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::guard::ffi_guard;
use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed, write_fixed_pair};
use crate::signature_status::{key_management_status, sign_status};
use crate::status::{CryptoStatus, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_KEY, CRYPTO_OK};
use crypto_core::{convert::slh_dsa_algorithm_from_proto, CryptoError};
use crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm;
use zeroize::Zeroizing;

#[path = "slh_dsa_public_key.rs"]
mod public_key;
pub use public_key::{
    rm_crypto_slh_dsa_sha2_128s_decode_public_key, rm_crypto_slh_dsa_sha2_128s_encode_public_key,
    rm_crypto_slh_dsa_sha2_128s_verify, rm_crypto_slh_dsa_verify,
};

/// Length in bytes of an SLH-DSA-SHA2-128s public key (32).
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN;
/// Length in bytes of an SLH-DSA-SHA2-128s serialized secret key (64).
pub const SLH_DSA_SHA2_128S_SECRET_KEY_LEN: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_SECRET_KEY_LEN;
/// Length in bytes of an SLH-DSA-SHA2-128s detached signature (7856).
pub const SLH_DSA_SHA2_128S_SIGNATURE_LEN: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_SIGNATURE_LEN;
/// Length in bytes of each FIPS 205 keygen seed component for SHA2-128s (16).
pub const SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN;
const SLH_DSA_KEYGEN_SEED_PART_COUNT: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_KEYGEN_SEED_PART_COUNT;

const LEGACY_SUITE: i32 = SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S as i32;

/// Generates an SLH-DSA-SHA2-128s keypair.
///
/// # Safety
///
/// `public_out` must point to at least `public_out_len` writable bytes (at
/// least 32) and `secret_key_out` to at least `secret_key_out_len` writable
/// bytes (at least 64); both must be non-null. The caller owns the secret copy
/// written to `secret_key_out` and is responsible for zeroizing it.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_generate_keypair(
    public_out: *mut u8,
    public_out_len: usize,
    secret_key_out: *mut u8,
    secret_key_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller-owned ranges retain their validity and ownership.
        // The shared implementation validates lengths and aliasing before writing.
        unsafe {
            slh_dsa_generate_keypair(
                LEGACY_SUITE,
                public_out,
                public_out_len,
                secret_key_out,
                secret_key_out_len,
            )
        }
    })
}

/// SLH-DSA generate keypair for a protobuf `SignatureAlgorithm` value.
///
/// # Safety
///
/// The caller keeps input ranges initialized and readable and output ranges
/// writable for their specified lengths until return. Outputs must be
/// disjoint from inputs and each other. Buffer ownership stays with the caller,
/// who must clear any secret key output after use.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_generate_keypair(
    suite: i32,
    public_out: *mut u8,
    public_out_len: usize,
    secret_key_out: *mut u8,
    secret_key_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller retains ownership of the given ranges for this call.
        // The shared implementation validates lengths and aliasing within this guard.
        unsafe {
            slh_dsa_generate_keypair(
                suite,
                public_out,
                public_out_len,
                secret_key_out,
                secret_key_out_len,
            )
        }
    })
}

unsafe fn slh_dsa_generate_keypair(
    suite: i32,
    public_out: *mut u8,
    public_out_len: usize,
    secret_key_out: *mut u8,
    secret_key_out_len: usize,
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

/// Derives an SLH-DSA-SHA2-128s keypair from FIPS 205 keygen seeds.
///
/// # Safety
///
/// The three seed pointers must each be valid for 16 bytes. Output buffers
/// follow the same contract as [`rm_crypto_slh_dsa_sha2_128s_generate_keypair`].
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_derive_keypair(
    sk_seed: *const u8,
    sk_seed_len: usize,
    sk_prf: *const u8,
    sk_prf_len: usize,
    pk_seed: *const u8,
    pk_seed_len: usize,
    public_out: *mut u8,
    public_out_len: usize,
    secret_key_out: *mut u8,
    secret_key_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller-owned ranges retain their validity and ownership.
        // The shared implementation validates lengths and aliasing before writing.
        unsafe {
            slh_dsa_derive_keypair(
                LEGACY_SUITE,
                (sk_seed, sk_seed_len),
                (sk_prf, sk_prf_len),
                (pk_seed, pk_seed_len),
                (public_out, public_out_len),
                (secret_key_out, secret_key_out_len),
            )
        }
    })
}

/// SLH-DSA derive keypair for a protobuf `SignatureAlgorithm` value.
///
/// # Safety
///
/// The caller keeps input ranges initialized and readable and output ranges
/// writable for their specified lengths until return. Outputs must be
/// disjoint from inputs and each other. Buffer ownership stays with the caller,
/// who must clear any secret key output after use.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_derive_keypair(
    suite: i32,
    sk_seed: *const u8,
    sk_seed_len: usize,
    sk_prf: *const u8,
    sk_prf_len: usize,
    pk_seed: *const u8,
    pk_seed_len: usize,
    public_out: *mut u8,
    public_out_len: usize,
    secret_key_out: *mut u8,
    secret_key_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller retains ownership of the given ranges for this call.
        // The shared implementation validates lengths and aliasing within this guard.
        unsafe {
            slh_dsa_derive_keypair(
                suite,
                (sk_seed, sk_seed_len),
                (sk_prf, sk_prf_len),
                (pk_seed, pk_seed_len),
                (public_out, public_out_len),
                (secret_key_out, secret_key_out_len),
            )
        }
    })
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
    let mut seed_material = Zeroizing::new(Vec::with_capacity(seed_material_capacity));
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

/// Signs `message` with an SLH-DSA-SHA2-128s serialized secret key.
///
/// # Safety
///
/// `secret_key` must be valid for `secret_key_len` bytes (must be 64),
/// `message` for `message_len` bytes, and `signature_out` must point to at
/// least 7856 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_sign(
    secret_key: *const u8,
    secret_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature_out: *mut u8,
    signature_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller-owned ranges retain their validity and ownership.
        // The shared implementation validates lengths and aliasing before writing.
        unsafe {
            slh_dsa_sign(
                LEGACY_SUITE,
                secret_key,
                secret_key_len,
                message,
                message_len,
                signature_out,
                signature_out_len,
            )
        }
    })
}

/// SLH-DSA sign for a protobuf `SignatureAlgorithm` value.
///
/// # Safety
///
/// The caller keeps input ranges initialized and readable and output ranges
/// writable for their specified lengths until return. Outputs must be
/// disjoint from inputs and each other. Buffer ownership stays with the caller,
/// who must clear any secret key output after use.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sign(
    suite: i32,
    secret_key: *const u8,
    secret_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature_out: *mut u8,
    signature_out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller retains ownership of the given ranges for this call.
        // The shared implementation validates lengths and aliasing within this guard.
        unsafe {
            slh_dsa_sign(
                suite,
                secret_key,
                secret_key_len,
                message,
                message_len,
                signature_out,
                signature_out_len,
            )
        }
    })
}

unsafe fn slh_dsa_sign(
    suite: i32,
    secret_key: *const u8,
    secret_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature_out: *mut u8,
    signature_out_len: usize,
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
