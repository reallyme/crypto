// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native C ABI surface for the audited cryptographic primitives.
//!
//! # Panic safety
//!
//! Unwinding across an `extern "C"` boundary is undefined behavior. Every
//! exported `extern "C"` function in this crate routes its body through
//! `guard::ffi_guard`, which runs the body inside `std::panic::catch_unwind`
//! and converts any escaping panic into the [`status::CRYPTO_INTERNAL_ERROR`]
//! status code. Shipped native artifacts use the workspace's `release-ffi`
//! profile. Compilation fails unconditionally if the selected panic strategy
//! is not unwind-capable, so an artifact without an effective firewall cannot
//! be produced accidentally.

#![doc = include_str!("../README.md")]
// This crate is a native/mobile C ABI (staticlib/cdylib). It is meaningless
// on `wasm32`, where browsers consume the primitives through wasm-bindgen
// directly rather than a C ABI. Compiling it away on wasm32 also avoids a
// Cargo feature-unification hazard: a workspace-wide build with `--features
// wasm` on a wasm32 target would otherwise pull the primitives' wasm lane
// (whose return types differ) into this native-only surface.
#![cfg(not(target_arch = "wasm32"))]
#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]
// Foreign pointer access and fixed export names are permitted only in the
// boundary modules below. Shared validation lives in `pointer` and JNI guards.
// The public FFI safety contract is maintained in `abi/reallyme_crypto_ffi.h`
// so C, Swift, Kotlin, and Rust consumers read the same pointer/length rules.
#![allow(clippy::missing_safety_doc)]

// Kani models panics as verification failures and cannot compile with unwinding.
#[cfg(not(kani))]
#[cfg(not(panic = "unwind"))]
compile_error!(
    "crypto-ffi release artifacts require an unwind-capable panic strategy; use --profile release-ffi"
);

#[allow(unsafe_code)]
mod aead_buffers;
pub mod aes256_gcm;
pub mod aes256_gcm_siv;
pub mod aes_kw;
pub mod argon2id;
pub mod bip340_schnorr;
pub mod chacha20_poly1305;
pub mod constant_time;
pub mod csprng;
#[allow(unsafe_code)]
mod curve_buffers;
pub mod ed25519;
mod error_status;
mod guard;
#[allow(unsafe_code)]
mod hash_buffers;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
#[allow(unsafe_code)]
mod kem_buffers;
mod kem_status;
mod key_agreement_status;
#[allow(unsafe_code)]
mod key_buffers;
pub mod kmac;
pub mod kotlin_aead;
pub mod kotlin_argon2id;
mod kotlin_hpke;
mod kotlin_key_agreement;
pub mod kotlin_kmac;
mod kotlin_post_quantum;
pub mod kotlin_proto;
mod kotlin_protocol_support;
/// Shared typed JNI result envelope for Kotlin native providers.
pub mod kotlin_result;
pub mod operation_response;
pub mod pbkdf2;
/// Internal raw-pointer/length validation and buffer-write helpers.
#[allow(unsafe_code)]
pub(crate) mod pointer;
pub mod rsa;
pub mod secp256k1;
#[allow(unsafe_code)]
mod signature_buffers;
mod signature_status;
pub mod slh_dsa;
/// Status codes and shared result types for the C ABI surface.
pub mod status;
pub mod x25519;

mod generated_exports;
pub use generated_exports::{
    ml_dsa_44, ml_dsa_65, ml_dsa_87, ml_kem_1024, ml_kem_512, ml_kem_768, p256, p384, p521, sha2,
    sha2_256, sha3, sha3_256, x_wing,
};
