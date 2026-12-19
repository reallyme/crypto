// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn csprng_ffi_generates_random_material() {
    let mut random = [0u8; 32];
    let mut nonce = [0u8; csprng::CSPRNG_AEAD_NONCE_12_LEN];
    let mut salt16 = [0u8; csprng::CSPRNG_ARGON2_SALT_16_LEN];
    let mut salt32 = [0u8; csprng::CSPRNG_ARGON2_SALT_32_LEN];

    let random_status =
        unsafe { csprng::rm_crypto_csprng_generate_bytes(random.as_mut_ptr(), random.len()) };
    let nonce_status =
        unsafe { csprng::rm_crypto_csprng_generate_aead_nonce_12(nonce.as_mut_ptr(), nonce.len()) };
    let salt16_status = unsafe {
        csprng::rm_crypto_csprng_generate_argon2_salt_16(salt16.as_mut_ptr(), salt16.len())
    };
    let salt32_status = unsafe {
        csprng::rm_crypto_csprng_generate_argon2_salt_32(salt32.as_mut_ptr(), salt32.len())
    };

    assert_eq!(random_status, status::CRYPTO_OK);
    assert_eq!(nonce_status, status::CRYPTO_OK);
    assert_eq!(salt16_status, status::CRYPTO_OK);
    assert_eq!(salt32_status, status::CRYPTO_OK);
    assert_ne!(random, [0u8; 32]);
    assert_ne!(nonce, [0u8; csprng::CSPRNG_AEAD_NONCE_12_LEN]);
    assert_ne!(salt16, [0u8; csprng::CSPRNG_ARGON2_SALT_16_LEN]);
    assert_ne!(salt32, [0u8; csprng::CSPRNG_ARGON2_SALT_32_LEN]);
}

#[test]
fn constant_time_ffi_reports_equal_without_throwing_on_mismatch() {
    let left = b"same bytes";
    let right = b"same bytes";
    let different = b"diff bytes";
    let mut equal = 0i32;

    let equal_status = unsafe {
        constant_time::rm_crypto_constant_time_equal(
            left.as_ptr(),
            left.len(),
            right.as_ptr(),
            right.len(),
            &mut equal,
        )
    };
    assert_eq!(equal_status, status::CRYPTO_OK);
    assert_eq!(equal, 1);

    let different_status = unsafe {
        constant_time::rm_crypto_constant_time_equal(
            left.as_ptr(),
            left.len(),
            different.as_ptr(),
            different.len(),
            &mut equal,
        )
    };
    assert_eq!(different_status, status::CRYPTO_OK);
    assert_eq!(equal, 0);
}

#[test]
fn fixed_csprng_outputs_reject_short_buffers_and_preserve_tail() {
    type Generate = unsafe extern "C" fn(*mut u8, usize) -> status::CryptoStatus;
    let cases: [(Generate, usize); 3] = [
        (csprng::rm_crypto_csprng_generate_aead_nonce_12, 12),
        (csprng::rm_crypto_csprng_generate_argon2_salt_16, 16),
        (csprng::rm_crypto_csprng_generate_argon2_salt_32, 32),
    ];
    for (generate, width) in cases {
        let mut output = [0xa5; 33];
        // SAFETY: Caller storage covers both supplied capacities. The null
        // case must be rejected by the boundary before any access.
        unsafe {
            assert_eq!(
                generate(core::ptr::null_mut(), width),
                status::CRYPTO_INVALID_ARGUMENT
            );
            assert_eq!(
                generate(output.as_mut_ptr(), width - 1),
                status::CRYPTO_BUFFER_TOO_SMALL
            );
            assert_eq!(output, [0xa5; 33]);
            assert_eq!(
                generate(output.as_mut_ptr(), output.len()),
                status::CRYPTO_OK
            );
        }
        assert!(output[width..].iter().all(|byte| *byte == 0xa5));
    }
}
