// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use cshake::{
    digest::{ExtendableOutput, Update},
    CShake256,
};

const RATE_BYTES: usize = 136;
const ZERO_PADDING: [u8; RATE_BYTES] = [0; RATE_BYTES];

pub(super) fn compute_kmac256(
    key: &[u8],
    context: &[u8],
    customization: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    let key_bits = bit_length(key.len())?.to_be_bytes();
    let output_bits = bit_length(output.len())?.to_be_bytes();
    let (key_width, key_length) = integer_encoding(&key_bits)?;
    let (output_width, output_length) = integer_encoding(&output_bits)?;
    let rate = u8::try_from(RATE_BYTES).map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    let rate_prefix = [1, rate];
    let key_block_length = rate_prefix
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(key_length.len()))
        .and_then(|length| length.checked_add(key.len()))
        .ok_or(CryptoError::BACKEND_INTERNAL)?;
    let padding_length = RATE_BYTES
        .checked_sub(key_block_length % RATE_BYTES)
        .ok_or(CryptoError::BACKEND_INTERNAL)?
        % RATE_BYTES;
    let padding = ZERO_PADDING
        .get(..padding_length)
        .ok_or(CryptoError::BACKEND_INTERNAL)?;

    // SP 800-185 §4.3 uses bytepad(encode_string(K), 136) || X ||
    // right_encode(L). Stream the key framing into cSHAKE without copying K.
    let mut sponge = CShake256::new_with_function_name(b"KMAC", customization);
    sponge.update(&rate_prefix);
    sponge.update(&[key_width]);
    sponge.update(key_length);
    sponge.update(key);
    sponge.update(padding);
    sponge.update(context);
    sponge.update(output_length);
    sponge.update(&[output_width]);
    // The cSHAKE zeroize feature clears both the absorber and the XOF reader.
    sponge.finalize_xof_into(output);
    Ok(())
}

fn bit_length(length: usize) -> Result<u64, CryptoError> {
    u64::try_from(length)
        .ok()
        .and_then(|length| length.checked_mul(u64::from(u8::BITS)))
        .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)
}

fn integer_encoding(bytes: &[u8; size_of::<u64>()]) -> Result<(u8, &[u8]), CryptoError> {
    let (_, prefix) = bytes.split_last().ok_or(CryptoError::BACKEND_INTERNAL)?;
    // Keep one value byte for zero, as required by left_encode and right_encode.
    let leading_zeros = prefix.iter().take_while(|byte| **byte == 0).count();
    let significant = bytes
        .get(leading_zeros..)
        .ok_or(CryptoError::BACKEND_INTERNAL)?;
    let width = u8::try_from(significant.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    Ok((width, significant))
}
