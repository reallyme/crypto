// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use sha2::{
    block_api::{compress256, Sha256VarCore},
    digest::{array::Array, block_api::Buffer},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Sha2_256Digest, SHA2_256_DIGEST_LENGTH};

include!("gen/incremental.rs");

const BYTE_BITS: u64 = 8;

// Keep the chaining state and partial block in place until the owner clears them.
#[derive(Zeroize)]
struct Backend {
    state: Zeroizing<[u32; 8]>,
    buffer: Zeroizing<Buffer<Sha256VarCore>>,
    active: bool,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            state: Zeroizing::new(crate::hash_message::INITIAL_STATE),
            buffer: Zeroizing::new(Buffer::<Sha256VarCore>::default()),
            active: true,
        }
    }
}

impl Backend {
    fn active_state(&mut self) -> Result<&mut Self, CryptoError> {
        if self.active {
            Ok(self)
        } else {
            Err(CryptoError::BACKEND_INVALID_STATE)
        }
    }

    fn update(&mut self, input: &[u8]) {
        self.buffer.digest_blocks(input, |blocks| {
            compress256(&mut self.state, Array::cast_slice_to_core(blocks));
        });
    }

    fn finish(&mut self, processed_bytes: u64) -> Result<Sha2_256Digest, CryptoError> {
        self.active_state()?;
        let bits = processed_bytes
            .checked_mul(BYTE_BITS)
            .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        self.buffer.len64_padding_be(bits, |block| {
            compress256(&mut self.state, core::slice::from_ref(&block.0));
        });
        let mut digest = Sha2_256Digest {
            bytes: [0; SHA2_256_DIGEST_LENGTH],
        };
        for (destination, word) in digest
            .bytes
            .as_chunks_mut::<{ size_of::<u32>() }>()
            .0
            .iter_mut()
            .zip(self.state.iter())
        {
            let encoded = Zeroizing::new(word.to_be_bytes());
            destination.copy_from_slice(encoded.as_ref());
        }
        Ok(digest)
    }
}

#[cfg(test)]
#[path = "incremental_tests.rs"]
mod tests;
