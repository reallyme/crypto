// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{encode_key, CryptoError, Serializable};
use core::cell::Cell;
use zeroize::Zeroizing;

#[derive(Default)]
struct Probe(Cell<*const u8>);

impl Serializable for Probe {
    type OutputSize = hpke::hybrid_array::sizes::U4;

    fn write_exact(&self, output: &mut [u8]) {
        self.0.set(output.as_ptr());
        output.copy_from_slice(&[1, 2, 3, 4]);
    }
}

#[test]
fn encoding_uses_the_final_allocation_and_rejects_width_drift_before_writing() {
    let probe = Probe::default();
    let mut output = Zeroizing::new(Vec::new());
    for width in [0, 3, 5, usize::MAX] {
        assert_eq!(
            encode_key(&probe, width, &mut output),
            Err(CryptoError::BACKEND_INTERNAL)
        );
        assert!(probe.0.get().is_null());
        assert!(output.is_empty());
    }
    assert_eq!(encode_key(&probe, 4, &mut output), Ok(()));
    assert_eq!(probe.0.get(), output.as_ptr());
    assert_eq!(output.as_slice(), &[1, 2, 3, 4]);
    assert_eq!(
        encode_key(&probe, 4, &mut output),
        Err(CryptoError::BACKEND_INTERNAL)
    );
    assert_eq!(output.as_slice(), &[1, 2, 3, 4]);
}
