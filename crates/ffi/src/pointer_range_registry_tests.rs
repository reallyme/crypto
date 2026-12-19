// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    begin_input_range_call, register_output_range, register_output_range_if_absent, OutputRangeKind,
};
use crate::status::CRYPTO_INVALID_ARGUMENT;

#[test]
fn duplicate_output_registration_rejects_same_kind_exact_aliasing() {
    let _guard = begin_input_range_call();
    let mut buf = [0u8; 32];
    assert!(register_output_range(buf.as_mut_ptr(), buf.len(), OutputRangeKind::Bytes).is_ok());
    assert_eq!(
        register_output_range(buf.as_mut_ptr(), buf.len(), OutputRangeKind::Bytes),
        Err(CRYPTO_INVALID_ARGUMENT)
    );
    assert!(
        register_output_range_if_absent(buf.as_mut_ptr(), buf.len(), OutputRangeKind::Bytes)
            .is_ok()
    );
}
