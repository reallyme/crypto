// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::sec1_encodings;

#[test]
fn standard_sec1_shapes_require_the_matching_tag_and_exact_width() {
    // P-256 and secp256k1 have identical encoding widths. Point validity
    // belongs to each curve parser, so these bytes exercise only admission.
    type Admission = fn(&[u8]) -> bool;
    let curves: [(Admission, usize, usize); 4] = [
        (sec1_encodings::p256, 33, 65),
        (sec1_encodings::secp256k1, 33, 65),
        (sec1_encodings::p384, 49, 97),
        (sec1_encodings::p521, 67, 133),
    ];
    for (accepts, compressed_length, uncompressed_length) in curves {
        assert!(!accepts(&[]));
        for prefix in 0_u8..=u8::MAX {
            for (length, expected) in [
                (compressed_length, matches!(prefix, 0x02 | 0x03)),
                (uncompressed_length, prefix == 0x04),
                (1, false),
            ] {
                let bytes = vec![prefix; length];
                assert_eq!(accepts(&bytes), expected);
            }
        }
        for (length, prefix) in [(compressed_length, 0x02), (uncompressed_length, 0x04)] {
            let mut bytes = vec![prefix; length];
            bytes.pop();
            assert!(!accepts(&bytes));
            bytes.push(0);
            bytes.push(0);
            assert!(!accepts(&bytes));
        }
    }
}
