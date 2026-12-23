// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::panic)]

use serde_json::Value;

pub fn assert_jcs(jcs: &str) {
    let Ok(_): Result<Value, _> = serde_json::from_str(jcs) else {
        panic!("JCS must be valid JSON");
    };

    let Ok(again) = codec_jcs::canonicalize_json_text(jcs) else {
        panic!("canonicalize_json_text must succeed");
    };

    assert_eq!(
        jcs, again,
        "JCS output is not stable under re-canonicalization"
    );

    assert!(!jcs.contains(' '));
    assert!(!jcs.contains('\n'));
}
