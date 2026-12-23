// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! File loading and byte-decoding helpers for external vector audit adapters.

mod fixtures;
pub use fixtures::{
    assert_bytes_eq, hex_array, hex_bytes, load_gzip_text, load_json, load_text, AuditError,
};
