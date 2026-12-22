// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from publication.proto (ScheduleRow) by generate_publication.mjs.
use hpke_ref::test_vectors::TestVector as Row;
pub(super) fn decode(source: &[u8]) -> Result<Vec<Row>, serde_json::Error> {
    serde_json::from_slice(source)
}
pub(super) fn encode(rows: &[Row]) -> Result<Vec<u8>, serde_json::Error> {
    let mut output = serde_json::to_vec_pretty(rows)?;
    output.push(b'\n');
    Ok(output)
}
