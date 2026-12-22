// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared schema helpers for Google/C2SP Wycheproof test vectors.
//!
//! Wycheproof files share a common envelope (`algorithm`, `testGroups`, and
//! per-test `result`) while the group and test shapes vary per primitive. This
//! module holds the shared pieces; each adapter defines the concrete group and
//! case structs it needs.

use crate::support::AuditError;
use serde::Deserialize;

/// The expected outcome Wycheproof records for a single test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub(super) enum WycheproofResult {
    /// The operation must succeed and match the expected output.
    #[serde(rename = "valid")]
    Valid,
    /// The operation must be rejected.
    #[serde(rename = "invalid")]
    Invalid,
    /// Legal but discouraged (e.g. non-canonical or malleable). Each adapter
    /// applies the documented ReallyMe policy for the relevant flag; cases
    /// without a policy direction may be skipped.
    #[serde(rename = "acceptable")]
    Acceptable,
}

/// Top-level Wycheproof file, generic over the concrete test-group shape.
#[derive(Debug, Deserialize)]
pub(super) struct WycheproofFile<G> {
    /// Upstream algorithm identifier (e.g. `CHACHA20-POLY1305`).
    algorithm: String,
    /// Test groups; the concrete `G` depends on the primitive.
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

impl<G> WycheproofFile<G> {
    pub(super) fn groups(&self, algorithm: &str) -> Result<&[G], AuditError> {
        if self.algorithm != algorithm {
            return Err(AuditError::Shape);
        }
        Ok(&self.test_groups)
    }
}

#[test]
fn rejects_an_unrelated_vector_family() {
    let file = WycheproofFile {
        algorithm: String::from("ECDH"),
        test_groups: vec![1],
    };
    assert!(matches!(file.groups("ECDH"), Ok([1])));
    assert!(matches!(file.groups("ECDSA"), Err(AuditError::Shape)));
}
