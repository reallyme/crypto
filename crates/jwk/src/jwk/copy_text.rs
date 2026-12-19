// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Install text in the final clearing owner before any fallible copies.

use crate::JwtError;

pub(crate) fn check_length(value: &[u8]) -> Result<(), JwtError> {
    u32::try_from(value.len())
        .map(|_| ())
        .map_err(|_| JwtError::PRIMITIVE_INVALID_LENGTH)
}
pub(crate) fn copy_string(output: &mut String, value: &str) -> Result<(), JwtError> {
    check_length(value.as_bytes())?;
    if !output.is_empty() {
        return Err(JwtError::BACKEND_INVALID_STATE);
    }
    output
        .try_reserve_exact(value.len())
        .map_err(|_| JwtError::BACKEND_INTERNAL)?;
    output.push_str(value);
    Ok(())
}
pub(crate) fn copy_optional_string(
    output: &mut Option<String>,
    value: Option<&str>,
) -> Result<(), JwtError> {
    if output.is_some() {
        return Err(JwtError::BACKEND_INVALID_STATE);
    }
    if let Some(value) = value {
        let field = output.get_or_insert_with(String::new);
        copy_string(field, value)?;
    }
    Ok(())
}
