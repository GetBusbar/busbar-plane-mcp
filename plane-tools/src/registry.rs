// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sole entry point from core into revision implementations.
use crate::dialects::{r2024_11_05, r2025_06_18, r2025_11_25, r2026_07_28};
use crate::ir::{AskKind, Completion, Error, Json, ResultData};
/// Revisions served by the registry.
pub use crate::revision::Revision;

/// Read result facts without copying application payloads.
pub fn read_result(revision: Revision, body: &[u8]) -> Result<ResultData<'_>, Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::read_result(body),
        Revision::R2025_06_18 => r2025_06_18::read_result(body),
        Revision::R2025_11_25 => r2025_11_25::read_result(body),
        Revision::R2026_07_28 => r2026_07_28::read_result(body),
    }
}

/// Write a typed result, refusing fields this revision cannot express. No silent loss.
pub fn write_result(
    revision: Revision,
    result: &ResultData<'_>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::write_result(result, out),
        Revision::R2025_06_18 => r2025_06_18::write_result(result, out),
        Revision::R2025_11_25 => r2025_11_25::write_result(result, out),
        Revision::R2026_07_28 => r2026_07_28::write_result(result, out),
    }
}

/// Classify the live upstream result through IR facts. A malformed input-required result still
/// requires the strongest grant, preserving the existing unknown-ask refusal policy.
pub(crate) fn input_required_kind(body: &[u8]) -> Option<AskKind> {
    match read_result(Revision::R2026_07_28, body) {
        Ok(result) if result.completion == Completion::InputRequired => Some(
            result
                .asks
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|ask| ask.kind)
                .max()
                .unwrap_or(AskKind::Sampling),
        ),
        Ok(_) => None,
        Err(_) => {
            let value = Json::read(body).ok()?;
            ["resultType", "type"]
                .into_iter()
                .any(|key| {
                    value.member(key).and_then(Json::text).as_deref() == Some("input_required")
                })
                .then_some(AskKind::Sampling)
        }
    }
}
