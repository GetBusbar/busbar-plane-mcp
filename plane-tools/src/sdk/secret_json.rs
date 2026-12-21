// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Canonical tool arguments held in wiping custody for their hook projection.

use std::fmt;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::{SecureString, SecureVec};

/// The canonical arguments, wiped on drop. Debug prints their length only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretJson {
    text: SecureString,
}

#[derive(Debug)]
pub(crate) enum SecretJsonError {
    Invalid,
    TooDeep,
}

impl SecretJson {
    /// Adopt the arguments already validated and canonicalized by the wire reader.
    pub(crate) fn from_canonical(text: SecureVec) -> Result<Self, SecretJsonError> {
        let prepared = canonical_depth(&text).and_then(|depth| {
            String::from_utf8(text.into_vec())
                .map(|text| {
                    (
                        Self {
                            text: SecureString::from(text),
                        },
                        depth,
                    )
                })
                .map_err(|error| {
                    drop(SecureVec::from(error.into_bytes()));
                    SecretJsonError::Invalid
                })
        });
        wipe_stack(
            prepared
                .as_ref()
                .map_or(json::MAX_JSON_DEPTH, |(_, depth)| *depth),
        );
        prepared.map(|(held, _)| held)
    }

    #[must_use]
    pub(crate) fn as_json(&self) -> &str {
        self.text.as_str()
    }
}

fn canonical_depth(text: &[u8]) -> Result<usize, SecretJsonError> {
    let mut at = 0;
    let mut depth = 0usize;
    let mut deepest = 0;
    while let Some(&byte) = text.get(at) {
        match byte {
            b'"' => {
                at = json::past_string_body(text, at + 1).ok_or(SecretJsonError::Invalid)?;
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > json::MAX_JSON_DEPTH {
                    return Err(SecretJsonError::TooDeep);
                }
                deepest = deepest.max(depth);
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1).ok_or(SecretJsonError::Invalid)?;
            }
            _ => {}
        }
        at += 1;
    }
    if depth == 0 {
        Ok(deepest)
    } else {
        Err(SecretJsonError::Invalid)
    }
}

// Stack-wipe bounds (~2x peak measured usage for JSON/UTF-8/SHA-256 readers, base + per nesting level).
#[cfg(not(debug_assertions))]
const WIPE_BASE: usize = 4 * 1024;
#[cfg(not(debug_assertions))]
const WIPE_PER_LEVEL: usize = 1024;
#[cfg(debug_assertions)]
const WIPE_BASE: usize = 64 * 1024;
#[cfg(debug_assertions)]
const WIPE_PER_LEVEL: usize = 6 * 1024;
const WIPE_CHUNK: usize = 4 * 1024;

/// Zeroes stack space below the caller to scrub SIMD/UTF-8/SHA-256 register spills before returning.
fn wipe_stack(depth: usize) {
    let bytes = WIPE_BASE + depth.min(json::MAX_JSON_DEPTH) * WIPE_PER_LEVEL;
    wipe_chunks(bytes.div_ceil(WIPE_CHUNK));
}

/// Zeroes `left` stacked frames; post-call `black_box` prevents tail-call reuse and dead-store elimination.
#[inline(never)]
fn wipe_chunks(left: usize) {
    let area = [0_u8; WIPE_CHUNK];
    std::hint::black_box(&area);
    if left > 1 {
        wipe_chunks(left - 1);
    }
    std::hint::black_box(&area);
}

impl fmt::Debug for SecretJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretJson")
            .field("len", &self.text.len())
            .finish()
    }
}
