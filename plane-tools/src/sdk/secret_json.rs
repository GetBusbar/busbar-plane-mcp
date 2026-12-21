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

    /// The canonical text, borrowed.
    #[must_use]
    pub(crate) fn as_json(&self) -> &str {
        self.text.as_str()
    }
}

/// Measure the depth of already validated JSON without rebuilding its containers.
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

/// The stack a read of secret text writes below its caller, as a base plus a step per level the
/// document nests, measured on engine-devbox-3 by painting the stack and reading back the lowest
/// byte written (from_secure, decode, digest_of; flat documents of 41 B and 1.2 KiB, nested 16,
/// 64 and 128 deep). Optimised: at most 2.1 KiB flat, 752 B per level, digest_of 0.9 KiB.
/// Unoptimised (this crate at opt-level 0, its dependencies at 3): about 3.1 KiB per level, and
/// the flat residue the wipe tests found lay within 36 KiB of the caller. Each bound is about
/// twice what was measured.
#[cfg(not(debug_assertions))]
const WIPE_BASE: usize = 4 * 1024;
#[cfg(not(debug_assertions))]
const WIPE_PER_LEVEL: usize = 1024;
#[cfg(debug_assertions)]
const WIPE_BASE: usize = 64 * 1024;
#[cfg(debug_assertions)]
const WIPE_PER_LEVEL: usize = 6 * 1024;
/// One frame of [`wipe_chunks`].
const WIPE_CHUNK: usize = 4 * 1024;

/// Overwrite the stack the read that just returned used, for a document nesting `depth` levels.
/// The SIMD JSON reader and writer, the UTF-8 check and the SHA-256 block function keep 16- to
/// 64-byte pieces of their input in registers that spill into their own frames, and nothing wipes
/// a frame when it returns: a short secret (one load holds all of it) survives there whole. Every
/// reader of secret text calls this on every exit, after the work and before its result goes back
/// to the caller, so the next frames to use that stack are these (zeroed) and the caller's own.
/// A plain zero fill, as every hot wipe here is (`secure` rule 5).
fn wipe_stack(depth: usize) {
    let bytes = WIPE_BASE + depth.min(json::MAX_JSON_DEPTH) * WIPE_PER_LEVEL;
    wipe_chunks(bytes.div_ceil(WIPE_CHUNK));
}

/// `left` frames of zeroed [`WIPE_CHUNK`] bytes, one below the other. The array is observed after
/// the inner call too, so each frame stays live (no tail call reuses it) and its zeros are stored.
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
