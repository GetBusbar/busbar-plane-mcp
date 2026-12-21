// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HTML-like tag stripping for busbar-authored catalogue, prompt, and resource text.
//! Upstream results are not modified here.

/// Strip HTML-like tags (`<` + optional `/` + ASCII letter/`!`/`?` up to `>`), preserving inner text.
/// Re-checks the output tail after each deletion so no tag is reconstituted across the seam; O(n).
pub fn normalise(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    let mut next_tag_end = find_tag_end(bytes, 0);
    while i < bytes.len() {
        if bytes[i] == b'<' && starts_tag(bytes, i) {
            if next_tag_end.is_some_and(|end| end < i) {
                next_tag_end = find_tag_end(bytes, i);
            }
            if let Some(end) = next_tag_end {
                i = end + 1;

                collapse_reconstituted_tags(&mut out, bytes, &mut i, &mut next_tag_end);
                continue;
            }
        }

        let Some(c) = input[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Remove tags reconstituted across the seam between `out` and `bytes[i..]` until inert.
/// Only a trailing `<` or `</` in `out` can open a tag (earlier `<` were followed by a non-opener
/// char); each iteration shrinks `out` and advances `i`, keeping the full scan O(n).
fn collapse_reconstituted_tags(
    out: &mut String,
    bytes: &[u8],
    i: &mut usize,
    next_tag_end: &mut Option<usize>,
) {
    while let Some(opener) = pending_opener(out, bytes, *i) {
        if next_tag_end.is_some_and(|end| end < *i) {
            *next_tag_end = find_tag_end(bytes, *i);
        }

        let Some(end) = *next_tag_end else { return };
        out.truncate(out.len() - opener);
        *i = end + 1;
    }
}

fn pending_opener(out: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let head = names_tag(bytes.get(i));
    if out.ends_with("</") {
        return head.then_some(2);
    }
    if out.ends_with('<') {
        let closing = bytes.get(i) == Some(&b'/') && names_tag(bytes.get(i + 1));
        return (head || closing).then_some(1);
    }
    None
}

fn starts_tag(bytes: &[u8], i: usize) -> bool {
    let mut j = i + 1;
    if bytes.get(j) == Some(&b'/') {
        j += 1;
    }
    names_tag(bytes.get(j))
}

pub(crate) fn names_tag(c: Option<&u8>) -> bool {
    matches!(c, Some(c) if c.is_ascii_alphabetic() || *c == b'!' || *c == b'?')
}

fn find_tag_end(bytes: &[u8], i: usize) -> Option<usize> {
    bytes[i..].iter().position(|b| *b == b'>').map(|p| i + p)
}

#[cfg(test)]
#[path = "tests/sanitize_tests.rs"]
mod sanitize_tests;
