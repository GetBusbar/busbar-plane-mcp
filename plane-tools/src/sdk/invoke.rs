// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Invocation IR projection (`OpVerb::INVOKE`) for hook screening.

use std::borrow::Cow;

use super::secret_json::SecretJson;

/// Screenable tool call arguments borrowed as canonical text (`Debug` prints length only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvokeReq<'a> {
    pub(crate) arguments: SecretJson<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContentItem<'a> {
    author: &'static str,
    value: SecretJson<'a>,
}

impl<'a> ContentItem<'a> {
    pub(crate) fn author(&self) -> &'static str {
        self.author
    }

    pub(crate) fn screenable_text(&self) -> Cow<'a, str> {
        Cow::Borrowed(self.value.as_json())
    }
}

/// Counts and sizes exposed to hooks without a content grant; must never leak content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Shape {
    pub(crate) tool_count: usize,
    pub(crate) text_chars: usize,
}

impl<'a> InvokeReq<'a> {
    pub(crate) fn shape(&self) -> Shape {
        Shape {
            tool_count: 1,
            text_chars: self.arguments.as_json().chars().count(),
        }
    }

    pub(crate) fn content(&self) -> [ContentItem<'a>; 1] {
        [ContentItem {
            // Invocation family's caller author label, not a chat role.
            author: "user",
            value: self.arguments,
        }]
    }
}
