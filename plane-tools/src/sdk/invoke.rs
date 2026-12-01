// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INVOKE IR data — the `OpVerb::INVOKE` request, and the invocation family's walk: its one
//! content item and its shape, the facts a hook screens on.
//!
//! Moved from `busbar_contract::ir::{invoke, facts}` (at 2947cc1e7b~1) when the engine deleted the
//! IR as unused; only what this plane names is kept (the request half, an empty `extra`, the one
//! content item an invocation has, and the shape fields the hook projection states).

use std::borrow::Cow;

use super::secret_json::SecretJson;

/// The arguments a hook can screen for a call to one tool. The arguments are never a JSON tree:
/// they are canonical text in custody ([`SecretJson`], DES-SONIC-WIPE r3), and `Debug` prints
/// their length only.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct InvokeReq {
    /// THE ARGUMENTS, as the caller sent them, in canonical form. An arbitrary JSON document by the
    /// protocol's own definition, so it is carried whole and not modelled further.
    pub(crate) arguments: SecretJson,
}

/// One content item, borrowed: a structured payload (a tool call's arguments), carried as the
/// document itself rather than pre-serialized.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ContentItem<'a> {
    author: &'static str,
    value: &'a SecretJson,
}

impl ContentItem<'_> {
    /// Who authored this content — an OPAQUE label the producing walk chose, never a core enum.
    pub(crate) fn author(&self) -> &'static str {
        self.author
    }

    /// The text a screening consumer is shown for this item: the arguments' canonical text itself,
    /// so no rendered copy of it is ever made.
    pub(crate) fn screenable_text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.value.as_json())
    }
}

/// Counts and sizes. NO content — this is the bucket every hook gets whether or not it holds a
/// content grant, so nothing in it may be derived from what the text SAYS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Shape {
    /// How many tool definitions the caller declared.
    pub(crate) tool_count: usize,
    /// Total chars of everything a content-granted hook would be shown.
    pub(crate) text_chars: usize,
}

/// THE INVOCATION FAMILY'S WALK.
impl InvokeReq {
    /// An invocation names one tool; its text is its arguments.
    pub(crate) fn shape(&self) -> Shape {
        Shape {
            tool_count: 1,
            text_chars: self.arguments.as_json().chars().count(),
        }
    }

    /// The content projection, in request order: the one data item, the arguments.
    pub(crate) fn content(&self) -> [ContentItem<'_>; 1] {
        [ContentItem {
            // The invocation family's author label — its own word for "the caller", not a chat
            // role.
            author: "user",
            value: &self.arguments,
        }]
    }
}
