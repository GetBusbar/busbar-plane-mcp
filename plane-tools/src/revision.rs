// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP dialect revisions and revision negotiation.
//!
//! `2025-03-26` is intentionally omitted because it permits batched bodies; clients
//! requesting it (or any unknown revision) are offered `2025-11-25` per the spec.

/// Supported MCP dialect revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Revision {
    /// Legacy HTTP+SSE event-stream revision (`2024-11-05`).
    R2024_11_05,
    /// First session revision requiring `MCP-Protocol-Version` (`2025-06-18`).
    R2025_06_18,
    /// Latest session revision (`2025-11-25`).
    R2025_11_25,
    /// Stateless single-endpoint revision (`2026-07-28`).
    R2026_07_28,
}

/// Session revisions in negotiation preference order (latest first).
pub const SESSION_REVISIONS: &[Revision] = &[
    Revision::R2025_11_25,
    Revision::R2025_06_18,
    Revision::R2024_11_05,
];

/// Every implemented revision, latest first.
pub const ALL: &[Revision] = &[
    Revision::R2026_07_28,
    Revision::R2025_11_25,
    Revision::R2025_06_18,
    Revision::R2024_11_05,
];

impl Revision {
    /// The revision's wire string.
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::R2024_11_05 => "2024-11-05",
            Self::R2025_06_18 => "2025-06-18",
            Self::R2025_11_25 => "2025-11-25",
            Self::R2026_07_28 => "2026-07-28",
        }
    }

    /// Reads a wire string. `None` for a revision this plane does not implement.
    #[must_use]
    pub fn parse(wire: &str) -> Option<Self> {
        ALL.iter().copied().find(|r| r.wire() == wire)
    }

    /// Whether a conversation in this revision is opened by `initialize` and lives in a session.
    #[must_use]
    pub const fn has_sessions(self) -> bool {
        !matches!(self, Self::R2026_07_28)
    }

    /// Whether requests carry `MCP-Protocol-Version` (after initialize for session revisions).
    #[must_use]
    pub const fn requires_version_header(self) -> bool {
        matches!(
            self,
            Self::R2025_06_18 | Self::R2025_11_25 | Self::R2026_07_28
        )
    }

    /// Returns `true` if this revision uses the legacy `2024-11-05` event stream transport.
    #[must_use]
    pub const fn is_event_stream_revision(self) -> bool {
        matches!(self, Self::R2024_11_05)
    }
}

/// Echoes a supported session revision from `initialize`, otherwise offers the latest session revision.
#[must_use]
pub fn negotiate(requested: Option<&str>) -> Revision {
    requested
        .and_then(Revision::parse)
        .filter(|r| r.has_sessions())
        .unwrap_or(SESSION_REVISIONS[0])
}

/// Parsed `MCP-Protocol-Version` header held across the session record lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionHeader {
    Absent,
    Names(Revision),
    Other,
}

impl VersionHeader {
    #[must_use]
    pub fn of(header: Option<&str>) -> Self {
        match header {
            None => Self::Absent,
            Some(h) => Revision::parse(h).map_or(Self::Other, Self::Names),
        }
    }

    /// Returns `true` if the header conflicts with `session` (spec requires HTTP 400); absent never conflicts.
    #[must_use]
    pub fn disagrees(self, session: Revision) -> bool {
        match self {
            Self::Absent => false,
            Self::Names(named) => named != session,
            Self::Other => true,
        }
    }

    #[must_use]
    pub fn revision(self) -> Option<Revision> {
        match self {
            Self::Names(named) => Some(named),
            Self::Absent | Self::Other => None,
        }
    }
}

/// Returns `true` if a sessionless GET opens a `2024-11-05` stream (`false` yields HTTP 405).
/// Only `2024-11-05` omits `MCP-Protocol-Version` on GET.
#[must_use]
pub fn sessionless_get_streams(version_header: Option<&str>) -> bool {
    match version_header {
        None => true,
        Some(h) => Revision::parse(h).is_some_and(Revision::is_event_stream_revision),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    Answered,
    /// HTTP 4xx or JSON-RPC method/param/version refusal (`-32601`, `-32600`, `-32602`).
    Refused4xx,
    /// Unreachable or HTTP 5xx; not a revision signal so the ladder does not advance.
    Unreachable,
}

/// Client-side `initialize` negotiation: returns `None` if the offered revision is unsupported (caller must disconnect).
#[must_use]
pub fn accept_offered(offered: &str) -> Option<Revision> {
    Revision::parse(offered).filter(|r| r.has_sessions())
}

#[cfg(test)]
#[path = "tests/revision_tests.rs"]
mod tests;
