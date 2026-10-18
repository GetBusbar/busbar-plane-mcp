// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Revision implementations. Each expands the same reader/writer source against its own
//! representability rules; none imports core, the registry, or another revision.
macro_rules! revision {
    ($name:ident, $modern:literal, $structured:literal, $audio:literal, $task:literal, $icons:literal $(, { $($item:item)* })?) => {
        pub(crate) mod $name {
            const MODERN: bool = $modern;
            const STRUCTURED: bool = $structured;
            const AUDIO: bool = $audio;
            const TASK: bool = $task;
            const SAMPLING_TOOLS: bool = MODERN || TASK;
            const ICONS: bool = $icons;
            include!("reader.rs");
            include!("fields.rs");
            include!("sampling.rs");
            include!("operation.rs");
            include!("writer.rs");
            include!("request.rs");
            $($($item)*)?
        }
    };
}
revision!(r2024_11_05, false, false, false, false, false);
revision!(r2025_06_18, false, true, true, false, false);
revision!(r2025_11_25, false, true, true, true, true);
revision!(r2026_07_28, true, true, true, false, true, {
    use crate::ir::AskKind;

    pub(crate) fn ask_kind(method: Option<&str>) -> AskKind {
        match method {
            Some("roots/list") => AskKind::Roots,
            Some("elicitation/create") => AskKind::Elicitation,
            _ => AskKind::Sampling,
        }
    }

    /// Authority facts are independent of parameter validation: an elicitation remains an
    /// elicitation even when its parameters are malformed. Never substitute another grant.
    pub(crate) fn input_required_kind(bytes: &[u8]) -> Option<AskKind> {
        let result = Json::read(bytes).ok()?;
        if !input_required(result) {
            return None;
        }
        let mut kind = None;
        if let Some(requests) = result.member("inputRequests") {
            requests.members(|_, request| {
                let method = request.member("method").and_then(Json::text);
                let required = ask_kind(method.as_deref());
                kind = Some(kind.map_or(required, |old: AskKind| old.max(required)));
            });
        }
        Some(kind.unwrap_or(AskKind::Sampling))
    }

    /// Session establishment request.
    pub const METHOD_INITIALIZE: &str = "initialize";
    /// Session establishment notification.
    pub const METHOD_INITIALIZED: &str = "notifications/initialized";
    /// Session transport header.
    pub const H_SESSION_ID: &str = "mcp-session-id";
});
