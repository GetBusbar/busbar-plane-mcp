// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Revision implementations. Each expands the same reader/writer source against its own
//! representability rules; none imports core, the registry, or another revision.
macro_rules! revision {
    ($name:ident, $modern:literal, $structured:literal, $audio:literal, $task:literal $(, { $($item:item)* })?) => {
        pub(crate) mod $name {
            const MODERN: bool = $modern;
            const STRUCTURED: bool = $structured;
            const AUDIO: bool = $audio;
            const TASK: bool = $task;
            const SAMPLING_TOOLS: bool = MODERN || TASK;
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
revision!(r2024_11_05, false, false, false, false);
revision!(r2025_06_18, false, true, true, false);
revision!(r2025_11_25, false, true, true, true);
revision!(r2026_07_28, true, true, true, false, {
    /// Session establishment request.
    pub const METHOD_INITIALIZE: &str = "initialize";
    /// Session establishment notification.
    pub const METHOD_INITIALIZED: &str = "notifications/initialized";
    /// Session transport header.
    pub const H_SESSION_ID: &str = "mcp-session-id";
});
