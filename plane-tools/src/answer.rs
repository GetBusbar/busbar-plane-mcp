// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ANSWERS THE PLANE GIVES FROM WHAT IT HOLDS: every request whose answer is the generation's
//! catalogue or the section's own content, and that reaches no far end.

use serde::Serialize;

use crate::catalogue::{Catalogue, CACHE_SCOPE, CACHE_TTL_MS};
use crate::checks::{member, SUPPORTED_PROTOCOL_VERSIONS};
use crate::codec::{IMPLEMENTED_METHODS, PROTOCOL_VERSION, RESULT_TYPE_COMPLETE};
use crate::raw::Raw;
use crate::reads;
use crate::tool_arrival::{Disposition, Refusal};
use crate::tool_ops::{
    OP_COMPLETION, OP_DISCOVER, OP_PROMPTS_LIST, OP_PROMPT_GET, OP_RESOURCES_LIST,
    OP_RESOURCE_READ, OP_RESOURCE_TEMPLATES_LIST, OP_TASK_CANCEL, OP_TASK_GET, OP_TASK_UPDATE,
    OP_TOOLS_LIST,
};

/// The status a notification is acknowledged with on a request-response carrier: no body.
pub const STATUS_ACCEPTED: u32 = 202;

/// The tasks extension this server advertises unconditionally.
pub const TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";

/// What one arrival is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Answered here: the status and the body (empty for none).
    Here {
        /// The status.
        status: u32,
        /// The body.
        body: Vec<u8>,
    },
    /// Not answered here: the request reaches a far end, or asks its caller first.
    Far,
}

impl Answer {
    fn ok(body: Vec<u8>) -> Self {
        Answer::Here { status: 200, body }
    }

    fn refused(refusal: &Refusal) -> Self {
        Answer::Here {
            status: refusal.status,
            body: refusal.body(),
        }
    }
}

/// `server/discover`: the capabilities, and the catalogue this caller reaches, counted.
#[must_use]
pub fn discover(
    catalogue: &Catalogue,
    id: &impl Serialize,
    admit: &impl Fn(&str, &str) -> bool,
) -> Vec<u8> {
    discover_visible(catalogue, id, admit, |_| false, |_| false)
}

fn discover_visible(
    catalogue: &Catalogue,
    id: &impl Serialize,
    admit: &impl Fn(&str, &str) -> bool,
    hidden: impl Fn(&crate::catalogue::ToolEntry) -> bool,
    app_sees: impl Fn(&crate::catalogue::ToolEntry) -> bool,
) -> Vec<u8> {
    let mut servers = std::collections::BTreeSet::new();
    let mut tools = 0;
    for tool in catalogue.tools_for(admit) {
        if !hidden(tool) && tool.visible_to(&app_sees) {
            servers.insert(tool.server.as_ref());
            tools += 1;
        }
    }
    let mut prompts = 0;
    for prompt in catalogue.prompts_for(admit) {
        servers.insert(prompt.server.as_str());
        prompts += 1;
    }
    let mut resources = 0;
    for resource in catalogue.resources_for(admit) {
        servers.insert(resource.server.as_str());
        resources += 1;
    }
    let mut templates = 0;
    for template in catalogue.resource_templates_for(admit) {
        servers.insert(template.server.as_str());
        templates += 1;
    }
    let result = Discover {
        meta: DiscoverMeta {
            server_info: SERVER_INFO,
        },
        cache_scope: CACHE_SCOPE,
        capabilities: Capabilities {
            completions: Empty {},
            extensions: Extensions { tasks: Empty {} },
            logging: Empty {},
            prompts: ListChanged { list_changed: true },
            resources: ResourcesCapability {
                list_changed: true,
                subscribe: true,
            },
            tools: ListChanged { list_changed: true },
        },
        counts: Counts {
            prompts,
            resource_templates: templates,
            resources,
            tools,
        },
        methods: IMPLEMENTED_METHODS,
        protocol_version: PROTOCOL_VERSION,
        registry_empty: catalogue.is_empty(),
        result_type: RESULT_TYPE_COMPLETE,
        server_info: SERVER_INFO,
        servers,
        supported_versions: SUPPORTED_PROTOCOL_VERSIONS,
        ttl_ms: CACHE_TTL_MS,
    };
    complete_typed(id, &result)
}

/// A successful answer whose result is already a typed shape carrying its own `resultType`: its
/// members are declared in the byte order the DOM form sorted them in, so the bytes are the same.
pub(crate) fn complete_typed(id: &impl Serialize, result: &impl Serialize) -> Vec<u8> {
    busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(result))
}

/// Maximum wire bytes of a locally rendered successful reply, including its JSON-RPC envelope.
pub(crate) const MAX_LOCAL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

struct ResponseBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl std::io::Write for ResponseBuffer {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if chunk.len() > self.limit - self.bytes.len() {
            return Err(std::io::Error::other("local response byte limit"));
        }
        let needed = self.bytes.len() + chunk.len();
        if needed > self.bytes.capacity() {
            let capacity = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Stream one result directly into the response, counting escaped values, keys and punctuation.
pub(crate) fn complete_bounded(
    id: &impl Serialize,
    result: &impl Serialize,
) -> Result<Vec<u8>, Refusal> {
    bounded_result(id, result, MAX_LOCAL_RESPONSE_BYTES).map_err(|()| reads::render_refusal(id))
}

pub(crate) fn bounded_result(
    id: &impl Serialize,
    result: &impl Serialize,
    limit: usize,
) -> Result<Vec<u8>, ()> {
    #[derive(Serialize)]
    struct Envelope<'a, I, R> {
        id: &'a I,
        jsonrpc: &'static str,
        result: &'a R,
    }
    let mut output = ResponseBuffer {
        bytes: Vec::new(),
        limit,
    };
    busbar_plugin_sdk::json::to_writer(
        &mut output,
        &Envelope {
            id,
            jsonrpc: "2.0",
            result,
        },
    )
    .map_err(|_| ())?;
    Ok(output.bytes)
}

/// `server/discover`'s result. Members in byte order (the order the DOM form wrote them in).
#[derive(Serialize)]
struct Discover<S> {
    #[serde(rename = "_meta")]
    meta: DiscoverMeta,
    #[serde(rename = "cacheScope")]
    cache_scope: &'static str,
    capabilities: Capabilities,
    counts: Counts,
    methods: &'static [&'static str],
    #[serde(rename = "protocolVersion")]
    protocol_version: &'static str,
    #[serde(rename = "registryEmpty")]
    registry_empty: bool,
    #[serde(rename = "resultType")]
    result_type: &'static str,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo,
    servers: S,
    #[serde(rename = "supportedVersions")]
    supported_versions: &'static [&'static str],
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
}

/// The `_meta` of `server/discover`.
#[derive(Serialize)]
struct DiscoverMeta {
    #[serde(rename = "io.modelcontextprotocol/serverInfo")]
    server_info: ServerInfo,
}

/// The server's name and version.
#[derive(Clone, Copy, Serialize)]
struct ServerInfo {
    name: &'static str,
    version: &'static str,
}

/// This server's name and version, as every answer states them.
const SERVER_INFO: ServerInfo = ServerInfo {
    name: "busbar",
    version: "1.6.0",
};

/// An empty JSON object, `{}`.
#[derive(Serialize)]
pub(crate) struct Empty {}

/// The advertised capabilities. Members in byte order.
#[derive(Serialize)]
struct Capabilities {
    completions: Empty,
    extensions: Extensions,
    logging: Empty,
    prompts: ListChanged,
    resources: ResourcesCapability,
    tools: ListChanged,
}

/// The extensions advertised unconditionally.
#[derive(Serialize)]
struct Extensions {
    #[serde(rename = "io.modelcontextprotocol/tasks")]
    tasks: Empty,
}

/// A list capability: `{"listChanged":..}`.
#[derive(Serialize)]
struct ListChanged {
    #[serde(rename = "listChanged")]
    list_changed: bool,
}

/// The resources capability.
#[derive(Serialize)]
struct ResourcesCapability {
    #[serde(rename = "listChanged")]
    list_changed: bool,
    subscribe: bool,
}

/// What this caller reaches, counted. Members in byte order (`resourceTemplates` sorts before
/// `resources`).
#[derive(Serialize)]
struct Counts {
    prompts: usize,
    #[serde(rename = "resourceTemplates")]
    resource_templates: usize,
    resources: usize,
    tools: usize,
}

/// `completion/complete`'s answer here: no values. Members in byte order.
#[derive(Serialize)]
struct CompletionResult {
    completion: Completion,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// No completion values.
#[derive(Serialize)]
struct Completion {
    #[serde(rename = "hasMore")]
    has_more: bool,
    total: u32,
    values: [&'static str; 0],
}

/// The empty completion, whole.
const NO_COMPLETION: CompletionResult = CompletionResult {
    completion: Completion {
        has_more: false,
        total: 0,
        values: [],
    },
    result_type: RESULT_TYPE_COMPLETE,
};

/// ANSWER ONE ARRIVAL from what the plane holds. `params` is the request body's `params`;
/// `hidden` is the kernel's trust verdict for a listed tool: `true` hides it.
pub fn answer(
    disposition: &Disposition,
    revision: crate::revision::Revision,
    params: Option<&Raw>,
    catalogue: &Catalogue,
    admit: &impl Fn(&str, &str) -> bool,
    hidden: impl Fn(&crate::catalogue::ToolEntry) -> bool,
    app_sees: impl Fn(&crate::catalogue::ToolEntry) -> bool,
) -> Answer {
    match disposition {
        Disposition::Refused(refusal) => Answer::refused(refusal),
        Disposition::Notice { .. } => Answer::Here {
            status: STATUS_ACCEPTED,
            body: Vec::new(),
        },
        Disposition::Request { row, id, .. } => {
            let op = row.op;
            use crate::catalogue::ListKind;
            let list = match op {
                OP_TOOLS_LIST => Some(ListKind::Tools(revision, &hidden, &app_sees, &|_| {
                    Ok(crate::catalogue::Projection::Original)
                })),
                OP_PROMPTS_LIST => Some(ListKind::Prompts),
                OP_RESOURCES_LIST => Some(ListKind::Resources),
                OP_RESOURCE_TEMPLATES_LIST => Some(ListKind::Templates),
                _ => None,
            };
            if let Some(kind) = list {
                return match catalogue.list_reply(id, kind, admit) {
                    Ok(body) => Answer::ok(body),
                    Err(refusal) => Answer::refused(&refusal),
                };
            }
            if op == OP_RESOURCE_READ {
                match reads::resources_read(catalogue, id, params, admit) {
                    Ok(body) => Answer::ok(body),
                    Err(refusal) => Answer::refused(&refusal),
                }
            } else if op == OP_PROMPT_GET {
                let retried = params.is_some_and(|p| {
                    let p = p.as_bytes();
                    member(p, "inputResponses").is_some() || member(p, "requestState").is_some()
                });
                match reads::prompt_named(catalogue, id, params, admit) {
                    Err(refusal) => Answer::refused(&refusal),
                    Ok(prompt) if !prompt.ask_caller.is_empty() || retried => Answer::Far,
                    Ok(prompt) => match reads::prompts_get(prompt, id, params, revision) {
                        Ok(body) => Answer::ok(body),
                        Err(refusal) => Answer::refused(&refusal),
                    },
                }
            } else if op == OP_TASK_GET || op == OP_TASK_UPDATE || op == OP_TASK_CANCEL {
                Answer::refused(&crate::call::task_verb(id, params))
            } else if op == OP_COMPLETION {
                Answer::ok(complete_typed(id, &NO_COMPLETION))
            } else if op == OP_DISCOVER {
                Answer::ok(discover_visible(catalogue, id, admit, hidden, app_sees))
            } else {
                Answer::Far
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/answer.rs"]
mod tests;
