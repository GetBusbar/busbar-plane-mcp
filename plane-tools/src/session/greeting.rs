// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Negotiation of one stdio generation. The host retains only the versioned receipt.

use std::sync::OnceLock;

use busbar_contract::{json, spans};
use busbar_plugin_abi::plane::{tag, ChanAttach};
use busbar_plugin_abi::records::{tag as generic, Records};

use crate::client::jsonrpc::{read_answer, Answer};
use crate::codec::wire_json::{int, is_object, member, text};
use crate::raw::Raw;
use crate::revision::{accept_offered, Revision};

const RECEIPT_PREFIX: &str = "mcp-stdio/3 ";
const MODERN: Revision = Revision::R2026_07_28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Greeting {
    Initialize,
    Discover,
    Confirm(Revision, [u8; 16]),
}

impl Greeting {
    pub(super) fn id(self, slot: u64) -> String {
        match self {
            Self::Initialize => crate::cold::owned!("{slot}.0"),
            // Disjoint from the numeric rounds and listing pages on this attachment.
            Self::Discover => crate::cold::owned!("{slot}.discover"),
            Self::Confirm(_, challenge) => {
                crate::cold::owned!("{slot}.ping.{}", crate::ask::Hex(&challenge))
            }
        }
    }

    pub(super) fn answer(self, body: &[u8], id: &Raw) -> Option<Next> {
        match strict_answer(body, id)? {
            Answer::Error(error) if self == Self::Initialize => {
                int(body, member(body, error.start, "code")?)?;
                text(body, member(body, error.start, "message")?)?;
                Some(Next::Discover)
            }
            Answer::Error(_) => None,
            Answer::Result(result) => {
                let revision = match self {
                    Self::Initialize => accept_offered(&text(
                        body,
                        member(body, result.start, "protocolVersion")?,
                    )?)?,
                    Self::Discover => MODERN,
                    Self::Confirm(revision, _) => {
                        if !is_object(body, result)
                            || member(body, result.start, "_meta")
                                .is_some_and(|m| !is_object(body, m))
                        {
                            return None;
                        }
                        return Some(Next::Confirmed(revision));
                    }
                };
                let validator = result_schema(revision)?;
                let value = json::parse_foreign(result.of(body)).ok()?;
                if !validator.is_valid(&value) {
                    return None;
                }
                if self == Self::Discover
                    && (value["resultType"].as_str() != Some(crate::codec::RESULT_TYPE_COMPLETE)
                        || !value["supportedVersions"]
                            .as_array()?
                            .iter()
                            .any(|v| v.as_str() == Some(MODERN.wire())))
                {
                    return None;
                }
                Some(Next::Ready(
                    revision,
                    Features {
                        tools: value["capabilities"]["tools"].is_object(),
                        resources: value["capabilities"]["resources"].is_object(),
                    },
                ))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Next {
    Discover,
    Ready(Revision, Features),
    Confirmed(Revision),
}

pub(super) fn strict_answer(body: &[u8], id: &Raw) -> Option<Answer> {
    // A peer request cannot double as a response. Reject ambiguous envelope members even
    // where the normal response reader accepts a last-wins or null error for compatibility.
    let mut fields = 0;
    let mut ambiguous = false;
    spans::scan(body, 0, |m| {
        let field = if m.is("jsonrpc") {
            1
        } else if m.is("id") {
            2
        } else if m.is("result") || m.is("error") {
            4
        } else {
            0
        };
        ambiguous |= m.is("method") || m.is("params") || fields & field != 0;
        fields |= field;
    })?;
    if ambiguous {
        return None;
    }
    read_answer(body, id).ok()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Features {
    pub(super) tools: bool,
    pub(super) resources: bool,
}

// The four documents contain the InitializeResult or DiscoverResult definition and its transitive
// references from plane-tools-plugin/tests/vendor_spec/schema-<revision>.json, minus descriptive
// annotations. The source license is plane-tools-plugin/tests/vendor_spec/MCP-LICENSE.txt.
fn result_schema(revision: Revision) -> Option<&'static jsonschema::Validator> {
    type Validator = OnceLock<Option<jsonschema::Validator>>;
    static SCHEMAS: [Validator; crate::revision::ALL.len()] =
        [const { OnceLock::new() }; crate::revision::ALL.len()];
    SCHEMAS[revision as usize]
        .get_or_init(|| {
            let schemas = include_bytes!("child-greeting.schema.json");
            let part = member(schemas, 0, revision.wire())?;
            jsonschema::validator_for(&json::parse_foreign(part.of(schemas)).ok()?).ok()
        })
        .as_ref()
}

/// A session can be reused only with precisely its original client capability declaration.
pub(super) fn receipt(revision: Revision, capabilities: &Raw, features: Features) -> String {
    if revision.has_sessions() {
        let digest = busbar_contract::crypto::sha256(capabilities.as_bytes());
        crate::cold::owned!(
            "{RECEIPT_PREFIX}{} {}{} {}",
            revision.wire(),
            u8::from(features.tools),
            u8::from(features.resources),
            crate::ask::Hex(digest.as_ref())
        )
    } else {
        crate::cold::owned!("{RECEIPT_PREFIX}{}", revision.wire())
    }
}

fn retained(
    tail: &[u8],
    capabilities: impl FnOnce(Revision) -> Raw,
) -> Option<(Revision, Features)> {
    // Prefix, version, optional SHA-256, and the nested record header and padding.
    if tail.len() > 128 {
        return None;
    }
    let mut records = Records::new(tail);
    let record = records.next()?.ok()?;
    if record.tag != generic::TEXT || records.next().is_some() {
        return None;
    }
    let contents = record.text().ok()?;
    // Older session receipts lack the negotiated feature bits, the full declaration, or confirmation.
    // A retained modern dialect can be re-discovered under the new admission.
    if matches!(
        contents,
        "mcp-stdio/1 2026-07-28" | "mcp-stdio/2 2026-07-28"
    ) {
        return Some((MODERN, Features::default()));
    }
    let revision = Revision::parse(contents.strip_prefix(RECEIPT_PREFIX)?.split(' ').next()?)?;
    let features = if revision.has_sessions() {
        let [tools, resources] = contents.split(' ').nth(2)?.as_bytes() else {
            return None;
        };
        Features {
            tools: *tools == b'1',
            resources: *resources == b'1',
        }
    } else {
        Features::default()
    };
    (contents == receipt(revision, &capabilities(revision), features))
        .then_some((revision, features))
}

pub(super) fn attachment(
    bytes: &[u8],
    capabilities: impl FnOnce(Revision) -> Raw,
) -> Option<(ChanAttach, Option<(Revision, Features)>)> {
    let mut records = Records::new(bytes);
    let record = records.next()?.ok()?;
    if record.tag != tag::CH_ATTACH || records.next().is_some() {
        return None;
    }
    let (head, tail) = record.pod_tail::<ChanAttach>().ok()?;
    if head._r != 0 || head.slot == 0 || head.generation == 0 {
        return None;
    }
    let mode = match head.greet {
        1 if tail.is_empty() => None,
        0 => Some(retained(tail, capabilities)?),
        _ => return None,
    };
    Some((head, mode))
}

/// Intersect the caller's actual declaration with the registration and the selected dialect.
pub(super) fn capabilities(
    source: &Raw,
    grants: crate::client::jsonrpc::AdvertisedCaps,
    apps: &crate::apps::Profile,
    revision: Revision,
) -> Raw {
    use std::collections::BTreeMap;
    let mut caps = BTreeMap::new();
    let object = |path: &str| {
        source
            .at(path)
            .filter(|v| v.as_bytes().first() == Some(&b'{'))
    };
    let subfields = |fields: &[(&'static str, &str)]| {
        let mut selected = BTreeMap::new();
        for &(key, pointer) in fields {
            if let Some(value) = object(pointer) {
                selected.insert(key, value);
            }
        }
        Raw::of(&selected)
    };
    if grants.roots && object("/roots").is_some() {
        // This plane accepts roots/list requests but does not notify the member of changes.
        caps.insert("roots", Raw::empty_object());
    }
    if grants.sampling && object("/sampling").is_some() {
        caps.insert(
            "sampling",
            if revision >= Revision::R2025_11_25 {
                subfields(&[
                    ("context", "/sampling/context"),
                    ("tools", "/sampling/tools"),
                ])
            } else {
                Raw::empty_object()
            },
        );
    }
    if grants.elicitation && revision >= Revision::R2025_06_18 {
        if let Some(elicitation) = object("/elicitation") {
            let form = object("/elicitation/form").is_some();
            let url = object("/elicitation/url").is_some();
            let implicit_form = elicitation.as_bytes() == b"{}";
            if revision >= Revision::R2025_11_25 && (form || url || implicit_form) {
                caps.insert(
                    "elicitation",
                    subfields(&[("form", "/elicitation/form"), ("url", "/elicitation/url")]),
                );
            } else if form || implicit_form {
                caps.insert("elicitation", Raw::empty_object());
            }
        }
    }
    if let Some(extensions) = apps.extensions() {
        caps.insert("extensions", extensions);
    }
    Raw::of(&caps)
}

/// Apply the same capability decision to native requests and each in-band input request.
pub(super) fn allows(caps: &Raw, request: &[u8]) -> bool {
    use crate::codec::wire_json::{at, text};
    let Some(method) = at(request, "/method").and_then(|s| text(request, s)) else {
        return false;
    };
    let param = |key| at(request, key);
    match &*method {
        crate::tools_config::ASK_ROOTS => caps.has("/roots"),
        crate::tools_config::ASK_ELICITATION => {
            let Some(elicitation) = caps.at("/elicitation") else {
                return false;
            };
            let mode = param("/params/mode");
            match mode.and_then(|s| text(request, s)).as_deref() {
                Some("url") => elicitation.has("/url"),
                Some("form") => {
                    param("/params/url").is_none()
                        && (elicitation.has("/form") || elicitation.as_bytes() == b"{}")
                }
                None if mode.is_none() => {
                    param("/params/url").is_none()
                        && (elicitation.has("/form") || elicitation.as_bytes() == b"{}")
                }
                _ => false,
            }
        }
        crate::tools_config::ASK_SAMPLING => {
            if !caps.has("/sampling") {
                return false;
            }
            if !caps.has("/sampling/tools") {
                if param("/params/tools").is_some() || param("/params/toolChoice").is_some() {
                    return false;
                }
                if let Some(messages) = param("/params/messages") {
                    let tool = |block: &[u8]| {
                        matches!(
                            at(block, "/type").and_then(|s| text(block, s)).as_deref(),
                            Some("tool_use" | "tool_result")
                        )
                    };
                    let mut needs_tools = false;
                    let count = crate::ask::read::elements(messages.of(request), |message| {
                        if let Some(content) = at(message, "/content") {
                            let content = content.of(message);
                            needs_tools |= tool(content);
                            let _ = crate::ask::read::elements(content, |block| {
                                needs_tools |= tool(block)
                            });
                        }
                    });
                    if needs_tools || count.is_none() {
                        return false;
                    }
                }
            }
            match param("/params/includeContext") {
                None => true,
                Some(span) => match text(request, span).as_deref() {
                    Some("none") => true,
                    Some("thisServer" | "allServers") => caps.has("/sampling/context"),
                    _ => false,
                },
            }
        }
        _ => false,
    }
}

pub(super) fn allows_result(caps: &Raw, result: &Raw) -> bool {
    let Some(requests) = result.at("/inputRequests") else {
        return false;
    };
    let bytes = requests.as_bytes();
    spans::members(bytes, 0).is_some_and(|object| {
        !object.members.is_empty()
            && object.members.iter().all(|m| {
                bytes
                    .get(m.value_start..m.value_end)
                    .is_some_and(|request| allows(caps, request))
            })
    })
}

/// The caller-scoped handover was read using the exchange and single-use state that were redeemed.
/// Preserve the complete result or error, including any newly issued state, under this caller's id.
pub(super) fn handoff_response(body: &[u8], id: &Raw) -> Option<Vec<u8>> {
    let span = crate::codec::wire_json::at(body, "/id")?;
    let previous = crate::codec::wire_json::raw_at(body, span)?;
    strict_answer(body, &previous)?;
    let mut response = body.to_vec();
    response.splice(span.start..span.end, id.as_bytes().iter().copied());
    Some(response)
}

/// Replace just the declaration in a builder-written modern request, retaining opaque arguments.
pub(super) fn declare(body: Vec<u8>, capabilities: &Raw) -> Option<Vec<u8>> {
    let span = crate::codec::wire_json::at(
        &body,
        "/params/_meta/io.modelcontextprotocol~1clientCapabilities",
    )?;
    let mut body = body;
    body.splice(
        span.start..span.end,
        capabilities.as_bytes().iter().copied(),
    );
    Some(body)
}

/// Session requests retain the original operation id, progress token and application metadata.
/// Per-call in-band input has no session encoding. Dropping it would dispatch a different call.
pub(super) fn request_body(revision: Revision, body: Vec<u8>, caps: &Raw) -> Option<Vec<u8>> {
    if !revision.has_sessions() {
        return declare(body, caps);
    }
    let request = crate::registry::read_request(MODERN, &body).ok()?;
    if request.method == "tools/call"
        && request.parameters.as_ref().is_some_and(|params| {
            params
                .members
                .iter()
                .any(|(key, _)| matches!(&**key, "inputResponses" | "requestState"))
        })
    {
        return None;
    }
    let mut lowered = Vec::new();
    crate::registry::write_request(revision, &request, None, &mut lowered).ok()?;
    Some(lowered)
}
