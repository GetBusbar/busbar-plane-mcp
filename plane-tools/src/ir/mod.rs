// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-owned result facts. Content and asks are typed; only open application data and
//! unknown extension members remain JSON. Borrowed data lives exactly as long as its input.

pub(crate) mod operation;
pub use operation::*;
mod sampling;
pub use sampling::*;
pub(crate) mod decimal;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::spans;
use serde::{Serialize, Serializer};
use std::borrow::Cow;

/// Borrowed application data or an extension member, without a value tree.
#[derive(Clone, Copy, Debug)]
pub struct Json<'a>(&'a [u8]);

impl<'a> Json<'a> {
    /// An empty parameter or capability object.
    pub const EMPTY_OBJECT: Self = Self(b"{}");

    /// Validate one complete JSON value, borrowing its storage.
    pub fn read(bytes: &'a [u8]) -> Result<Self, json::Error> {
        json::parse::<json::LazyValue<'_>>(bytes)?;
        Ok(Self(bytes.trim_ascii()))
    }

    /// The original JSON bytes.
    #[must_use]
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// Last occurrence of an object member, following the existing wire reader's rule.
    #[must_use]
    pub fn member(self, name: &str) -> Option<Self> {
        let mut found = None;
        spans::scan(self.0, 0, |m| {
            if m.is(name) {
                found = Some(Self(m.value().of(self.0)));
            }
        })?;
        found
    }

    /// Read an optional protocol field that must have a single interpretation on the wire.
    pub(crate) fn single_member(self, name: &'static str) -> Result<Option<Self>, Error> {
        let mut field = None;
        let mut repeated = false;
        spans::scan(self.0, 0, |member| {
            if member.is(name) {
                repeated |= field.replace(Self(member.value().of(self.0))).is_some();
            }
        })
        .ok_or(Error(name))?;
        if repeated {
            Err(Error(name))
        } else {
            Ok(field)
        }
    }

    /// Decode a JSON string, borrowing unescaped text.
    #[must_use]
    pub fn text(self) -> Option<Cow<'a, str>> {
        let raw = self.0;
        if raw.first() != Some(&b'"') {
            return None;
        }
        if raw.contains(&b'\\') {
            return json::parse::<String>(raw).ok().map(Cow::Owned);
        }
        let inner = raw.get(1..raw.len().checked_sub(1)?)?;
        std::str::from_utf8(inner).ok().map(Cow::Borrowed)
    }

    /// Visit object members without allocating a map. Duplicate members are left to the reader.
    pub fn members(self, mut visit: impl FnMut(Cow<'a, str>, Self)) {
        spans::scan(self.0, 0, |m| {
            let key = Self(m.raw_key).text();
            if let Some(key) = key {
                visit(key, Self(m.value().of(self.0)));
            }
        });
    }

    /// Visit the elements of an array in order.
    pub fn elements(self, mut visit: impl FnMut(Self)) -> bool {
        let mut at = 0;
        let skip = |at: &mut usize| {
            while self.0.get(*at).is_some_and(u8::is_ascii_whitespace) {
                *at += 1;
            }
        };
        skip(&mut at);
        if self.0.get(at) != Some(&b'[') {
            return false;
        }
        at += 1;
        skip(&mut at);
        while self.0.get(at) != Some(&b']') {
            let Some(end) = spans::value_end(self.0, at) else {
                return false;
            };
            visit(Self(&self.0[at..end]));
            at = end;
            skip(&mut at);
            match self.0.get(at) {
                Some(b',') => {
                    at += 1;
                    skip(&mut at);
                }
                Some(b']') => (),
                _ => return false,
            }
        }
        true
    }
}

impl Serialize for Json<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: json::LazyValue<'_> = json::parse(self.0).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

/// Open members preserved by a reader for a later writer, without interpreting their values.
pub type Extensions<'a> = Vec<(Cow<'a, str>, Json<'a>)>;

/// The payload of an embedded resource.
#[derive(Debug)]
pub enum ResourceBody<'a> {
    /// A textual resource.
    Text(Cow<'a, str>),
    /// A base64 resource.
    Blob(Cow<'a, str>),
}

/// An embedded resource, independent of the revision carrying it.
#[derive(Debug)]
pub struct Resource<'a> {
    /// Resource identifier.
    pub uri: Cow<'a, str>,
    /// Optional media type.
    pub media_type: Option<Cow<'a, str>>,
    /// Resource data.
    pub body: ResourceBody<'a>,
    /// Open resource metadata.
    pub extensions: Extensions<'a>,
}

/// One typed content payload.
#[derive(Debug)]
pub enum ContentKind<'a> {
    /// Text.
    Text(Cow<'a, str>),
    /// Base64 encoded image and its media type.
    Image {
        /// Encoded bytes.
        data: Cow<'a, str>,
        /// Media type.
        media_type: Cow<'a, str>,
    },
    /// Base64 encoded audio and its media type.
    Audio {
        /// Encoded bytes.
        data: Cow<'a, str>,
        /// Media type.
        media_type: Cow<'a, str>,
    },
    /// Embedded textual or binary resource.
    Resource(Resource<'a>),
    /// A link naming a resource, with its human-readable name.
    ResourceLink {
        /// Resource identifier.
        uri: Cow<'a, str>,
        /// Resource name.
        name: Cow<'a, str>,
    },
}

/// Content plus annotations and extension members. No content is carried as an opaque block.
#[derive(Debug)]
pub struct Content<'a> {
    /// Payload.
    pub kind: ContentKind<'a>,
    /// Optional audience/priority annotations.
    pub annotations: Option<Json<'a>>,
    /// Open members, including `_meta` and link presentation fields.
    pub extensions: Extensions<'a>,
}

/// The privilege an upstream ask requires. Ordering matches the existing fail-closed policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AskKind {
    /// Read caller roots.
    Roots,
    /// Ask a human for input.
    Elicitation,
    /// Ask the caller to run a model; also the conservative class for unknown asks.
    Sampling,
}

/// One named input request from an upstream result.
#[derive(Debug)]
pub struct Ask<'a> {
    /// Correlation name within the result.
    pub id: Cow<'a, str>,
    /// Required privilege.
    pub kind: AskKind,
    /// Original method, preserving unknown asks for refusal by the caller.
    pub method: Option<Cow<'a, str>>,
    /// Method-specific application parameters.
    pub parameters: Option<AskParameters<'a>>,
    /// Open members.
    pub extensions: Extensions<'a>,
}

/// Whether a result completes the operation or requires caller input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Completed operation (including older results with no explicit discriminator).
    Complete,
    /// Caller input required.
    InputRequired,
}

/// Typed result facts, with the original open members retained for lossless writing.
#[derive(Debug)]
pub struct ResultData<'a> {
    /// Completion state.
    pub completion: Completion,
    /// Whether the source explicitly supplied the completion discriminator.
    pub explicit_completion: bool,
    /// Content, if this operation returns content.
    pub content: Option<Vec<Content<'a>>>,
    /// Application-defined structured output.
    pub structured: Option<Json<'a>>,
    /// Tool-level error flag.
    pub is_error: Option<bool>,
    /// Requests for caller input, if present.
    pub asks: Option<Vec<Ask<'a>>>,
    /// Remaining operation-specific fields and extension members.
    pub extensions: Extensions<'a>,
}

/// A malformed or unrepresentable member; the path is in the source dialect's notation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}

/// Request or notification facts, independent of the session carrier.
#[derive(Debug)]
pub struct Request<'a> {
    /// Whether the source carried the JSON-RPC 2.0 marker.
    pub has_jsonrpc: bool,
    /// Correlation id; absent on notifications.
    pub id: Option<Identifier<'a>>,
    /// Operation and its method-specific parameters.
    pub operation: Operation<'a>,
    /// Preserve the difference between an omitted params member and an empty object.
    pub has_parameters: bool,
    /// Transport-independent request metadata.
    pub metadata: Option<Metadata<'a>>,
    /// Envelope members other than id, method and params.
    pub extensions: Extensions<'a>,
}

/// Per-operation facts that a session revision holds in its negotiated session instead.
#[derive(Debug, Default)]
pub struct RequestMetadata<'a> {
    /// Revision declared by a stateless request.
    pub revision: Option<Cow<'a, str>>,
    /// Caller capability declaration; distinct from its absence.
    pub capabilities: Option<Json<'a>>,
    /// Self-reported client implementation on a stateless request.
    pub client: Option<ClientInfo<'a>>,
    /// Requested log threshold for this operation.
    pub log_level: Option<Severity>,
    /// Progress correlation value, including an explicit null.
    pub progress: Option<Json<'a>>,
    /// Metadata unrelated to revision negotiation.
    pub extensions: Extensions<'a>,
}

/// Metadata read at the protocol boundary, retaining malformed input for the normal refusal path.
#[derive(Debug)]
pub enum Metadata<'a> {
    /// Recognized per-operation facts.
    Fields(RequestMetadata<'a>),
    /// A non-object member, which the request validator will refuse.
    Malformed(Json<'a>),
}

/// Parameters of a request to obtain human input.
#[derive(Debug)]
pub struct Elicitation<'a> {
    /// Explanation shown to the caller.
    pub message: Cow<'a, str>,
    /// The interaction requested by the server.
    pub interaction: ElicitationMode<'a>,
    /// Task execution options on the session task revision.
    pub task: Option<TaskMetadata<'a>>,
    /// Open metadata and extension members.
    pub extensions: Extensions<'a>,
}

/// Form and URL interactions have different required members.
#[derive(Debug)]
pub enum ElicitationMode<'a> {
    /// An application-defined form schema.
    Form {
        /// The form's JSON Schema.
        schema: Json<'a>,
        /// Preserve whether the source explicitly selected form mode.
        explicit: bool,
    },
    /// A human completes the interaction outside the protocol.
    Url {
        /// Destination presented to the human.
        url: Cow<'a, str>,
        /// Required by the session URL elicitation protocol.
        id: Option<Cow<'a, str>>,
    },
}

/// Typed ask parameters. Unknown methods always require the strongest grant.
#[derive(Debug)]
pub enum AskParameters<'a> {
    /// Roots have no protocol parameters, only open metadata.
    Roots(Extensions<'a>),
    /// A form or URL request.
    Elicitation(Elicitation<'a>),
    /// A model turn with optional tool definitions.
    Sampling(Box<Sampling<'a>>),
    /// Unknown asks are preserved for refusal, never assigned a weaker grant.
    Unknown(Json<'a>),
}

/// Revision-neutral parameters for a tool invocation. Arguments belong to the application.
#[derive(Debug)]
pub struct ToolCall<'a> {
    /// Tool identifier in the receiving server's namespace.
    pub name: Cow<'a, str>,
    /// Application arguments; absent arguments mean an empty object.
    pub arguments: Option<Json<'a>>,
    /// Answers supplied on a continuation.
    pub input_responses: Option<Object<'a>>,
    /// Opaque state echoed on a continuation.
    pub request_state: Option<Cow<'a, str>>,
    /// Request asynchronous task execution.
    pub task: Option<TaskMetadata<'a>>,
    /// Metadata and open extension members.
    pub extensions: Extensions<'a>,
}
