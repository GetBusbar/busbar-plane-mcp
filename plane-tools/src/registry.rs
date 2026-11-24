// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sole entry point from core into revision implementations.
use crate::dialects::{r2024_11_05, r2025_06_18, r2025_11_25, r2026_07_28};
use crate::ir::{AskKind, Error, Json, ResultData};
/// Revisions served by the registry.
pub use crate::revision::Revision;

/// Read result facts without copying application payloads.
pub fn read_result(revision: Revision, body: &[u8]) -> Result<ResultData<'_>, Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::read_result(body),
        Revision::R2025_06_18 => r2025_06_18::read_result(body),
        Revision::R2025_11_25 => r2025_11_25::read_result(body),
        Revision::R2026_07_28 => r2026_07_28::read_result(body),
    }
}

/// Write a typed result, refusing fields this revision cannot express. No silent loss.
pub fn write_result(
    revision: Revision,
    result: &ResultData<'_>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::write_result(result, out),
        Revision::R2025_06_18 => r2025_06_18::write_result(result, out),
        Revision::R2025_11_25 => r2025_11_25::write_result(result, out),
        Revision::R2026_07_28 => r2026_07_28::write_result(result, out),
    }
}

/// The grant is determined by the method even when the accompanying payload is malformed.
pub(crate) fn ask_kind(method: Option<&str>) -> AskKind {
    r2026_07_28::ask_kind(method)
}

/// Inspect the completion marker before deciding whether a retained, normalized ask is needed.
pub(crate) fn is_input_required(body: &[u8]) -> bool {
    Json::read(body).is_ok_and(r2026_07_28::input_required)
}

/// Classify the live upstream result through IR facts. A malformed input-required result still
/// is classified by its method; unknown or absent methods require the strongest grant.
pub(crate) fn input_required_kind(body: &[u8]) -> Option<AskKind> {
    r2026_07_28::input_required_kind(body)
}

/// Validate a completed tool result for delivery, allowing an absent legacy discriminator.
pub(crate) fn validate_complete(revision: Revision, body: &[u8]) -> Result<(), Error> {
    check_complete(revision, body, true)
}

/// An older member can attach open fields that acquire a schema in later revisions.
pub(crate) fn validate_member_complete(revision: Revision, body: &[u8]) -> Result<(), Error> {
    check_complete(revision, body, false)
}

fn check_complete(revision: Revision, body: &[u8], destination: bool) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::validate_complete(body, destination),
        Revision::R2025_06_18 => r2025_06_18::validate_complete(body, destination),
        Revision::R2025_11_25 => r2025_11_25::validate_complete(body, destination),
        Revision::R2026_07_28 => r2026_07_28::validate_complete(body, destination),
    }
}

/// The supported revision named in a channel greeting or its saved initialization answer.
pub(crate) fn initialized_revision(answer: &[u8]) -> Option<Revision> {
    let version = Json::read(answer)
        .ok()?
        .member("result")?
        .member("protocolVersion")?
        .text()?;
    Revision::parse(&version)
}

/// Read tool invocation parameters through the source revision's codec.
pub fn read_tool_call(revision: Revision, body: &[u8]) -> Result<crate::ir::ToolCall<'_>, Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::read_tool_call(body),
        Revision::R2025_06_18 => r2025_06_18::read_tool_call(body),
        Revision::R2025_11_25 => r2025_11_25::read_tool_call(body),
        Revision::R2026_07_28 => r2026_07_28::read_tool_call(body),
    }
}

/// Write revision-neutral tool invocation parameters in the target revision.
pub fn write_tool_call(
    revision: Revision,
    call: &crate::ir::ToolCall<'_>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::write_tool_call(call, out),
        Revision::R2025_06_18 => r2025_06_18::write_tool_call(call, out),
        Revision::R2025_11_25 => r2025_11_25::write_tool_call(call, out),
        Revision::R2026_07_28 => r2026_07_28::write_tool_call(call, out),
    }
}

/// Read a request or notification through its revision's reader.
pub fn read_request(revision: Revision, body: &[u8]) -> Result<crate::ir::Request<'_>, Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::read_request(body),
        Revision::R2025_06_18 => r2025_06_18::read_request(body),
        Revision::R2025_11_25 => r2025_11_25::read_request(body),
        Revision::R2026_07_28 => r2026_07_28::read_request(body),
    }
}

/// Check whether the operation can be relayed verbatim to the destination.
pub(crate) fn check_operation(
    revision: Revision,
    operation: &crate::ir::Operation<'_>,
) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::operation_fits(operation),
        Revision::R2025_06_18 => r2025_06_18::operation_fits(operation),
        Revision::R2025_11_25 => r2025_11_25::operation_fits(operation),
        Revision::R2026_07_28 => r2026_07_28::operation_fits(operation),
    }
}

/// Write a request's operation facts in the destination revision, optionally rebinding its id.
pub fn write_request(
    revision: Revision,
    request: &crate::ir::Request<'_>,
    id: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    render_request(revision, request, request.id.map(|id| id.json()), id, out)
}

/// Write a locally originated JSON-RPC message. The facade supplies the correlation value
/// as already-written JSON, including the historical byte contract for caller-supplied ids.
pub(crate) fn originate(
    revision: Revision,
    id: Option<Json<'_>>,
    operation: crate::ir::Operation<'_>,
    metadata: Option<crate::ir::Metadata<'_>>,
    has_parameters: bool,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let request = crate::ir::Request {
        has_jsonrpc: true,
        id: None,
        operation,
        metadata,
        has_parameters,
        extensions: Vec::new(),
    };
    render_request(revision, &request, id, None, out)
}

/// Build the opening request for an HTTP or stdio session.
pub(crate) fn initialize(
    revision: Revision,
    id: &[u8],
    capabilities: Json<'_>,
    client_version: &str,
) -> Result<Vec<u8>, Error> {
    use crate::ir::{ClientInfo, Initialization, Object, Operation};
    let id = Json::read(id).map_err(|_| Error("id"))?;
    let mut bytes = Vec::new();
    originate(
        revision,
        Some(id),
        Operation::Initialize(Initialization {
            capabilities: Object(capabilities),
            client: ClientInfo {
                name: "busbar".into(),
                version: client_version.into(),
                title: None,
                extensions: Vec::new(),
            },
            version: revision.wire().into(),
            extensions: Vec::new(),
        }),
        None,
        true,
        &mut bytes,
    )?;
    Ok(bytes)
}

/// Acknowledge the negotiated session.
pub(crate) fn initialized(revision: Revision) -> Result<Vec<u8>, Error> {
    use crate::ir::{Empty, Notification, Operation};
    let mut bytes = Vec::new();
    originate(
        revision,
        None,
        Operation::Notification(Notification::Initialized(Empty {
            extensions: Vec::new(),
        })),
        None,
        false,
        &mut bytes,
    )?;
    Ok(bytes)
}

fn render_request(
    revision: Revision,
    request: &crate::ir::Request<'_>,
    original_id: Option<Json<'_>>,
    id: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    match revision {
        Revision::R2024_11_05 => r2024_11_05::write_request(request, original_id, id, out),
        Revision::R2025_06_18 => r2025_06_18::write_request(request, original_id, id, out),
        Revision::R2025_11_25 => r2025_11_25::write_request(request, original_id, id, out),
        Revision::R2026_07_28 => r2026_07_28::write_request(request, original_id, id, out),
    }
}

pub use r2026_07_28::{H_SESSION_ID, METHOD_INITIALIZE, METHOD_INITIALIZED};

/// Supply session-held facts before dispatching a session operation. A session caller cannot
/// consent to a stateless input-required result, even if its initialization advertised asks.
pub(crate) fn raise_session_request(
    revision: Revision,
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut request = read_request(revision, body)?;
    let metadata = request
        .metadata
        .get_or_insert_with(|| crate::ir::Metadata::Fields(Default::default()));
    let crate::ir::Metadata::Fields(metadata) = metadata else {
        return Err(Error("params._meta"));
    };
    metadata.revision = Some(std::borrow::Cow::Borrowed(Revision::R2026_07_28.wire()));
    metadata.capabilities = Some(Json::EMPTY_OBJECT);
    write_request(Revision::R2026_07_28, &request, None, out)
}
