// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: the answers every flow ends in and the intents it asks core.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane::{
    self, tag, AttemptRec, AuditRec, CommitRec, DetachRec, EmitRec, EntitleRec, Forward, JudgeRec,
    LookupRec, Respond, SightRec, StoreRec, TrustRec, WakeAt,
};
use busbar_plugin_sdk::records::{
    commit, tag as generic, Out, RecDelRec, RecPredRec, Reply, U32Rec, Writer,
};

fn len32(n: usize) -> Result<u32, Fail> {
    u32::try_from(n).map_err(|_| Fail::unsupported())
}

/// Answer the client locally: RESPOND, its content type, one BODY, END.
pub(crate) fn respond(
    out: &mut impl Writer,
    status: u32,
    content_type: &str,
    body: &[u8],
) -> Result<(), Fail> {
    out.put_pod(tag::RESPOND, &Respond { status, flags: 0 })?;
    out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    if !body.is_empty() {
        out.put(tag::BODY, body)?;
    }
    out.put(tag::END, &[])?;
    Ok(())
}

/// Answer the client in `piece(FROM_UPSTREAM)` when the response body is byte-identical
/// to the upstream response body slice handed to this `piece` call.
pub(crate) fn respond_unchanged(
    out: &mut impl Writer,
    status: u32,
    content_type: &str,
) -> Result<(), Fail> {
    out.put_pod(tag::RESPOND, &Respond { status, flags: 0 })?;
    out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    body_unchanged(out)?;
    out.put(tag::END, &[])?;
    Ok(())
}

/// Client response body is byte-identical to the upstream body slice handed to this `piece` call.
pub(crate) fn body_unchanged(out: &mut impl Writer) -> Result<(), Fail> {
    out.put(tag::CL_BODY_UNCHANGED, &[])?;
    Ok(())
}

/// Emit `FINISH_CLOSED` and retire the active session slot inside this call (`request` or `piece`)
/// so the entry shim drops the session slot before returning `Status::OK` and the host skips `end`/`cancel`.
pub(crate) fn finish_closed(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::FINISH_CLOSED, &[])?;
    out.mark_session_closed();
    Ok(())
}

/// Splits a `FROM_UPSTREAM` piece carrying `P_HEAD` into `(head_records, body)`.
/// Handles both split `P_HEAD` and coalesced single-ask `P_HEAD | P_BODY | [P_END]` framing.
pub(crate) fn split_head_body(flags: u32, bytes: &[u8]) -> Result<(&[u8], &[u8]), Fail> {
    plane::split_head_body(flags, bytes).ok_or_else(|| {
        Fail::failed_because(
            busbar_plugin_sdk::fail::failed::F_PROTOCOL,
            "malformed coalesced upstream head and body",
        )
    })
}

/// Answer one line of the line carrier: the body alone (core writes it as one line); nothing for a
/// notification.
pub(crate) fn respond_line(out: &mut impl Writer, body: &[u8]) -> Result<(), Fail> {
    out.put_pod(
        tag::RESPOND,
        &Respond {
            status: 200,
            flags: 0,
        },
    )?;
    if !body.is_empty() {
        out.put(tag::BODY, body)?;
    }
    out.put(tag::END, &[])?;
    Ok(())
}

/// FORWARD with the want that names the member the call is for.
pub(crate) fn forward(out: &mut impl Writer, member: &str, stream: bool) -> Result<(), Fail> {
    out.put_pod(
        tag::FORWARD,
        &Forward {
            flags: if stream { plane::FWD_STREAM } else { 0 },
            _r: 0,
        },
    )?;
    out.put_fact_text(plane::W_UPSTREAM, member)?;
    Ok(())
}

/// A settled call's LEDGER rows (SDK rc.2): the request's total of `tool_calls` (one), of its `bytes` and of
/// `per_request` (one), each a whole count in millionths, stated once the call settles. The
/// expectation core reserves a budget against comes from the operator's config (the plane states no EXPECT).
pub(crate) fn call_ledger(out: &mut impl Writer, bytes: u64) -> Result<(), Fail> {
    for (thing, count) in [
        (crate::describe::CLASS_TOOL_CALLS, 1u64),
        ("bytes", bytes),
        ("per_request", 1),
    ] {
        crate::ledger::put(out, thing, count)?;
    }
    Ok(())
}

/// One AUDIT row: action, then the resource it was done to.
pub(crate) fn audit(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    verdict: u32,
    action: &str,
    resource: impl std::fmt::Display,
) -> Result<(), Fail> {
    let record = AuditRec {
        verdict,
        action_len: len32(action.len())?,
    };
    buf.clear();
    buf.extend_from_slice(action.as_bytes());
    std::io::Write::write_fmt(buf, format_args!("{resource}")).map_err(|_| Fail::unsupported())?;
    out.put_pod_tail(tag::AUDIT, &record, buf)?;
    Ok(())
}

/// One ATTEMPT record: what the member's answer was, for core to decide on.
pub(crate) fn attempt(
    out: &mut impl Writer,
    verdict: u32,
    class: u32,
    retry_after_s: u64,
    reason: &str,
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::ATTEMPT,
        &AttemptRec {
            verdict,
            class,
            retry_after_s,
        },
        reason.as_bytes(),
    )?;
    Ok(())
}

/// ENTITLE: does the caller hold `grant`? `check` is echoed in the answer.
pub(crate) fn entitle(out: &mut impl Writer, check: u32, grant: &str) -> Result<(), Fail> {
    out.put_pod_tail(tag::ENTITLE, &EntitleRec { check, _r: 0 }, grant.as_bytes())?;
    Ok(())
}

/// JUDGE one destination under `class` (the default egress class) and `flags`.
pub(crate) fn judge(
    out: &mut impl Writer,
    check: u32,
    class: u32,
    flags: u32,
    dest: &str,
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::JUDGE,
        &JudgeRec {
            check,
            class,
            flags,
            _r: 0,
        },
        dest.as_bytes(),
    )?;
    Ok(())
}

/// Judge the observed digest, or consult the last sighting for an ordinary admission.
pub(crate) fn trust_serves(
    out: &mut impl Writer,
    check: u32,
    party: &str,
    item: &str,
    digest: Option<&[u8; 32]>,
) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, party)?;
    tail.put_pair(tag::TR_ITEM, item, digest.map_or(&[][..], |hash| &hash[..]))?;
    out.put_pod_tail(
        tag::TRUST,
        &TrustRec {
            check,
            op: plane::TRUST_SERVES,
        },
        tail.as_bytes(),
    )?;
    Ok(())
}

/// HANDLE: the session id this request acts on (core's anonymous caller reference: an anonymous
/// caller's session records are reached only by presenting it; nothing for a verified caller).
/// Stated before the session's first caller-scoped intent.
pub(crate) fn handle(out: &mut impl Writer, id: &str) -> Result<(), Fail> {
    out.put_text(tag::HANDLE, id)?;
    Ok(())
}

/// The value of the exact key in a lookup reply.
pub(crate) fn lookup_value<'a>(bytes: &'a [u8], key: &str) -> Option<&'a [u8]> {
    lookup_value_named(bytes, &|name| name == key.as_bytes())
}

/// The value of the first key `names` accepts in a lookup reply (a key built from parts is matched
/// by its parts, never formatted to compare).
pub(crate) fn lookup_value_named<'a>(
    bytes: &'a [u8],
    names: &impl Fn(&[u8]) -> bool,
) -> Option<&'a [u8]> {
    for rec in busbar_plugin_sdk::records::Records::new(bytes).flatten() {
        if rec.tag != tag::LOOKUP_HIT {
            continue;
        }
        let Ok((head, tail)) = rec.pod_tail::<plane::LookupHit>() else {
            continue;
        };
        let Some((name, value)) = usize::try_from(head.key_len)
            .ok()
            .and_then(|n| tail.split_at_checked(n))
        else {
            continue;
        };
        if names(name) {
            return Some(value);
        }
    }
    None
}

/// LOOKUP of one record key in the caller's scope.
pub(crate) fn lookup_caller(out: &mut impl Writer, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::LOOKUP,
        &LookupRec {
            flags: plane::LK_CALLER,
            limit: 1,
        },
        key.as_bytes(),
    )?;
    Ok(())
}

/// STORE of one record in the caller's scope, expiring after `ttl_s`.
pub(crate) fn store_caller(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: &str,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    buf.clear();
    buf.extend_from_slice(key.as_bytes());
    let record = StoreRec {
        flags: plane::LK_CALLER,
        key_len: len32(buf.len())?,
        ttl_s,
    };
    buf.extend_from_slice(value);
    out.put_pod_tail(tag::STORE, &record, buf)?;
    Ok(())
}

/// COMMIT: delete a present caller-scoped record once, with a roots predicate for a bound ask.
pub(crate) fn commit_redeem(
    out: &mut impl Writer,
    check: u32,
    key: &str,
    roots: Option<crate::roots::Predicate>,
) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_pod_tail(
        generic::REC_PRED,
        &RecPredRec {
            flags: commit::PRED_PRESENT | commit::REC_CALLER,
            key_len: len32(key.len())?,
        },
        key.as_bytes(),
    )?;
    if let Some(roots) = roots {
        let key = crate::roots::KEY.as_bytes();
        let (flags, value): (u32, &[u8]) = match &roots {
            crate::roots::Predicate::Absent => (commit::PRED_ABSENT, &[]),
            crate::roots::Predicate::Equals(bytes) => (commit::PRED_EQUALS, bytes),
        };
        let mut body = Vec::with_capacity(key.len() + value.len());
        body.extend_from_slice(key);
        body.extend_from_slice(value);
        tail.put_pod_tail(
            generic::REC_PRED,
            &RecPredRec {
                flags: flags | commit::REC_CALLER,
                key_len: len32(key.len())?,
            },
            &body,
        )?;
    }
    tail.put_pod_tail(
        generic::REC_DEL,
        &RecDelRec {
            flags: commit::REC_CALLER,
            _r: 0,
        },
        key.as_bytes(),
    )?;
    out.put_pod_tail(tag::COMMIT, &CommitRec { check, _r: 0 }, tail.as_bytes())?;
    Ok(())
}

/// LOOKUP of every record under `prefix` in the caller's scope, at most `limit` of them.
pub(crate) fn lookup_prefix_caller(
    out: &mut impl Writer,
    prefix: &str,
    limit: u32,
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::LOOKUP,
        &LookupRec {
            flags: plane::LK_CALLER | plane::LK_PREFIX,
            limit,
        },
        prefix.as_bytes(),
    )?;
    Ok(())
}

/// WAKE_AT: call this session back (a `P_TIMER` piece) when the host's monotonic clock reaches `mono_ns`.
pub(crate) fn wake_at(out: &mut impl Writer, mono_ns: u64) -> Result<(), Fail> {
    out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns })?;
    Ok(())
}

/// DETACH: the session outlives its client response for `ttl_s`, registered under `key` so a SIGNAL naming it
/// reaches this session (in this process only).
pub(crate) fn detach(out: &mut impl Writer, ttl_s: u64, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::DETACH,
        &DetachRec {
            ttl_s,
            flags: 0,
            _r: 0,
        },
        key.as_bytes(),
    )?;
    Ok(())
}

/// TRUST(TRUST_STATE) for one party: the trust book's verdict and per-tool state, for the admin views.
pub(crate) fn trust_state(out: &mut impl Writer, check: u32, party: &str) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, party)?;
    out.put_pod_tail(
        tag::TRUST,
        &TrustRec {
            check,
            op: plane::TRUST_STATE,
        },
        tail.as_bytes(),
    )?;
    Ok(())
}

/// FINISH: this session is over.
pub(crate) fn finish(out: &mut impl Writer) -> Result<(), Fail> {
    out.put(tag::FINISH, &[])?;
    Ok(())
}

/// UP_CUT: stop spending upstream.
pub(crate) fn up_cut(out: &mut impl Writer) -> Result<(), Fail> {
    out.put(tag::UP_CUT, &[])?;
    Ok(())
}

/// EMIT: write `bytes` as one line on line carrier `carrier`, outside any response.
pub(crate) fn emit(out: &mut impl Writer, carrier: u64, bytes: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(tag::EMIT, &EmitRec { carrier }, bytes)?;
    Ok(())
}

/// A text frame of a response stream: `data` as one server-sent event.
pub(crate) fn respond_stream(out: &mut impl Writer) -> Result<(), Fail> {
    out.put_pod(
        tag::RESPOND,
        &Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"text/event-stream")?;
    out.put_pair(generic::PAIR, "cache-control", b"no-cache")?;
    Ok(())
}

/// One chunk of a response body (a stream's frame), no END.
pub(crate) fn body(out: &mut impl Writer, bytes: &[u8]) -> Result<(), Fail> {
    out.put(tag::BODY, bytes)?;
    Ok(())
}

/// SIGHT: this plane observed `party` offering `items` (name, SHA-256 digest of the definition it sent), the
/// whole listing hashing to `catalogue`. The trust book records it; a drift from the approval quarantines.
pub(crate) fn sight<'a>(
    out: &mut impl Writer,
    party: &str,
    catalogue: &[u8; 32],
    items: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, party)?;
    tail.put(tag::TR_CATALOG, catalogue)?;
    for (name, digest) in items {
        tail.put_pair(tag::TR_ITEM, name, &digest)?;
    }
    out.put_pod_tail(tag::SIGHT, &SightRec { flags: 0, _r: 0 }, tail.as_bytes())?;
    Ok(())
}

/// A record key built from parts (`format_args!`), formatted into `buf` (the caller's reused buffer, cleared
/// first): the key's bytes, for a record whose tail is the key alone.
fn key_of<'b>(buf: &'b mut Vec<u8>, key: std::fmt::Arguments<'_>) -> Result<&'b [u8], Fail> {
    crate::commit_writer::key_into(buf, key)?;
    Ok(buf.as_slice())
}

/// [`lookup_caller`] of a key built from parts, formatted into `buf`.
pub(crate) fn lookup_caller_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(
        tag::LOOKUP,
        &LookupRec {
            flags: plane::LK_CALLER,
            limit: 1,
        },
        key,
    )?;
    Ok(())
}

/// [`lookup_prefix_caller`] of a prefix built from parts, formatted into `buf`.
pub(crate) fn lookup_prefix_caller_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    prefix: std::fmt::Arguments<'_>,
    limit: u32,
) -> Result<(), Fail> {
    let prefix = key_of(buf, prefix)?;
    out.put_pod_tail(
        tag::LOOKUP,
        &LookupRec {
            flags: plane::LK_CALLER | plane::LK_PREFIX,
            limit,
        },
        prefix,
    )?;
    Ok(())
}

/// [`store_caller`] of a key built from parts: key and value formatted into `buf`, one record body.
pub(crate) fn store_caller_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    let key_len = crate::commit_writer::key_into(buf, key)?;
    buf.extend_from_slice(value);
    let record = StoreRec {
        flags: plane::LK_CALLER,
        key_len,
        ttl_s,
    };
    out.put_pod_tail(tag::STORE, &record, buf)?;
    Ok(())
}

/// DELETE of one record key in the caller's scope, the key built from parts, formatted into `buf`.
pub(crate) fn delete_caller_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(
        tag::DELETE,
        &U32Rec {
            value: plane::LK_CALLER,
            _r: 0,
        },
        key,
    )?;
    Ok(())
}

/// LOOKUP of one record key shared by the whole instance, built from parts, formatted into `buf`.
pub(crate) fn lookup_shared_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(tag::LOOKUP, &LookupRec { flags: 0, limit: 1 }, key)?;
    Ok(())
}

/// STORE of one instance-wide record, expiring after `ttl_s`, its key built from parts: key and
/// value formatted into `buf`, one record body.
pub(crate) fn store_shared_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    let key_len = crate::commit_writer::key_into(buf, key)?;
    buf.extend_from_slice(value);
    let record = StoreRec {
        flags: 0,
        key_len,
        ttl_s,
    };
    out.put_pod_tail(tag::STORE, &record, buf)?;
    Ok(())
}

/// DELETE of one record key shared by the whole instance, built from parts, formatted into `buf`.
pub(crate) fn delete_shared_at(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(tag::DELETE, &U32Rec { value: 0, _r: 0 }, key)?;
    Ok(())
}

/// CHANNEL(CH_WATCH): attach a held HTTP `subscriptions/listen` SSE stream to `member`.
///
/// Core dials `member` using its configured URL/prefix/TLS/credentials and feeds every SSE
/// message to `demux` under channel key `member`.
#[cfg(test)]
pub(crate) fn watch_listen(out: &mut impl Writer, exchange: u32, member: &str) -> Result<(), Fail> {
    let mut scratch = Vec::new();
    watch_listen_resources(out, exchange, member, std::iter::empty(), &mut scratch)
}

/// CHANNEL(CH_WATCH): attach a held HTTP `subscriptions/listen` SSE stream to `member`,
/// forwarding any accepted `resourceSubscriptions` URIs alongside the list-change categories.
pub(crate) fn watch_listen_resources<'a>(
    out: &mut impl Writer,
    exchange: u32,
    member: &str,
    uris: impl Iterator<Item = &'a str>,
    scratch: &mut Vec<u8>,
) -> Result<(), Fail> {
    const UPSTREAM_LISTEN_PREFIX: &[u8] = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"_meta":{"#,
        r#""io.modelcontextprotocol/protocolVersion":"2026-07-28","#,
        r#""io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"#,
        r#""toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true"#,
    )
    .as_bytes();
    const UPSTREAM_LISTEN_BODY: &[u8] = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"_meta":{"#,
        r#""io.modelcontextprotocol/protocolVersion":"2026-07-28","#,
        r#""io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"#,
        r#""toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}}"#,
    )
    .as_bytes();
    let mut uris = uris.peekable();
    let body: &[u8] = if uris.peek().is_none() {
        UPSTREAM_LISTEN_BODY
    } else {
        scratch.clear();
        scratch.extend_from_slice(UPSTREAM_LISTEN_PREFIX);
        scratch.extend_from_slice(br#","resourceSubscriptions":["#);
        for (i, uri) in uris.enumerate() {
            if i > 0 {
                scratch.push(b',');
            }
            let _ = busbar_plugin_sdk::json::to_writer(&mut *scratch, uri);
        }
        scratch.extend_from_slice(b"]}}}");
        scratch.as_slice()
    };
    let mut tail = Reply::new();
    tail.put_text(generic::TEXT, member)?;
    tail.put_fact_text(plane::W_UPSTREAM, member)?;
    tail.put_text(generic::H_METHOD, "POST")?;
    tail.put_text(generic::H_PATH, "/")?;
    tail.put_pair(generic::PAIR, "content-type", b"application/json")?;
    tail.put_pair(
        generic::PAIR,
        "accept",
        b"application/json, text/event-stream",
    )?;
    tail.put_pair(generic::PAIR, "mcp-protocol-version", b"2026-07-28")?;
    tail.put_pair(generic::PAIR, "mcp-method", b"subscriptions/listen")?;
    tail.put(tag::UP_BODY, body)?;
    out.put_pod_tail(
        tag::CHANNEL,
        &plane::ChanRec {
            exchange,
            carrier: plane::CARRIER_DEFAULT,
            flags: plane::CH_WATCH,
            framing: plane::CH_FRAME_SSE,
        },
        tail.as_bytes(),
    )?;
    Ok(())
}

/// Emit `F_MEMBER_REFUSAL` (plane revision 4) from an upstream HTTP head's `WWW-Authenticate`
/// header(s), comma-joined per RFC 9110. A missing, empty, non-UTF-8, or oversized challenge is
/// omitted.
pub(crate) fn member_refusal(out: &mut impl Writer, head: &[u8]) -> Result<(), Fail> {
    let mut joined = [0u8; plane::MEMBER_REFUSAL_MAX];
    let mut len = 0usize;
    for rec in busbar_plugin_sdk::records::Records::new(head).flatten() {
        if rec.tag != generic::PAIR {
            continue;
        }
        let Ok((name, value)) = rec.pair() else {
            continue;
        };
        if !name.eq_ignore_ascii_case("www-authenticate") {
            continue;
        }
        let Ok(text) = std::str::from_utf8(value) else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let sep = if len > 0 { 2 } else { 0 };
        let Some(with_sep) = len.checked_add(sep) else {
            return Ok(());
        };
        let Some(next) = with_sep.checked_add(text.len()) else {
            return Ok(());
        };
        if next > joined.len() {
            return Ok(());
        }
        if sep > 0 {
            joined[len] = b',';
            joined[len + 1] = b' ';
            len += 2;
        }
        joined[len..next].copy_from_slice(text.as_bytes());
        len = next;
    }
    if len == 0 {
        return Ok(());
    }
    let Ok(challenge) = std::str::from_utf8(&joined[..len]) else {
        return Ok(());
    };
    out.put_fact_text(plane::F_MEMBER_REFUSAL, challenge)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use busbar_plugin_sdk::records::{Records, Reply};

    /// A settled call states three LEDGER rows, the whole count of each (no retired USAGE or EXPECT).
    #[test]
    fn a_settled_call_states_its_three_ledger_rows() {
        let mut out = Reply::new();
        super::call_ledger(&mut out, 42).expect("written");
        let recs: Vec<_> = Records::new(out.as_bytes())
            .collect::<Result<_, _>>()
            .expect("framed");
        assert!(recs.iter().all(|r| r.tag == crate::ledger::LEDGER));
        let rows: Vec<_> = recs
            .iter()
            .map(|r| crate::ledger::row(r.body).expect("a LEDGER row"))
            .collect();
        assert_eq!(rows, [("tool_calls", 1), ("bytes", 42), ("per_request", 1)]);
    }
}
