// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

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

pub(crate) fn respond(
    out: &mut Out<'_>,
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

pub(crate) fn respond_line(out: &mut Out<'_>, body: &[u8]) -> Result<(), Fail> {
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

pub(crate) fn forward(out: &mut Out<'_>, member: &str, stream: bool) -> Result<(), Fail> {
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

/// Emit whole-count `LEDGER` rows (`tool_calls`, `bytes`, `per_request`); core sets budgets from config.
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

pub(crate) fn audit(
    out: &mut Out<'_>,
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

pub(crate) fn attempt(
    out: &mut Out<'_>,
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

pub(crate) fn entitle(out: &mut impl Writer, check: u32, grant: &str) -> Result<(), Fail> {
    out.put_pod_tail(tag::ENTITLE, &EntitleRec { check, _r: 0 }, grant.as_bytes())?;
    Ok(())
}

pub(crate) fn judge(
    out: &mut Out<'_>,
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

/// Judge an observed digest, or consult the last sighting when `digest` is `None`.
pub(crate) fn trust_serves(
    out: &mut Out<'_>,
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

/// Anonymous caller session handle; must precede the session's first caller-scoped intent.
pub(crate) fn handle(out: &mut Out<'_>, id: &str) -> Result<(), Fail> {
    out.put_text(tag::HANDLE, id)?;
    Ok(())
}

pub(crate) fn lookup_value<'a>(bytes: &'a [u8], key: &str) -> Option<&'a [u8]> {
    lookup_value_named(bytes, &|name| name == key.as_bytes())
}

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

pub(crate) fn lookup_caller(out: &mut Out<'_>, key: &str) -> Result<(), Fail> {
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

pub(crate) fn store_caller(
    out: &mut Out<'_>,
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

/// Atomically delete a present caller-scoped record, optionally gated on a roots-epoch predicate.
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

pub(crate) fn lookup_prefix_caller(
    out: &mut Out<'_>,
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

pub(crate) fn wake_at(out: &mut Out<'_>, mono_ns: u64) -> Result<(), Fail> {
    out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns })?;
    Ok(())
}

pub(crate) fn detach(out: &mut Out<'_>, ttl_s: u64, key: &str) -> Result<(), Fail> {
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

pub(crate) fn trust_state(out: &mut Out<'_>, check: u32, party: &str) -> Result<(), Fail> {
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

pub(crate) fn finish(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::FINISH, &[])?;
    Ok(())
}

pub(crate) fn up_cut(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::UP_CUT, &[])?;
    Ok(())
}

pub(crate) fn emit(out: &mut impl Writer, carrier: u64, bytes: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(tag::EMIT, &EmitRec { carrier }, bytes)?;
    Ok(())
}

pub(crate) fn respond_stream(out: &mut Out<'_>) -> Result<(), Fail> {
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

pub(crate) fn body(out: &mut impl Writer, bytes: &[u8]) -> Result<(), Fail> {
    out.put(tag::BODY, bytes)?;
    Ok(())
}

pub(crate) fn sight<'a>(
    out: &mut Out<'_>,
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

fn key_of<'b>(buf: &'b mut Vec<u8>, key: std::fmt::Arguments<'_>) -> Result<&'b [u8], Fail> {
    crate::commit_writer::key_into(buf, key)?;
    Ok(buf.as_slice())
}

pub(crate) fn lookup_caller_at(
    out: &mut Out<'_>,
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

pub(crate) fn lookup_prefix_caller_at(
    out: &mut Out<'_>,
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

pub(crate) fn store_caller_at(
    out: &mut Out<'_>,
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

pub(crate) fn delete_caller_at(
    out: &mut Out<'_>,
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

pub(crate) fn lookup_shared_at(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(tag::LOOKUP, &LookupRec { flags: 0, limit: 1 }, key)?;
    Ok(())
}

pub(crate) fn store_shared_at(
    out: &mut Out<'_>,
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

pub(crate) fn delete_shared_at(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    key: std::fmt::Arguments<'_>,
) -> Result<(), Fail> {
    let key = key_of(buf, key)?;
    out.put_pod_tail(tag::DELETE, &U32Rec { value: 0, _r: 0 }, key)?;
    Ok(())
}

/// Attach a held HTTP `subscriptions/listen` SSE channel (`CH_WATCH`) to `member`.
pub(crate) fn watch_listen(out: &mut impl Writer, exchange: u32, member: &str) -> Result<(), Fail> {
    const UPSTREAM_LISTEN_BODY: &[u8] = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"_meta":{"#,
        r#""io.modelcontextprotocol/protocolVersion":"2026-07-28","#,
        r#""io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"#,
        r#""toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}}"#,
    )
    .as_bytes();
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
    tail.put(tag::UP_BODY, UPSTREAM_LISTEN_BODY)?;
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

/// Emit `F_MEMBER_REFUSAL` from comma-joined `WWW-Authenticate` headers (RFC 9110); omit if invalid or oversized.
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
