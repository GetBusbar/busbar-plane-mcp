// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: the answers every flow ends in and the intents it asks core.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{
    self, tag, AttemptRec, AuditRec, CommitRec, DetachRec, EmitRec, EntitleRec, Forward, JudgeRec,
    LookupRec, Respond, SightRec, StoreRec, TrustRec, UsageRec, WakeAt,
};
use busbar_plugin_abi::records::{
    commit, tag as generic, Out, RecDelRec, RecPredRec, Reply, U32Rec, Writer,
};

fn len32(n: usize) -> Result<u32, Fail> {
    u32::try_from(n).map_err(|_| Fail::unsupported())
}

/// Answer the client locally: RESPOND, its content type, one BODY, END.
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

/// Answer one line of the line carrier: the body alone (core writes it as one line); nothing for a
/// notification.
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

/// FORWARD with the want that names the member the call is for.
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

/// EXPECT beside a FORWARD: this request's expected use of one declared class, for core's candidate cost recipes
/// and budget reservation. Its `source` is reserved and 0 (INTERFACE-MOVE row 20: SRC_ESTIMATED is retired; core
/// refuses any other value). Valid only in the answer that carries the FORWARD.
pub(crate) fn expect(out: &mut impl Writer, class: &str, amount: u64) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::EXPECT,
        &UsageRec {
            amount,
            scale: 0,
            source: 0,
        },
        class.as_bytes(),
    )?;
    Ok(())
}

/// One AUDIT row: action, then the resource it was done to.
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

/// One ATTEMPT record: what the member's answer was, for core to decide on.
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

/// ENTITLE: does the caller hold `grant`? `check` is echoed in the answer.
pub(crate) fn entitle(out: &mut impl Writer, check: u32, grant: &str) -> Result<(), Fail> {
    out.put_pod_tail(tag::ENTITLE, &EntitleRec { check, _r: 0 }, grant.as_bytes())?;
    Ok(())
}

/// JUDGE one destination under `class` (the default egress class) and `flags`.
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

/// Judge the observed digest, or consult the last sighting for an ordinary admission.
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

/// HANDLE: the session id this request acts on (core's anonymous caller reference: an anonymous
/// caller's session records are reached only by presenting it; nothing for a verified caller).
/// Stated before the session's first caller-scoped intent.
pub(crate) fn handle(out: &mut Out<'_>, id: &str) -> Result<(), Fail> {
    out.put_text(tag::HANDLE, id)?;
    Ok(())
}

/// The value of the exact key in a lookup reply.
pub(crate) fn lookup_value<'a>(bytes: &'a [u8], key: &str) -> Option<&'a [u8]> {
    for rec in busbar_plugin_abi::records::Records::new(bytes).flatten() {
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
        if name == key.as_bytes() {
            return Some(value);
        }
    }
    None
}

/// LOOKUP of one record key in the caller's scope.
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

/// STORE of one record in the caller's scope, expiring after `ttl_s`.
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

/// WAKE_AT: call this session back (a `P_TIMER` piece) when the host's monotonic clock reaches `mono_ns`.
pub(crate) fn wake_at(out: &mut Out<'_>, mono_ns: u64) -> Result<(), Fail> {
    out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns })?;
    Ok(())
}

/// DETACH: the session outlives its client response for `ttl_s`, registered under `key` so a SIGNAL naming it
/// reaches this session (in this process only).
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

/// TRUST(TRUST_STATE) for one party: the trust book's verdict and per-tool state, for the admin views.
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

/// DELETE of one record key in the caller's scope.
pub(crate) fn delete_caller(out: &mut Out<'_>, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::DELETE,
        &U32Rec {
            value: plane::LK_CALLER,
            _r: 0,
        },
        key.as_bytes(),
    )?;
    Ok(())
}

/// LOOKUP of one record key shared by the whole instance (not scoped to the caller).
pub(crate) fn lookup_shared(out: &mut Out<'_>, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::LOOKUP,
        &LookupRec { flags: 0, limit: 1 },
        key.as_bytes(),
    )?;
    Ok(())
}

/// STORE of one record shared by the whole instance, expiring after `ttl_s`.
pub(crate) fn store_shared(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    key: &str,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    let record = StoreRec {
        flags: 0,
        key_len: len32(key.len())?,
        ttl_s,
    };
    buf.clear();
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(value);
    out.put_pod_tail(tag::STORE, &record, buf)?;
    Ok(())
}

/// DELETE of one record key shared by the whole instance.
pub(crate) fn delete_shared(out: &mut Out<'_>, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(tag::DELETE, &U32Rec { value: 0, _r: 0 }, key.as_bytes())?;
    Ok(())
}

/// FINISH: this session is over.
pub(crate) fn finish(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::FINISH, &[])?;
    Ok(())
}

/// UP_CUT: stop spending upstream.
pub(crate) fn up_cut(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::UP_CUT, &[])?;
    Ok(())
}

/// EMIT: write `bytes` as one line on line carrier `carrier`, outside any response.
pub(crate) fn emit(out: &mut impl Writer, carrier: u64, bytes: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(tag::EMIT, &EmitRec { carrier }, bytes)?;
    Ok(())
}

/// A text frame of a response stream: `data` as one server-sent event.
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

/// One chunk of a response body (a stream's frame), no END.
pub(crate) fn body(out: &mut impl Writer, bytes: &[u8]) -> Result<(), Fail> {
    out.put(tag::BODY, bytes)?;
    Ok(())
}

/// SIGHT: this plane observed `party` offering `items` (name, SHA-256 digest of the definition it sent), the
/// whole listing hashing to `catalogue`. The trust book records it; a drift from the approval quarantines.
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

#[cfg(test)]
mod tests {
    use busbar_plugin_abi::plane::{tag, UsageRec};
    use busbar_plugin_abi::records::{Records, Reply};

    /// INTERFACE-MOVE row 20: EXPECT states source 0 (the reserved value), never a retired usage source.
    #[test]
    fn expect_states_source_zero() {
        let mut out = Reply::new();
        super::expect(&mut out, crate::describe::CLASS_TOOL_CALLS, 1).expect("written");
        let recs: Vec<_> = Records::new(out.as_bytes())
            .collect::<Result<_, _>>()
            .expect("framed");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].tag, tag::EXPECT);
        let (rec, class) = recs[0].pod_tail::<UsageRec>().expect("a UsageRec");
        assert_eq!((rec.amount, rec.scale, rec.source), (1, 0, 0));
        assert_eq!(class, crate::describe::CLASS_TOOL_CALLS.as_bytes());
    }
}
