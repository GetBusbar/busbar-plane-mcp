// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: the answers every flow ends in and the intents it asks core.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{
    self, tag, AttemptRec, AuditRec, CommitRec, ConnectRec, DetachRec, EmitRec, EntitleRec,
    Forward, JudgeRec, LookupRec, Respond, SightRec, SignalRec, StoreRec, TrustRec, WakeAt,
};
use busbar_plugin_abi::records::{
    commit, tag as generic, Out, RecDelRec, RecPredRec, RecPutRec, Reply, U32Rec, Writer,
};

fn len32(n: usize) -> Result<u32, Fail> {
    u32::try_from(n).map_err(|_| Fail::unsupported())
}

thread_local! {
    /// The bytes a record's variable part is joined in (a key and its value), kept between calls on
    /// this thread: taken while in use and handed back after.
    static BODIES: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// `f` over one of this thread's cleared record-body buffers.
fn with_body<R>(f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    let mut body = BODIES.with_borrow_mut(Vec::pop).unwrap_or_default();
    body.clear();
    let out = f(&mut body);
    BODIES.with_borrow_mut(|pool| pool.push(body));
    out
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

/// One AUDIT row: action, then the resource it was done to.
pub(crate) fn audit(
    out: &mut Out<'_>,
    verdict: u32,
    action: &str,
    resource: &str,
) -> Result<(), Fail> {
    let record = AuditRec {
        verdict,
        action_len: len32(action.len())?,
    };
    with_body(|tail| {
        tail.extend_from_slice(action.as_bytes());
        tail.extend_from_slice(resource.as_bytes());
        out.put_pod_tail(tag::AUDIT, &record, tail)
    })?;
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
pub(crate) fn entitle(out: &mut Out<'_>, check: u32, grant: &str) -> Result<(), Fail> {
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

/// TRUST(TRUST_SERVES) for one tool of one party, at its last sighting (an empty digest).
pub(crate) fn trust_serves(
    out: &mut Out<'_>,
    check: u32,
    party: &str,
    item: &str,
) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, party)?;
    tail.put_pair(tag::TR_ITEM, item, &[])?;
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
    key: &str,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    store_caller_key(out, format_args!("{key}"), value, ttl_s)
}

/// COMMIT: redeem `key` once, in the caller's scope: the record must be present, and is deleted with it.
pub(crate) fn commit_redeem(out: &mut Out<'_>, check: u32, key: &str) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_pod_tail(
        generic::REC_PRED,
        &RecPredRec {
            flags: commit::PRED_PRESENT | commit::REC_CALLER,
            key_len: len32(key.len())?,
        },
        key.as_bytes(),
    )?;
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

/// COMMIT: the task operations, every key in the caller's scope; predicates first, then the writes.
pub(crate) fn commit_ops(
    out: &mut Out<'_>,
    check: u32,
    ops: &[crate::tool_tasks::Op],
) -> Result<(), Fail> {
    use crate::tool_tasks::{Op, Pred};
    with_body(|body| {
        let mut writer = CommitWriter::new(body);
        for op in ops {
            match op {
                Op::Pred(key, Pred::Absent) => writer.pred_absent(format_args!("{key}"))?,
                Op::Pred(key, Pred::Equals(expected)) => {
                    writer.pred_equals(format_args!("{key}"), expected)?;
                }
                Op::Put(key, value, ttl_s) => writer.put(format_args!("{key}"), value, *ttl_s)?,
                Op::Del(key) => writer.del(format_args!("{key}"))?,
            }
        }
        writer.finish(out, check)
    })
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

/// SIGNAL `key` to the sessions of this instance registered under it, within the caller's verified subject.
pub(crate) fn signal_caller(out: &mut Out<'_>, key: &str) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::SIGNAL,
        &SignalRec {
            flags: plane::LK_CALLER,
            _r: 0,
        },
        key.as_bytes(),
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
    key: &str,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    let record = StoreRec {
        flags: 0,
        key_len: len32(key.len())?,
        ttl_s,
    };
    with_body(|tail| {
        tail.extend_from_slice(key.as_bytes());
        tail.extend_from_slice(value);
        out.put_pod_tail(tag::STORE, &record, tail)
    })?;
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
pub(crate) fn sight(
    out: &mut Out<'_>,
    party: &str,
    catalogue: &[u8; 32],
    items: &[(String, [u8; 32])],
) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, party)?;
    tail.put(tag::TR_CATALOG, catalogue)?;
    for (name, digest) in items {
        tail.put_pair(tag::TR_ITEM, name, digest)?;
    }
    out.put_pod_tail(tag::SIGHT, &SightRec { flags: 0, _r: 0 }, tail.as_bytes())?;
    Ok(())
}

/// CONNECT: a caller connection to one configured upstream (`op` = begin, status or revoke); `tail` is the
/// nested upstream name.
pub(crate) fn connect(out: &mut Out<'_>, check: u32, op: u32, tail: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(tag::CONNECT, &ConnectRec { check, op }, tail)?;
    Ok(())
}

/// A COMMIT record written op by op, every key formatted straight into one reused buffer and
/// every key in the caller's scope (the bytes `commit_ops` writes). `buf` is the caller's, cleared
/// by [`CommitWriter::new`].
pub(crate) struct CommitWriter<'b> {
    tail: Reply,
    body: &'b mut Vec<u8>,
}

impl<'b> CommitWriter<'b> {
    /// A writer over `buf`, cleared.
    pub(crate) fn new(buf: &'b mut Vec<u8>) -> Self {
        buf.clear();
        CommitWriter {
            tail: Reply::new(),
            body: buf,
        }
    }

    /// The key, then `rest`, written into the body; the key's length.
    fn joined(&mut self, key: std::fmt::Arguments<'_>, rest: &[u8]) -> Result<u32, Fail> {
        self.body.clear();
        std::io::Write::write_fmt(self.body, key).map_err(|_| Fail::unsupported())?;
        let key_len = len32(self.body.len())?;
        self.body.extend_from_slice(rest);
        Ok(key_len)
    }

    /// The record at `key` must be absent.
    pub(crate) fn pred_absent(&mut self, key: std::fmt::Arguments<'_>) -> Result<(), Fail> {
        self.pred(commit::PRED_ABSENT, key, &[])
    }

    /// The record at `key` must hold `expected`.
    pub(crate) fn pred_equals(
        &mut self,
        key: std::fmt::Arguments<'_>,
        expected: &[u8],
    ) -> Result<(), Fail> {
        self.pred(commit::PRED_EQUALS, key, expected)
    }

    fn pred(
        &mut self,
        flags: u32,
        key: std::fmt::Arguments<'_>,
        expected: &[u8],
    ) -> Result<(), Fail> {
        let key_len = self.joined(key, expected)?;
        let record = RecPredRec {
            flags: flags | commit::REC_CALLER,
            key_len,
        };
        self.tail
            .put_pod_tail(generic::REC_PRED, &record, self.body)?;
        Ok(())
    }

    /// Write `value` at `key` for `ttl_s`.
    pub(crate) fn put(
        &mut self,
        key: std::fmt::Arguments<'_>,
        value: &[u8],
        ttl_s: u64,
    ) -> Result<(), Fail> {
        let key_len = self.joined(key, value)?;
        let record = RecPutRec {
            flags: commit::REC_CALLER,
            key_len,
            ttl_s,
        };
        self.tail
            .put_pod_tail(generic::REC_PUT, &record, self.body)?;
        Ok(())
    }

    /// Delete the record at `key`.
    pub(crate) fn del(&mut self, key: std::fmt::Arguments<'_>) -> Result<(), Fail> {
        self.joined(key, &[])?;
        let record = RecDelRec {
            flags: commit::REC_CALLER,
            _r: 0,
        };
        self.tail
            .put_pod_tail(generic::REC_DEL, &record, self.body)?;
        Ok(())
    }

    /// Write the COMMIT record for `check`.
    /// The records written so far, for the tests.
    #[cfg(test)]
    pub(crate) fn tail_bytes(&self) -> &[u8] {
        self.tail.as_bytes()
    }

    pub(crate) fn finish(self, out: &mut Out<'_>, check: u32) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::COMMIT,
            &CommitRec { check, _r: 0 },
            self.tail.as_bytes(),
        )?;
        Ok(())
    }
}

/// STORE of one record in the caller's scope, its key formatted straight into the record.
pub(crate) fn store_caller_key(
    out: &mut Out<'_>,
    key: std::fmt::Arguments<'_>,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    with_body(|body| {
        std::io::Write::write_fmt(body, key).map_err(|_| Fail::unsupported())?;
        let record = StoreRec {
            flags: plane::LK_CALLER,
            key_len: len32(body.len())?,
            ttl_s,
        };
        body.extend_from_slice(value);
        out.put_pod_tail(tag::STORE, &record, body)?;
        Ok(())
    })
}

#[cfg(test)]
#[path = "tests/wire_record_pins.rs"]
mod wire_record_pins;
