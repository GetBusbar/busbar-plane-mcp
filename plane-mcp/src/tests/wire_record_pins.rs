// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COMMIT TAIL, byte for byte: what `CommitWriter` writes is what the record writers wrote when
//! each key and value was joined into a fresh buffer first (`commit_ops`, before the swap).

use super::CommitWriter;
use crate::tool_tasks::Ops as _;
use busbar_plugin_abi::records::{
    commit, tag as generic, RecDelRec, RecPredRec, RecPutRec, Reply, Writer,
};

/// The tail the earlier `commit_ops` wrote for the same operations: every key joined with its
/// expected bytes or value in a fresh buffer, then one record each.
fn oracle() -> Reply {
    let mut tail = Reply::new();
    let join = |key: &str, rest: &[u8]| {
        let mut body = key.as_bytes().to_vec();
        body.extend_from_slice(rest);
        body
    };
    let absent = RecPredRec {
        flags: commit::PRED_ABSENT | commit::REC_CALLER,
        key_len: 7,
    };
    tail.put_pod_tail(generic::REC_PRED, &absent, &join("task/a1", &[])[..])
        .unwrap();
    let equals = RecPredRec {
        flags: commit::PRED_EQUALS | commit::REC_CALLER,
        key_len: 8,
    };
    tail.put_pod_tail(generic::REC_PRED, &equals, &join("task/b22", b"state-1"))
        .unwrap();
    let put = RecPutRec {
        flags: commit::REC_CALLER,
        key_len: 9,
        ttl_s: 3600,
    };
    tail.put_pod_tail(generic::REC_PUT, &put, &join("task/c333", b"\x00value\xff"))
        .unwrap();
    let del = RecDelRec {
        flags: commit::REC_CALLER,
        _r: 0,
    };
    tail.put_pod_tail(generic::REC_DEL, &del, b"task/d4444")
        .unwrap();
    tail
}

#[test]
fn the_commit_tail_is_the_bytes_the_joined_buffers_wrote() {
    let mut buffer = Vec::new();
    let mut writer = CommitWriter::new(&mut buffer);
    writer.pred_absent(format_args!("task/{}", "a1")).unwrap();
    writer
        .pred_equals(format_args!("task/{}", "b22"), b"state-1")
        .unwrap();
    writer
        .put(format_args!("task/{}", "c333"), b"\x00value\xff", 3600)
        .unwrap();
    writer.del(format_args!("task/{}", "d4444")).unwrap();
    assert_eq!(writer.tail(), oracle().as_bytes());
}

#[test]
fn a_reused_buffer_leaves_nothing_of_the_last_commit() {
    let mut buffer = b"left over from the last commit".to_vec();
    let mut first = CommitWriter::new(&mut buffer);
    first.put(format_args!("k{}", 1), b"v", 1).unwrap();
    let once = first.tail().to_vec();
    let mut second = CommitWriter::new(&mut buffer);
    second.put(format_args!("k{}", 1), b"v", 1).unwrap();
    assert_eq!(second.tail(), once.as_slice());
}

#[test]
fn session_renewal_compares_the_lookup_bytes_and_refreshes_the_caller_record() {
    let mut buffer = Vec::new();
    let mut writer = CommitWriter::new(&mut buffer);
    crate::sessions::renew_ops(&mut writer, "id", b"old bytes", b"new bytes").unwrap();

    let mut expected = Reply::new();
    expected
        .put_pod_tail(
            generic::REC_PRED,
            &RecPredRec {
                flags: commit::PRED_EQUALS | commit::REC_CALLER,
                key_len: 6,
            },
            b"ses/idold bytes",
        )
        .unwrap();
    expected
        .put_pod_tail(
            generic::REC_PUT,
            &RecPutRec {
                flags: commit::REC_CALLER,
                key_len: 6,
                ttl_s: crate::sessions::SESSION_TTL_S,
            },
            b"ses/idnew bytes",
        )
        .unwrap();
    assert_eq!(writer.tail(), expected.as_bytes());
}
