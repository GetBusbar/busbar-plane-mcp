// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The commit writer writes the bytes `wire::commit_ops` writes: for every operation list below the
//! COMMIT record's tail (its predicate, put and delete records, in order) is equal byte for byte.
//! `wire::commit_ops` cannot be run here (it writes into the host's `Out`, which a test cannot make),
//! so `oracle` is its body, copied as it stands in `wire.rs`, over the same `Reply`.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::records::{
    commit, tag as generic, RecDelRec, RecPredRec, RecPutRec, Reply, Writer,
};

use super::CommitWriter;
use crate::tests::commit_ops::{Op, Pred};
use crate::tool_tasks::Ops;

fn len32(n: usize) -> Result<u32, Fail> {
    u32::try_from(n).map_err(|_| Fail::unsupported())
}

/// `wire::commit_ops`' tail, as it is written there.
fn oracle(ops: &[Op]) -> Vec<u8> {
    let mut tail = Reply::new();
    for op in ops {
        match op {
            Op::Pred(key, pred) => {
                let (flags, expected): (u32, &[u8]) = match pred {
                    Pred::Absent => (commit::PRED_ABSENT, &[]),
                    Pred::Equals(bytes) => (commit::PRED_EQUALS, bytes),
                };
                let mut body = Vec::with_capacity(key.len() + expected.len());
                body.extend_from_slice(key.as_bytes());
                body.extend_from_slice(expected);
                tail.put_pod_tail(
                    generic::REC_PRED,
                    &RecPredRec {
                        flags: flags | commit::REC_CALLER,
                        key_len: len32(key.len()).unwrap(),
                    },
                    &body,
                )
                .unwrap();
            }
            Op::Put(key, value, ttl_s) => {
                let mut body = Vec::with_capacity(key.len() + value.len());
                body.extend_from_slice(key.as_bytes());
                body.extend_from_slice(value);
                tail.put_pod_tail(
                    generic::REC_PUT,
                    &RecPutRec {
                        flags: commit::REC_CALLER,
                        key_len: len32(key.len()).unwrap(),
                        ttl_s: *ttl_s,
                    },
                    &body,
                )
                .unwrap();
            }
            Op::Del(key) => {
                tail.put_pod_tail(
                    generic::REC_DEL,
                    &RecDelRec {
                        flags: commit::REC_CALLER,
                        _r: 0,
                    },
                    key.as_bytes(),
                )
                .unwrap();
            }
        }
    }
    tail.as_bytes().to_vec()
}

/// The same list through the writer `w`, each key handed over as format arguments.
fn feed(w: &mut CommitWriter<'_>, ops: &[Op]) {
    for op in ops {
        match op {
            Op::Pred(key, Pred::Absent) => w.pred_absent(format_args!("{key}")).unwrap(),
            Op::Pred(key, Pred::Equals(bytes)) => {
                w.pred_equals(format_args!("{key}"), bytes).unwrap();
            }
            Op::Put(key, value, ttl_s) => w.put(format_args!("{key}"), value, *ttl_s).unwrap(),
            Op::Del(key) => w.del(format_args!("{key}")).unwrap(),
        }
    }
}

fn many() -> Vec<Op> {
    let mut ops = vec![Op::Pred("task/x".to_owned(), Pred::Absent)];
    for i in 0..40 {
        ops.push(Op::Put(
            format!("task/x/a/{i:04}"),
            vec![u8::try_from(i).unwrap(); i * 7],
            86_400,
        ));
        ops.push(Op::Pred(
            format!("task/x/q/{i}"),
            Pred::Equals(vec![b'z'; i]),
        ));
        ops.push(Op::Del(format!("task/x/lease/{i}")));
    }
    ops
}

#[test]
fn the_writer_writes_what_commit_ops_writes() {
    let tables: Vec<(&str, Vec<Op>)> = vec![
        ("empty", vec![]),
        ("absent", vec![Op::Pred("task/a".to_owned(), Pred::Absent)]),
        (
            "equals",
            vec![Op::Pred(
                "task/a".to_owned(),
                Pred::Equals(b"working.1.2.0".to_vec()),
            )],
        ),
        (
            "equals with nothing expected",
            vec![Op::Pred("task/a".to_owned(), Pred::Equals(Vec::new()))],
        ),
        (
            "put",
            vec![Op::Put(
                "task/a/meta".to_owned(),
                b"m1|1|d".to_vec(),
                86_400,
            )],
        ),
        (
            "put of an empty value",
            vec![Op::Put("task/a/lease".to_owned(), Vec::new(), 300)],
        ),
        ("delete", vec![Op::Del("task/a/lease".to_owned())]),
        (
            "one of each",
            vec![
                Op::Pred("task/a".to_owned(), Pred::Absent),
                Op::Pred("task/a/b".to_owned(), Pred::Equals(b"v".to_vec())),
                Op::Put("task/a".to_owned(), b"working.1.2.0".to_vec(), 5),
                Op::Del("task/a/lease".to_owned()),
            ],
        ),
        ("many", many()),
    ];
    for (name, ops) in &tables {
        let mut buf = Vec::new();
        let mut w = CommitWriter::new(&mut buf);
        feed(&mut w, ops);
        assert_eq!(w.tail(), oracle(ops).as_slice(), "{name}");
    }
}

#[test]
fn the_buffer_is_reused_and_cleared_by_each_writer() {
    let mut buf = Vec::new();
    for ops in [many(), vec![Op::Del("task/a/lease".to_owned())], many()] {
        let mut w = CommitWriter::new(&mut buf);
        feed(&mut w, &ops);
        assert_eq!(w.tail(), oracle(&ops).as_slice());
    }
}

#[test]
fn a_value_given_as_format_arguments_is_the_value_given_as_bytes() {
    let mut by_args = Vec::new();
    let mut w = CommitWriter::new(&mut by_args);
    w.put_args(
        format_args!("task/{}", "a"),
        format_args!("m1|{}|{}", 7, "d"),
        9,
    )
    .unwrap();
    assert_eq!(
        w.tail(),
        oracle(&[Op::Put("task/a".to_owned(), b"m1|7|d".to_vec(), 9)]).as_slice()
    );
}

#[test]
fn borrowed_cas_values_do_not_grow_the_calls_key_buffer() {
    let mut scratch = Vec::with_capacity(128);
    let capacity = scratch.capacity();
    let value = vec![b'x'; 12_490];
    let mut writer = CommitWriter::new(&mut scratch);
    writer
        .pred_equals(format_args!("sev/test/head"), &value)
        .unwrap();
    writer
        .put(format_args!("sev/test/head"), &value, 300)
        .unwrap();
    drop(writer);
    assert_eq!(scratch.capacity(), capacity);
}
