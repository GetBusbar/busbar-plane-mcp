// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GUARD of the cross-dialect table (`vendor_spec/xdialect/`): every implemented revision, as a
//! caller, has a row for every upstream form and every operation. The revision list is read from
//! `revision::ALL` in the plane's source, so a revision added there without rows fails here.
//! A row may say `pass` only with evidence (the run that produced it); `unrun` is the honest default.

use std::collections::BTreeSet;

const REVISION_SRC: &str = include_str!("../../plane-tools/src/revision.rs");
const CELLS: &str = include_str!("vendor_spec/xdialect/cells.tsv");
const SHAPES: &str = include_str!("vendor_spec/xdialect/shapes.tsv");
const OPERATIONS: [&str; 5] = [
    "tools/list",
    "tools/call",
    "tools/call-stream",
    "resources/read",
    "prompts/get",
];

/// The wire strings of `revision::ALL`, read from its source.
fn implemented_revisions() -> Vec<String> {
    let start = REVISION_SRC
        .find("pub const ALL")
        .expect("revision::ALL is declared");
    let body = &REVISION_SRC[start..];
    let body = &body[..body.find("];").expect("ALL ends")];
    let mut found = Vec::new();
    for part in body.split("Revision::R").skip(1) {
        let name: String = part
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .collect();
        found.push(name.replace('_', "-"));
    }
    found
}

fn rows(text: &str) -> Vec<Vec<&str>> {
    text.lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split('\t').collect())
        .collect()
}

#[test]
fn every_revision_by_every_upstream_form_has_a_row_per_operation() {
    let revisions = implemented_revisions();
    assert_eq!(revisions.len(), 4, "revision::ALL: {revisions:?}");
    let forms: Vec<&str> = rows(SHAPES).iter().map(|r| r[0]).collect();
    let expected = BTreeSet::from([
        "member-2026-07-28",
        "member-counters-2025-11-25",
        "member-counters-2025-06-18",
        "member-2024-11-05-sse",
        "stdio-child",
    ]);
    assert_eq!(forms.len(), expected.len(), "upstream forms: {forms:?}");
    assert_eq!(forms.iter().copied().collect::<BTreeSet<_>>(), expected);
    let have: BTreeSet<(String, String, String)> = rows(CELLS)
        .iter()
        .map(|r| (r[0].to_owned(), r[1].to_owned(), r[2].to_owned()))
        .collect();
    for revision in &revisions {
        for form in &forms {
            for op in OPERATIONS {
                assert!(
                    have.contains(&(revision.clone(), (*form).to_owned(), op.to_owned())),
                    "no row for caller {revision} x {form} x {op}"
                );
            }
        }
    }
}

#[test]
fn a_row_is_pass_only_with_evidence_and_every_status_is_known() {
    for r in rows(CELLS) {
        assert_eq!(r.len(), 5, "five columns: {r:?}");
        match r[3] {
            "pass" => {
                let proof = r[4].trim();
                let (project, job) = proof
                    .split_once("/-/jobs/")
                    .expect("pass evidence names a GitLab job");
                assert!(
                    project
                        .strip_prefix("https://")
                        .is_some_and(|path| path.contains('/'))
                        && job.parse::<u64>().is_ok_and(|id| id > 0),
                    "invalid job evidence: {r:?}"
                );
            }
            "unrun" | "red" => {}
            s if s.starts_with("needs:") => {}
            other => panic!("unknown status {other:?} in {r:?}"),
        }
    }
}
