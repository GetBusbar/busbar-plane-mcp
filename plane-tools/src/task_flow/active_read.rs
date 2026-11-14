// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The confirmation that closes a versioned read: the state and metadata are read again and must
//! hold the bytes the dependencies were selected by.

use super::*;

#[derive(Debug)]
pub(super) enum ActiveRead {
    Confirm {
        task: Task,
        confirmed: [Option<bool>; 2],
    },
}

impl ActiveRead {
    fn wait(self, s: &mut Call) {
        if let Some(t) = s.task.as_mut() {
            t.read = TaskRead::Active(Box::new(self));
        }
        s.stage = Stage::TaskRead;
        s.waiting |= wait::LOOKUP;
    }

    pub(super) fn confirm(s: &mut Call, out: &mut Out<'_>, task: Task) -> Result<(), Fail> {
        wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &task.id))?;
        wire::lookup_caller(out, &crate::cold::owned!("task/{}/meta", task.id))?;
        Self::Confirm {
            task,
            confirmed: [None; 2],
        }
        .wait(s);
        Ok(())
    }

    pub(super) fn hit(&mut self, lookup: u32, key: &[u8], value: &[u8]) -> bool {
        match self {
            Self::Confirm { task, confirmed } => match lookup {
                0 if tasks::is_prefix(key, &task.id) => {
                    confirmed[0].replace(value == task.raw.as_slice()).is_none()
                }
                1 if key
                    .strip_suffix(b"/meta")
                    .is_some_and(|k| tasks::is_prefix(k, &task.id)) =>
                {
                    confirmed[1].replace(task.meta_matches(value)).is_none()
                }
                _ => false,
            },
        }
    }
}

impl Mcp {
    pub(super) fn active_read_done(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        read: ActiveRead,
        bad: bool,
    ) -> Result<(), Fail> {
        match read {
            ActiveRead::Confirm { task, confirmed } => {
                if bad || confirmed.contains(&None) {
                    return unavailable(s, out);
                }
                if confirmed.contains(&Some(false)) {
                    return self.task_read_retry(s, out);
                }
                self.confirmed_task_ready(s, out, task)
            }
        }
    }
}

fn unavailable(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(t) = s.task.as_ref() else {
        return Ok(());
    };
    let refusal = unreadable_task(&t.rpc_id);
    s.refuse(out, &refusal)
}
