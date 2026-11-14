// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::tool_tasks::{ParkRead, Progress, BAG_CHUNKS, PARK_BAGS};

#[derive(Debug)]
pub(super) enum DependencyRead {
    Park(ParkRead),
    Exact {
        task: Box<Task>,
        kind: Exact,
        key: String,
        value: Option<Vec<u8>>,
        invalid: bool,
    },
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Exact {
    Lease,
    Ask,
}

impl DependencyRead {
    pub(super) fn hit(&mut self, head: &LookupHit, hit: Option<(&[u8], &[u8])>) {
        match self {
            Self::Park(read) => {
                let (key, value) = hit.unwrap_or_default();
                read.hit(head.lookup as usize, key, value);
            }
            Self::Exact {
                task,
                kind,
                key,
                value,
                invalid,
            } => {
                let limit = match kind {
                    Exact::Ask => 64 * 1024,
                    Exact::Lease => task.raw.len().max(140),
                };
                if let Some((_, v)) = hit.filter(|(k, v)| {
                    head.lookup == 0 && *k == key.as_bytes() && v.len() <= limit && value.is_none()
                }) {
                    *value = Some(Vec::from(v));
                } else {
                    *invalid = true;
                }
            }
        }
    }
}

impl Mcp {
    pub(super) fn read_versioned_park(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let Some(read) = ParkRead::new(task) else {
            return self.versioned_unavailable(s, out);
        };
        for (index, key) in read.keys().enumerate() {
            if index < PARK_BAGS {
                wire::lookup_prefix_caller_at(
                    out,
                    &mut s.scratch,
                    format_args!("{key}"),
                    BAG_CHUNKS as u32,
                )?;
            } else {
                wire::lookup_caller(out, key)?;
            }
        }
        t.read = TaskRead::Versioned(DependencyRead::Park(read));
        s.waiting |= wait::LOOKUP;
        Ok(())
    }

    pub(super) fn read_versioned_lease(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
    ) -> Result<(), Fail> {
        let key = task.state.lease_key(&task.id);
        self.versioned_exact(s, out, Box::new(task), Exact::Lease, key)
    }

    fn versioned_exact(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Box<Task>,
        kind: Exact,
        key: String,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        wire::lookup_caller(out, &key)?;
        t.read = TaskRead::Versioned(DependencyRead::Exact {
            task,
            kind,
            key,
            value: None,
            invalid: false,
        });
        s.waiting |= wait::LOOKUP;
        Ok(())
    }

    fn versioned_unavailable(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(id) = s.task.as_ref().map(|t| t.rpc_id.clone()) else {
            return Ok(());
        };
        s.refuse(
            out,
            &task_unavailable(
                &id,
                "This task's active records are unavailable. Retry the request.",
            ),
        )
    }

    fn relay_expired(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let id = s.task.as_ref().map(|t| t.rpc_id.clone());
        s.refuse(
            out,
            &Refusal {
                id,
                status: 409,
                code: tasks::TASK_PROTOCOL_ERROR_CODE,
                message: "This task's input request has expired. Start a new tool call.".into(),
                data: None,
            },
        )
    }

    pub(super) fn versioned_read_done(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        read: DependencyRead,
    ) -> Result<(), Fail> {
        let task = match read {
            DependencyRead::Park(read) => {
                let Some(task) = read.finish() else {
                    return self.task_read_retry(s, out);
                };
                if let Some((handle, _)) = task.relay_permit() {
                    let Some(key) = relay_ask_key(handle) else {
                        return self.versioned_unavailable(s, out);
                    };
                    return self.versioned_exact(s, out, Box::new(task), Exact::Ask, key);
                }
                Box::new(task)
            }
            DependencyRead::Exact { invalid: true, .. } => {
                return self.versioned_unavailable(s, out)
            }
            DependencyRead::Exact {
                mut task,
                kind,
                value,
                ..
            } => {
                match kind {
                    Exact::Lease => {
                        if value.as_ref().is_some_and(|v| v != &task.raw) {
                            return self.task_read_retry(s, out);
                        }
                        task.set_versioned_lease(value.is_some());
                    }
                    Exact::Ask => {
                        if let Some(value) = value {
                            if !self.task_relay_matches(s, &task, &value)
                                || !task.confirm_ask(value)
                            {
                                return self.versioned_unavailable(s, out);
                            }
                        } else if !task
                            .relay_permit()
                            .is_some_and(|(_, p)| wall_ms(s) / 1000 > p.expires_at)
                        {
                            return self.versioned_unavailable(s, out);
                        }
                    }
                }
                task
            }
        };
        ActiveRead::confirm(s, out, *task)
    }

    /// The original state and metadata are rechecked before relay evidence is used.
    pub(super) fn confirmed_task_ready(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
    ) -> Result<(), Fail> {
        let deadline = task.relay_permit().map(|(_, p)| p.expires_at);
        if deadline.is_some_and(|d| wall_ms(s) / 1000 > d) {
            return self.relay_expired(s, out);
        }
        if let Some(park) = task
            .park
            .as_ref()
            .filter(|p| p.relay.is_some() && task.state.active.is_some())
        {
            let current = park
                .params
                .text_at("/name")
                .and_then(|name| self.projected_tool(s, &name));
            if !current
                .zip(park.operator.as_ref())
                .is_some_and(|(entry, b)| b.matches_identity(entry))
            {
                return self.restart_task(s, out);
            }
        }
        self.task_read_ready(s, out, task)
    }

    pub(super) fn restart_task(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let id = s.task.as_ref().map(|t| t.rpc_id.clone());
        s.refuse(
            out,
            &Refusal {
                id,
                status: 409,
                code: tasks::TASK_PROTOCOL_ERROR_CODE,
                message: "This task can no longer continue. Start a new tool call.".into(),
                data: None,
            },
        )
    }

    pub(super) fn versioned_update(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
        responses: &Raw,
        now: u64,
    ) -> Result<(), Fail> {
        // The bound a reply to an ask has everywhere: the asked server's own.
        let asked = task
            .park
            .as_ref()
            .and_then(|park| park.operator.as_ref())
            .and_then(|binding| {
                let def = self.section.servers.get(binding.server())?;
                Some((binding.server(), &def.sampling_bounds))
            });
        if let Some((server, bounds)) = asked {
            if let Err(refusal) =
                call::judge_input_response(server, bounds, responses.as_bytes().len())
            {
                let Some(id) = s.task.as_ref().map(|t| t.rpc_id.clone()) else {
                    return Ok(());
                };
                return s.refuse(out, &invalid(&id, crate::cold::owned!("{refusal}")));
            }
        }
        if let Some(park) = task.park.as_ref().filter(|park| park.inputs.is_none()) {
            // A park without bound inputs has no root anchor. Establish that its issuing contract
            // and saved data cannot supply a root before allowing any partial or final write.
            let current = park
                .params
                .text_at("/name")
                .and_then(|name| self.projected_tool(s, &name));
            let valid = current
                .zip(park.operator.as_ref())
                .is_some_and(|(entry, binding)| {
                    binding.matches(entry, self.caller_ask_cap(&entry.server))
                        && !park.asks_roots()
                        && !operator_roots_present(
                            entry,
                            &task.answers(),
                            park.params.at("/arguments").as_ref(),
                        )
                });
            if !valid {
                return self.restart_task(s, out);
            }
        }
        let progress = crate::commit_writer::with_writer(&mut s.scratch, |w| {
            let progress = task.progress(w, responses, now)?;
            if matches!(progress, Progress::Resume { .. }) {
                if let Some(t) = s.task.as_mut() {
                    t.lease_from(s.callback_mono_ns);
                }
            }
            if matches!(
                progress,
                Progress::Partial | Progress::Declined | Progress::Resume { .. }
            ) {
                w.finish(out, 1)?;
            }
            Ok::<_, Fail>(progress)
        })?;
        match progress {
            Progress::Unavailable => self.versioned_unavailable(s, out),
            Progress::Refused(words) => {
                let Some(id) = s.task.as_ref().map(|t| t.rpc_id.clone()) else {
                    return Ok(());
                };
                s.refuse(out, &invalid(&id, words))
            }
            Progress::Ack => self.task_ack(s, out, false),
            Progress::Partial | Progress::Declined => {
                self.task_commit(s, Then::Partial, Some(task));
                Ok(())
            }
            Progress::Resume { local, park, relay } => {
                let state = local.state;
                let then = Then::Update {
                    next: Next::Continue {
                        gen: state.gen,
                        park: Box::new(park),
                        state: Box::new(state),
                    },
                    answers: local.answers(),
                    relayed: relay,
                    local,
                };
                self.task_commit(s, then, Some(task));
                Ok(())
            }
        }
    }
}

/// Accepts both bare nonces and `v2.`-prefixed nonces.
fn relay_ask_key(handle: &str) -> Option<String> {
    let nonce = handle.strip_prefix("v2.").unwrap_or(handle);
    well_formed(nonce).then(|| crate::cold::fmt(format_args!("{}", crate::session::AskKey(handle))))
}

/// Check the live caller-scoped seal independently of the park. Admission and one-time
/// redemption subsequently repeat their own checks before dispatch.
impl Mcp {
    fn task_relay_matches(&self, s: &Call, task: &Task, bytes: &[u8]) -> bool {
        let Some(park) = task.park.as_ref() else {
            return false;
        };
        let Ok(ask) = busbar_plugin_sdk::json::parse::<crate::ask::AskState>(bytes) else {
            return false;
        };
        ask.principal == s.principal
            && ask.method == crate::codec::METHOD_TOOLS_CALL
            && park.params.text_at("/name").as_deref() == Some(ask.capability.as_str())
            && ask.args_digest == park.digest
            && ask.generation == 0
            && ask.upstream.as_ref().is_some_and(|leg| {
                park.operator
                    .as_ref()
                    .is_none_or(|b| b.server() == &*leg.member)
                    && match &park.inputs {
                        Some(inputs) => {
                            ask.issued.as_ref().is_some_and(Vec::is_empty)
                                && ask.roots_epoch == inputs.roots_epoch
                                && leg.answers.as_ref() == inputs.answers.as_ref()
                        }
                        None => {
                            ask.roots_epoch.is_none()
                                && leg.answers.as_ref().is_none_or(|answers| {
                                    answers.as_bytes() == b"{}"
                                        || self
                                            .projected_tool(s, &ask.capability)
                                            .zip(park.operator.as_ref())
                                            .is_some_and(|(entry, binding)| {
                                                binding.matches(
                                                    entry,
                                                    self.caller_ask_cap(&entry.server),
                                                ) && !operator_roots_present(entry, answers, None)
                                            })
                                })
                        }
                    }
            })
    }
}
