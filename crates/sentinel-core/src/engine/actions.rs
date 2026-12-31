//! Preview, confirmation, execution, verification, record and reversal of actions.
//!
//! The interface only ever names an action and what it applies to. Whether it is allowed, how risky it is and which
//! confirmation it needs is decided here, once for the preview and again right before the change.
use super::*;
use crate::{
    actions::{host::*, *},
    platform::NAME,
};

const PREVIEW_VALID_MS: i64 = 5 * 60_000;
const MAX_PREVIEWS: usize = 20;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Job {
    Do(Request),
    Undo { of: String, undo: Undo },
}

/// Everything known about an action before it runs.
#[derive(Debug, Clone, Default)]
struct Plan {
    title: String,
    target: String,
    outcome: String,
    facts: Vec<(String, String)>,
    warnings: Vec<String>,
    administrator: bool,
    refused: Option<String>,
    phrase: Option<String>,
    app_key: Option<String>,
    undo: Option<Undo>,
    /// The new rule, so that the preview and the change use the same name.
    rule: Option<NewRule>,
}

pub(super) struct Prepared {
    job: Job,
    record: ActionRecord,
    risk: Risk,
    phrase: Option<String>,
    rule: Option<NewRule>,
}

#[derive(Default)]
pub(super) struct ActionState {
    prepared: HashMap<String, Prepared>,
    busy: HashSet<String>,
}

/// An action that fits a finding. The preview decides whether it is really possible.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Suggestion {
    pub label: String,
    pub description: &'static str,
    pub risk: Risk,
    pub administrator: &'static str,
    pub reversible: bool,
    pub request: Request,
}

/// Frees the target when the action ends, even if it panics.
struct Busy<'a>(&'a Engine, String);
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.actions.lock().busy.remove(&self.1);
    }
}

fn fact(k: &str, v: impl Into<String>) -> (String, String) {
    (k.into(), v.into())
}

fn size(n: u64) -> String {
    bytes(n as f64)
}

fn undo_id(u: &Undo) -> &'static str {
    match u {
        Undo::Approved { .. } => "startup.set",
        Undo::Task { .. } => "task.set",
        Undo::Service { .. } => "service.set",
        Undo::RemoveRule { .. } => "firewall.remove",
        Undo::AddRule { .. } => "firewall.block",
        Undo::SetRule { .. } => "firewall.set",
        Undo::Settings { .. } => "settings.restore",
    }
}

impl Engine {
    /// Gives the engine the ability to change this computer. Without it, every action is refused.
    pub fn use_host(&self, h: Arc<dyn ActionHost>) {
        *self.host.write() = h;
    }

    pub(super) fn host(&self) -> Arc<dyn ActionHost> {
        self.host.read().clone()
    }

    /// Actions that were interrupted by a crash or a restart have an unknown outcome, and that is what the record says.
    pub(super) fn recover_actions(&self) -> Result<()> {
        for mut a in self.db.actions(500)? {
            match a.status {
                ActionStatus::Pending => {
                    a.status = ActionStatus::Cancelled;
                    a.result = Some("It was never confirmed.".into());
                }
                ActionStatus::Approved | ActionStatus::Running => {
                    a.status = ActionStatus::RequiresAttention;
                    a.error = Some("Sentinel ended while this action was running, so the outcome is unknown. Use \"Check again\".".into());
                }
                _ => continue,
            }
            a.finished = Some(now_ms());
            self.db.put_action(&a)?;
        }
        Ok(())
    }

    pub fn action_definitions(&self) -> Vec<&'static ActionDef> {
        ACTIONS.iter().filter(|a| supported(a.id)).collect()
    }

    pub fn action_history(&self) -> Result<Vec<ActionRecord>> {
        self.db.actions(1000)
    }

    // ------------------------------------------------------------------ lifecycle

    pub fn action_prepare(&self, request: Value, finding: Option<String>) -> Result<Preview> {
        if request.to_string().len() > 8_000 {
            return Err(Error::Invalid("this request is too long".into()));
        }
        let request: Request = serde_json::from_value(request).map_err(|e| Error::Invalid(format!("this is not a known action: {e}")))?;
        self.preview(Job::Do(request), finding)
    }

    pub fn action_prepare_undo(&self, id: &str) -> Result<Preview> {
        let a = self.db.action(id)?.ok_or_else(|| Error::NotFound("this action".into()))?;
        let undo = a.undo.filter(|_| a.reversed_by.is_none() && matches!(a.status, ActionStatus::Completed | ActionStatus::RequiresAttention));
        let undo = undo.ok_or_else(|| Error::Invalid("this action cannot be reversed".into()))?;
        self.preview(Job::Undo { of: a.id, undo }, a.finding_id)
    }

    fn preview(&self, job: Job, finding_id: Option<String>) -> Result<Preview> {
        let def = match &job {
            Job::Do(r) => definition(r.id())?,
            Job::Undo { undo, .. } => definition(undo_id(undo))?,
        };
        let plan = self.plan_job(&job, None)?;
        let token = uuid::Uuid::new_v4().to_string();
        // Taking something back returns to a known state, so a checkbox is enough even where the first change needed more.
        let risk = if matches!(job, Job::Undo { .. }) { def.risk.min(Risk::Moderate) } else { def.risk };
        let reversible = plan.undo.is_some() && matches!(job, Job::Do(_));
        let preview = Preview {
            token: token.clone(),
            definition: *def,
            title: plan.title.clone(),
            target: plan.target.clone(),
            outcome: plan.outcome.clone(),
            facts: plan.facts.clone(),
            warnings: plan.warnings.clone(),
            administrator: plan.administrator,
            undo_note: def.rollback.into(),
            reversible,
            refused: plan.refused.clone(),
            confirm: confirmation_kind(risk),
            phrase: (risk == Risk::High).then(|| plan.phrase.clone()).flatten(),
        };
        if plan.refused.is_some() {
            return Ok(preview);
        }
        let (request, target_id, reverses) = match &job {
            Job::Do(r) => (serde_json::to_value(r)?, r.target_id(), None),
            Job::Undo { of, undo } => (serde_json::to_value(undo)?, self.db.action(of)?.map(|a| a.target_id).unwrap_or_default(), Some(of.clone())),
        };
        let record = ActionRecord {
            id: token.clone(),
            action: def.id.into(),
            name: plan.title,
            category: def.category.into(),
            risk: def.risk,
            status: ActionStatus::Pending,
            target: plan.target,
            target_id,
            app_key: plan.app_key,
            finding_id,
            request,
            created: now_ms(),
            approved: None,
            started: None,
            finished: None,
            confirmation: None,
            administrator: plan.administrator,
            result: None,
            verified: None,
            verification: None,
            error: None,
            undo: if reversible { plan.undo } else { None },
            undo_note: def.rollback.into(),
            reverses,
            reversed_by: None,
        };
        self.db.put_action(&record)?;
        let mut s = self.actions.lock();
        s.prepared.insert(token, Prepared { job, record, risk, phrase: plan.phrase, rule: plan.rule });
        // Previews that were left open are recorded as not confirmed.
        let mut old: Vec<(Millis, String)> = s.prepared.iter().map(|(k, p)| (p.record.created, k.clone())).collect();
        old.sort();
        let extra = old.len().saturating_sub(MAX_PREVIEWS);
        let expired: Vec<Prepared> = old.into_iter().enumerate().filter(|(i, (t, _))| *i < extra || now_ms() - t > PREVIEW_VALID_MS).filter_map(|(_, (_, k))| s.prepared.remove(&k)).collect();
        drop(s);
        for p in expired {
            self.close_unconfirmed(p, "The preview expired.")?;
        }
        Ok(preview)
    }

    fn close_unconfirmed(&self, p: Prepared, why: &str) -> Result<()> {
        self.db.put_action(&ActionRecord { status: ActionStatus::Cancelled, finished: Some(now_ms()), result: Some(why.into()), ..p.record })?;
        (self.emit)("actions", Value::Null);
        Ok(())
    }

    pub fn action_cancel(&self, token: &str) -> Result<()> {
        let p = self.actions.lock().prepared.remove(token);
        p.map_or(Ok(()), |p| self.close_unconfirmed(p, "You closed the preview without confirming."))
    }

    /// Runs a confirmed action to its end. The returned record says what really happened.
    pub fn action_confirm(&self, consent: &Consent) -> Result<ActionRecord> {
        // Each preview can be used once. It is put back only if the confirmation was incomplete.
        let p = self.actions.lock().prepared.remove(&consent.token).ok_or_else(|| Error::ConfirmationRequired("this preview is no longer valid. Open it again.".into()))?;
        if now_ms() - p.record.created > PREVIEW_VALID_MS {
            self.close_unconfirmed(p, "The preview expired.")?;
            return Err(Error::ConfirmationRequired("this preview is older than five minutes. Open it again.".into()));
        }
        let confirmation = match check_consent(p.risk, p.phrase.as_deref(), consent) {
            Ok(c) => c,
            Err(e) => {
                self.actions.lock().prepared.insert(consent.token.clone(), p);
                return Err(e);
            }
        };
        let target = p.record.target_id.clone();
        if !self.actions.lock().busy.insert(target.clone()) {
            self.close_unconfirmed(p, "Another action for the same target was still running.")?;
            return Err(Error::Invalid("another action for this target is still running".into()));
        }
        let _busy = Busy(self, target);
        let mut a = p.record;
        a.status = ActionStatus::Approved;
        a.approved = Some(now_ms());
        a.confirmation = Some(confirmation);
        self.save_action(&a)?;

        // The computer may have changed since the preview, so everything is decided again.
        let done = self.plan_job(&p.job, p.rule.clone()).and_then(|now| {
            if let Some(why) = now.refused {
                return Err(Error::Unsafe(why));
            }
            if a.undo.is_some() {
                a.undo = now.undo;
            }
            a.status = ActionStatus::Running;
            a.started = Some(now_ms());
            self.save_action(&a)?;
            self.execute(&p.job, p.rule.as_ref())
        });
        match done {
            Ok(text) => {
                a.result = Some(text);
                self.check_result(&mut a, &p.job, p.rule.as_ref());
            }
            Err(e) => {
                a.status = if matches!(e, Error::Declined) { ActionStatus::Cancelled } else { ActionStatus::Failed };
                a.error = Some(e.to_string());
                // Nothing happened, so there is nothing to take back.
                a.undo = None;
            }
        }
        a.finished = Some(now_ms());
        self.save_action(&a)?;
        self.after_action(&a)?;
        Ok(a)
    }

    /// Looks at the computer again for an action whose result was not certain.
    pub fn action_recheck(&self, id: &str) -> Result<ActionRecord> {
        let mut a = self.db.action(id)?.filter(|a| a.status == ActionStatus::RequiresAttention).ok_or_else(|| Error::NotFound("an action with an uncertain result".into()))?;
        let job = match &a.reverses {
            Some(of) => Job::Undo { of: of.clone(), undo: serde_json::from_value(a.request.clone())? },
            None => Job::Do(serde_json::from_value(a.request.clone())?),
        };
        let rule = match &a.undo {
            Some(Undo::RemoveRule { name }) => Some(NewRule { name: name.clone(), program: None, address: None, outbound: true }),
            _ => None,
        };
        self.check_result(&mut a, &job, rule.as_ref());
        if a.status == ActionStatus::Completed {
            a.error = None;
            self.after_action(&a)?;
        }
        self.save_action(&a)?;
        Ok(a)
    }

    fn check_result(&self, a: &mut ActionRecord, job: &Job, rule: Option<&NewRule>) {
        let (ok, text) = match self.verify_job(job, rule) {
            Ok((ok, t)) => (Some(ok), t),
            Err(e) => (None, format!("The result could not be checked: {e}")),
        };
        a.status = if ok == Some(true) { ActionStatus::Completed } else { ActionStatus::RequiresAttention };
        a.verified = ok;
        a.verification = Some(text);
    }

    fn save_action(&self, a: &ActionRecord) -> Result<()> {
        self.db.put_action(a)?;
        (self.emit)("actions", Value::Null);
        Ok(())
    }

    fn after_action(&self, a: &ActionRecord) -> Result<()> {
        if let (Some(of), ActionStatus::Completed) = (&a.reverses, a.status) {
            if let Some(mut first) = self.db.action(of)? {
                first.status = ActionStatus::Reversed;
                first.reversed_by = Some(a.id.clone());
                self.save_action(&first)?;
            }
        }
        let (sev, word) = match a.status {
            ActionStatus::Completed => (Severity::Info, "Done"),
            ActionStatus::Cancelled => (Severity::Info, "Cancelled"),
            ActionStatus::Failed => (Severity::Low, "Failed"),
            _ => (Severity::Low, "Needs a look"),
        };
        let text = a.error.as_ref().or(a.verification.as_ref()).or(a.result.as_ref()).cloned().unwrap_or_default();
        let ev = tag(Event::new(EventKind::ActionRun, sev, format!("{word}: {}", a.name), text), a.app_key.clone());
        self.save_events(vec![ev]);
        if a.status == ActionStatus::Completed && matches!(a.action.as_str(), "task.set" | "service.set") {
            self.db.add_change("startup", &a.target, &a.name)?;
        }
        // Show the new state right away instead of at the next regular reading.
        match a.category.as_str() {
            "process" => self.tick_processes(),
            "startup" => self.tick_behavior(),
            _ => {}
        }
        Ok(())
    }

    /// Records work of a module with its own preview, such as cleanup, in the same history.
    pub(super) fn audit(&self, id: &str, title: String, target: String, confirmation: &str, r: &Result<CleanupResult>) {
        let Ok(def) = definition(id) else { return };
        let ts = now_ms();
        let (status, verified, text, error) = match r {
            Ok(c) if c.files == 0 && c.skipped_count > 0 => (ActionStatus::Failed, Some(false), None, Some(format!("All {} files were skipped.", c.skipped_count))),
            Ok(c) => {
                let skipped = if c.skipped_count > 0 { format!(", {} were skipped", c.skipped_count) } else { String::new() };
                (ActionStatus::Completed, Some(true), Some(format!("{} files, {}{skipped}", c.files, size(c.size))), None)
            }
            Err(e) => (ActionStatus::Failed, None, None, Some(e.to_string())),
        };
        let a = ActionRecord {
            id: uuid::Uuid::new_v4().to_string(),
            action: id.into(),
            name: title,
            category: def.category.into(),
            risk: def.risk,
            status,
            target,
            target_id: r.as_ref().map(|c| c.id.clone()).unwrap_or_default(),
            app_key: None,
            finding_id: None,
            request: Value::Null,
            created: ts,
            approved: Some(ts),
            started: Some(ts),
            finished: Some(ts),
            confirmation: Some(confirmation.into()),
            administrator: false,
            result: text,
            verified,
            verification: verified.map(|_| "Each file was counted only after it had been moved or deleted.".into()),
            error,
            undo: None,
            undo_note: def.rollback.into(),
            reverses: None,
            reversed_by: None,
        };
        self.record("action history", self.save_action(&a));
    }

    // ------------------------------------------------------------------ what each action means

    fn plan_job(&self, job: &Job, rule: Option<NewRule>) -> Result<Plan> {
        let mut p = match job {
            Job::Do(r) => self.plan_request(r, rule)?,
            Job::Undo { undo, .. } => self.plan_undo(undo)?,
        };
        if p.refused.is_none() && p.administrator {
            if self.host().elevated() {
                p.administrator = false;
            } else if self.own.integrity().is_some() {
                p.refused = Some("Sentinel's own program file has changed since it started. Restart or reinstall Sentinel before giving it administrator rights.".into());
            }
        }
        Ok(p)
    }

    fn plan_request(&self, r: &Request, rule: Option<NewRule>) -> Result<Plan> {
        definition(r.id())?;
        match r {
            Request::ProcessClose { pid, start_time } => self.plan_process(*pid, *start_time, true),
            Request::ProcessTerminate { pid, start_time } => self.plan_process(*pid, *start_time, false),
            Request::StartupSet { location, name, command, enabled } => self.plan_startup(location, name, command, *enabled),
            Request::TaskSet { path, enabled } => {
                let t = self.task_info(path)?;
                let word = if *enabled { "Turn on" } else { "Turn off" };
                Ok(Plan {
                    title: format!("{word} the scheduled task {}", t.name),
                    target: t.path.clone(),
                    outcome: if *enabled { format!("The task runs again: {}.", t.trigger.to_lowercase()) } else { "The task no longer runs. It is kept, and you can turn it on again.".into() },
                    facts: vec![
                        fact("Runs", t.exe.clone().unwrap_or_else(|| "Not a program".into())),
                        fact("When", t.trigger.clone()),
                        fact("Created by", t.author.clone().unwrap_or_else(|| "Unknown".into())),
                    ],
                    warnings: if *enabled { vec![] } else { vec!["Programs often use such tasks for their updates.".into()] },
                    refused: if t.windows { Some("This task belongs to Windows. Sentinel does not change it.".into()) } else { (t.enabled == *enabled).then(|| "It is already in this state.".into()) },
                    undo: Some(Undo::Task { path: t.path, enabled: t.enabled }),
                    ..Default::default()
                })
            }
            Request::ServiceSet { name, automatic } => {
                let s = self.provider.services()?.into_iter().find(|s| s.name.eq_ignore_ascii_case(name)).ok_or_else(|| Error::NotFound("this service".into()))?;
                let app = s.path.as_deref().and_then(|e| self.live.read().index.find(e).map(|a| (a.key.clone(), a.name.clone())));
                let now = self.host().service_automatic(&s.name)?.ok_or_else(|| Error::NotFound("this service".into()))?;
                let refused = match s.path.as_deref() {
                    None => Some("The program behind this service is unknown.".to_string()),
                    Some(p) if in_windows(p) => Some("This service is part of Windows. Sentinel does not change it.".into()),
                    _ if s.start.as_deref() == Some("disabled") => Some("This service is turned off completely. Sentinel leaves that as it is.".into()),
                    _ if now == *automatic => Some("It is already in this state.".into()),
                    _ => None,
                };
                Ok(Plan {
                    title: format!("{} {}", if *automatic { "Start automatically:" } else { "Start only when needed:" }, s.display_name),
                    target: s.name.clone(),
                    outcome: if *automatic { "Windows starts this service by itself again.".into() } else { "Windows no longer starts this service by itself. Its program can still start it.".into() },
                    facts: vec![
                        fact("Service", s.name.clone()),
                        fact("Program", s.path.clone().unwrap_or_default()),
                        fact("Belongs to", app.as_ref().map_or("Unknown", |a| a.1.as_str())),
                        fact("Now", s.start.clone().unwrap_or_default()),
                    ],
                    warnings: if *automatic { vec![] } else { vec!["Features of the program that rely on the service may stop working until you put this back.".into()] },
                    administrator: true,
                    refused,
                    phrase: Some(s.name.clone()),
                    app_key: app.map(|a| a.0),
                    undo: Some(Undo::Service { name: s.name, automatic: now }),
                    ..Default::default()
                })
            }
            Request::SoftwareUpdate { app_key, version } => self.plan_update(app_key, version),
            Request::SoftwareUninstall { app_key } => self.plan_uninstall(app_key),
            Request::FirewallBlock { program, address, outbound } => self.plan_block(program.as_deref(), address.as_deref(), *outbound, rule),
            Request::FirewallSet { name, enabled } => {
                let r = self.own_rule(name)?;
                Ok(Plan {
                    title: format!("{} {name}", if *enabled { "Turn on" } else { "Turn off" }),
                    target: name.clone(),
                    outcome: if *enabled { "The rule blocks again.".into() } else { "The rule stays in Windows Firewall but no longer blocks anything.".into() },
                    facts: rule_facts(&r),
                    administrator: true,
                    refused: (r.enabled == *enabled).then(|| "It is already in this state.".into()),
                    undo: Some(Undo::SetRule { name: name.clone(), enabled: r.enabled }),
                    ..Default::default()
                })
            }
            Request::FirewallRemove { name } => {
                let r = self.own_rule(name)?;
                let address = (r.remote != "*").then(|| r.remote.split('/').next().unwrap_or_default().to_string());
                Ok(Plan {
                    title: format!("Remove {name}"),
                    target: name.clone(),
                    outcome: "The rule is removed from Windows Firewall, and what it blocked works again.".into(),
                    facts: rule_facts(&r),
                    administrator: true,
                    undo: Some(Undo::AddRule { rule: NewRule { name: name.clone(), program: r.program, address, outbound: r.outbound } }),
                    ..Default::default()
                })
            }
            Request::SettingsRestore { snapshot } => {
                let (name, wanted) = self.snapshot_settings(snapshot)?;
                let now = self.settings();
                let changes = setting_changes(&serde_json::to_value(&now)?, &serde_json::to_value(&wanted)?);
                Ok(Plan {
                    title: format!("Restore Sentinel's settings from \"{name}\""),
                    target: "Settings of Project Sentinel".into(),
                    outcome: format!("{} setting{} change.", changes.len(), if changes.len() == 1 { "" } else { "s" }),
                    refused: changes.is_empty().then(|| "The settings are already the same.".into()),
                    facts: changes,
                    undo: Some(Undo::Settings { before: serde_json::to_value(&now)?, after: serde_json::to_value(&wanted)? }),
                    ..Default::default()
                })
            }
        }
    }

    fn plan_process(&self, pid: u32, start_time: u64, close: bool) -> Result<Plan> {
        let gone = || Error::NotFound("this process. It has probably ended".into());
        let (p, children) = {
            let l = self.live.read();
            let p = l.processes.iter().find(|p| p.pid == pid && p.start_time == start_time).cloned().ok_or_else(gone)?;
            let n = l.processes.iter().filter(|c| c.ppid == Some(pid) && c.start_time >= start_time).count();
            (p, n)
        };
        let f = self.host().process(pid)?.filter(|f| f.protected || f.start_time == start_time).ok_or_else(gone)?;
        let sig = f.exe.as_deref().and_then(|e| self.verify(e).signature);
        let mut g = process_policy(&p, &f, sig.as_ref(), children);
        if g.refused.is_none() && close && f.windows == 0 {
            g.refused = Some("This program has no window, so there is nothing to ask. You can end the process instead.".into());
        }
        g.warnings.insert(
            0,
            if close && cfg!(windows) {
                "The program may ask you to save your work first.".into()
            } else if close {
                "Save your work first. Some programs close without asking.".into()
            } else {
                "Unsaved work in this program is lost.".into()
            },
        );
        Ok(Plan {
            title: format!("{} {}", if close { "Close" } else { "End" }, p.name),
            target: format!("{} (PID {pid})", p.name),
            outcome: if close {
                "The program is asked to close. If it does not within ten seconds, it keeps running and Sentinel tells you.".into()
            } else {
                format!("{NAME} stops the process at once.")
            },
            facts: vec![
                fact("Program", p.app_name.clone()),
                fact("Location", f.exe.unwrap_or_else(|| format!("Hidden by {NAME}"))),
                fact("Publisher", sig.filter(|s| s.status == "valid").and_then(|s| s.signer).unwrap_or_else(|| "Not verified".into())),
                fact("Memory", size(p.mem)),
            ],
            warnings: g.warnings,
            refused: g.refused,
            phrase: Some(p.name.clone()),
            app_key: Some(p.app_key),
            ..Default::default()
        })
    }

    fn startup_entry(&self, location: &str, name: &str, command: &str) -> Result<(StartupEntry, Approved)> {
        let e = self.provider.startup_entries()?.into_iter().find(|e| e.location == location && e.name == name && e.command == command);
        let e = e.ok_or_else(|| Error::NotFound("this startup entry. It was changed or removed".into()))?;
        let k = Approved::of_location(location).ok_or_else(|| Error::Invalid("entries that run only once cannot be turned off".into()))?;
        Ok((e, k))
    }

    fn plan_startup(&self, location: &str, name: &str, command: &str, enabled: bool) -> Result<Plan> {
        let (e, key) = self.startup_entry(location, name, command)?;
        let value_name = approved_name(&e);
        let before = self.host().approved(key, &value_name)?;
        let on = before.as_deref().and_then(crate::collect::startup::approved_state).unwrap_or(true);
        let app = e.exe.as_deref().and_then(|x| self.live.read().index.find(x).map(|a| (a.key.clone(), a.name.clone())));
        let own = e.exe.as_deref().is_some_and(|x| self.judge(x).is_own());
        let mut warnings = vec![];
        if !enabled {
            warnings.push("The program can still start itself, or be started by you or another program.".into());
            if own {
                warnings.push("This is Sentinel. Without this entry it watches nothing until you open it.".into());
            }
        } else if e.exe.as_deref().is_some_and(|x| !Path::new(x).is_file()) {
            warnings.push("The program that this entry starts was not found.".into());
        }
        let after = to_hex(&approved_value(enabled, now_ms()));
        Ok(Plan {
            title: format!("{} {} at startup", if enabled { "Allow" } else { "Stop" }, e.name),
            target: e.name.clone(),
            outcome: if enabled {
                "The program starts with Windows again.".into()
            } else {
                "The program no longer starts with Windows. The entry is kept and shows as disabled in Task Manager too.".into()
            },
            facts: vec![fact("Runs", e.command.clone()), fact("Found in", e.location.clone()), fact("Belongs to", app.as_ref().map_or("Unknown", |a| a.1.as_str()))],
            warnings,
            administrator: key.machine(),
            refused: (on == enabled).then(|| "It is already in this state.".into()),
            app_key: app.map(|a| a.0),
            undo: Some(Undo::Approved { key, name: value_name, before: before.as_deref().map(to_hex), after: Some(after) }),
            ..Default::default()
        })
    }

    fn installed(&self, key: &str) -> Result<Application> {
        self.live.read().index.by_key(key).cloned().ok_or_else(|| Error::NotFound("this program in the list of installed software".into()))
    }

    fn running_names(&self, key: &str) -> Vec<String> {
        let l = self.live.read();
        let mut v: Vec<String> = l.processes.iter().filter(|p| p.app_key == key).map(|p| p.name.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    fn plan_update(&self, key: &str, version: &str) -> Result<Plan> {
        self.require_online()?;
        let app = self.installed(key)?;
        let up = self.live.read().updates.iter().find(|u| u.app_key.as_deref() == Some(key) && u.available == version).cloned();
        let up = up.ok_or_else(|| Error::NotFound("this update. Check for updates again".into()))?;
        let details = winget_facts(&self.host().winget(&Winget::Show { id: up.id.clone(), version: up.available.clone() })?);
        let get = |k: &str| details.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let mut warnings = vec![];
        let mut refused = None;
        match (&app.publisher, get("Publisher")) {
            (Some(a), Some(b)) if same_publisher(a, &b) => {}
            (Some(a), Some(b)) => warnings.push(format!("The installed program names {a} as its publisher and the update names {b}. Check that both are the same program.")),
            _ => warnings.push("The publisher of the update could not be compared with the installed program.".into()),
        }
        match get("Installer Url") {
            Some(u) if !u.to_lowercase().starts_with("https://") => refused = Some("The update would be downloaded without encryption, so Sentinel does not install it.".into()),
            None => warnings.push("The Windows Package Manager did not say where the update is downloaded from.".into()),
            _ => {}
        }
        if get("Installer SHA256").is_none() && get("Installer Url").is_some() {
            refused = Some("This update has no published checksum, so the download could not be verified.".into());
        }
        if !up.certain {
            warnings.push("The installed version is not known exactly, so this may already be the newest version.".into());
        }
        let running = self.running_names(key);
        if !running.is_empty() {
            warnings.push(format!("{} is running. Save your work and close it first.", running.join(", ")));
        }
        warnings.push("The installer comes from the vendor. It may ask for administrator rights and may restart the program.".into());
        let mut facts = vec![fact("Installed", up.installed.clone()), fact("New version", up.available.clone()), fact("Package", up.id.clone())];
        facts.extend(details.into_iter().filter(|(k, _)| matches!(k.as_str(), "Publisher" | "Installer Url" | "Installer SHA256" | "Release Notes Url" | "License")));
        Ok(Plan {
            title: format!("Update {} to {}", app.name, up.available),
            target: app.name.clone(),
            outcome: "The Windows Package Manager downloads this version, compares it with the published checksum and runs its installer.".into(),
            facts,
            warnings,
            refused,
            app_key: Some(key.into()),
            ..Default::default()
        })
    }

    fn uninstall_command(app: &Application) -> Option<Winget> {
        let (kind, id) = app.key.split_once(':')?;
        match kind {
            "desktop" => Some(Winget::Uninstall { product_code: id.into() }),
            "store" => Some(Winget::UninstallPackage { family: id.into() }),
            _ => None,
        }
    }

    fn plan_uninstall(&self, key: &str) -> Result<Plan> {
        let app = self.installed(key)?;
        let n = app.name.to_lowercase();
        let refused = if key == own::INSTALL_KEY {
            Some("Sentinel cannot remove itself while it runs. Use Installed apps in the Windows settings.".to_string())
        } else if app.system_component || ["webview2", "windows security", "app installer", "microsoft store"].iter().any(|w| n.contains(w)) {
            Some("Windows or other programs rely on this. Sentinel does not remove it.".into())
        } else if Self::uninstall_command(&app).is_none_or(|w| winget_args(&w).is_err()) {
            Some("This program did not register an uninstaller that Sentinel can start safely. Use Installed apps in the Windows settings.".into())
        } else {
            None
        };
        let mut warnings = vec!["The uninstaller belongs to the program and decides what it removes, which can include settings and saved data.".to_string()];
        if ["redistributable", "runtime", "framework", "driver", ".net"].iter().any(|w| n.contains(w)) {
            warnings.push("Other programs may need this to work.".into());
        }
        let running = self.running_names(key);
        if !running.is_empty() {
            warnings.push(format!("{} is running. Close it first.", running.join(", ")));
        }
        Ok(Plan {
            title: format!("Uninstall {}", app.name),
            target: app.name.clone(),
            outcome: "The program's own uninstaller opens. Follow its steps. Sentinel removes nothing by itself and leaves remaining folders alone.".into(),
            facts: vec![
                fact("Publisher", app.publisher.clone().unwrap_or_else(|| "Unknown".into())),
                fact("Version", app.version.clone().unwrap_or_else(|| "Unknown".into())),
                fact("Location", app.install_location.clone().unwrap_or_else(|| "Unknown".into())),
                fact("Size", app.size.map_or("Unknown".into(), size)),
            ],
            warnings,
            refused,
            phrase: Some(app.name),
            app_key: Some(key.into()),
            ..Default::default()
        })
    }

    fn own_rule(&self, name: &str) -> Result<FirewallRule> {
        let r = self.host().firewall()?.rules.into_iter().find(|r| r.name == name).ok_or_else(|| Error::NotFound("this firewall rule".into()))?;
        if !r.own {
            return Err(Error::Unsafe("this rule was not created by Sentinel. Change it in Windows Firewall".into()));
        }
        Ok(r)
    }

    fn plan_block(&self, program: Option<&str>, address: Option<&str>, outbound: bool, rule: Option<NewRule>) -> Result<Plan> {
        if let Some(p) = program {
            check_program(p)?;
            if !Path::new(p).is_file() {
                return Err(Error::NotFound("this program".into()));
            }
        }
        let ip = address.map(check_address).transpose()?;
        let file = program.map(|p| crate::platform::file_name(p).to_string());
        let what = match (&file, address) {
            (Some(f), Some(a)) => format!("{f} to {a}"),
            (Some(f), None) => f.clone(),
            (None, Some(a)) => a.to_string(),
            (None, None) => return Err(Error::Unsafe("a rule without a program or an address would block everything".into())),
        };
        let short: String = uuid::Uuid::new_v4().to_string().chars().take(8).collect();
        let rule = rule.unwrap_or_else(|| NewRule { name: format!("{RULE_PREFIX}{what} {short}"), program: program.map(Into::into), address: address.map(Into::into), outbound });
        check_rule(&rule)?;
        let state = self.host().firewall()?;
        let same = state.rules.iter().any(|r| r.own && r.enabled && r.outbound == outbound && covers(r, &rule));
        let app = program.and_then(|p| self.live.read().index.find(p).map(|a| (a.key.clone(), a.name.clone())));
        let mut warnings = vec![];
        match (program, address) {
            (Some(_), None) => warnings.push(if outbound {
                "The program can no longer reach the internet or your network at all. Sign-in, updates and online features stop working.".to_string()
            } else {
                "Other devices and services can no longer connect to this program.".into()
            }),
            (None, Some(_)) => warnings.push("This applies to every program. One address often serves many websites, so something unrelated may stop working too.".into()),
            _ => warnings.push("Large services use many addresses, so the program may simply use another one.".into()),
        }
        if ip.is_some_and(|ip| matches!(ip, std::net::IpAddr::V4(v) if v.is_private())) {
            warnings.push("This address is in your own network. It may be your router, a printer or another computer.".into());
        }
        for (name, _) in state.profiles.iter().filter(|(_, on)| !on) {
            warnings.push(format!("Windows Firewall is turned off for {}, so the rule has no effect there.", name.to_lowercase()));
        }
        Ok(Plan {
            title: format!("Block {what}"),
            target: what,
            outcome: format!("Windows Firewall refuses new {} connections that match. Nothing else changes.", if outbound { "outgoing" } else { "incoming" }),
            facts: vec![
                fact("Program", program.unwrap_or("Every program")),
                fact("Address", address.unwrap_or("Every address")),
                fact("Direction", if outbound { "Outgoing" } else { "Incoming" }),
                fact("Networks", "All networks"),
                fact("Rule name", rule.name.clone()),
            ],
            warnings,
            administrator: true,
            refused: same.then(|| "Sentinel already has an active rule for this.".into()),
            app_key: app.map(|a| a.0),
            undo: Some(Undo::RemoveRule { name: rule.name.clone() }),
            rule: Some(rule),
            ..Default::default()
        })
    }

    fn task_info(&self, path: &str) -> Result<TaskInfo> {
        self.host().tasks()?.into_iter().find(|t| t.path.eq_ignore_ascii_case(path)).ok_or_else(|| Error::NotFound("this scheduled task".into()))
    }

    // ------------------------------------------------------------------ taking back

    fn plan_undo(&self, u: &Undo) -> Result<Plan> {
        let changed = |same: bool| (!same).then(|| "This was changed again since then, so putting the old state back could undo someone else's change.".to_string());
        let h = self.host();
        Ok(match u {
            Undo::Approved { key, name, before, after } => {
                let on = |v: &Option<String>| v.as_deref().and_then(|v| from_hex(v).ok()).and_then(|b| crate::collect::startup::approved_state(&b)).unwrap_or(true);
                let now = h.approved(*key, name)?.as_deref().map(to_hex);
                Plan {
                    title: format!("{} {name} at startup again", if on(before) { "Allow" } else { "Stop" }),
                    target: name.clone(),
                    outcome: "The state from before the change is put back exactly.".into(),
                    administrator: key.machine(),
                    // The time inside the value differs from the planned one, so the meaning is compared.
                    refused: changed(on(&now) == on(after)),
                    ..Default::default()
                }
            }
            Undo::Task { path, enabled } => {
                let t = self.task_info(path)?;
                Plan {
                    title: format!("{} the scheduled task {} again", if *enabled { "Turn on" } else { "Turn off" }, t.name),
                    target: path.clone(),
                    outcome: "The task returns to its earlier state.".into(),
                    refused: changed(t.enabled != *enabled),
                    ..Default::default()
                }
            }
            Undo::Service { name, automatic } => {
                let now = h.service_automatic(name)?.ok_or_else(|| Error::NotFound("this service".into()))?;
                Plan {
                    title: format!("Put back how {name} starts"),
                    target: name.clone(),
                    outcome: "The service returns to its earlier start type.".into(),
                    administrator: true,
                    refused: changed(now != *automatic),
                    ..Default::default()
                }
            }
            Undo::RemoveRule { name } => {
                let r = self.own_rule(name)?;
                Plan {
                    title: format!("Remove {name}"),
                    target: name.clone(),
                    outcome: "The rule is removed, and what it blocked works again.".into(),
                    facts: rule_facts(&r),
                    administrator: true,
                    ..Default::default()
                }
            }
            Undo::AddRule { rule } => {
                let there = h.firewall()?.rules.iter().any(|r| r.name == rule.name);
                Plan {
                    title: format!("Create {} again", rule.name),
                    target: rule.name.clone(),
                    outcome: "The rule blocks again.".into(),
                    administrator: true,
                    refused: changed(!there),
                    ..Default::default()
                }
            }
            Undo::SetRule { name, enabled } => {
                let r = self.own_rule(name)?;
                Plan {
                    title: format!("Turn {name} {} again", if *enabled { "on" } else { "off" }),
                    target: name.clone(),
                    outcome: "The rule returns to its earlier state.".into(),
                    facts: rule_facts(&r),
                    administrator: true,
                    refused: changed(r.enabled != *enabled),
                    ..Default::default()
                }
            }
            Undo::Settings { before, after } => Plan {
                title: "Put back Sentinel's earlier settings".into(),
                target: "Settings of Project Sentinel".into(),
                outcome: "The settings from before the change are used again.".into(),
                facts: setting_changes(after, before),
                refused: changed(serde_json::to_value(self.settings())? == *after),
                ..Default::default()
            },
        })
    }

    // ------------------------------------------------------------------ doing

    fn execute(&self, job: &Job, rule: Option<&NewRule>) -> Result<String> {
        let h = self.host();
        let r = match job {
            Job::Undo { undo, .. } => {
                match undo.clone() {
                    Undo::Approved { key, name, before, .. } => h.privileged(&Privileged::SetApproved { key, name, value: before })?,
                    Undo::Task { path, enabled } => h.privileged(&Privileged::SetTask { path, enabled })?,
                    Undo::Service { name, automatic } => h.privileged(&Privileged::SetService { name, automatic })?,
                    Undo::RemoveRule { name } => h.privileged(&Privileged::RemoveRule { name })?,
                    Undo::AddRule { rule } => h.privileged(&Privileged::AddRule { rule })?,
                    Undo::SetRule { name, enabled } => h.privileged(&Privileged::SetRule { name, enabled })?,
                    Undo::Settings { before, .. } => {
                        self.save_settings(serde_json::from_value(before)?)?;
                    }
                }
                return Ok("The earlier state was put back.".into());
            }
            Job::Do(r) => r,
        };
        Ok(match r {
            Request::ProcessClose { pid, start_time } => {
                let n = h.close_windows(*pid, *start_time)?;
                let until = Instant::now() + h.patience();
                while self.is_running(*pid, *start_time)? && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if cfg!(windows) {
                    format!("{n} window{} asked to close.", if n == 1 { " was" } else { "s were" })
                } else {
                    "The program was asked to end.".into()
                }
            }
            Request::ProcessTerminate { pid, start_time } => {
                h.terminate(*pid, *start_time)?;
                format!("{NAME} was told to end the process.")
            }
            Request::StartupSet { location, name, command, enabled } => {
                let (e, key) = self.startup_entry(location, name, command)?;
                h.privileged(&Privileged::SetApproved { key, name: approved_name(&e), value: Some(to_hex(&approved_value(*enabled, now_ms()))) })?;
                "The state of the startup entry was written.".into()
            }
            Request::TaskSet { path, enabled } => {
                h.privileged(&Privileged::SetTask { path: path.clone(), enabled: *enabled })?;
                "The task was changed.".into()
            }
            Request::ServiceSet { name, automatic } => {
                h.privileged(&Privileged::SetService { name: name.clone(), automatic: *automatic })?;
                "The start type was written.".into()
            }
            Request::SoftwareUpdate { app_key, version } => {
                let id = self.live.read().updates.iter().find(|u| u.app_key.as_deref() == Some(app_key) && u.available == *version).map(|u| u.id.clone());
                h.winget(&Winget::Upgrade { id: id.ok_or_else(|| Error::NotFound("this update".into()))?, version: version.clone() })?;
                "The installer finished.".into()
            }
            Request::SoftwareUninstall { app_key } => {
                let w = Self::uninstall_command(&self.installed(app_key)?).ok_or_else(|| Error::Invalid("this program has no usable uninstaller".into()))?;
                h.winget(&w)?;
                "The uninstaller finished.".into()
            }
            Request::FirewallBlock { .. } => {
                let rule = rule.cloned().ok_or_else(|| Error::Invalid("the rule is missing".into()))?;
                h.privileged(&Privileged::AddRule { rule })?;
                "The rule was handed to Windows Firewall.".into()
            }
            Request::FirewallSet { name, enabled } => {
                h.privileged(&Privileged::SetRule { name: name.clone(), enabled: *enabled })?;
                "The rule was changed.".into()
            }
            Request::FirewallRemove { name } => {
                h.privileged(&Privileged::RemoveRule { name: name.clone() })?;
                "The rule was removed.".into()
            }
            Request::SettingsRestore { snapshot } => {
                self.save_settings(self.snapshot_settings(snapshot)?.1)?;
                "The settings were saved.".into()
            }
        })
    }

    fn is_running(&self, pid: u32, start_time: u64) -> Result<bool> {
        Ok(self.host().process(pid)?.is_some_and(|f| f.start_time == start_time))
    }

    // ------------------------------------------------------------------ checking

    /// Looks at the computer itself. What the operation reported does not count.
    fn verify_job(&self, job: &Job, rule: Option<&NewRule>) -> Result<(bool, String)> {
        let h = self.host();
        let rule_state = |name: &str| -> Result<Option<FirewallRule>> { Ok(h.firewall()?.rules.into_iter().find(|r| r.name == name)) };
        let say = |ok: bool, yes: &str, no: &str| (ok, if ok { yes.to_string() } else { no.to_string() });
        let approved = |key: Approved, name: &str| -> Result<bool> { Ok(h.approved(key, name)?.as_deref().and_then(crate::collect::startup::approved_state).unwrap_or(true)) };
        let r = match job {
            Job::Undo { undo, .. } => {
                return Ok(match undo {
                    Undo::Approved { key, name, before, .. } => {
                        say(h.approved(*key, name)?.as_deref().map(to_hex) == *before, "Windows shows the earlier state again.", "Windows shows a different state than before the change.")
                    }
                    Undo::Task { path, enabled } => say(self.task_info(path)?.enabled == *enabled, "The task has its earlier state again.", "The task did not change."),
                    Undo::Service { name, automatic } => say(h.service_automatic(name)? == Some(*automatic), "The service has its earlier start type again.", "The start type did not change."),
                    Undo::RemoveRule { name } => say(rule_state(name)?.is_none(), "The rule is gone.", "The rule is still there."),
                    Undo::AddRule { rule } => say(rule_state(&rule.name)?.is_some_and(|r| r.enabled && r.block), "The rule is active again.", "The rule was not found."),
                    Undo::SetRule { name, enabled } => say(rule_state(name)?.is_some_and(|r| r.enabled == *enabled), "The rule has its earlier state again.", "The rule did not change."),
                    Undo::Settings { before, .. } => say(serde_json::to_value(self.settings())? == *before, "The earlier settings are in use.", "The settings are different."),
                })
            }
            Job::Do(r) => r,
        };
        Ok(match r {
            Request::ProcessClose { pid, start_time } => {
                say(!self.is_running(*pid, *start_time)?, "The program has closed.", "The program is still running. It may be waiting for you to save something.")
            }
            Request::ProcessTerminate { pid, start_time } => say(!self.is_running(*pid, *start_time)?, "The process has ended.", "The process is still running."),
            Request::StartupSet { location, name, command, enabled } => {
                let (e, key) = self.startup_entry(location, name, command)?;
                say(approved(key, &approved_name(&e))? == *enabled, "Windows shows the new state of the entry.", "Windows still shows the old state of the entry.")
            }
            Request::TaskSet { path, enabled } => say(self.task_info(path)?.enabled == *enabled, "The Task Scheduler shows the new state.", "The Task Scheduler still shows the old state."),
            Request::ServiceSet { name, automatic } => say(h.service_automatic(name)? == Some(*automatic), "Windows shows the new start type.", "Windows still shows the old start type."),
            Request::SoftwareUpdate { app_key, version } => {
                self.refresh_inventory();
                let now = self.installed(app_key).ok().and_then(|a| a.version);
                let ok = now.as_deref().is_some_and(|v| version::compare(v, version).is_some_and(|o| o.is_ge()));
                if ok {
                    let mut l = self.live.write();
                    l.updates.retain(|u| u.app_key.as_deref() != Some(app_key));
                    self.db.set("updates", &l.updates)?;
                    drop(l);
                    self.evaluate_software();
                    (true, format!("Version {} is installed now.", now.unwrap_or_default()))
                } else {
                    (false, format!("Windows lists version {}. Some programs finish an update at their next start.", now.as_deref().unwrap_or("unknown")))
                }
            }
            Request::SoftwareUninstall { app_key } => {
                // Many uninstallers finish in a second process after the first one has ended.
                let until = Instant::now() + h.patience() * 3;
                loop {
                    self.refresh_inventory();
                    if self.installed(app_key).is_err() {
                        break (true, "Windows no longer lists the program.".into());
                    }
                    if Instant::now() >= until {
                        break (false, "Windows still lists the program. If its uninstaller is open, finish it and then check again.".into());
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
            Request::FirewallBlock { program, address, outbound } => {
                let name = rule.map(|r| r.name.clone()).ok_or_else(|| Error::Invalid("the rule is missing".into()))?;
                let want = NewRule { name, program: program.clone(), address: address.clone(), outbound: *outbound };
                let ok = rule_state(&want.name)?.is_some_and(|r| r.enabled && r.block && r.outbound == *outbound && covers(&r, &want));
                say(ok, "Windows Firewall lists the rule as active.", "Windows Firewall does not list the rule as expected.")
            }
            Request::FirewallSet { name, enabled } => {
                say(rule_state(name)?.is_some_and(|r| r.enabled == *enabled), "Windows Firewall shows the new state.", "Windows Firewall still shows the old state.")
            }
            Request::FirewallRemove { name } => say(rule_state(name)?.is_none(), "Windows Firewall no longer lists the rule.", "Windows Firewall still lists the rule."),
            Request::SettingsRestore { snapshot } => say(self.settings() == self.snapshot_settings(snapshot)?.1, "The settings match the snapshot.", "The settings differ from the snapshot."),
        })
    }

    // ------------------------------------------------------------------ what fits a finding

    pub fn suggestions(&self, f: &Finding) -> Vec<Suggestion> {
        let mut out: Vec<Suggestion> = vec![];
        let mut add = |label: String, r: Request| {
            if let Ok(d) = definition(r.id()) {
                out.push(Suggestion { label, description: d.description, risk: d.risk, administrator: d.administrator, reversible: d.reversible, request: r });
            }
        };
        let l = self.live.read();
        if f.kind == "new_startup" {
            for e in l.startup.iter().filter(|e| e.enabled != Some(false) && Approved::of_location(&e.location).is_some() && f.evidence.iter().any(|x| x.contains(&e.command))) {
                add(format!("Stop {} at startup", e.name), Request::StartupSet { location: e.location.clone(), name: e.name.clone(), command: e.command.clone(), enabled: false });
            }
        }
        let Some(key) = f.app_key.as_deref() else { return out };
        if matches!(f.kind.as_str(), "outdated" | "vulnerability" | "unsupported" | "crashes") {
            let app = l.index.by_key(key);
            if let Some(u) = app.and_then(|a| pending_update(&l.updates, a)).filter(|u| u.app_key.as_deref() == Some(key)) {
                add(format!("Update to {}", u.available), Request::SoftwareUpdate { app_key: key.into(), version: u.available.clone() });
            }
            if f.kind == "unsupported" && app.is_some_and(|a| Self::uninstall_command(a).is_some()) {
                add("Uninstall".into(), Request::SoftwareUninstall { app_key: key.into() });
            }
        }
        if matches!(
            f.kind.as_str(),
            "sustained_cpu" | "memory_growth" | "memory_pressure" | "disk_saturation" | "unusual_activity" | "many_children" | "transient_program" | "unusual_child" | "sensitive_access"
        ) {
            // The process that uses most is the one the finding is about.
            let p = l.processes.iter().filter(|p| p.app_key == key && p.own.is_none()).max_by(|a, b| (a.mem as f64 + a.cpu as f64 * 5e7).total_cmp(&(b.mem as f64 + b.cpu as f64 * 5e7)));
            if let Some(p) = p.filter(|p| p.exe.as_deref().is_some_and(|e| !in_windows(e))) {
                add(format!("Close {}", p.name), Request::ProcessClose { pid: p.pid, start_time: p.start_time });
                add(format!("End {}", p.name), Request::ProcessTerminate { pid: p.pid, start_time: p.start_time });
                if matches!(f.kind.as_str(), "transient_program" | "unusual_child" | "sensitive_access") {
                    add(format!("Block {} from the network", p.name), Request::FirewallBlock { program: p.exe.clone(), address: None, outbound: true });
                }
            }
        }
        out
    }

    /// Open findings with fitting actions, and the numbers for the top of the page.
    pub fn action_center(&self) -> Result<Value> {
        let findings = self.findings()?;
        let actions = self.db.actions(300)?;
        let week = now_ms() - 7 * 86_400_000;
        let open: Vec<&Finding> = findings.iter().filter(|f| f.status == FindingStatus::Open).collect();
        let mut items = vec![];
        let mut recommended = 0;
        for f in &findings {
            let mut v = serde_json::to_value(f)?;
            let s = if f.status == FindingStatus::Open { self.suggestions(f) } else { vec![] };
            recommended += usize::from(!s.is_empty());
            v["suggestions"] = serde_json::to_value(s)?;
            items.push(v);
        }
        let count = |s: &[ActionStatus]| actions.iter().filter(|a| s.contains(&a.status) && a.created >= week).count();
        Ok(json!({
            "findings": items,
            "actions": actions,
            "counts": {
                "open": open.len(),
                "critical": open.iter().filter(|f| f.severity == Severity::Critical).count(),
                "highPriority": open.iter().filter(|f| f.class == RecommendationClass::RequiresAttention).count(),
                "recommended": recommended,
                "running": actions.iter().filter(|a| matches!(a.status, ActionStatus::Approved | ActionStatus::Running)).count(),
                "completed": count(&[ActionStatus::Completed, ActionStatus::Reversed]),
                "failed": count(&[ActionStatus::Failed]),
                "attention": actions.iter().filter(|a| a.status == ActionStatus::RequiresAttention).count(),
            },
        }))
    }
}

/// Whether an existing rule already blocks what the new one would. Windows writes a single address with its mask.
fn covers(r: &FirewallRule, want: &NewRule) -> bool {
    let program = match (&r.program, &want.program) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let address = match (r.remote.as_str(), &want.address) {
        ("*", None) => true,
        (a, Some(b)) => a.split('/').next().and_then(|a| a.parse::<std::net::IpAddr>().ok()) == b.parse().ok(),
        _ => false,
    };
    program && address
}

fn rule_facts(r: &FirewallRule) -> Vec<(String, String)> {
    vec![
        fact("Program", r.program.clone().unwrap_or_else(|| "Every program".into())),
        fact("Address", if r.remote == "*" { "Every address".into() } else { r.remote.clone() }),
        fact("Direction", if r.outbound { "Outgoing" } else { "Incoming" }),
        fact("State", if r.enabled { "On" } else { "Off" }),
    ]
}

pub(super) fn setting_changes(from: &Value, to: &Value) -> Vec<(String, String)> {
    let mut out = vec![];
    let show = |v: &Value| v.as_str().map_or_else(|| v.to_string(), Into::into);
    if let (Some(a), Some(b)) = (from.as_object(), to.as_object()) {
        for (k, new) in b {
            let old = a.get(k).unwrap_or(&Value::Null);
            if old != new {
                if new.is_object() {
                    out.extend(setting_changes(old, new).into_iter().map(|(x, v)| (format!("{k}.{x}"), v)));
                } else {
                    out.push((k.clone(), format!("{} → {}", show(old), show(new))));
                }
            }
        }
    }
    out
}
