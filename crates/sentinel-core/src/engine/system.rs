//! System health, snapshots, maintenance rules, data sources and the views of the management pages.
use super::*;
use crate::{
    actions::*,
    collect::system::{Hardware, LogEvent},
    engines::{health, rules, snapshot},
};

const HARDWARE_MS: i64 = 6 * 3_600_000;
const LOG_DAYS: u32 = 30;
const CRASHES: u32 = 3;
const MANY_CHILDREN: usize = 100;
/// After this time a downloaded source counts as old.
const STALE_MS: i64 = 7 * 86_400_000;
const MAX_SNAPSHOTS: usize = 50;

pub(super) const NVD: &str = "National Vulnerability Database";
pub(super) const KEV: &str = "CISA Known Exploited Vulnerabilities";
pub(super) const WINGET: &str = crate::platform::PACKAGES;

#[derive(Default)]
pub(super) struct SystemState {
    hardware: Option<Hardware>,
    log: Option<Vec<LogEvent>>,
    firewall: Option<Vec<(String, bool)>>,
}

/// When an online source was last asked, and when it last answered.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DataSource {
    pub last_attempt: Option<Millis>,
    pub last_success: Option<Millis>,
    pub error: Option<String>,
    pub entries: Option<usize>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Exploited {
    pub added: String,
    pub due: String,
    pub ransomware: bool,
}

fn text(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().chars().take(60).collect()
}

/// The catalog of CISA. Entries without a proper CVE number are ignored.
pub(super) fn parse_kev(v: &Value) -> Result<HashMap<String, Exploited>> {
    let list = v["vulnerabilities"].as_array().ok_or_else(|| Error::Network("the catalog has an unexpected format.".into()))?;
    let out: HashMap<String, Exploited> = list
        .iter()
        .filter(|e| e["cveID"].as_str().is_some_and(|c| c.starts_with("CVE-") && c.len() < 25))
        .map(|e| (text(e, "cveID"), Exploited { added: text(e, "dateAdded"), due: text(e, "dueDate"), ransomware: e["knownRansomwareCampaignUse"] == "Known" }))
        .collect();
    if out.is_empty() {
        return Err(Error::Network("the catalog is empty.".into()));
    }
    Ok(out)
}

impl Engine {
    // ------------------------------------------------------------------ online sources

    pub(super) fn note_source<T>(&self, name: &str, r: &Result<T>, entries: Option<usize>, note: Option<String>) {
        let mut all: BTreeMap<String, DataSource> = self.db.get("data_sources").ok().flatten().unwrap_or_default();
        let s = all.entry(name.into()).or_default();
        s.last_attempt = Some(now_ms());
        match r {
            Ok(_) => *s = DataSource { last_attempt: s.last_attempt, last_success: s.last_attempt, error: None, entries, note },
            Err(e) => s.error = Some(e.to_string()),
        }
        self.record("history storage", self.db.set("data_sources", &all));
    }

    pub(super) fn load_kev(&self) {
        if let Ok(Some(k)) = self.db.get("kev") {
            *self.kev.write() = k;
        }
    }

    pub(super) fn update_kev(&self) {
        let r = self.nvd.known_exploited().and_then(|v| Ok((parse_kev(&v)?, text(&v, "catalogVersion"))));
        self.note_source(KEV, &r, r.as_ref().ok().map(|r| r.0.len()), r.as_ref().ok().map(|r| format!("Catalog {}", r.1)));
        if let Ok((k, _)) = r {
            self.record("history storage", self.db.set("kev", &k));
            *self.kev.write() = k;
        }
    }

    /// Matches from the vulnerability database, completed with the catalog of exploited vulnerabilities.
    pub(super) fn evaluate_app(&self, app: &Application, guesses: bool) -> Result<(Vec<vuln::VulnMatch>, vuln::Coverage)> {
        let (mut m, c) = vuln::evaluate(&self.db, app, guesses)?;
        let kev = self.kev.read();
        for x in &mut m {
            x.cve.known_exploited |= kev.contains_key(&x.cve.id);
        }
        Ok((m, c))
    }

    pub(super) fn exploited(&self, id: &str) -> Option<Value> {
        self.kev.read().get(id).and_then(|e| serde_json::to_value(e).ok())
    }

    /// The state of everything Sentinel reads, on this computer and online.
    pub fn data_sources(&self) -> Result<Value> {
        let all: BTreeMap<String, DataSource> = self.db.get("data_sources")?.unwrap_or_default();
        let now = now_ms();
        let online: Vec<Value> = [
            (NVD, "services.nvd.nist.gov", "Vulnerability records for your software"),
            (KEV, "www.cisa.gov", "Which vulnerabilities are used in attacks"),
            (WINGET, if cfg!(windows) { "Microsoft's winget source" } else { "The list that your package manager keeps on this computer" }, "Newer versions of your software"),
        ]
        .into_iter()
        .map(|(name, host, purpose)| {
            let s = all.get(name).cloned().unwrap_or_default();
            let state = match (&s.last_success, &s.error) {
                (None, None) => "never",
                (None, Some(_)) => "failed",
                (Some(t), _) if now - t > STALE_MS => "stale",
                (Some(_), Some(_)) => "failed_since",
                _ => "current",
            };
            let mut v = serde_json::to_value(s).unwrap_or(Value::Null);
            v["name"] = json!(name);
            v["host"] = json!(host);
            v["purpose"] = json!(purpose);
            v["state"] = json!(state);
            v
        })
        .collect();
        let (bytes, tables) = self.db.sizes()?;
        Ok(
            json!({ "online": online, "local": *self.health.lock(), "onlineAllowed": self.settings().online_lookups, "database": { "bytes": bytes, "tables": tables, "intact": self.db.integrity_ok()? } }),
        )
    }

    // ------------------------------------------------------------------ system health

    pub fn tick_health(&self) {
        let old = self.system.lock().hardware.as_ref().map_or(0, |h| h.read_at);
        if now_ms() - old > HARDWARE_MS {
            let h = self.record("hardware information", self.provider.hardware());
            if h.is_some() {
                self.system.lock().hardware = h;
            }
        }
        let log = self.record(if cfg!(windows) { "Windows event log" } else { "system records" }, self.provider.log_events(LOG_DAYS));
        if let Some(l) = &log {
            self.import_log(l);
        }
        // Without the ability to act, there is no access to the firewall either. That is not a failure.
        let fw = self.host().firewall().ok().map(|f| f.profiles);
        {
            let mut s = self.system.lock();
            s.log = log;
            s.firewall = fw;
        }
        let h = self.current_health();
        if let Ok(h) = h {
            self.record("history storage", self.db.put_health(&h.day, &h));
        }
        (self.emit)("health", Value::Null);
    }

    pub(super) fn current_health(&self) -> Result<health::Health> {
        let findings = self.db.findings(Some(FindingStatus::Open))?;
        let volumes = self.live.read().volumes.clone();
        let checked = self.db.get::<Millis>("vuln_updated")?.is_some();
        let s = self.system.lock();
        Ok(health::evaluate(&health::Input {
            findings: &findings,
            volumes: &volumes,
            hardware: s.hardware.as_ref(),
            log: s.log.as_deref(),
            firewall: s.firewall.as_deref(),
            vulnerabilities_checked: checked,
            now: now_ms(),
        }))
    }

    fn app_by_file(&self, exe: &str) -> Option<(String, String)> {
        let l = self.live.read();
        let low = exe.to_lowercase();
        let running = l.processes.iter().find(|p| p.name.eq_ignore_ascii_case(exe)).map(|p| (p.app_key.clone(), p.app_name.clone()));
        running.or_else(|| l.index.apps().iter().find(|a| a.executables.iter().any(|e| crate::platform::file_name(&e.to_lowercase()) == low)).map(|a| (a.key.clone(), a.name.clone())))
    }

    /// Adds what Windows recorded to Sentinel's own timeline, once, and reports programs that crash repeatedly.
    /// Sentinel's own crashes are treated like those of any other program.
    fn import_log(&self, log: &[LogEvent]) {
        let seen: Millis = self.db.get("log_seen").ok().flatten().unwrap_or(now_ms() - 86_400_000);
        let mut events = vec![];
        for e in log.iter().filter(|e| e.ts > seen).take(100) {
            let app = (e.category.starts_with("app_")).then(|| program_of(&e.title)).and_then(|n| self.app_by_file(&n));
            let sev = if matches!(e.category.as_str(), "blue_screen" | "hardware" | "drive") { Severity::Medium } else { Severity::Low };
            events.push(tag(Event::new(EventKind::Reliability, sev, e.title.clone(), e.detail.clone()).at(e.ts), app.map(|a| a.0)));
        }
        if let Some(t) = log.iter().map(|e| e.ts).max().filter(|t| *t > seen) {
            self.record("history storage", self.db.set("log_seen", &t));
        }
        self.save_events(events);

        let found = crashes(log, now_ms()).into_iter().filter(|(_, n)| *n >= CRASHES).map(|(exe, n)| {
            let f = Finding::new(format!("crash:{}", exe.to_lowercase()), Module::Performance, "crashes", format!("{exe} keeps crashing"))
                .explain(
                    format!("{} recorded {n} crashes of this program during the last seven days.", crate::platform::NAME),
                    "Repeated crashes can cost unsaved work. Common reasons are a faulty update, an add-on, a graphics driver or damaged files.",
                )
                .evidence(log.iter().filter(|e| e.category == "app_crash" && e.title.starts_with(&exe)).take(5).map(|e| e.detail.clone()).collect())
                .rate(if n >= 10 { Severity::Medium } else { Severity::Low }, Confidence::High, Basis::Observed, 0.5)
                .steps(&[
                    "Update the program.",
                    "If it started after an update, look for a newer version or a known problem on the vendor's website.",
                    "If several programs crash, update the graphics driver and check the memory of the computer.",
                ]);
            match self.app_by_file(&exe) {
                Some((k, n)) => f.app(&k, &n),
                None => f,
            }
        });
        self.sync_findings("crash:", found.collect(), 0);
    }

    pub fn system_health(&self) -> Result<Value> {
        let current = self.current_health()?;
        let mut history: Vec<health::Health> = self.db.health_history(90)?;
        history.reverse();
        let s = self.system.lock();
        let uptime = self.live.read().sample.uptime_s;
        Ok(json!({ "current": current, "history": history, "hardware": s.hardware, "log": s.log, "logDays": LOG_DAYS, "firewall": s.firewall, "specs": self.specs(), "uptime": uptime }))
    }

    /// Reads hardware and event logs again right now.
    pub fn refresh_health(&self) -> Result<Value> {
        self.system.lock().hardware = None;
        self.tick_health();
        self.system_health()
    }

    /// A program that has started very many others at once.
    pub(super) fn many_children(&self) -> Vec<Finding> {
        let l = self.live.read();
        let mut n: HashMap<u32, usize> = HashMap::new();
        for p in l.processes.iter().filter_map(|p| p.ppid) {
            *n.entry(p).or_default() += 1;
        }
        n.into_iter()
            .filter(|(_, n)| *n >= MANY_CHILDREN)
            .filter_map(|(pid, n)| l.processes.iter().find(|p| p.pid == pid).map(|p| (p, n)))
            // Windows hides the path of its own protected processes, such as services.exe with its 100 and more services.
            .filter(|(p, _)| p.own.is_none() && p.exe.as_deref().is_some_and(|e| !in_windows(e)))
            .map(|(p, n)| {
                Finding::new(format!("perf:children:{}", p.app_key), Module::Performance, "many_children", format!("{} has started {n} processes", p.app_name))
                    .explain(
                        format!("{} has {n} processes running at the same time.", p.name),
                        "Programs normally start a few helpers. Very many can mean that something is stuck in a loop. Browsers with many tabs and tools for developers can do this without a problem.",
                    )
                    .evidence(vec![format!("{} (PID {}) is the parent of {n} running processes.", p.name, p.pid)])
                    .rate(Severity::Low, Confidence::Low, Basis::Inferred, 0.4)
                    .steps(&["If the program is slow or keeps opening windows, close it and start it again."])
                    .app(&p.app_key, &p.app_name)
            })
            .collect()
    }

    // ------------------------------------------------------------------ snapshots

    fn capture(&self, name: &str) -> snapshot::Snapshot {
        let mut missing = vec![];
        let mut sections = BTreeMap::new();
        let host = self.host();
        let specs = self.specs();
        let hw = self.system.lock().hardware.clone().or_else(|| self.provider.hardware().ok());
        let mut add = |name: &str, r: Result<snapshot::Section>| match r {
            Ok(s) => drop(sections.insert(name.to_string(), s)),
            Err(e) => missing.push(format!("{name}: {e}")),
        };
        add("Software", self.provider.applications().map(|a| snapshot::software(&a)));
        add("Startup", self.provider.startup_entries().and_then(|e| Ok(snapshot::startup(&e, &host.tasks()?))));
        add("Services", self.provider.services().map(|s| snapshot::services(&s)));
        if cfg!(windows) {
            add("Firewall", host.firewall().map(|f| snapshot::firewall(&f)));
        }
        let no_hardware = || Error::Unavailable("Hardware information", format!("{} did not answer", crate::platform::NAME));
        add(crate::platform::NAME, hw.as_ref().map(|h| snapshot::windows(h, &specs, &self.provider.config_state())).ok_or_else(no_hardware));
        add("Hardware", hw.as_ref().map(|h| snapshot::hardware(h, &specs)).ok_or_else(no_hardware));
        let settings = serde_json::to_value(self.settings()).unwrap_or(Value::Null);
        add("Sentinel", Ok(snapshot::settings(&settings)));
        snapshot::Snapshot { id: uuid::Uuid::new_v4().to_string(), name: name.into(), ts: now_ms(), app_version: env!("CARGO_PKG_VERSION").into(), sections, settings, missing }
    }

    pub fn take_snapshot(&self, name: &str) -> Result<Value> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(Error::Invalid("give the snapshot a name of up to 80 characters".into()));
        }
        if self.db.snapshots::<Value>()?.len() >= MAX_SNAPSHOTS {
            return Err(Error::Invalid(format!("there are already {MAX_SNAPSHOTS} snapshots. Remove one first")));
        }
        let s = self.capture(name);
        self.db.put_snapshot(&s.id, s.ts, &s.name, &s)?;
        self.save_events(vec![Event::new(
            EventKind::SnapshotTaken,
            Severity::Info,
            format!("Snapshot \"{name}\" was taken"),
            format!("{} parts recorded, {} not available.", s.sections.len(), s.missing.len()),
        )]);
        (self.emit)("snapshots", Value::Null);
        Ok(summary(&s))
    }

    pub fn snapshots(&self) -> Result<Vec<Value>> {
        Ok(self.db.snapshots::<snapshot::Snapshot>()?.iter().map(summary).collect())
    }

    fn snapshot(&self, id: &str) -> Result<snapshot::Snapshot> {
        self.db.snapshot(id)?.ok_or_else(|| Error::NotFound("this snapshot".into()))
    }

    /// Compares with a second snapshot, or with the computer as it is now.
    pub fn compare_snapshot(&self, id: &str, with: Option<&str>) -> Result<Value> {
        let a = self.snapshot(id)?;
        let live = with.is_none();
        let b = match with {
            Some(w) => self.snapshot(w)?,
            None => self.capture("Now"),
        };
        let (old, new) = if a.ts <= b.ts { (a, b) } else { (b, a) };
        let mut d = snapshot::compare(&old, &new);
        if !live {
            // Changes can only be taken back on the computer as it is now.
            d.iter_mut().for_each(|d| d.restore = None);
        }
        let mut skipped: Vec<&String> = old.missing.iter().chain(&new.missing).collect();
        skipped.dedup();
        Ok(json!({ "old": summary(&old), "new": summary(&new), "differences": d, "notCompared": skipped }))
    }

    pub fn delete_snapshot(&self, id: &str) -> Result<()> {
        if !self.db.delete_snapshot(id)? {
            return Err(Error::NotFound("this snapshot".into()));
        }
        (self.emit)("snapshots", Value::Null);
        Ok(())
    }

    pub fn export_snapshot(&self, id: &str, dir: &Path) -> Result<PathBuf> {
        let s = self.snapshot(id)?;
        write_export(dir, "snapshot", &serde_json::to_string_pretty(&s)?)
    }

    pub(super) fn snapshot_settings(&self, id: &str) -> Result<(String, Settings)> {
        let s = self.snapshot(id)?;
        let v: Settings = serde_json::from_value(s.settings)?;
        v.validate()?;
        Ok((s.name, v))
    }

    // ------------------------------------------------------------------ maintenance rules

    pub fn rules(&self) -> Result<Vec<rules::Rule>> {
        Ok(self.db.get("rules")?.unwrap_or_else(rules::defaults))
    }

    pub fn save_rules(&self, mut new: Vec<rules::Rule>) -> Result<Vec<rules::Rule>> {
        rules::validate(&new)?;
        let old = self.rules()?;
        let mut events = vec![];
        for r in &mut new {
            let before = old.iter().find(|o| o.id == r.id);
            r.last_triggered = before.and_then(|b| b.last_triggered);
            r.last_message = before.and_then(|b| b.last_message.clone());
            let same = before.is_some_and(|b| (b.enabled, b.threshold, b.quiet_hours, &b.name, &b.kind) == (r.enabled, r.threshold, r.quiet_hours, &r.name, &r.kind));
            if !same {
                events.push(Event::new(
                    EventKind::ConfigChanged,
                    Severity::Info,
                    format!("You changed the rule \"{}\"", r.name),
                    format!("{}, limit {}, pause {} hours", if r.enabled { "On" } else { "Off" }, r.threshold, r.quiet_hours),
                ));
            }
        }
        events.extend(old.iter().filter(|o| !new.iter().any(|n| n.id == o.id)).map(|o| Event::new(EventKind::ConfigChanged, Severity::Info, format!("You removed the rule \"{}\"", o.name), "")));
        self.db.set("rules", &new)?;
        self.save_events(events);
        Ok(new)
    }

    /// Rules only speak. Nothing on the computer is changed because of a rule.
    pub fn tick_rules(&self) {
        let Ok(mut all) = self.rules() else { return };
        let now = now_ms();
        if !all.iter().any(|r| r.enabled && !rules::quiet(r, now)) {
            return;
        }
        let facts = {
            let l = self.live.read();
            let recent = EventQuery { from: Some(now - 7 * 86_400_000), kinds: vec![EventKind::StartupAdded], limit: Some(100), ..Default::default() };
            rules::Facts {
                volumes: l.volumes.clone(),
                mem_pct: l.sample.mem_pct(),
                updates: l.updates.iter().filter(|u| u.certain).map(|u| u.name.clone()).collect(),
                crashes: self.system.lock().log.as_deref().map(|l| crashes(l, now)).unwrap_or_default(),
                startup: self.db.events(&recent).unwrap_or_default().into_iter().map(|e| (e.ts, e.title)).collect(),
                vulnerabilities_updated: self.db.get("vuln_updated").ok().flatten(),
                online: self.settings().online_lookups,
            }
        };
        let mut events = vec![];
        for r in all.iter_mut().filter(|r| r.enabled && !rules::quiet(r, now)) {
            let Some(text) = rules::check(r, &facts, now) else { continue };
            r.last_triggered = Some(now);
            r.last_message = Some(text.clone());
            events.push(Event::new(EventKind::RuleTriggered, Severity::Low, r.name.clone(), text.clone()));
            let module = match r.kind.as_str() {
                "storage_free" => Module::Storage,
                "new_startup" => Module::Behavior,
                "update_available" | "stale_vulnerabilities" => Module::Software,
                _ => Module::Performance,
            };
            let n = Notification { id: 0, ts: now, module, severity: Severity::Low, title: r.name.clone(), body: text, finding_id: Some(format!("rule:{}", r.id)), read: false };
            if self.record("notifications", self.db.add_notification(&n)).is_some() {
                (self.emit)("notification", json!({ "title": n.title, "body": n.body, "desktop": self.settings().notifications.desktop }));
            }
        }
        if !events.is_empty() {
            self.record("history storage", self.db.set("rules", &all));
            self.save_events(events);
        }
    }

    // ------------------------------------------------------------------ management pages

    /// Remembers when each startup entry was seen for the first time.
    pub(super) fn note_startup(&self, now: &[StartupEntry]) {
        let mut seen: HashMap<String, Millis> = self.db.get("startup_seen").ok().flatten().unwrap_or_default();
        let ids: HashSet<String> = now.iter().map(startup_id).collect();
        let before = seen.len();
        seen.retain(|k, _| ids.contains(k));
        let mut changed = seen.len() != before;
        for id in ids {
            seen.entry(id).or_insert_with(|| {
                changed = true;
                now_ms()
            });
        }
        if changed {
            self.record("history storage", self.db.set("startup_seen", &seen));
        }
    }

    pub fn startup_manager(&self) -> Result<Value> {
        let seen: HashMap<String, Millis> = self.db.get("startup_seen")?.unwrap_or_default();
        let entries = self.provider.startup_entries()?;
        let describe = |exe: Option<&str>, v: &mut Value| {
            let app = exe.and_then(|e| self.live.read().index.find(e).map(|a| (a.key.clone(), a.name.clone())));
            let d = exe.map(|e| self.verify(e));
            v["appKey"] = json!(app.as_ref().map(|a| &a.0));
            v["appName"] = json!(app.as_ref().map(|a| &a.1));
            v["publisher"] = json!(d.as_ref().and_then(|d| d.signature.as_ref().and_then(|s| s.signer.clone()).or_else(|| d.company.clone())));
            v["signature"] = json!(d.as_ref().and_then(|d| d.signature.as_ref()).map(|s| &s.status));
            v["missing"] = json!(exe.is_some_and(|e| !Path::new(e).is_file()));
            v["own"] = json!(exe.is_some_and(|e| self.judge(e).is_own()));
        };
        let mut out = vec![];
        for e in &entries {
            let mut v = serde_json::to_value(e)?;
            describe(e.exe.as_deref(), &mut v);
            v["firstSeen"] = json!(seen.get(&startup_id(e)));
            v["changeable"] = json!(Approved::of_location(&e.location).is_some());
            v["administrator"] = json!(Approved::of_location(&e.location).is_some_and(|a| a.machine()));
            out.push(v);
        }
        let tasks = self.host().tasks();
        let error = tasks.as_ref().err().map(ToString::to_string);
        let mut jobs = vec![];
        for t in tasks.unwrap_or_default() {
            let mut v = serde_json::to_value(&t)?;
            describe(t.exe.as_deref(), &mut v);
            jobs.push(v);
        }
        let mut services = vec![];
        for s in self.provider.services()?.into_iter().filter(|s| matches!(s.start.as_deref(), Some("automatic" | "delayed" | "manual")) && !s.path.as_deref().is_none_or(in_windows)) {
            let mut v = serde_json::to_value(&s)?;
            describe(s.path.as_deref(), &mut v);
            services.push(v);
        }
        Ok(json!({ "entries": out, "tasks": jobs, "tasksError": error, "services": services, "changes": self.db.changes("startup", 100)?, "checked": now_ms() }))
    }

    /// When each program first contacted each address, for as long as history is kept.
    pub fn endpoints(&self) -> Result<Vec<Value>> {
        Ok(self.db.endpoints()?.into_iter().map(|((app, addr), first)| json!({ "appKey": app, "addr": addr, "firstSeen": first })).collect())
    }

    pub fn firewall_view(&self) -> Result<Value> {
        let f = self.host().firewall()?;
        Ok(json!({ "profiles": f.profiles, "rules": f.rules, "group": FIREWALL_GROUP, "checked": now_ms() }))
    }

    pub fn software_history(&self) -> Result<Vec<Change>> {
        self.db.changes("software", 200)
    }

    // ------------------------------------------------------------------ diagnostics

    /// Exactly what an exported diagnostic file contains. It has no names of files, programs, addresses or people.
    pub fn diagnostics(&self) -> Result<Value> {
        let s = self.specs();
        let actions = self.db.actions(1000)?;
        let mut by: BTreeMap<String, usize> = BTreeMap::new();
        for a in &actions {
            *by.entry(format!("{} {}", a.action, a.status.as_str())).or_default() += 1;
        }
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        for f in self.findings()? {
            *kinds.entry(format!("{} {}", f.kind, f.status.as_str())).or_default() += 1;
        }
        let local: BTreeMap<&str, (bool, u32)> = self.health.lock().iter().map(|(k, h)| (*k, (h.ok, h.failures))).collect();
        let (bytes, tables) = self.db.sizes()?;
        let set = self.settings();
        Ok(json!({
            "sentinel": env!("CARGO_PKG_VERSION"),
            "created": now_ms(),
            "runningSince": self.started,
            "windows": { "name": s.os, "build": s.os_build, "architecture": s.arch, "administrator": s.elevated },
            "sources": local,
            "database": { "bytes": bytes, "rows": tables, "intact": self.db.integrity_ok()? },
            "findings": kinds,
            "actions": by,
            "settings": { "sampleIntervalMs": set.sample_interval_ms, "processIntervalMs": set.process_interval_ms, "networkIntervalMs": set.network_interval_ms, "retentionDays": set.retention_days, "onlineLookups": set.online_lookups },
            "ownIntegrity": self.own_components()["integrity"],
        }))
    }

    pub fn export_diagnostics(&self, dir: &Path) -> Result<PathBuf> {
        write_export(dir, "diagnostics", &serde_json::to_string_pretty(&self.diagnostics()?)?)
    }
}

fn write_export(dir: &Path, what: &str, text: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let p = dir.join(format!("Sentinel {what} {}.json", chrono::Local::now().format("%Y-%m-%d %H-%M-%S")));
    std::fs::write(&p, text)?;
    Ok(p)
}

fn startup_id(e: &StartupEntry) -> String {
    format!("{}|{}|{}", e.location, e.name, e.command)
}

fn summary(s: &snapshot::Snapshot) -> Value {
    let counts: BTreeMap<&String, usize> = s.sections.iter().map(|(k, v)| (k, v.len())).collect();
    json!({ "id": s.id, "name": s.name, "ts": s.ts, "appVersion": s.app_version, "sections": counts, "missing": s.missing })
}

/// Crashes per program during the last seven days.
/// The program that a record is about: `game.exe crashed`, `game stopped responding`.
fn program_of(title: &str) -> String {
    match title.split_once(".exe") {
        Some((n, _)) => format!("{n}.exe"),
        None => title.trim_end_matches(" crashed").trim_end_matches(" stopped responding").into(),
    }
}

fn crashes(log: &[LogEvent], now: Millis) -> Vec<(String, u32)> {
    let mut n: BTreeMap<String, u32> = BTreeMap::new();
    for e in log.iter().filter(|e| e.category == "app_crash" && now - e.ts < 7 * 86_400_000) {
        *n.entry(e.title.trim_end_matches(" crashed").to_string()).or_default() += 1;
    }
    n.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_name_their_program() {
        assert_eq!(["a b.exe crashed", "game.exe stopped responding", "tool-2 crashed"].map(program_of), ["a b.exe", "game.exe", "tool-2"]);
    }

    #[test]
    fn the_catalog_of_exploited_vulnerabilities_is_checked_before_use() {
        let v = json!({ "catalogVersion": "2026.12.30", "vulnerabilities": [
            { "cveID": "CVE-2024-1", "dateAdded": "2024-01-02", "dueDate": "2024-02-02", "knownRansomwareCampaignUse": "Known" },
            { "cveID": "<script>", "dateAdded": "x" }, { "other": 1 } ] });
        let k = parse_kev(&v).unwrap();
        assert!(k.len() == 1 && k["CVE-2024-1"].ransomware);
        assert!(parse_kev(&json!({ "vulnerabilities": [] })).is_err() && parse_kev(&json!([])).is_err());
    }
}
