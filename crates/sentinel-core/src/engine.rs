//! The running application core: schedules collectors, owns shared state and connects modules.
//! Every collector failure is recorded in [`SourceHealth`] and never stops the others.
use crate::{
    collect::{FileDetails, SystemProvider},
    db::*,
    engines::{behavior, correlate, identity::AppIndex, own, performance::*, report, risk, selfupdate, updates, version, vuln},
    error::{Error, Result},
    model::*,
    settings::Settings,
    storage::{catalog, cleanup::*, safety::KnownDirs, scan},
};
mod actions;
mod system;
pub use actions::Suggestion;

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub type Emit = Box<dyn Fn(&str, Value) + Send + Sync>;

const NOTIFY_COOLDOWN_MS: i64 = 6 * 3_600_000;
const BEHAVIOR_EXPIRY_MS: i64 = 7 * 86_400_000;
const CONNECTION_SAVE_MS: i64 = 60_000;
const MAX_EVENTS_PER_TICK: usize = 40;

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SourceHealth {
    pub ok: bool,
    pub last_success: Option<Millis>,
    pub last_error: Option<String>,
    pub failures: u32,
}

#[derive(Default)]
struct Live {
    sample: SystemSample,
    processes: Vec<ProcessInfo>,
    connections: Vec<Connection>,
    services: Vec<ServiceInfo>,
    startup: Vec<StartupEntry>,
    volumes: Vec<VolumeInfo>,
    index: AppIndex,
    updates: Vec<updates::UpdateInfo>,
    have_processes: bool,
    /// Sentinel's own processes and what each one does.
    own: HashMap<u32, &'static str>,
}

#[derive(Default)]
struct ScanState {
    progress: Arc<scan::Progress>,
    running: bool,
    root: String,
    result: Option<scan::ScanResult>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskState {
    pub running: bool,
    pub done: usize,
    pub total: usize,
    pub current: String,
    pub errors: Vec<String>,
}

#[derive(Default)]
struct Tracked {
    map: HashMap<String, Connection>,
    loaded: bool,
    saved: Millis,
}

pub struct Engine {
    pub db: Db,
    provider: Arc<dyn SystemProvider>,
    nvd: Box<dyn vuln::NvdSource>,
    dirs: Option<KnownDirs>,
    own: own::Own,
    quarantine_dir: PathBuf,
    settings: RwLock<Settings>,
    live: RwLock<Live>,
    perf: Mutex<PerformanceEngine>,
    details: Mutex<HashMap<String, FileDetails>>,
    verified: Mutex<HashMap<String, FileDetails>>,
    tracked: Mutex<Tracked>,
    health: Mutex<BTreeMap<&'static str, SourceHealth>>,
    notified: Mutex<HashMap<String, Millis>>,
    /// Serialises read-modify-write of findings between the worker threads.
    finding_lock: Mutex<()>,
    plan: Mutex<Option<Plan>>,
    cleaning: Mutex<()>,
    scan: Mutex<ScanState>,
    task: Mutex<TaskState>,
    ownership: Mutex<HashMap<String, Value>>,
    host: RwLock<Arc<dyn crate::actions::host::ActionHost>>,
    actions: Mutex<actions::ActionState>,
    system: Mutex<system::SystemState>,
    kev: RwLock<HashMap<String, system::Exploited>>,
    folder_activity: Mutex<HashMap<String, (u64, Vec<PathBuf>)>>,
    last_sample_saved: AtomicI64,
    last_points_saved: AtomicI64,
    stop: AtomicBool,
    emit: Emit,
    started: Millis,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SoftwareItem {
    #[serde(flatten)]
    pub app: Application,
    pub update: Option<updates::UpdateInfo>,
    pub coverage: vuln::Coverage,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unverified: usize,
    pub known_exploited: usize,
    /// `unsupported` or `unknown`. Sentinel never claims support it has not verified.
    pub support: &'static str,
    pub support_note: Option<String>,
    pub vendor_url: Option<String>,
    pub version_known: bool,
    pub running: bool,
}

type Interval = fn(&Settings) -> u64;
type Job = (Interval, fn(&Engine));

impl Engine {
    pub fn new(data_dir: &Path, provider: Arc<dyn SystemProvider>, nvd: Box<dyn vuln::NvdSource>, dirs: Option<KnownDirs>, emit: Emit) -> Result<Arc<Self>> {
        let mut folders = vec![data_dir.to_path_buf()];
        // Where reports go, and where the window keeps its browser data.
        folders.extend(dirs.iter().flat_map(|d| [d.profile.join("Documents").join("Sentinel Reports"), d.local.join("app.projectsentinel.desktop")]));
        if cfg!(unix) {
            folders.extend(dirs.iter().flat_map(|d| [d.roaming.join("app.projectsentinel.desktop"), d.profile.join(".local/share/app.projectsentinel.desktop")]));
        }
        Self::with_identity(data_dir, provider, nvd, dirs, emit, own::Own::running(folders))
    }

    pub fn with_identity(data_dir: &Path, provider: Arc<dyn SystemProvider>, nvd: Box<dyn vuln::NvdSource>, mut dirs: Option<KnownDirs>, emit: Emit, own: own::Own) -> Result<Arc<Self>> {
        let db = Db::open(&data_dir.join("sentinel.db"))?;
        let settings = db.settings();
        own::store(&db, &own.load(own::stored(&db)))?;
        if let Some(d) = &mut dirs {
            d.protected.push(own.exe.clone());
            d.protected.extend(own.folders.iter().cloned());
        }
        let live = Live {
            updates: db.get("updates")?.unwrap_or_default(),
            // Last known inventory: the interface is useful before the first discovery finishes.
            index: AppIndex::new(db.apps()?),
            ..Default::default()
        };
        let e = Arc::new(Self {
            db,
            provider,
            nvd,
            dirs,
            own,
            quarantine_dir: data_dir.join("quarantine"),
            settings: RwLock::new(settings),
            live: RwLock::new(live),
            perf: Default::default(),
            details: Default::default(),
            verified: Default::default(),
            tracked: Default::default(),
            health: Default::default(),
            notified: Default::default(),
            finding_lock: Default::default(),
            plan: Default::default(),
            cleaning: Default::default(),
            scan: Default::default(),
            task: Default::default(),
            ownership: Default::default(),
            host: RwLock::new(Arc::new(crate::actions::host::NoHost)),
            actions: Default::default(),
            system: Default::default(),
            kev: Default::default(),
            folder_activity: Default::default(),
            last_sample_saved: AtomicI64::new(0),
            last_points_saved: AtomicI64::new(0),
            stop: AtomicBool::new(false),
            emit,
            started: now_ms(),
        });
        if let Ok(c) = e.cleaner() {
            c.recover()?;
        }
        e.recover_actions()?;
        e.load_kev();
        Ok(e)
    }

    // ------------------------------------------------------------------ scheduling

    pub fn start(self: &Arc<Self>) {
        let groups: [(&'static str, Vec<Job>); 3] = [
            ("sampler", vec![(|s| s.sample_interval_ms, |e| e.tick_sample())]),
            ("activity", vec![(|s| s.process_interval_ms, |e| e.tick_processes()), (|s| s.network_interval_ms, |e| e.tick_network()), (|_| 10_000, |e| e.tick_analysis())]),
            (
                "background",
                vec![
                    (|_| 6 * 3_600_000, |e| e.refresh_inventory()),
                    (|s| s.behavior_interval_ms, |e| e.tick_behavior()),
                    (|_| 60_000, |e| e.tick_folders()),
                    (|_| 30_000, |e| e.tick_hostnames()),
                    (|_| 300_000, |e| e.tick_volumes()),
                    (|_| 3_600_000, |e| e.tick_maintenance()),
                    (|_| 1_800_000, |e| e.tick_sentinel_update()),
                    (|_| 1_800_000, |e| e.tick_health()),
                    (|_| 300_000, |e| e.tick_rules()),
                ],
            ),
        ];
        for (name, jobs) in groups {
            let me = Arc::downgrade(self);
            let _ = std::thread::Builder::new().name(format!("sentinel-{name}")).spawn(move || {
                let mut last: Vec<Option<Instant>> = vec![None; jobs.len()];
                loop {
                    let Some(e) = me.upgrade() else { return };
                    if e.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let s = e.settings();
                    let mut wait = 1000u64;
                    for (i, (interval, job)) in jobs.iter().enumerate() {
                        let every = interval(&s);
                        let elapsed = last[i].map(|t| t.elapsed().as_millis() as u64);
                        if elapsed.is_none_or(|x| x >= every) {
                            last[i] = Some(Instant::now());
                            // One faulty collector must not end the thread that runs the others.
                            if catch_unwind(AssertUnwindSafe(|| job(&e))).is_err() {
                                e.record::<()>(name, Err(Error::Unavailable("A background task", "it stopped unexpectedly and will be retried".into())));
                            }
                            wait = wait.min(every);
                        } else {
                            wait = wait.min(every - elapsed.unwrap_or(0));
                        }
                    }
                    drop(e);
                    std::thread::sleep(Duration::from_millis(wait.clamp(50, 1000)));
                }
            });
        }
        self.watch_folders();
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.scan.lock().progress.cancel.store(true, Ordering::Relaxed);
    }

    fn record<T>(&self, source: &'static str, r: Result<T>) -> Option<T> {
        let mut h = self.health.lock();
        let s = h.entry(source).or_default();
        match r {
            Ok(v) => {
                *s = SourceHealth { ok: true, last_success: Some(now_ms()), last_error: None, failures: 0 };
                Some(v)
            }
            Err(e) => {
                s.ok = false;
                s.failures += 1;
                s.last_error = Some(e.to_string());
                let first = s.failures == 1;
                drop(h);
                if first {
                    let _ = self.db.add_events(&[Event::new(EventKind::Collector, Severity::Low, format!("Monitoring source unavailable: {source}"), e.to_string())]);
                }
                None
            }
        }
    }

    fn save_events(&self, mut ev: Vec<Event>) {
        if ev.is_empty() {
            return;
        }
        if ev.len() > MAX_EVENTS_PER_TICK {
            let extra = ev.len() - MAX_EVENTS_PER_TICK;
            ev.sort_by_key(|e| std::cmp::Reverse(e.severity));
            ev.truncate(MAX_EVENTS_PER_TICK);
            ev.push(Event::new(EventKind::Collector, Severity::Info, format!("{extra} more events in the same moment"), "They were counted but not stored one by one, to keep the history small."));
        }
        self.record("event storage", self.db.add_events(&ev));
        (self.emit)("events", json!({ "count": ev.len() }));
    }

    // ------------------------------------------------------------------ collectors

    pub fn tick_sample(&self) {
        let Some(s) = self.record("system performance", self.provider.sample()) else { return };
        let t = self.settings().thresholds;
        let ev = self.perf.lock().push_sample(s.clone(), &t);
        self.save_events(ev);
        if s.ts - self.last_sample_saved.load(Ordering::Relaxed) >= 10_000 {
            self.last_sample_saved.store(s.ts, Ordering::Relaxed);
            self.record("history storage", self.db.add_sample(&s));
        }
        (self.emit)("sample", serde_json::to_value(&s).unwrap_or(Value::Null));
        self.live.write().sample = s;
    }

    fn file_details(&self, exe: &str) -> FileDetails {
        if let Some(d) = self.details.lock().get(exe) {
            return d.clone();
        }
        let d = self.provider.file_details(Path::new(exe));
        let mut m = self.details.lock();
        if m.len() > 5000 {
            m.clear();
        }
        m.insert(exe.to_string(), d.clone());
        d
    }

    /// Signature checks read the whole file, so results are kept until the file changes size.
    fn verify(&self, exe: &str) -> FileDetails {
        let size = std::fs::metadata(exe).ok().map(|m| m.len());
        if let Some(d) = self.verified.lock().get(exe).filter(|d| d.size == size) {
            return d.clone();
        }
        let d = FileDetails { size, ..self.provider.verify_file(Path::new(exe)) };
        self.verified.lock().insert(exe.to_string(), d.clone());
        d
    }

    pub fn tick_processes(&self) {
        let Some(mut procs) = self.record("processes", self.provider.processes()) else { return };
        let ts = now_ms();
        if let Some(s) = self.record("services", self.provider.services()) {
            self.live.write().services = s;
        }
        let exes: HashSet<String> = procs.iter().filter_map(|p| p.exe.clone()).collect();
        let details: HashMap<String, FileDetails> = exes.into_iter().map(|e| (e.clone(), self.file_details(&e))).collect();
        let (old, had) = {
            let l = self.live.read();
            let mut services: HashMap<u32, Vec<String>> = HashMap::new();
            for s in l.services.iter().filter(|s| s.pid != 0) {
                services.entry(s.pid).or_default().push(s.display_name.clone());
            }
            let mut conns: HashMap<u32, u32> = HashMap::new();
            for c in l.connections.iter().filter(|c| c.remote_addr.is_some()) {
                *conns.entry(c.pid).or_default() += 1;
            }
            for p in &mut procs {
                let d = p.exe.as_ref().and_then(|e| details.get(e));
                let id = l.index.identify(&p.name, p.exe.as_deref(), d.and_then(|d| d.product.as_deref()), d.and_then(|d| d.company.as_deref()));
                (p.app_key, p.app_name, p.publisher) = (id.key, id.name, id.publisher);
                p.services = services.remove(&p.pid).unwrap_or_default();
                p.connections = conns.get(&p.pid).copied().unwrap_or(0);
            }
            (l.processes.clone(), l.have_processes)
        };
        let own_pids = own::processes(&procs, &|p| p.pid == self.own.pid || p.exe.as_deref().is_some_and(|e| self.judge(e).is_own()));
        mark_own(&mut procs, &own_pids);
        // Sentinel's own helpers (web view, winget, Edge for PDF) are not interesting to the user.
        let helper = |p: &ProcessInfo| p.own.as_deref().is_some_and(|o| o != "main") || p.ppid == Some(self.own.pid);
        let mut events = vec![];
        let mut found = vec![];
        if had {
            let (started, stopped) = behavior::diff(&old, &procs);
            let by_pid: HashMap<u32, &ProcessInfo> = old.iter().chain(&procs).map(|p| (p.pid, p)).collect();
            for p in started.iter().filter(|p| !helper(p)) {
                let parent = p.ppid.and_then(|x| by_pid.get(&x));
                let by = parent.map_or(String::new(), |x| format!(" Started by {} (PID {}).", x.name, x.pid));
                events.push(
                    Event::new(EventKind::ProcessStarted, Severity::Info, format!("{} started", p.name), format!("{}.{by}", p.exe.as_deref().unwrap_or("Location not available")))
                        .app(&p.app_key)
                        .pid(p.pid)
                        .at(ts),
                );
                if p.own.is_none() {
                    found.extend(parent.and_then(|x| behavior::unusual_child(p, x)));
                }
            }
            for p in stopped.iter().filter(|p| !helper(p)) {
                events.push(
                    Event::new(EventKind::ProcessStopped, Severity::Info, format!("{} stopped", p.name), format!("It had been running for {}.", duration(ts / 1000 - p.start_time as i64)))
                        .app(&p.app_key)
                        .pid(p.pid)
                        .at(ts),
                );
            }
            let own = |v: &[&ProcessInfo]| v.iter().map(|p| (*p).clone()).collect::<Vec<_>>();
            events.extend(self.perf.lock().track_restarts(ts, &own(&stopped), &own(&started), &procs));
        }
        self.perf.lock().push_processes(ts, &procs);
        if ts - self.last_points_saved.load(Ordering::Relaxed) >= 30_000 {
            self.last_points_saved.store(ts, Ordering::Relaxed);
            // The largest by memory and by CPU together explain almost every slowdown.
            let mut keep: HashSet<u32> = HashSet::new();
            let mut v: Vec<&ProcessInfo> = procs.iter().collect();
            v.sort_by_key(|p| std::cmp::Reverse(p.mem));
            keep.extend(v.iter().take(12).map(|p| p.pid));
            v.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
            keep.extend(v.iter().take(8).filter(|p| p.cpu > 0.1).map(|p| p.pid));
            let pts: Vec<ProcessPoint> = procs
                .iter()
                .filter(|p| keep.contains(&p.pid))
                .map(|p| ProcessPoint { ts, pid: p.pid, start_time: p.start_time, app_key: p.app_key.clone(), name: p.name.clone(), cpu: p.cpu, mem: p.mem, disk: p.disk_read_bps + p.disk_write_bps })
                .collect();
            self.record("history storage", self.db.add_process_points(&pts));
        }
        {
            let mut l = self.live.write();
            l.processes = procs;
            l.have_processes = true;
            l.own = own_pids;
        }
        self.save_events(events);
        if self.settings().monitor_behavior {
            self.open_findings(found);
        }
        (self.emit)("processes", Value::Null);
    }

    pub fn tick_network(&self) {
        if !self.settings().monitor_network {
            self.live.write().connections.clear();
            return;
        }
        let Some(mut conns) = self.record("network connections", self.provider.connections()) else { return };
        let ts = now_ms();
        let owners: HashMap<u32, (String, String, String)> = self.live.read().processes.iter().map(|p| (p.pid, (p.name.clone(), p.app_key.clone(), p.app_name.clone()))).collect();
        let own: HashSet<u32> = self.live.read().own.keys().copied().collect();
        let mut events = vec![];
        let mut changed = vec![];
        let mut contacts = vec![];
        {
            let mut t = self.tracked.lock();
            if !t.loaded {
                t.loaded = true;
                for c in self.db.connection_history(None, 5000).unwrap_or_default() {
                    t.map.insert(conn_key(&c), c);
                }
            }
            t.map.values_mut().for_each(|c| c.active = false);
            let mut talkers: HashSet<String> = t.map.values().filter(|c| c.scope == "internet").filter_map(|c| c.app_key.clone()).collect();
            // Rewriting unchanged rows every few seconds would only wear the disk.
            let save_all = ts - t.saved >= CONNECTION_SAVE_MS;
            if save_all {
                t.saved = ts;
            }
            for c in &mut conns {
                let owner = owners.get(&c.pid);
                c.process = match owner {
                    Some(o) => o.0.clone(),
                    None if c.pid == 0 => "System (closing)".into(),
                    None => format!("PID {}", c.pid),
                };
                c.app_key = owner.map(|o| o.1.clone());
                c.last_seen = ts;
                let key = conn_key(c);
                let known = t.map.get(&key).map(|k| (k.first_seen, k.hostname.clone()));
                let is_new = known.is_none();
                if let Some((first, host)) = known {
                    c.first_seen = first;
                    c.hostname = host;
                } else if let (Some((_, k, n)), "internet") = (owner, c.scope.as_str()) {
                    // Every request that Sentinel makes was asked for by the user, so it is listed but not announced.
                    if talkers.insert(k.clone()) && !own.contains(&c.pid) {
                        events.push(
                            Event::new(
                                EventKind::ConnectionOpened,
                                Severity::Info,
                                format!("{n} connected to the internet"),
                                format!("First observed internet connection: {} port {} ({}).", c.remote_addr.as_deref().unwrap_or("?"), c.remote_port.unwrap_or(0), c.protocol),
                            )
                            .app(k)
                            .pid(c.pid)
                            .at(ts),
                        );
                    }
                }
                t.map.insert(key.clone(), c.clone());
                if is_new || save_all {
                    if let (Some(app), Some(addr), "internet") = (&c.app_key, &c.remote_addr, c.scope.as_str()) {
                        contacts.push((app.clone(), addr.clone()));
                    }
                    changed.push((key, c.clone()));
                }
            }
            if t.map.len() > 6000 {
                let mut old: Vec<(Millis, String)> = t.map.iter().filter(|(_, c)| !c.active).map(|(k, c)| (c.last_seen, k.clone())).collect();
                old.sort();
                for (_, k) in old.into_iter().take(2000) {
                    t.map.remove(&k);
                }
            }
        }
        self.record("history storage", self.db.put_connections(&changed));
        self.record("history storage", contacts.iter().try_for_each(|(app, addr)| self.db.touch_endpoint(app, addr, ts).map(drop)));
        self.live.write().connections = conns;
        self.save_events(events);
        (self.emit)("connections", Value::Null);
    }

    pub fn tick_behavior(&self) {
        if !self.settings().monitor_behavior {
            return;
        }
        let mut events = vec![];
        let mut found = vec![];

        if let Some(now) = self.record("startup entries", self.provider.startup_entries()) {
            let old: Option<Vec<StartupEntry>> = self.db.get("startup_baseline").ok().flatten();
            match &old {
                None => events.push(Event::new(
                    EventKind::Collector,
                    Severity::Info,
                    "Behavior monitoring started",
                    "Startup entries and important settings were recorded. Later changes will be compared with them.",
                )),
                Some(old) => {
                    let (added, removed) = behavior::startup_diff(old, &now);
                    for (e, word) in added.iter().map(|e| (e, "Added")).chain(removed.iter().map(|e| (e, "Removed"))) {
                        self.record("history storage", self.db.add_change("startup", &e.name, &format!("{word}: {}, {}", e.location, e.command)));
                    }
                    for e in &now {
                        let was = old.iter().find(|o| (&o.location, &o.name, &o.command) == (&e.location, &e.name, &e.command)).map(|o| o.enabled != Some(false));
                        if was.is_some_and(|w| w != (e.enabled != Some(false))) {
                            self.record("history storage", self.db.add_change("startup", &e.name, if e.enabled == Some(false) { "Turned off" } else { "Turned on" }));
                        }
                    }
                    for a in added {
                        let app = a.exe.as_deref().and_then(|e| self.live.read().index.find(e).map(|a| (a.key.clone(), a.name.clone())));
                        if a.exe.as_deref().is_some_and(|e| self.judge(e).is_own()) {
                            let ev = Event::new(
                                EventKind::StartupAdded,
                                Severity::Info,
                                format!("Sentinel now starts with {}", crate::platform::NAME),
                                format!("{}: {}. Sentinel recognised its own program.", a.location, a.command),
                            );
                            events.push(tag(ev, app.map(|a| a.0)));
                            continue;
                        }
                        let d = a.exe.as_deref().map(|e| self.verify(e));
                        found.push(behavior::startup_finding(&a, app.as_ref().map(|(k, n)| (k.as_str(), n.as_str())), d.as_ref()));
                        let ev = Event::new(EventKind::StartupAdded, Severity::Low, format!("{} was added to startup", a.name), format!("{}: {}", a.location, a.command));
                        events.push(tag(ev, app.map(|a| a.0)));
                    }
                    events.extend(removed.into_iter().map(|r| Event::new(EventKind::StartupRemoved, Severity::Info, format!("{} was removed from startup", r.name), r.location)));
                }
            }
            if old.as_ref() != Some(&now) {
                self.record("history storage", self.db.set("startup_baseline", &now));
            }
            self.note_startup(&now);
            self.live.write().startup = now;
        }

        let cfg = self.provider.config_state();
        let old: Option<Vec<(String, String)>> = self.db.get("config_baseline").ok().flatten();
        for (name, before, after) in old.as_ref().map(|o| behavior::config_diff(o, &cfg)).unwrap_or_default() {
            let f = behavior::config_finding(&name, &before, &after);
            events.push(Event::new(EventKind::ConfigChanged, f.severity.min(Severity::Medium), f.title.clone(), f.evidence.join(" ")));
            if f.severity > Severity::Info {
                found.push(f);
            }
        }
        if old.as_ref() != Some(&cfg) {
            self.record("history storage", self.db.set("config_baseline", &cfg));
        }

        let files = self.provider.sensitive_files();
        let paths: Vec<PathBuf> = files.iter().map(|f| f.2.clone()).collect();
        let (procs, conns) = {
            let l = self.live.read();
            (l.processes.clone(), l.connections.clone())
        };
        if let Some(users) = self.record("sensitive file access", self.provider.file_users(&paths)) {
            for (pid, i) in users {
                let (Some(p), Some((browser, what, _))) = (procs.iter().find(|p| p.pid == pid), files.get(i)) else { continue };
                if p.own.is_some() || behavior::expected_reader(browser, p) {
                    continue;
                }
                let d = p.exe.as_deref().map(|e| self.verify(e));
                let f = behavior::sensitive_finding(browser, what, p, d.as_ref());
                if self.db.finding(&f.id).ok().flatten().is_none_or(|o| o.status == FindingStatus::Resolved) {
                    events.push(Event::new(EventKind::SensitiveAccess, Severity::Medium, f.title.clone(), f.what.clone()).app(&p.app_key).pid(pid));
                }
                found.push(f);
            }
        }

        let online: HashSet<u32> = conns.iter().filter(|c| c.scope == "internet").map(|c| c.pid).collect();
        for p in procs.iter().filter(|p| p.own.is_none()) {
            if let Some(exe) = p.exe.as_deref().filter(|e| behavior::transient_location(e).is_some()) {
                let d = self.verify(exe);
                found.extend(behavior::transient_process(p, Some(&d), online.contains(&p.pid)));
            }
        }
        self.save_events(events);
        self.open_findings(found);
        self.resolve_where(|f| f.id.starts_with("behavior:") && now_ms() - f.last_seen > BEHAVIOR_EXPIRY_MS);
        self.sync_findings("own:", self.own_findings(), 0);
    }

    fn watch_folders(self: &Arc<Self>) {
        use notify::{EventKind as K, RecursiveMode, Watcher};
        let Some(dirs) = &self.dirs else { return };
        let folders: Vec<(String, PathBuf)> = ["Documents", "Desktop", "Pictures", "Downloads"].iter().map(|n| (n.to_string(), dirs.profile.join(n))).filter(|(_, p)| p.is_dir()).collect();
        let me = Arc::downgrade(self);
        let names = folders.clone();
        let watcher = notify::recommended_watcher(move |r: notify::Result<notify::Event>| {
            let (Some(e), Ok(ev)) = (me.upgrade(), r) else { return };
            if !matches!(ev.kind, K::Create(_) | K::Modify(_) | K::Remove(_)) || !e.settings.read().watch_folders {
                return;
            }
            let mut m = e.folder_activity.lock();
            for p in ev.paths.iter().filter(|p| !e.own.is_own_file(p)) {
                if let Some((n, _)) = names.iter().find(|(_, f)| p.starts_with(f)) {
                    let a = m.entry(n.clone()).or_default();
                    a.0 += 1;
                    if a.1.len() < 5 && !a.1.contains(p) {
                        a.1.push(p.clone());
                    }
                }
            }
        });
        let Some(mut w) = self.record("folder activity", watcher.map_err(|e| Error::Unavailable("Folder monitoring", e.to_string()))) else { return };
        for (_, p) in &folders {
            self.record("folder activity", w.watch(p, RecursiveMode::Recursive).map_err(|e| Error::Unavailable("Folder monitoring", e.to_string())));
        }
        // The watcher stops when dropped, so a thread keeps it for as long as the engine lives.
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("sentinel-watch".into()).spawn(move || {
            let _w = w;
            while me.upgrade().is_some_and(|e| !e.stop.load(Ordering::Relaxed)) {
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    /// Summarises folder activity once a minute. File names are not stored.
    pub fn tick_folders(&self) {
        let activity: Vec<_> = self.folder_activity.lock().drain().collect();
        let mut events = vec![];
        let mut found = vec![];
        for (folder, (count, samples)) in activity {
            let files: Vec<PathBuf> = samples.into_iter().filter(|p| p.is_file()).collect();
            let users = self.provider.file_users(&files).unwrap_or_default();
            let who = {
                let l = self.live.read();
                users.iter().find_map(|(pid, _)| l.processes.iter().find(|p| p.pid == *pid && p.own.is_none())).map(|p| (p.app_key.clone(), p.app_name.clone()))
            };
            let by = who
                .as_ref()
                .map_or_else(|| format!("{} did not report which application made the changes.", crate::platform::NAME), |(_, n)| format!("{n} had at least one of the changed files open."));
            events.push(tag(Event::new(EventKind::FolderActivity, Severity::Info, format!("{count} file changes in {folder}"), by.clone()), who.as_ref().map(|w| w.0.clone())));
            if count >= 1000 {
                let f = Finding::new(format!("behavior:mass:{folder}").to_lowercase(), Module::Behavior, "mass_change", format!("Many files changed in {folder}"))
                    .explain(
                        format!("{} reported {count} file changes in {folder} within about a minute.", crate::platform::NAME),
                        "Copying, extracting, synchronising and building software all do this. Ransomware also changes many personal files quickly.",
                    )
                    .evidence(vec![by])
                    .rate(Severity::Medium, Confidence::Low, Basis::Inferred, 0.9)
                    .steps(&[
                        "If you were copying, extracting or synchronising files, no action is needed.",
                        &format!("If your files no longer open or have strange names, disconnect from the network and run {}.", crate::platform::SCANNER),
                    ]);
                found.push(match &who {
                    Some((k, n)) => f.app(k, n),
                    None => f,
                });
            }
        }
        self.save_events(events);
        self.open_findings(found);
    }

    pub fn tick_hostnames(&self) {
        if !self.settings().resolve_hostnames {
            return;
        }
        let todo: Vec<(String, String)> =
            self.tracked.lock().map.iter().filter(|(_, c)| c.active && c.scope == "internet" && c.hostname.is_none()).filter_map(|(k, c)| Some((k.clone(), c.remote_addr.clone()?))).take(10).collect();
        for (k, addr) in todo {
            // An empty name records that there is none, so it is not looked up again.
            let name = self.provider.reverse_dns(&addr).unwrap_or_default();
            if let Some(c) = self.tracked.lock().map.get_mut(&k) {
                c.hostname = Some(name);
            }
        }
    }

    pub fn tick_volumes(&self) {
        let Some(v) = self.record("drives", self.provider.volumes()) else { return };
        let ts = now_ms();
        let last: Millis = self.db.get("volumes_saved").ok().flatten().unwrap_or(0);
        if ts - last > 6 * 3_600_000 {
            self.record("history storage", self.db.add_volumes(ts, &v).and_then(|()| self.db.set("volumes_saved", &ts)));
        }
        let limit = self.settings().thresholds.storage_free_pct;
        self.sync_findings("storage:low:", v.iter().filter_map(|v| scan::low_space(v, limit)).collect(), 0);
        self.live.write().volumes = v;
    }

    pub fn tick_maintenance(&self) {
        let s = self.settings();
        self.record("history retention", self.db.prune(s.retention_days, s.max_events));
    }

    pub fn tick_analysis(&self) {
        let mut f = self.perf.lock().findings(now_ms(), &self.settings().thresholds);
        // A storage scan that the user started is the reason why Sentinel is busy.
        if self.scan.lock().running {
            let key = self.own_key();
            f.retain(|f| f.kind != "unusual_activity" || f.app_key != key);
        }
        f.extend(self.many_children());
        // A minute of grace stops findings from flickering around a threshold.
        self.sync_findings("perf:", f, 60_000);
    }

    /// Discovers applications and links startup entries and services to them.
    pub fn refresh_inventory(&self) {
        let Some(mut apps) = self.record("installed applications", self.provider.applications()) else { return };
        let services = self.provider.services().unwrap_or_default();
        let startup = self.provider.startup_entries().unwrap_or_default();
        let index = AppIndex::new(apps.clone());
        for a in &mut apps {
            let mine = |exe: &Option<String>| exe.as_deref().and_then(|e| index.find(e)).is_some_and(|x| x.key == a.key);
            let s = startup.iter().filter(|s| mine(&s.exe)).map(|s| format!("{} ({})", s.name, s.location)).collect();
            let v = services.iter().filter(|s| mine(&s.path)).map(|s| s.display_name.clone()).collect();
            (a.startup, a.services) = (s, v);
        }
        let old = self.db.apps().unwrap_or_default();
        let mut events = vec![];
        if !old.is_empty() {
            let before: HashMap<&str, &Application> = old.iter().map(|a| (a.key.as_str(), a)).collect();
            let after: HashSet<&str> = apps.iter().map(|a| a.key.as_str()).collect();
            for a in &apps {
                let v = a.version.as_deref().unwrap_or("unknown version");
                match before.get(a.key.as_str()) {
                    None => events.push(Event::new(EventKind::AppInstalled, Severity::Info, format!("{} was installed", a.name), format!("Version: {v}")).app(&a.key)),
                    Some(o) if o.version != a.version => events.push(
                        Event::new(EventKind::AppUpdated, Severity::Info, format!("{} changed version", a.name), format!("From {} to {v}", o.version.as_deref().unwrap_or("unknown version")))
                            .app(&a.key),
                    ),
                    _ => {}
                }
            }
            // A Store entry that only registered a desktop program may disappear while the program stays installed.
            let still_there = |o: &Application| o.source == "store" && apps.iter().any(|a| a.source == "desktop" && a.name.eq_ignore_ascii_case(&o.name));
            for o in old.iter().filter(|o| !after.contains(o.key.as_str()) && !still_there(o)) {
                events.push(Event::new(EventKind::AppRemoved, Severity::Info, format!("{} was removed", o.name), "It is no longer registered as installed.").app(&o.key));
            }
        }
        for e in &events {
            self.record("history storage", self.db.add_change("software", &e.title, &e.detail));
        }
        self.record("history storage", self.db.replace_apps(&apps));
        {
            let mut l = self.live.write();
            updates::link(&mut l.updates, &apps);
            l.index = AppIndex::new(apps);
        }
        self.save_events(events);
        self.evaluate_software();
        (self.emit)("inventory", Value::Null);
    }

    // ------------------------------------------------------------------ Sentinel itself

    /// Decides whether a program file is Sentinel. Several facts have to agree; a name is not enough.
    fn judge(&self, exe: &str) -> own::Verdict {
        let mut d = self.file_details(exe);
        if d.product.as_deref() == Some(own::PRODUCT) {
            d.signature = self.verify(exe).signature;
        }
        let installed = self.live.read().index.by_key(own::INSTALL_KEY).cloned();
        self.own.judge(exe, installed.as_ref(), &d)
    }

    fn own_key(&self) -> Option<String> {
        self.live.read().processes.iter().find(|p| p.pid == self.own.pid).map(|p| p.app_key.clone())
    }

    fn own_parts(&self) -> Vec<Application> {
        let l = self.live.read();
        own::dependencies(l.index.apps().iter().find(|a| cfg!(windows) && a.name.to_lowercase().contains("webview2 runtime")))
    }

    fn own_findings(&self) -> Vec<Finding> {
        let mut v: Vec<Finding> = self.own.integrity().into_iter().collect();
        let installed = self.live.read().index.by_key(own::INSTALL_KEY).cloned();
        for exe in installed.iter().flat_map(|a| &a.executables).filter(|e| !own::same_path(Path::new(e), &self.own.exe)) {
            if let own::Verdict::Changed { reason } = self.judge(exe) {
                v.push(
                    Finding::new(format!("own:changed:{}", exe.to_lowercase()), Module::Behavior, "own_integrity", "The installed copy of Sentinel has changed")
                        .explain(reason, "Only an update should change this file, and an update has a new version number.")
                        .evidence(vec![format!("File: {exe}")])
                        .rate(Severity::High, Confidence::Medium, Basis::Observed, 0.8)
                        .steps(&["Install Sentinel again from its page on GitHub.", &format!("Scan the file with {}.", crate::platform::SCANNER)])
                        .app(own::INSTALL_KEY, own::PRODUCT),
                );
            }
        }
        v
    }

    /// Everything that Sentinel recognises as its own, with the reasons, and what it uses right now.
    pub fn own_components(&self) -> Value {
        let l = self.live.read();
        let mine: Vec<ProcessInfo> = l.processes.iter().filter(|p| p.own.is_some()).cloned().collect();
        let installed = l.index.by_key(own::INSTALL_KEY).cloned();
        drop(l);
        let mut parts: Vec<own::Component> = vec![];
        let mut exes: Vec<String> = vec![self.own.exe.to_string_lossy().into_owned()];
        exes.extend(installed.iter().flat_map(|a| a.executables.clone()));
        exes.extend(mine.iter().filter(|p| p.own.as_deref() == Some("main")).filter_map(|p| p.exe.clone()));
        let mut seen = HashSet::new();
        for e in exes.into_iter().filter(|e| seen.insert(e.to_lowercase())) {
            let (role, detail, evidence, confidence) = match self.judge(&e) {
                own::Verdict::Own { evidence, confidence } => ("program", String::new(), evidence, Some(confidence)),
                own::Verdict::Changed { reason } => ("changed", reason, vec![], None),
                own::Verdict::Unverified { reason } => ("unverified", reason, vec![], None),
                own::Verdict::Other => ("unverified", "Nothing confirms that this file is Sentinel.".into(), vec![], None),
            };
            let running = same(&e, &self.own.exe);
            let version = if running { Some(self.own.version.clone()) } else { self.file_details(&e).version };
            let detail = if running && detail.is_empty() { "The program that is running now.".into() } else { detail };
            parts.push(own::Component { name: own::PRODUCT.into(), role: role.into(), path: Some(e), version, detail, evidence, confidence });
        }
        for f in &self.own.folders {
            if f.exists() {
                parts.push(own::Component {
                    name: "Data folder".into(),
                    role: "folder".into(),
                    path: Some(f.to_string_lossy().into_owned()),
                    version: None,
                    detail: "Created by Sentinel. Cleanup never touches it.".into(),
                    evidence: vec![],
                    confidence: None,
                });
            }
        }
        for a in self.own_parts() {
            parts.push(own::Component {
                name: a.name,
                role: "dependency".into(),
                path: a.install_location,
                version: a.version,
                detail: "Checked together with your software when you download vulnerability records.".into(),
                evidence: vec![],
                confidence: None,
            });
        }
        json!({
            "components": parts,
            "processes": mine,
            "cpu": mine.iter().map(|p| p.cpu).sum::<f32>(),
            "mem": mine.iter().map(|p| p.mem).sum::<u64>(),
            "integrity": if self.own.hash.is_none() { "unknown" } else if self.own.integrity().is_some() { "changed" } else { "unchanged" },
        })
    }

    // ------------------------------------------------------------------ findings

    fn context(&self, f: &Finding) -> risk::Context {
        let Some(k) = f.app_key.as_deref() else { return Default::default() };
        let l = self.live.read();
        let mine: Vec<&ProcessInfo> = l.processes.iter().filter(|p| p.app_key == k).collect();
        let pids: HashSet<u32> = mine.iter().map(|p| p.pid).collect();
        let verified = self.verified.lock();
        risk::Context {
            known_exploited: f.kind == "vulnerability" && f.evidence.iter().any(|e| e.contains("known to be exploited")),
            running_now: !mine.is_empty(),
            internet_connected: l.connections.iter().any(|c| pids.contains(&c.pid) && c.scope == "internet"),
            unsigned: mine.iter().filter(|p| p.own.is_none()).filter_map(|p| p.exe.as_ref()).any(|e| behavior::is_unsigned(verified.get(e))),
        }
    }

    /// Adds or refreshes findings. Dismissed ones stay dismissed unless they became more severe.
    fn open_findings(&self, found: Vec<Finding>) {
        if found.is_empty() {
            return;
        }
        let _g = self.finding_lock.lock();
        let ts = now_ms();
        let mut events = vec![];
        for mut f in found {
            let ctx = self.context(&f);
            risk::score(&mut f, ctx);
            f.last_seen = ts;
            let old = self.db.finding(&f.id).ok().flatten();
            let is_new = match &old {
                Some(o) if o.status == FindingStatus::Open => {
                    f.first_seen = o.first_seen;
                    f.review = o.review.clone();
                    false
                }
                Some(o) if o.status == FindingStatus::Dismissed && f.severity <= o.severity => {
                    f.first_seen = o.first_seen;
                    f.status = FindingStatus::Dismissed;
                    false
                }
                _ => true,
            };
            if self.record("finding storage", self.db.put_finding(&f)).is_none() {
                continue;
            }
            if is_new {
                events.push(tag(Event::new(EventKind::FindingOpened, f.severity, f.title.clone(), f.what.clone()), f.app_key.clone()));
                self.notify(&f, ts);
            }
        }
        if !events.is_empty() {
            self.save_events(events);
            (self.emit)("findings", Value::Null);
        }
    }

    /// For checks that always produce their complete result: whatever is missing is resolved.
    fn sync_findings(&self, prefix: &str, found: Vec<Finding>, grace_ms: i64) {
        let ids: HashSet<String> = found.iter().map(|f| f.id.clone()).collect();
        self.open_findings(found);
        self.resolve_where(|f| f.id.starts_with(prefix) && !ids.contains(&f.id) && now_ms() - f.last_seen >= grace_ms);
    }

    fn resolve_where(&self, cond: impl Fn(&Finding) -> bool) {
        let _g = self.finding_lock.lock();
        let mut events = vec![];
        for mut f in self.db.findings(Some(FindingStatus::Open)).unwrap_or_default().into_iter().filter(|f| cond(f)) {
            f.status = FindingStatus::Resolved;
            if self.record("finding storage", self.db.put_finding(&f)).is_some() {
                events.push(tag(Event::new(EventKind::FindingResolved, Severity::Info, format!("Resolved: {}", f.title), "Sentinel no longer observes this."), f.app_key));
            }
        }
        if !events.is_empty() {
            self.save_events(events);
            (self.emit)("findings", Value::Null);
        }
    }

    fn notify(&self, f: &Finding, ts: Millis) {
        let p = self.settings().notifications;
        let on = match f.module {
            Module::Performance => p.performance,
            Module::Behavior => p.behavior,
            Module::Software => p.software,
            Module::Storage => p.storage,
        };
        if !on || f.severity < p.min_severity || f.confidence == Confidence::Low {
            return;
        }
        {
            let mut n = self.notified.lock();
            if n.get(&f.id).is_some_and(|t| ts - t < NOTIFY_COOLDOWN_MS) {
                return;
            }
            n.insert(f.id.clone(), ts);
        }
        let n = Notification { id: 0, ts, module: f.module, severity: f.severity, title: f.title.clone(), body: f.what.clone(), finding_id: Some(f.id.clone()), read: false };
        if self.record("notifications", self.db.add_notification(&n)).is_some() {
            (self.emit)("notification", json!({ "title": n.title, "body": n.body, "desktop": p.desktop }));
        }
    }

    pub fn findings(&self) -> Result<Vec<Finding>> {
        self.db.findings(None)
    }

    /// Dismissed findings keep their evidence. A finding that the user marks as resolved opens again if Sentinel still sees it.
    pub fn set_finding_status(&self, id: &str, status: FindingStatus) -> Result<()> {
        let _g = self.finding_lock.lock();
        let mut f = self.db.finding(id)?.ok_or_else(|| Error::NotFound("this finding".into()))?;
        let word = match status {
            FindingStatus::Open => "You opened again",
            FindingStatus::Resolved => "You marked as resolved",
            FindingStatus::Dismissed => "You dismissed",
        };
        f.status = status;
        self.db.put_finding(&f)?;
        self.save_events(vec![tag(Event::new(EventKind::ActionRun, Severity::Info, format!("{word}: {}", f.title), ""), f.app_key)]);
        (self.emit)("findings", Value::Null);
        Ok(())
    }

    /// Marks an open finding as seen or as being looked into. It stays open.
    pub fn review_finding(&self, id: &str, review: Option<&str>) -> Result<()> {
        if review.is_some_and(|r| !matches!(r, "acknowledged" | "investigating")) {
            return Err(Error::Invalid("this is not a known state".into()));
        }
        let _g = self.finding_lock.lock();
        let mut f = self.db.finding(id)?.ok_or_else(|| Error::NotFound("this finding".into()))?;
        f.review = review.map(Into::into);
        self.db.put_finding(&f)?;
        if let Some(r) = review {
            let word = if r == "acknowledged" { "You acknowledged" } else { "You are investigating" };
            self.save_events(vec![tag(Event::new(EventKind::ActionRun, Severity::Info, format!("{word}: {}", f.title), ""), f.app_key)]);
        }
        (self.emit)("findings", Value::Null);
        Ok(())
    }

    pub fn investigations(&self) -> Result<Vec<correlate::Investigation>> {
        let f = self.db.findings(Some(FindingStatus::Open))?;
        let from = f.iter().map(|f| f.first_seen).min().unwrap_or(0) - 3_600_000;
        let ev = self.db.events(&EventQuery { from: Some(from), limit: Some(5000), ..Default::default() })?;
        let mut list = correlate::investigate(&f, &ev);
        for i in &mut list {
            if let (Some(a), Some(b)) = (i.timeline.first(), i.timeline.last()) {
                i.gaps = self.db.gaps(a.ts, b.ts, 10 * 60_000)?;
            }
        }
        Ok(list)
    }

    // ------------------------------------------------------------------ software

    fn evaluate_software(&self) {
        let s = self.settings();
        let (apps, ups) = {
            let l = self.live.read();
            (l.index.apps().to_vec(), l.updates.clone())
        };
        let (mut v, mut u, mut sup) = (vec![], vec![], vec![]);
        let parts = self.own_parts();
        for a in apps.iter().chain(&parts) {
            let up = pending_update(&ups, a);
            u.extend(up.map(|x| updates::finding(a, x)));
            // Evaluated against the installed version, so an update clears the finding by itself.
            if let Some((mut m, _)) = self.record("vulnerability records", self.evaluate_app(a, s.include_uncertain_matches)) {
                // Uncertain matches stay visible in the list of software. A recommendation needs more.
                if !s.include_uncertain_matches {
                    m.retain(|m| m.confidence > Confidence::Low);
                }
                v.extend(vuln::finding(a, &m, up.map(|u| u.available.as_str())));
            }
            if let Some(note) = vuln::unsupported(a) {
                sup.push(
                    Finding::new(format!("support:{}", a.key), Module::Software, "unsupported", format!("{} is no longer supported", a.name))
                        .explain(note, "Software without support does not receive fixes when new security problems are found.")
                        .evidence(vec![format!("Installed version: {}", a.version.as_deref().unwrap_or("unknown"))])
                        .rate(Severity::Medium, Confidence::High, Basis::Inferred, 0.7)
                        .steps(&["Move to a supported version or an alternative.", "Uninstall it if you no longer need it."])
                        .app(&a.key, &a.name),
                );
            }
        }
        self.sync_findings("vuln:", v, 0);
        self.sync_findings("update:", u, 0);
        self.sync_findings("support:", sup, 0);
    }

    pub fn software(&self) -> Result<Vec<SoftwareItem>> {
        let s = self.settings();
        let l = self.live.read();
        let running: HashSet<&str> = l.processes.iter().map(|p| p.app_key.as_str()).collect();
        l.index
            .apps()
            .iter()
            .map(|a| {
                let (m, coverage) = self.evaluate_app(a, s.include_uncertain_matches)?;
                let sure = || m.iter().filter(|m| m.confidence > Confidence::Low);
                let n = |sev: Severity| sure().filter(|m| m.cve.severity == sev).count();
                let note = vuln::unsupported(a);
                Ok(SoftwareItem {
                    update: pending_update(&l.updates, a).cloned(),
                    critical: n(Severity::Critical),
                    high: n(Severity::High),
                    medium: n(Severity::Medium),
                    low: n(Severity::Low) + n(Severity::Info),
                    unverified: m.len() - sure().count(),
                    known_exploited: sure().filter(|m| m.cve.known_exploited).count(),
                    support: if note.is_some() { "unsupported" } else { "unknown" },
                    support_note: note.map(Into::into),
                    vendor_url: vuln::identify(a).and_then(|p| p.url),
                    version_known: version::is_known(a.version.as_deref()),
                    running: running.contains(a.key.as_str()),
                    coverage,
                    app: a.clone(),
                })
            })
            .collect()
    }

    pub fn vulnerabilities(&self) -> Result<Value> {
        let s = self.settings();
        let mut apps = self.live.read().index.apps().to_vec();
        apps.extend(self.own_parts());
        let mut all = vec![];
        let mut coverage = vec![];
        for a in &apps {
            let (m, c) = self.evaluate_app(a, s.include_uncertain_matches)?;
            coverage.push(json!({ "key": a.key, "name": a.name, "version": a.version, "state": c.state(version::is_known(a.version.as_deref())), "lastChecked": c.last_checked, "matches": m.len(), "incomparable": c.incomparable }));
            all.extend(m);
        }
        let exploited: BTreeMap<String, Value> = all.iter().filter_map(|m: &vuln::VulnMatch| Some((m.cve.id.clone(), self.exploited(&m.cve.id)?))).collect();
        Ok(json!({ "matches": all, "exploited": exploited, "coverage": coverage, "lastUpdate": self.db.get::<Millis>("vuln_updated")?, "lastUpdateCheck": self.db.get::<Millis>("updates_checked")? }))
    }

    fn require_online(&self) -> Result<()> {
        if self.settings().online_lookups {
            Ok(())
        } else {
            Err(Error::Invalid("Online lookups are turned off. You can turn them on in Settings, under Privacy.".into()))
        }
    }

    pub fn task(&self) -> TaskState {
        self.task.lock().clone()
    }

    fn begin_task(&self, what: &str, total: usize) -> Result<()> {
        let mut t = self.task.lock();
        if t.running {
            return Err(Error::Invalid("another check is still running".into()));
        }
        *t = TaskState { running: true, total, current: what.into(), ..Default::default() };
        Ok(())
    }

    fn end_task(&self) {
        let mut t = self.task.lock();
        t.running = false;
        t.current.clear();
    }

    pub fn check_updates(&self) -> Result<usize> {
        self.require_online()?;
        self.begin_task(crate::platform::PACKAGES, 1)?;
        let r = updates::check();
        self.end_task();
        self.note_source(system::WINGET, &r, r.as_ref().ok().map(Vec::len), None);
        let mut u = r?;
        updates::link(&mut u, self.live.read().index.apps());
        self.db.set("updates", &u)?;
        self.db.set("updates_checked", &now_ms())?;
        let n = u.len();
        self.live.write().updates = u;
        self.evaluate_software();
        (self.emit)("inventory", Value::Null);
        Ok(n)
    }

    pub fn sentinel_update(&self) -> Result<selfupdate::Status> {
        Ok(selfupdate::status(selfupdate::CURRENT, self.db.get("sentinel_latest")?))
    }

    /// Asks GitHub for the newest version of Sentinel. Runs on request, or daily if the user agreed.
    pub fn check_sentinel_update(&self) -> Result<selfupdate::Status> {
        let version = selfupdate::parse(&self.nvd.sentinel_release()?)?;
        self.db.set("sentinel_latest", &selfupdate::Latest { version, checked: now_ms() })?;
        let s = self.sentinel_update()?;
        (self.emit)("sentinel_update", serde_json::to_value(&s)?);
        Ok(s)
    }

    pub fn tick_sentinel_update(&self) {
        if self.settings().check_for_updates != Some(true) {
            return;
        }
        let checked = self.sentinel_update().ok().and_then(|s| s.checked).unwrap_or(0);
        if now_ms() - checked < 24 * 3_600_000 {
            return;
        }
        // Being offline is normal, so a failed check stays quiet and is repeated later.
        let Ok(s) = self.check_sentinel_update() else { return };
        let Some(latest) = s.latest.filter(|_| s.available) else { return };
        if self.db.get::<String>("sentinel_notified").ok().flatten().as_ref() == Some(&latest) {
            return;
        }
        let title = format!("Sentinel {latest} is available");
        let body = format!("You have version {}. Open Sentinel to get the update.", s.current);
        let n = Notification { id: 0, ts: now_ms(), module: Module::Software, severity: Severity::Info, title, body, finding_id: None, read: false };
        if self.record("notifications", self.db.add_notification(&n)).is_some() {
            self.record("notifications", self.db.set("sentinel_notified", &latest));
            (self.emit)("notification", json!({ "title": n.title, "body": n.body, "desktop": self.settings().notifications.desktop }));
        }
    }

    /// Asks NVD about each identified application, one at a time within the public rate limit.
    pub fn update_vulnerabilities(&self, only: Option<&str>) -> Result<TaskState> {
        self.require_online()?;
        let s = self.settings();
        let guesses = s.include_uncertain_matches;
        let apps: Vec<Application> = self
            .live
            .read()
            .index
            .apps()
            .iter()
            .chain(&self.own_parts())
            .filter(|a| only.is_none_or(|k| k == a.key))
            .filter(|a| vuln::identify(a).is_some() || (guesses && vuln::guess(a).is_some()))
            .filter(|a| version::is_known(a.version.as_deref()))
            .cloned()
            .collect();
        if apps.is_empty() {
            return Err(Error::NotFound("software that Sentinel can match to the vulnerability database".into()));
        }
        self.begin_task("NIST National Vulnerability Database", apps.len())?;
        self.update_kev();
        let mut ok = 0;
        for (i, a) in apps.iter().enumerate() {
            if self.stop.load(Ordering::Relaxed) || !self.settings().online_lookups {
                break;
            }
            {
                let mut t = self.task.lock();
                (t.done, t.current) = (i, a.name.clone());
            }
            (self.emit)("task", serde_json::to_value(self.task()).unwrap_or(Value::Null));
            if i > 0 {
                self.nvd.pause();
            }
            match vuln::fetch(&*self.nvd, &self.db, a, guesses) {
                Ok(_) => ok += 1,
                Err(e) => {
                    let mut t = self.task.lock();
                    t.errors.push(format!("{}: {e}", a.name));
                    // Repeated failures mean no connection or a limit; more requests would not help.
                    if t.errors.len() >= 3 && ok == 0 {
                        break;
                    }
                }
            }
        }
        self.end_task();
        let out = {
            let mut t = self.task.lock();
            t.done = ok;
            t.clone()
        };
        (self.emit)("task", serde_json::to_value(&out)?);
        let state = if ok == 0 { Err(Error::Network(out.errors.first().cloned().unwrap_or_default())) } else { Ok(()) };
        self.note_source(system::NVD, &state, Some(ok), Some(if ok == apps.len() { "Complete".into() } else { format!("{ok} of {} programs", apps.len()) }));
        if ok == 0 {
            return Err(Error::Network(out.errors.first().cloned().unwrap_or_else(|| "nothing could be checked".into())));
        }
        self.db.set("vuln_updated", &now_ms())?;
        self.evaluate_software();
        (self.emit)("inventory", Value::Null);
        Ok(out)
    }

    /// Who an address is registered to, from the public RDAP registries. Only on request.
    pub fn address_owner(&self, addr: &str) -> Result<Value> {
        self.require_online()?;
        let ip: std::net::IpAddr = addr.parse().map_err(|_| Error::Invalid("this is not an IP address".into()))?;
        if crate::collect::net::scope(ip) != "internet" {
            return Err(Error::Invalid("this address belongs to a local network".into()));
        }
        if let Some(v) = self.ownership.lock().get(addr) {
            return Ok(v.clone());
        }
        let v = vuln::get_json(&vuln::http_agent(), &format!("https://rdap.org/ip/{ip}"))?;
        let org = v["entities"].as_array().into_iter().flatten().find_map(|e| e["vcardArray"][1].as_array()?.iter().find(|x| x[0] == "fn").and_then(|x| x[3].as_str()).map(str::to_string));
        let range = format!("{} - {}", v["startAddress"].as_str().unwrap_or("?"), v["endAddress"].as_str().unwrap_or("?"));
        let out = json!({ "network": v["name"].as_str(), "organization": org, "country": v["country"].as_str(), "range": range });
        self.ownership.lock().insert(addr.into(), out.clone());
        Ok(out)
    }

    // ------------------------------------------------------------------ views

    pub fn settings(&self) -> Settings {
        self.settings.read().clone()
    }

    pub fn save_settings(&self, s: Settings) -> Result<Settings> {
        self.db.save_settings(&s)?;
        *self.settings.write() = s.clone();
        Ok(s)
    }

    pub fn processes(&self) -> Vec<ProcessInfo> {
        self.live.read().processes.clone()
    }

    pub fn recent_samples(&self) -> Vec<SystemSample> {
        self.perf.lock().recent()
    }

    pub fn process_detail(&self, pid: u32) -> Result<Value> {
        let l = self.live.read();
        let p = l.processes.iter().find(|p| p.pid == pid).cloned().ok_or_else(|| Error::NotFound(format!("process {pid}. It may have ended")))?;
        let children: Vec<_> = l.processes.iter().filter(|c| c.ppid == Some(pid)).cloned().collect();
        let mut ancestors: Vec<ProcessInfo> = vec![];
        let mut cur = p.ppid;
        while let Some(x) = cur.and_then(|id| l.processes.iter().find(|q| q.pid == id)).filter(|_| ancestors.len() < 20) {
            ancestors.push(x.clone());
            cur = x.ppid;
        }
        let conns: Vec<_> = l.connections.iter().filter(|c| c.pid == pid).cloned().collect();
        let services: Vec<_> = l.services.iter().filter(|s| s.pid == pid).cloned().collect();
        drop(l);
        let file = p.exe.as_deref().map(|e| self.verify(e));
        let to = now_ms();
        let history: Vec<_> = self.db.process_points(to - 6 * 3_600_000, to, Some(&p.app_key))?.into_iter().filter(|x| x.pid == pid && x.start_time == p.start_time).collect();
        Ok(json!({ "process": p, "children": children, "ancestors": ancestors, "connections": conns, "services": services, "file": file, "history": history }))
    }

    pub fn connections(&self, include_closed: bool) -> Result<Vec<Connection>> {
        let mut v = self.live.read().connections.clone();
        {
            let t = self.tracked.lock();
            for c in &mut v {
                c.hostname = t.map.get(&conn_key(c)).and_then(|t| t.hostname.clone());
            }
        }
        if include_closed {
            let open: HashSet<String> = v.iter().map(conn_key).collect();
            v.extend(self.db.connection_history(None, 1000)?.into_iter().filter(|c| !open.contains(&conn_key(c))).map(|c| Connection { active: false, state: "Closed".into(), ..c }));
        }
        Ok(v)
    }

    pub fn applications(&self) -> Result<Vec<Value>> {
        let mut scores: HashMap<String, u32> = HashMap::new();
        for f in self.db.findings(Some(FindingStatus::Open))? {
            if let Some(k) = f.app_key {
                let s = scores.entry(k).or_default();
                *s = (*s).max(f.score);
            }
        }
        let l = self.live.read();
        let mut usage: HashMap<String, AppUsage> = usage_by_app(&l.processes).into_iter().map(|u| (u.key.clone(), u)).collect();
        let mut online: HashMap<&str, u32> = HashMap::new();
        for c in l.connections.iter().filter(|c| c.scope == "internet") {
            *online.entry(c.app_key.as_deref().unwrap_or("")).or_default() += 1;
        }
        let row = |a: &Application, u: Option<AppUsage>| -> Result<Value> {
            let mut v = serde_json::to_value(a)?;
            v["running"] = json!(u.is_some());
            v["mem"] = json!(u.map_or(0, |u| u.mem));
            v["online"] = json!(online.get(a.key.as_str()).copied().unwrap_or(0));
            v["score"] = json!(scores.get(&a.key).copied().unwrap_or(0));
            Ok(v)
        };
        let mut out = vec![];
        for a in l.index.apps() {
            out.push(row(a, usage.remove(&a.key))?);
        }
        // Programs seen running that Windows does not list as installed.
        for (k, u) in usage.into_iter().filter(|(k, _)| k.starts_with("exe:")) {
            out.push(row(&observed_app(&k, &l.processes), Some(u))?);
        }
        Ok(out)
    }

    /// The transparency report for one application.
    pub fn app_profile(&self, key: &str) -> Result<Value> {
        let l = self.live.read();
        let mut app = match l.index.by_key(key) {
            Some(a) => a.clone(),
            None if l.processes.iter().any(|p| p.app_key == key) || key.starts_with("exe:") => observed_app(key, &l.processes),
            None => return Err(Error::NotFound("this application".into())),
        };
        let procs: Vec<_> = l.processes.iter().filter(|p| p.app_key == key).cloned().collect();
        let update = pending_update(&l.updates, &app).cloned();
        let startup: Vec<_> = l.startup.iter().filter(|s| s.exe.as_deref().and_then(|e| l.index.find(e)).is_some_and(|a| a.key == key)).cloned().collect();
        drop(l);
        for e in procs.iter().filter_map(|p| p.exe.as_ref()) {
            if !app.executables.iter().any(|x| x.eq_ignore_ascii_case(e)) {
                app.executables.push(e.clone());
            }
        }
        let file = app.executables.iter().find(|e| Path::new(e).is_file()).map(|e| self.verify(e));
        app.signature = file.as_ref().and_then(|f| f.signature.clone());
        let events = self.db.events(&EventQuery { app_key: Some(key.into()), limit: Some(300), ..Default::default() })?;
        let connections = self.db.connection_history(Some(key), 200)?;
        let findings: Vec<Finding> = self.db.findings(None)?.into_iter().filter(|f| f.app_key.as_deref() == Some(key)).collect();
        let mut verdict = own::Verdict::Other;
        if let Some(e) = app.executables.iter().find(|e| Path::new(e).is_file()) {
            verdict = self.judge(e);
        }
        // For Sentinel itself a missing signature is a known fact about the build and not a reason for suspicion.
        let judged = if verdict.is_own() { Application { signature: None, ..app.clone() } } else { app.clone() };
        let (mut observations, summary) = behavior::assess(&judged, procs.len(), &connections, &findings, &events);
        if let own::Verdict::Own { evidence, .. } = &verdict {
            let signed = app.signature.as_ref().is_some_and(|s| s.status == "valid");
            let note = if signed || cfg!(target_os = "linux") { "" } else { " This build has no digital signature of a known publisher, so the system cannot confirm where it comes from." };
            observations.insert(0, behavior::Observation { text: format!("This is Sentinel itself. {}{note}", evidence.join(" ")), level: "ordinary".into(), basis: Basis::Observed });
        }
        let (vulns, coverage) = self.evaluate_app(&app, self.settings().include_uncertain_matches)?;
        let (vendor_url, support_note) = (vuln::identify(&app).and_then(|p| p.url), vuln::unsupported(&app));
        Ok(json!({
            "app": app, "file": file, "processes": procs, "startup": startup, "events": events, "connections": connections, "findings": findings,
            "observations": observations, "summary": summary, "update": update, "vulnerabilities": vulns, "coverage": coverage,
            "vendorUrl": vendor_url, "supportNote": support_note, "own": verdict,
            "visibility": "Sentinel runs without administrator rights. It sees processes, connections, startup entries and open browser files, but not every file or registry access."
        }))
    }

    pub fn startup_entries(&self) -> Vec<Value> {
        let l = self.live.read();
        l.startup
            .iter()
            .map(|s| {
                let app = s.exe.as_deref().and_then(|e| l.index.find(e));
                let mut v = serde_json::to_value(s).unwrap_or(Value::Null);
                v["appKey"] = json!(app.map(|a| &a.key));
                v["appName"] = json!(app.map(|a| &a.name));
                v
            })
            .collect()
    }

    pub fn overview(&self) -> Result<Value> {
        let open = self.db.findings(Some(FindingStatus::Open))?;
        let inv = self.investigations()?.len();
        let health = self.current_health()?.score;
        let events = self.db.events(&EventQuery { limit: Some(12), ..Default::default() })?;
        let l = self.live.read();
        let n = |s: Severity| open.iter().filter(|f| matches!(f.module, Module::Software | Module::Behavior) && f.severity == s && f.confidence > Confidence::Low).count();
        Ok(json!({
            "health": health,
            "pressure": l.sample.pressure(),
            "sample": l.sample,
            "volumes": l.volumes,
            "processCount": l.processes.len(),
            "appCount": l.index.apps().len(),
            "connectionCount": l.connections.iter().filter(|c| c.scope == "internet").count(),
            "security": { "critical": n(Severity::Critical), "high": n(Severity::High), "medium": n(Severity::Medium), "low": n(Severity::Low), "unverified": open.iter().filter(|f| f.confidence == Confidence::Low).count() },
            "outdated": open.iter().filter(|f| f.kind == "outdated").count(),
            "updatesChecked": self.db.get::<Millis>("updates_checked")?,
            "vulnUpdated": self.db.get::<Millis>("vuln_updated")?,
            "investigations": inv,
            "recommendations": open.iter().take(6).collect::<Vec<_>>(),
            "openFindings": open.len(),
            "events": events,
            "cleanup": self.db.get::<Value>("cleanup_summary")?,
        }))
    }

    pub fn specs(&self) -> SystemSpecs {
        self.provider.specs()
    }

    pub fn status(&self) -> Value {
        json!({ "sources": *self.health.lock(), "started": self.started })
    }

    pub fn clear_history(&self) -> Result<()> {
        let _g = self.finding_lock.lock();
        self.db.clear_history()?;
        self.tracked.lock().map.clear();
        self.notified.lock().clear();
        self.live.write().updates.clear();
        // Keep the current inventory, so the next check does not report everything as new.
        self.db.replace_apps(self.live.read().index.apps())?;
        (self.emit)("findings", Value::Null);
        Ok(())
    }

    // ------------------------------------------------------------------ storage

    fn cleaner(&self) -> Result<Cleaner<'_>> {
        let dirs = self.dirs.as_ref().ok_or_else(|| Error::Unavailable("Cleanup", "the standard user folders could not be determined".into()))?;
        Ok(Cleaner { db: &self.db, dirs, quarantine: &self.quarantine_dir })
    }

    /// A fresh list: the last regular reading could be several seconds old.
    fn running(&self) -> Result<Vec<String>> {
        Ok(self.provider.processes()?.into_iter().map(|p| p.name).collect())
    }

    pub fn volumes(&self) -> Result<Vec<Value>> {
        self.provider
            .volumes()?
            .into_iter()
            .map(|v| {
                let h = self.db.volume_history(&v.mount)?;
                Ok(json!({ "volume": v, "forecast": scan::forecast(&h), "history": h }))
            })
            .collect()
    }

    pub fn start_scan(self: &Arc<Self>, root: &str, find_duplicates: bool) -> Result<()> {
        let path = PathBuf::from(root);
        if !path.is_absolute() || root.starts_with(r"\\") || !path.is_dir() {
            return Err(Error::Invalid("choose an existing folder on a local drive".into()));
        }
        let progress = Arc::new(scan::Progress::default());
        {
            let mut s = self.scan.lock();
            if s.running {
                return Err(Error::Invalid("a scan is already running".into()));
            }
            let result = s.result.take();
            *s = ScanState { progress: progress.clone(), running: true, root: root.into(), result };
        }
        let e = self.clone();
        std::thread::Builder::new().name("sentinel-scan".into()).spawn(move || {
            let apps = e.live.read().index.apps().to_vec();
            // The inventory of Linux and macOS is not complete enough to call a folder abandoned.
            let data: Vec<PathBuf> = e.dirs.as_ref().filter(|_| cfg!(windows)).map(|d| vec![d.local.clone(), d.roaming.clone()]).unwrap_or_default();
            let age = e.settings().log_min_age_days;
            let r = catch_unwind(AssertUnwindSafe(|| scan::scan(&path, &apps, &data, age, find_duplicates, &progress)));
            let mut done = r.ok().filter(|r| !r.cancelled);
            if let Some(r) = &mut done {
                r.leftovers.retain(|l| !e.own.is_own_file(Path::new(&l.path)));
            }
            if let Some(r) = &done {
                e.record("history storage", e.db.add_dirs(r.finished, &r.root, &scan::history_dirs(&r.tree)));
                e.save_events(vec![Event::new(
                    EventKind::StorageScan,
                    Severity::Info,
                    format!("Storage scan of {} finished", r.root),
                    format!("{} in {} files.", bytes(r.tree.size as f64), r.tree.files),
                )]);
            }
            {
                let mut s = e.scan.lock();
                s.running = false;
                if done.is_some() {
                    s.result = done;
                }
            }
            (e.emit)("scan", Value::Null);
        })?;
        Ok(())
    }

    pub fn cancel_scan(&self) {
        self.scan.lock().progress.cancel.store(true, Ordering::Relaxed);
    }

    pub fn scan_status(&self) -> Value {
        let s = self.scan.lock();
        json!({ "running": s.running, "root": s.root, "files": s.progress.files.load(Ordering::Relaxed), "bytes": s.progress.bytes.load(Ordering::Relaxed), "hasResult": s.result.is_some() })
    }

    pub fn scan_result(&self) -> Result<Value> {
        let s = self.scan.lock();
        let Some(r) = &s.result else { return Ok(Value::Null) };
        let growth: Vec<Value> = self.db.dir_growth(&r.root)?.into_iter().filter(|(_, a, b)| b > a).map(|(p, a, b)| json!({ "path": p, "from": a, "to": b })).collect();
        let mut v = serde_json::to_value(r)?;
        v["growth"] = json!(growth);
        Ok(v)
    }

    pub fn cleanup_candidates(&self) -> Result<Vec<catalog::Candidate>> {
        let c = self.cleaner()?;
        let v = catalog::candidates(c.dirs, &self.settings(), &self.running()?);
        let total: u64 = v.iter().map(|c| c.size).sum();
        self.db.set("cleanup_summary", &json!({ "size": total, "categories": v.len(), "ts": now_ms() }))?;
        Ok(v)
    }

    pub fn cleanup_plan(&self, rules: &[String]) -> Result<Plan> {
        let p = self.cleaner()?.plan(rules, &self.settings(), &self.running()?)?;
        *self.plan.lock() = Some(p.clone());
        Ok(p)
    }

    pub fn cleanup_execute(&self, c: &Confirmation) -> Result<CleanupResult> {
        let _g = self.cleaning.lock();
        let running = self.running()?;
        // Taken out of storage: a confirmation can be used only once.
        let plan = {
            let mut p = self.plan.lock();
            if p.as_ref().is_some_and(|x| x.id == c.plan_id) {
                p.take()
            } else {
                None
            }
        }
        .ok_or_else(|| Error::ConfirmationRequired("this preview is no longer valid. Create a new preview.".into()))?;
        let r = self.cleaner()?.execute(&plan, c, &running);
        if matches!(r, Err(Error::ConfirmationRequired(_))) {
            *self.plan.lock() = Some(plan);
        } else {
            let title = if c.allow_permanent && plan.permanent_reason.is_some() { "Delete files permanently" } else { "Clean up files" };
            self.audit("cleanup.run", title.into(), format!("{} files", plan.file_count), "Confirmed in the cleanup preview", &r);
        }
        r
    }

    pub fn quarantine(&self) -> Result<Value> {
        let held = self.db.quarantine(Some("held"))?;
        let limit = now_ms() - i64::from(self.settings().quarantine_days) * 86_400_000;
        let expired = held.iter().filter(|q| q.ts < limit).count();
        Ok(json!({ "size": held.iter().map(|q| q.size).sum::<u64>(), "expired": expired, "items": held }))
    }

    pub fn restore(&self, ids: &[String]) -> Result<CleanupResult> {
        let _g = self.cleaning.lock();
        let r = self.cleaner()?.restore(ids);
        self.audit("cleanup.restore", "Restore files from quarantine".into(), format!("{} files", ids.len()), "Confirmed with a click", &r);
        r
    }

    pub fn purge(&self, ids: &[String], confirmed_count: usize) -> Result<CleanupResult> {
        let _g = self.cleaning.lock();
        let r = self.cleaner()?.purge(ids, confirmed_count);
        if !matches!(r, Err(Error::ConfirmationRequired(_))) {
            self.audit("cleanup.purge", "Delete files from quarantine".into(), format!("{} files", ids.len()), "Confirmed with the number of files", &r);
        }
        r
    }

    pub fn cleanup_history(&self) -> Result<Vec<CleanupResult>> {
        self.db.cleanups()
    }

    // ------------------------------------------------------------------ reports

    pub fn report(&self, hours: u32) -> Result<report::Report> {
        let to = now_ms();
        let from = to - i64::from(hours.clamp(1, 24 * 365)) * 3_600_000;
        let samples = self.db.samples(from, to, 5000)?;
        let findings = self.db.findings(Some(FindingStatus::Open))?;
        let mut procs = self.processes();
        procs.sort_by_key(|p| std::cmp::Reverse(p.mem));
        procs.truncate(20);
        let mut notes = vec![
            "Findings marked as inferred are Sentinel's interpretation of what it measured.".to_string(),
            "Sentinel runs without administrator rights, so some details of protected processes are not available.".into(),
        ];
        for (n, h) in self.health.lock().iter().filter(|(_, h)| !h.ok) {
            notes.push(format!("Not available when this report was created: {n}. {}", h.last_error.as_deref().unwrap_or("")));
        }
        notes.push(match self.db.get::<Millis>("vuln_updated")? {
            Some(t) => format!("Vulnerability data was last updated on {}.", chrono::DateTime::from_timestamp_millis(t).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()),
            None => "Vulnerability data has not been downloaded, so this report does not cover vulnerabilities.".into(),
        });
        Ok(report::Report {
            generated: to,
            title: "System diagnostic report".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            period_from: samples.first().map_or(from, |s| s.ts),
            period_to: samples.last().map_or(to, |s| s.ts),
            health: self.current_health()?.score.unwrap_or(0),
            specs: self.specs(),
            cpu: report::stat(samples.iter().map(|s| s.cpu)).unwrap_or_default(),
            memory: report::stat(samples.iter().map(|s| s.mem_pct())).unwrap_or_default(),
            disk: report::stat(samples.iter().filter_map(|s| s.disk_active)),
            sample_count: samples.len(),
            volumes: self.provider.volumes().unwrap_or_default(),
            top_processes: procs,
            investigations: self.investigations()?,
            findings,
            events: self.db.events(&EventQuery { from: Some(from), min_severity: Some(Severity::Low), limit: Some(200), ..Default::default() })?,
            notes,
        })
    }

    /// Writes a report into `dir` under a new name and returns the path.
    pub fn export_report(&self, hours: u32, format: &str, dir: &Path) -> Result<PathBuf> {
        let r = self.report(hours)?;
        let stamp = chrono::Local::now().format("%Y-%m-%d %H-%M-%S");
        std::fs::create_dir_all(dir)?;
        let out = dir.join(format!("Sentinel report {stamp}.{format}"));
        match format {
            "json" => std::fs::write(&out, serde_json::to_string_pretty(&r)?)?,
            "html" => std::fs::write(&out, report::html(&r))?,
            "pdf" => {
                let work = self.quarantine_dir.with_file_name("pdf-work");
                std::fs::create_dir_all(&work)?;
                let page = work.join("report.html");
                std::fs::write(&page, report::html(&r))?;
                report::pdf(&page, &out, &work)?;
            }
            _ => return Err(Error::Invalid("the format must be html, json or pdf".into())),
        }
        Ok(out)
    }

    pub fn export_investigation(&self, id: &str, dir: &Path) -> Result<PathBuf> {
        let i = self.investigations()?.into_iter().find(|i| i.id == id).ok_or_else(|| Error::NotFound("this investigation".into()))?;
        std::fs::create_dir_all(dir)?;
        let p = dir.join(format!("Sentinel investigation {}.json", chrono::Local::now().format("%Y-%m-%d %H-%M-%S")));
        std::fs::write(&p, serde_json::to_string_pretty(&i)?)?;
        Ok(p)
    }
}

fn same(a: &str, b: &Path) -> bool {
    own::same_path(Path::new(a), b)
}

/// Marks Sentinel's processes. Helpers count towards the copy of Sentinel that started them.
fn mark_own(procs: &mut [ProcessInfo], own: &HashMap<u32, &'static str>) {
    let parents: HashMap<u32, Option<u32>> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let main: HashMap<u32, (String, String, Option<String>)> =
        procs.iter().filter(|p| own.get(&p.pid) == Some(&"main")).map(|p| (p.pid, (p.app_key.clone(), p.app_name.clone(), p.publisher.clone()))).collect();
    for p in procs {
        let Some(role) = own.get(&p.pid) else { continue };
        p.own = Some(role.to_string());
        let mut cur = Some(p.pid);
        for _ in 0..20 {
            match cur.and_then(|c| main.get(&c)) {
                Some(m) => {
                    (p.app_key, p.app_name, p.publisher) = m.clone();
                    break;
                }
                None => cur = cur.and_then(|c| parents.get(&c).copied().flatten()),
            }
        }
    }
}

fn tag(e: Event, app: Option<String>) -> Event {
    match app {
        Some(k) => e.app(k),
        None => e,
    }
}

/// The update winget listed for this application, unless it has been installed since.
fn pending_update<'a>(ups: &'a [updates::UpdateInfo], a: &Application) -> Option<&'a updates::UpdateInfo> {
    let u = ups.iter().find(|u| u.app_key.as_deref() == Some(&a.key))?;
    let done = a.version.as_deref().and_then(|v| version::compare(v, &u.available)).is_some_and(|o| o != std::cmp::Ordering::Less);
    (!done).then_some(u)
}

/// Listening endpoints and remote peers are tracked; short-lived local ports are not part of the key.
fn conn_key(c: &Connection) -> String {
    let app = c.app_key.as_deref().unwrap_or(&c.process);
    match &c.remote_addr {
        Some(r) => format!("{app}|{}|{r}|{}", c.protocol, c.remote_port.unwrap_or(0)),
        None => format!("{app}|{}|{}|{}|listen", c.protocol, c.local_addr, c.local_port),
    }
}

fn observed_app(key: &str, procs: &[ProcessInfo]) -> Application {
    let p = procs.iter().find(|p| p.app_key == key);
    let exe = p.and_then(|p| p.exe.clone()).or_else(|| key.strip_prefix("exe:").map(Into::into));
    Application {
        key: key.into(),
        name: p.map_or_else(|| exe.as_deref().and_then(|e| Some(crate::platform::file_name(e))).unwrap_or(key).to_string(), |p| p.app_name.clone()),
        publisher: p.and_then(|p| p.publisher.clone()),
        install_location: exe.as_deref().and_then(|e| Path::new(e).parent()).map(|d| d.to_string_lossy().into_owned()),
        source: "observed".into(),
        executables: exe.into_iter().collect(),
        notes: vec!["Seen running, but not registered as an installed application. Portable tools and parts of the system look like this.".into()],
        ..Default::default()
    }
}

fn duration(secs: i64) -> String {
    match secs.max(0) {
        s if s < 60 => format!("{s} seconds"),
        s if s < 3600 => format!("{} minutes", s / 60),
        s if s < 86_400 => format!("{} hours", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}
