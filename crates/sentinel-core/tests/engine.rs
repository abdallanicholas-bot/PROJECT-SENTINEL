//! The whole core together: a scripted Windows, a real database and a synthetic user profile.
use parking_lot::Mutex;
use sentinel_core::{
    collect::mock::{MockProvider, MockState},
    db::EventQuery,
    engine::Engine,
    engines::vuln::NvdSource,
    error::{Error, Result},
    model::*,
    settings::Settings,
    storage::{cleanup::Confirmation, safety::KnownDirs},
};
use serde_json::{json, Value};
#[cfg(target_os = "macos")]
use std::os::darwin::fs::FileTimesExt;
#[cfg(windows)]
use std::os::windows::fs::FileTimesExt;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

/// The tests name places the way of Windows. On Linux and macOS these are the ones with the same meaning.
fn os(p: &str) -> String {
    if cfg!(windows) {
        return p.into();
    }
    p.replace(r"C:\Windows\", "/usr/libexec/").replace(r"C:\Program Files\", "/opt/").replace(r"C:\", "/").replace('\\', "/")
}

/// Files that may be cleaned: old temporary files on Windows, and the downloads of pip elsewhere.
const RULE: &str = if cfg!(windows) { "temp" } else { "pip-http" };
fn junk(d: &KnownDirs) -> PathBuf {
    if cfg!(windows) {
        d.temp.clone()
    } else {
        d.local.join("pip/http-v2")
    }
}

struct Nvd;
impl NvdSource for Nvd {
    fn sentinel_release(&self) -> Result<Value> {
        Ok(json!({ "tag_name": "v99.1.0", "draft": false, "prerelease": false }))
    }
    fn page(&self, _: &str, _: usize) -> Result<Value> {
        Ok(json!({ "totalResults": 1, "vulnerabilities": [{ "cve": {
            "id": "CVE-2099-0001", "vulnStatus": "Analyzed", "published": "2099-01-01", "lastModified": "2099-01-02",
            "descriptions": [{ "lang": "en", "value": "Synthetic test record" }],
            "metrics": { "cvssMetricV31": [{ "type": "Primary", "cvssData": { "version": "3.1", "baseScore": 8.1 } }] },
            "references": [{ "url": "https://example.test/advisory" }],
            "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionEndExcluding": "24.07" }] }] }]
        }}]}))
    }
}

type Log = Arc<Mutex<Vec<(String, Value)>>>;

struct Lab {
    engine: Arc<Engine>,
    sys: Arc<MockProvider>,
    dirs: KnownDirs,
    log: Log,
    data: PathBuf,
    _tmp: tempfile::TempDir,
}

fn open(data: &Path, sys: &Arc<MockProvider>, dirs: &KnownDirs, log: &Log) -> Arc<Engine> {
    let l = log.clone();
    let emit = Box::new(move |n: &str, v: Value| l.lock().push((n.into(), v)));
    Engine::new(data, sys.clone(), Box::new(Nvd), Some(dirs.clone()), emit).unwrap()
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let base = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\")).join("home");
    let dirs = KnownDirs { local: base.join(os(r"AppData\Local")), roaming: base.join(os(r"AppData\Roaming")), temp: base.join(os(r"AppData\Local\Temp")), profile: base.clone(), protected: vec![] };
    for p in [&dirs.temp, &dirs.roaming, &base.join("Documents")] {
        fs::create_dir_all(p).unwrap();
    }
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let sys = Arc::new(MockProvider(Mutex::new(MockState {
        sample: sample(now_ms(), 20.0),
        processes: vec![process(100, None, "explorer.exe", &os(r"C:\Windows\explorer.exe")), process(200, Some(100), "7zFM.exe", &os(r"C:\Program Files\7-Zip\7zFM.exe"))],
        volumes: vec![VolumeInfo { mount: os(r"C:\"), label: "System".into(), fs: "NTFS".into(), total: 1_000, free: 500 }],
        apps: vec![seven_zip("23.01")],
        config: vec![("User Account Control".into(), "On".into())],
        ..Default::default()
    })));
    let log = Log::default();
    let engine = open(&data, &sys, &dirs, &log);
    Lab { engine, sys, dirs, log, data, _tmp: tmp }
}

fn sample(ts: Millis, cpu: f32) -> SystemSample {
    SystemSample { ts, cpu, cores: vec![cpu; 8], mem_total: 16 << 30, mem_used: 6 << 30, mem_available: 10 << 30, process_count: 2, uptime_s: 60, ..Default::default() }
}

fn process(pid: u32, ppid: Option<u32>, name: &str, exe: &str) -> ProcessInfo {
    ProcessInfo { pid, ppid, name: name.into(), exe: Some(exe.into()), mem: 50 << 20, start_time: 1_000, status: "Running".into(), ..Default::default() }
}

fn seven_zip(version: &str) -> Application {
    Application {
        key: "desktop:7-zip".into(),
        name: "7-Zip".into(),
        publisher: Some("Igor Pavlov".into()),
        version: Some(version.into()),
        install_location: Some(os(r"C:\Program Files\7-Zip")),
        source: "desktop".into(),
        ..Default::default()
    }
}

fn connection(pid: u32, addr: &str) -> Connection {
    Connection {
        pid,
        process: String::new(),
        app_key: None,
        protocol: "TCP".into(),
        local_addr: "192.168.1.2".into(),
        local_port: 50_000,
        remote_addr: Some(addr.into()),
        remote_port: Some(443),
        state: "Established".into(),
        scope: "internet".into(),
        hostname: None,
        first_seen: now_ms(),
        last_seen: now_ms(),
        active: true,
    }
}

fn old_file(p: PathBuf, size: usize) -> PathBuf {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, vec![1u8; size]).unwrap();
    let t = SystemTime::now() - Duration::from_secs(60 * 86_400);
    // Sentinel looks at the creation time too, since unpacked files keep their original dates.
    let times = fs::FileTimes::new().set_modified(t);
    #[cfg(not(target_os = "linux"))]
    let times = times.set_created(t);
    fs::File::options().write(true).open(&p).unwrap().set_times(times).unwrap();
    p
}

fn online(e: &Engine) {
    e.save_settings(Settings { online_lookups: true, ..e.settings() }).unwrap();
}

fn count(e: &Engine, kind: EventKind) -> usize {
    e.db.events(&EventQuery { kinds: vec![kind], limit: Some(1000), ..Default::default() }).unwrap().len()
}

#[test]
fn measurements_flow_through_the_database_to_the_overview() {
    let l = lab();
    l.engine.tick_sample();
    l.engine.refresh_inventory();
    l.engine.tick_processes();
    l.engine.tick_volumes();
    let o = l.engine.overview().unwrap();
    assert_eq!((o["sample"]["cpu"].as_f64(), o["processCount"].as_u64(), o["appCount"].as_u64()), (Some(20.0), Some(2), Some(1)));
    assert_eq!(o["health"], 100, "a calm system without findings is healthy");
    assert_eq!(l.engine.db.samples(0, i64::MAX, 100).unwrap().len(), 1);
    let p = l.engine.processes();
    assert_eq!(p.iter().find(|p| p.pid == 200).unwrap().app_key, "desktop:7-zip");
    let d = l.engine.process_detail(200).unwrap();
    assert_eq!((d["ancestors"][0]["pid"].as_u64(), d["history"].as_array().unwrap().len()), (Some(100), 1));
    assert!(matches!(l.engine.process_detail(999), Err(Error::NotFound(_))));
    assert!(l.log.lock().iter().any(|(n, _)| n == "sample"));
}

#[test]
fn one_failing_source_does_not_stop_the_others() {
    let l = lab();
    l.sys.0.lock().failing = vec!["sample", "connections", "services", "startup", "file_users"];
    for _ in 0..3 {
        l.engine.tick_sample();
        l.engine.tick_network();
        l.engine.tick_processes();
        l.engine.tick_behavior();
    }
    assert_eq!(l.engine.processes().len(), 2);
    let s = l.engine.status();
    assert_eq!((s["sources"]["system performance"]["ok"].as_bool(), s["sources"]["system performance"]["failures"].as_u64()), (Some(false), Some(3)));
    assert_eq!(s["sources"]["processes"]["ok"], true);
    assert_eq!(count(&l.engine, EventKind::Collector), 5, "each outage is reported once");
    l.sys.0.lock().failing.clear();
    l.engine.tick_sample();
    assert_eq!(l.engine.status()["sources"]["system performance"]["ok"], true);
}

#[test]
fn sustained_load_opens_a_finding_that_resolves_and_notifies_once() {
    let l = lab();
    let t0 = now_ms() - 200_000;
    l.engine.refresh_inventory();
    {
        let mut s = l.sys.0.lock();
        s.processes[1].cpu = 80.0;
    }
    l.engine.tick_processes();
    for i in 0..100 {
        l.sys.0.lock().sample = sample(t0 + i * 2000, 97.0);
        l.engine.tick_sample();
    }
    l.engine.tick_analysis();
    l.engine.tick_analysis();
    let open: Vec<Finding> = l.engine.findings().unwrap().into_iter().filter(|f| f.status == FindingStatus::Open).collect();
    let cpu = open.iter().find(|f| f.id.starts_with("perf:")).expect("a finding for sustained CPU load");
    assert!(!cpu.evidence.is_empty() && !cpu.why.is_empty() && !cpu.next_steps.is_empty() && cpu.score > 0);
    assert_eq!(l.engine.db.notifications().unwrap().iter().filter(|n| n.finding_id.as_ref() == Some(&cpu.id)).count(), 1);
    assert!(l.engine.overview().unwrap()["health"].as_u64().unwrap() < 100);
}

#[test]
fn dismissed_findings_stay_dismissed_until_they_get_worse() {
    let l = lab();
    let id = &os(r"storage:low:C:\");
    let status = || l.engine.db.finding(id).unwrap().map(|f| f.status);
    l.sys.0.lock().volumes[0].free = 80;
    l.engine.tick_volumes();
    assert_eq!(status(), Some(FindingStatus::Open));
    l.engine.set_finding_status(id, FindingStatus::Dismissed).unwrap();
    l.engine.tick_volumes();
    assert_eq!(status(), Some(FindingStatus::Dismissed));
    l.sys.0.lock().volumes[0].free = 10;
    l.engine.tick_volumes();
    assert_eq!(status(), Some(FindingStatus::Open), "medium became high");
    l.sys.0.lock().volumes[0].free = 700;
    l.engine.tick_volumes();
    assert_eq!(status(), Some(FindingStatus::Resolved));
    // A finding that the user marks as resolved comes back when Sentinel still measures the problem.
    l.sys.0.lock().volumes[0].free = 80;
    l.engine.tick_volumes();
    l.engine.set_finding_status(id, FindingStatus::Resolved).unwrap();
    assert_eq!(status(), Some(FindingStatus::Resolved));
    l.engine.tick_volumes();
    assert_eq!(status(), Some(FindingStatus::Open));
}

#[test]
fn behavior_is_compared_with_a_baseline_and_correlated_per_application() {
    let l = lab();
    l.engine.refresh_inventory();
    l.engine.tick_processes();
    l.engine.tick_behavior();
    assert!(l.engine.findings().unwrap().is_empty(), "the first look is only a baseline");
    {
        let mut s = l.sys.0.lock();
        let exe = os(r"C:\Program Files\7-Zip\7zFM.exe");
        s.startup.push(StartupEntry { name: "Helper".into(), command: exe.clone(), location: "Current user Run key".into(), exe: Some(exe), enabled: None });
        s.sensitive = vec![("Google Chrome".into(), "saved passwords".into(), PathBuf::from(os(r"C:\x\Login Data")))];
        s.file_users = vec![(200, 0)];
        s.signature = Some(Signature { status: "unsigned".into(), signer: None, detail: String::new() });
        s.connections = vec![connection(200, "93.184.216.34")];
    }
    l.engine.tick_network();
    l.engine.tick_behavior();
    let f = l.engine.findings().unwrap();
    let kinds: Vec<&str> = f.iter().map(|f| f.kind.as_str()).collect();
    assert_eq!(f.len(), 2, "{kinds:?}");
    assert!(f.iter().all(|f| f.app_key.as_deref() == Some("desktop:7-zip")));
    assert_eq!((count(&l.engine, EventKind::StartupAdded), count(&l.engine, EventKind::SensitiveAccess), count(&l.engine, EventKind::ConnectionOpened)), (1, 1, 1));
    l.engine.tick_behavior();
    assert_eq!(count(&l.engine, EventKind::SensitiveAccess), 1, "an ongoing observation is not repeated");
    let inv = l.engine.investigations().unwrap();
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].findings.len(), 2);
    assert!(!inv[0].uncertainty.is_empty());
    let p = l.engine.app_profile("desktop:7-zip").unwrap();
    assert_eq!((p["connections"].as_array().unwrap().len(), p["findings"].as_array().unwrap().len()), (1, 2));
}

#[test]
fn network_history_survives_and_monitoring_can_be_turned_off() {
    let l = lab();
    l.sys.0.lock().connections = vec![connection(200, "93.184.216.34")];
    l.engine.tick_processes();
    l.engine.tick_network();
    assert_eq!(l.engine.connections(false).unwrap()[0].process, "7zFM.exe");
    l.sys.0.lock().connections.clear();
    l.engine.tick_network();
    assert!(l.engine.connections(false).unwrap().is_empty());
    let all = l.engine.connections(true).unwrap();
    assert!(all.len() == 1 && !all[0].active);
    l.engine.save_settings(Settings { monitor_network: false, ..l.engine.settings() }).unwrap();
    l.sys.0.lock().connections = vec![connection(200, "93.184.216.35")];
    l.engine.tick_network();
    assert_eq!(l.engine.connections(true).unwrap().len(), 1, "nothing is recorded while monitoring is off");
}

#[test]
fn vulnerabilities_need_consent_and_disappear_after_the_update() {
    let l = lab();
    l.engine.refresh_inventory();
    assert!(matches!(l.engine.update_vulnerabilities(None), Err(Error::Invalid(_))), "nothing goes online by default");
    assert!(matches!(l.engine.check_updates(), Err(Error::Invalid(_))));
    assert!(matches!(l.engine.address_owner("93.184.216.34"), Err(Error::Invalid(_))));
    online(&l.engine);
    let r = l.engine.update_vulnerabilities(None).unwrap();
    assert!(!r.running && r.done == 2 && r.errors.is_empty(), "7-Zip, and the database library inside Sentinel");
    let s = &l.engine.software().unwrap()[0];
    assert_eq!((s.high, s.unverified, s.support, s.coverage.checked), (1, 0, "unknown", true));
    let v = l.engine.vulnerabilities().unwrap();
    assert!(v["lastUpdate"].is_i64() && v["matches"][0]["fixedIn"] == "24.07");
    assert_eq!(l.engine.findings().unwrap()[0].id, "vuln:desktop:7-zip");

    l.sys.0.lock().apps = vec![seven_zip("24.09")];
    l.engine.refresh_inventory();
    assert_eq!(l.engine.findings().unwrap()[0].status, FindingStatus::Resolved);
    let s = &l.engine.software().unwrap()[0];
    assert!(s.high == 0 && s.coverage.outdated, "the new version is shown as not checked yet");
    assert_eq!(count(&l.engine, EventKind::AppUpdated), 1);
}

#[test]
fn settings_and_findings_survive_a_restart() {
    let l = lab();
    l.engine.save_settings(Settings { theme: "light".into(), retention_days: 30, ..Default::default() }).unwrap();
    assert!(l.engine.save_settings(Settings { retention_days: 0, ..Default::default() }).is_err());
    l.engine.refresh_inventory();
    l.sys.0.lock().volumes[0].free = 50;
    l.engine.tick_volumes();
    drop(l.engine);
    let e = open(&l.data, &l.sys, &l.dirs, &l.log);
    assert_eq!((e.settings().theme.as_str(), e.settings().retention_days), ("light", 30));
    assert_eq!(e.findings().unwrap().len(), 1);
    assert_eq!(e.software().unwrap().len(), 1, "the last inventory is available at once");
    e.refresh_inventory();
    assert_eq!(count(&e, EventKind::AppInstalled), 0, "a restart does not make software look new");
}

#[test]
fn cleanup_changes_exactly_what_the_preview_listed() {
    let l = lab();
    let a = old_file(junk(&l.dirs).join("a.tmp"), 1000);
    let b = old_file(junk(&l.dirs).join("sub").join("b.tmp"), 500);
    let doc = old_file(l.dirs.profile.join(os(r"Documents\thesis.docx")), 900);
    let fresh = l.dirs.temp.join("fresh.tmp");
    fs::write(&fresh, "in use").unwrap();

    let c = l.engine.cleanup_candidates().unwrap();
    let temp = c.iter().find(|c| c.rule.id == RULE).unwrap();
    assert_eq!((temp.files, temp.size), (2, 1500));
    let plan = l.engine.cleanup_plan(&[RULE.into()]).unwrap();
    assert_eq!((plan.file_count, plan.total_size), (2, 1500));
    assert!(a.exists() && b.exists(), "a preview changes nothing");

    let yes = Confirmation { plan_id: plan.id.clone(), confirmed: true, file_count: 2, total_size: 1500, allow_permanent: false };
    for bad in [Confirmation { confirmed: false, ..yes.clone() }, Confirmation { file_count: 3, ..yes.clone() }, Confirmation { plan_id: "other".into(), ..yes.clone() }] {
        assert!(matches!(l.engine.cleanup_execute(&bad), Err(Error::ConfirmationRequired(_))));
        assert!(a.exists());
    }
    let r = l.engine.cleanup_execute(&yes).unwrap();
    assert_eq!((r.files, r.size, r.action.as_str()), (2, 1500, "quarantine"));
    assert!(!a.exists() && !b.exists() && fresh.exists() && doc.exists());
    assert!(matches!(l.engine.cleanup_execute(&yes), Err(Error::ConfirmationRequired(_))), "a confirmation works once");

    let q = l.engine.quarantine().unwrap();
    assert_eq!(q["size"], 1500);
    let ids: Vec<String> = q["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap().into()).collect();
    assert_eq!(l.engine.restore(&ids).unwrap().files, 2);
    assert_eq!((fs::read(&a).unwrap().len(), fs::read(&b).unwrap().len()), (1000, 500));
    assert_eq!(l.engine.cleanup_history().unwrap().len(), 2);
}

#[test]
fn storage_scan_runs_in_the_background_and_keeps_its_result() {
    let l = lab();
    old_file(l.dirs.profile.join(os(r"Documents\a.pdf")), 2000);
    assert!(l.engine.start_scan(r"relative\path", false).is_err());
    assert!(l.engine.start_scan(r"\\server\share", false).is_err());
    assert!(l.engine.scan_result().unwrap().is_null());
    l.engine.start_scan(&l.dirs.profile.to_string_lossy(), true).unwrap();
    let t = Instant::now();
    while l.engine.scan_status()["running"] == true {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(l.engine.scan_result().unwrap()["tree"]["size"], 2000);
}

#[test]
fn reports_contain_the_measured_values_and_known_gaps() {
    let l = lab();
    l.engine.tick_sample();
    l.engine.tick_processes();
    l.sys.0.lock().failing = vec!["connections"];
    l.engine.tick_network();
    let dir = l.data.join("out");
    let j = l.engine.export_report(24, "json", &dir).unwrap();
    let v: Value = serde_json::from_str(&fs::read_to_string(j).unwrap()).unwrap();
    assert_eq!((v["sampleCount"].as_u64(), v["cpu"]["average"].as_f64()), (Some(1), Some(20.0)));
    assert!(v["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("network connections")));
    let h = fs::read_to_string(l.engine.export_report(24, "html", &dir).unwrap()).unwrap();
    assert!(h.contains("TEST-PC") && !h.contains("<script"));
    assert!(matches!(l.engine.export_report(24, "exe", &dir), Err(Error::Invalid(_))));
}

#[test]
fn clearing_history_keeps_settings_and_quarantine() {
    let l = lab();
    let a = old_file(junk(&l.dirs).join("a.tmp"), 10);
    l.engine.save_settings(Settings { theme: "light".into(), ..Default::default() }).unwrap();
    l.engine.tick_sample();
    let p = l.engine.cleanup_plan(&[RULE.into()]).unwrap();
    l.engine.cleanup_execute(&Confirmation { plan_id: p.id, confirmed: true, file_count: 1, total_size: 10, allow_permanent: false }).unwrap();
    l.engine.clear_history().unwrap();
    assert!(l.engine.db.samples(0, i64::MAX, 10).unwrap().is_empty());
    assert_eq!(l.engine.settings().theme, "light");
    let q = l.engine.quarantine().unwrap();
    let id = q["items"][0]["id"].as_str().unwrap().to_string();
    l.engine.restore(&[id]).unwrap();
    assert!(a.exists(), "quarantined files can still be restored");
}

#[test]
fn background_threads_collect_on_their_own_and_stop() {
    let l = lab();
    l.engine.start();
    let t = Instant::now();
    while l.engine.processes().is_empty() || l.engine.recent_samples().is_empty() || l.engine.software().unwrap().is_empty() {
        assert!(t.elapsed() < Duration::from_secs(20), "monitoring did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    l.engine.shutdown();
}

#[test]
fn a_new_version_of_sentinel_is_announced_once_and_only_with_consent() {
    let l = lab();
    let notes = || l.engine.db.notifications().unwrap().into_iter().filter(|n| n.title.contains("99.1.0")).count();
    let set = |v| l.engine.save_settings(Settings { check_for_updates: v, ..l.engine.settings() }).unwrap();
    for answer in [None, Some(false)] {
        set(answer);
        l.engine.tick_sentinel_update();
        assert_eq!((l.engine.sentinel_update().unwrap().checked, notes()), (None, 0), "nothing is asked without consent");
    }
    set(Some(true));
    l.engine.tick_sentinel_update();
    let s = l.engine.sentinel_update().unwrap();
    assert!(s.available && s.latest.as_deref() == Some("99.1.0") && s.current == env!("CARGO_PKG_VERSION"));
    // A day later the same version is still the newest: no second notification.
    l.engine.db.set("sentinel_latest", &json!({ "version": "99.1.0", "checked": 1 })).unwrap();
    l.engine.tick_sentinel_update();
    assert_eq!(notes(), 1);
    assert!(l.engine.sentinel_update().unwrap().checked > Some(1));
}

#[test]
fn many_child_processes_are_reported_but_not_for_windows_itself() {
    let l = lab();
    {
        let mut s = l.sys.0.lock();
        s.processes.push(process(300, None, "loop.exe", &os(r"C:\Apps\loop.exe")));
        // Windows hides the path of its service manager.
        s.processes.push(ProcessInfo { exe: None, ..process(400, None, "services.exe", "") });
        for i in 0..240 {
            s.processes.push(process(1000 + i, Some(if i % 2 == 0 { 300 } else { 400 }), "child.exe", &os(r"C:\Apps\child.exe")));
        }
    }
    l.engine.tick_sample();
    l.engine.tick_processes();
    l.engine.tick_analysis();
    let f: Vec<_> = l.engine.findings().unwrap().into_iter().filter(|f| f.kind == "many_children").collect();
    assert_eq!(f.len(), 1);
    assert!(f[0].what.starts_with("loop.exe has 120 processes"), "{}", f[0].what);
}
