//! Sentinel must recognise itself, must not trust programs that only use its name, and must keep an eye on itself.
use parking_lot::Mutex;
use sentinel_core::{
    collect::{
        mock::{MockProvider, MockState},
        FileDetails,
    },
    db::EventQuery,
    engine::Engine,
    engines::{
        own::{Own, INSTALL_KEY, PRODUCT},
        vuln::NvdSource,
    },
    error::Result,
    model::*,
    settings::Settings,
    storage::safety::KnownDirs,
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
    time::{Duration, SystemTime},
};

const WEBVIEW: &str =
    if cfg!(windows) { r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.1.2\msedgewebview2.exe" } else { "/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitWebProcess" };
/// Folders below the profile: an ordinary installation, and one inside files that may be cleaned.
const INSTALLED: &str = r"AppData\Local\Project Sentinel";
const IN_JUNK: &str = if cfg!(windows) { r"AppData\Local\Temp\portable" } else { "AppData/Local/pip/http-v2/portable" };
const RULE: &str = if cfg!(windows) { "temp" } else { "pip-http" };
const ME: u32 = 500;

/// The tests name places the way of Windows. On Linux and macOS these are the ones with the same meaning.
fn os(p: &str) -> String {
    if cfg!(windows) {
        return p.into();
    }
    p.replace(r"C:\Windows\", "/usr/libexec/").replace(r"C:\Program Files\", "/opt/").replace(r"C:\", "/").replace('\\', "/")
}

struct Nvd;
impl NvdSource for Nvd {
    fn page(&self, query: &str, _: usize) -> Result<Value> {
        if !query.contains("sqlite") {
            return Ok(json!({ "totalResults": 0, "vulnerabilities": [] }));
        }
        Ok(json!({ "totalResults": 1, "vulnerabilities": [{ "cve": {
            "id": "CVE-2099-0002", "vulnStatus": "Analyzed", "published": "2099-01-01", "lastModified": "2099-01-02",
            "descriptions": [{ "lang": "en", "value": "Synthetic test record" }],
            "metrics": { "cvssMetricV31": [{ "type": "Primary", "cvssData": { "version": "3.1", "baseScore": 7.5 } }] },
            "references": [],
            "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*", "versionEndExcluding": "99.0" }] }] }]
        }}]}))
    }
}

struct Pc {
    engine: Arc<Engine>,
    sys: Arc<MockProvider>,
    dirs: KnownDirs,
    exe: PathBuf,
    _t: tempfile::TempDir,
}

fn process(pid: u32, ppid: Option<u32>, exe: &str) -> ProcessInfo {
    ProcessInfo { pid, ppid, name: exe.rsplit(['\\', '/']).next().unwrap().into(), exe: Some(exe.into()), mem: 40 << 20, cpu: 1.0, start_time: 1_000, status: "Running".into(), ..Default::default() }
}

fn write(p: &Path, text: &str) -> String {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
    let t = SystemTime::now() - Duration::from_secs(60 * 86_400);
    let times = fs::FileTimes::new().set_modified(t);
    #[cfg(not(target_os = "linux"))]
    let times = times.set_created(t);
    fs::File::options().write(true).open(p).unwrap().set_times(times).unwrap();
    p.to_string_lossy().into_owned()
}

/// An unsigned Sentinel that runs from `folder` below the user's profile, with its web view. Every program is unsigned.
fn pc(folder: &str) -> Pc {
    let t = tempfile::tempdir().unwrap();
    let base = PathBuf::from(fs::canonicalize(t.path()).unwrap().to_string_lossy().trim_start_matches(r"\\?\")).join("home");
    let dirs = KnownDirs { local: base.join(os(r"AppData\Local")), roaming: base.join(os(r"AppData\Roaming")), temp: base.join(os(r"AppData\Local\Temp")), profile: base.clone(), protected: vec![] };
    for p in [&dirs.temp, &dirs.roaming] {
        fs::create_dir_all(p).unwrap();
    }
    let exe = base.join(os(folder)).join("project-sentinel.exe");
    let path = write(&exe, "the real program");
    let data = dirs.local.join("ProjectSentinel");
    fs::create_dir_all(&data).unwrap();
    let app = Application {
        key: INSTALL_KEY.into(),
        name: PRODUCT.into(),
        publisher: Some(PRODUCT.into()),
        version: Some("1.2.0".into()),
        install_location: Some(exe.parent().unwrap().to_string_lossy().into_owned()),
        source: "desktop".into(),
        executables: vec![path.clone()],
        ..Default::default()
    };
    let web = Application {
        key: "desktop:webview".into(),
        name: "Microsoft Edge WebView2 Runtime".into(),
        publisher: Some("Microsoft Corporation".into()),
        version: Some("159.0.1.2".into()),
        ..Default::default()
    };
    let mut state = MockState {
        processes: vec![process(100, None, &os(r"C:\Windows\explorer.exe")), process(ME, Some(100), &path), process(501, Some(ME), WEBVIEW), process(502, Some(501), WEBVIEW)],
        apps: vec![app, web],
        signature: Some(Signature { status: "unsigned".into(), ..Default::default() }),
        ..Default::default()
    };
    state.details.insert(path.to_lowercase(), FileDetails { product: Some(PRODUCT.into()), version: Some("1.2.0".into()), ..Default::default() });
    let sys = Arc::new(MockProvider(Mutex::new(state)));
    let own = Own::of(exe.clone(), ME, "1.2.0", vec![data.clone()]);
    let engine = Engine::with_identity(&data, sys.clone(), Box::new(Nvd), Some(dirs.clone()), Box::new(|_, _| {}), own).unwrap();
    engine.refresh_inventory();
    engine.tick_processes();
    engine.tick_behavior();
    Pc { engine, sys, dirs, exe, _t: t }
}

fn open(e: &Engine) -> Vec<Finding> {
    e.findings().unwrap().into_iter().filter(|f| f.status == FindingStatus::Open).collect()
}

fn connection(pid: u32) -> Connection {
    serde_json::from_value(json!({
        "pid": pid, "process": "", "appKey": null, "protocol": "TCP", "localAddr": "192.168.1.2", "localPort": 50000, "remoteAddr": "93.184.216.34", "remotePort": 443,
        "state": "Established", "scope": "internet", "hostname": null, "firstSeen": now_ms(), "lastSeen": now_ms(), "active": true
    }))
    .unwrap()
}

#[test]
fn a_running_sentinel_is_not_flagged_even_from_the_downloads_folder() {
    // This is where the portable version usually runs, unsigned and online.
    let p = pc("Downloads");
    p.sys.0.lock().connections = vec![connection(ME), connection(502)];
    p.engine.tick_network();
    p.engine.tick_processes();
    p.engine.tick_behavior();
    assert_eq!(open(&p.engine), [], "Sentinel does not report itself");
}

#[test]
fn an_unknown_program_in_the_same_place_is_still_flagged() {
    let p = pc("Downloads");
    let other = write(&p.dirs.profile.join(os(r"Downloads\tool.exe")), "unknown");
    p.sys.0.lock().processes.push(process(700, Some(100), &other));
    p.engine.tick_processes();
    p.engine.tick_behavior();
    assert_eq!(open(&p.engine).iter().map(|f| f.kind.as_str()).collect::<Vec<_>>(), ["transient_program"]);
}

#[test]
fn its_startup_entry_is_identified_and_not_a_warning() {
    let p = pc(INSTALLED);
    let exe = p.exe.to_string_lossy().into_owned();
    let entry = |name: &str, exe: String| StartupEntry { name: name.into(), command: exe.clone(), location: "Registry: current user".into(), exe: Some(exe), enabled: Some(true) };
    p.sys.0.lock().startup = vec![entry("Project Sentinel", exe)];
    p.engine.tick_behavior();
    assert_eq!(open(&p.engine), []);
    let ev = p.engine.db.events(&EventQuery { kinds: vec![EventKind::StartupAdded], ..Default::default() }).unwrap();
    assert!(ev.len() == 1 && ev[0].title.starts_with("Sentinel now starts"), "the change is still recorded");
    // The same entry name for another program is reported.
    let fake = write(&p.dirs.temp.join("project-sentinel.exe"), "not sentinel at all");
    p.sys.0.lock().startup.push(entry("Project Sentinel ", fake));
    p.engine.tick_behavior();
    assert_eq!(open(&p.engine)[0].kind, "new_startup");
}

#[test]
fn its_own_connections_are_listed_but_not_announced() {
    let p = pc(INSTALLED);
    p.sys.0.lock().connections = vec![connection(ME)];
    p.engine.tick_network();
    assert_eq!(p.engine.connections(false).unwrap().len(), 1, "nothing is hidden");
    assert!(p.engine.db.events(&EventQuery { kinds: vec![EventKind::ConnectionOpened], ..Default::default() }).unwrap().is_empty());
    p.sys.0.lock().connections.push(connection(100));
    p.engine.tick_network();
    assert_eq!(p.engine.db.events(&EventQuery { kinds: vec![EventKind::ConnectionOpened], ..Default::default() }).unwrap().len(), 1);
}

#[test]
fn its_files_are_neither_leftovers_nor_cleanup_candidates() {
    let p = pc(IN_JUNK);
    write(&p.dirs.local.join(os(r"ProjectSentinel\big.bin")), &"x".repeat(11 << 20));
    write(&p.dirs.local.join(os(r"ProjectSentinelOld\big.bin")), &"x".repeat(11 << 20));
    let junk = write(&p.exe.parent().unwrap().with_file_name("junk.tmp"), "junk");
    // Even without the registration of an installer.
    p.sys.0.lock().apps.clear();
    p.engine.refresh_inventory();
    p.engine.cleanup_candidates().unwrap();
    let plan = p.engine.cleanup_plan(&[RULE.into()]).unwrap();
    let paths: Vec<String> = plan.items.iter().map(|i| i.path.clone()).collect();
    assert_eq!(paths, [junk], "the program itself is in the temporary folder and stays out of the plan");

    let own = Own::of(p.exe.clone(), ME, "1.2.0", vec![p.dirs.local.join("ProjectSentinel")]);
    let all = sentinel_core::storage::scan::leftovers(std::slice::from_ref(&p.dirs.local), &[], now_ms() + 400 * 86_400_000);
    let left: Vec<_> = all.iter().filter(|l| !own.is_own_file(Path::new(&l.path))).collect();
    assert!(left.len() == 1 && left[0].path.ends_with("ProjectSentinelOld"), "a similar name is not enough to be protected: {left:?}");
}

#[test]
fn its_resource_use_stays_visible_and_includes_the_web_view() {
    let p = pc(INSTALLED);
    let mine: Vec<ProcessInfo> = p.engine.processes().into_iter().filter(|p| p.app_key == INSTALL_KEY).collect();
    assert_eq!(mine.iter().map(|p| p.pid).collect::<Vec<_>>(), [ME, 501, 502]);
    let c = p.engine.own_components();
    assert_eq!((c["mem"].as_u64(), c["processes"].as_array().unwrap().len(), c["integrity"].as_str()), (Some(120 << 20), 3, Some("unchanged")));
    assert!(p.engine.db.process_points(0, i64::MAX, Some(INSTALL_KEY)).unwrap().len() >= 3, "its history is recorded like any other");
}

#[test]
fn its_repeated_crashes_are_reported() {
    let p = pc(INSTALLED);
    let copy = write(&p.dirs.profile.join(os(r"portable\sentinel.exe")), "the real program");
    let base = p.sys.0.lock().processes.clone();
    let ago = |s: i64| (now_ms() / 1000 - s) as u64;
    for i in 0..8 {
        p.sys.0.lock().processes = base.iter().cloned().chain([ProcessInfo { start_time: ago(100 - i), ..process(900 + i as u32, Some(100), &copy) }]).collect();
        p.engine.tick_processes();
        p.sys.0.lock().processes = base.clone();
        p.engine.tick_processes();
    }
    p.engine.tick_analysis();
    assert!(open(&p.engine).iter().any(|f| f.kind == "restarts" && f.evidence[0].contains("sentinel.exe")));
}

#[test]
fn programs_that_only_use_the_name_are_judged_like_any_other() {
    let p = pc(INSTALLED);
    let fakes: Vec<String> = ["project-sentinel.exe", "Sentinel.exe", "Project Sentinel.exe"].iter().map(|n| write(&p.dirs.temp.join(n), &format!("renamed {n}"))).collect();
    {
        let mut s = p.sys.0.lock();
        for (i, f) in fakes.iter().enumerate() {
            s.processes.push(process(800 + i as u32, Some(100), f));
            // Version information can be copied, so it does not help them.
            s.details.insert(f.to_lowercase(), FileDetails { product: Some(PRODUCT.into()), version: Some("1.2.0".into()), ..Default::default() });
        }
    }
    p.engine.tick_processes();
    p.engine.tick_behavior();
    assert_eq!(open(&p.engine).iter().filter(|f| f.kind == "transient_program").count(), 3);
    assert!(p.engine.processes().iter().filter(|p| p.pid >= 800).all(|p| p.own.is_none()));
}

#[test]
fn a_changed_program_file_raises_an_integrity_warning() {
    let p = pc(INSTALLED);
    fs::write(&p.exe, "tampered").unwrap();
    p.engine.tick_behavior();
    let f = open(&p.engine);
    assert_eq!((f.len(), f[0].id.as_str(), f[0].class), (1, "own:integrity", RecommendationClass::RequiresAttention));
    assert_eq!(p.engine.own_components()["integrity"], "changed");
}

#[test]
fn vulnerable_parts_of_sentinel_are_identified() {
    let p = pc(INSTALLED);
    p.engine.save_settings(Settings { online_lookups: true, ..p.engine.settings() }).unwrap();
    p.engine.update_vulnerabilities(None).unwrap();
    let f = open(&p.engine);
    assert_eq!(f.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["vuln:own:sqlite"]);
    let c = p.engine.own_components();
    let parts: Vec<&str> = c["components"].as_array().unwrap().iter().filter(|c| c["role"] == "dependency").map(|c| c["name"].as_str().unwrap()).collect();
    let expected = ["SQLite (inside Project Sentinel)", "WebView2 (used by Project Sentinel)"];
    // Elsewhere the web view belongs to the operating system.
    assert_eq!(parts, expected[..if cfg!(windows) { 2 } else { 1 }]);
}

#[test]
fn its_transparency_report_says_what_it_is() {
    let p = pc(INSTALLED);
    let r = p.engine.app_profile(INSTALL_KEY).unwrap();
    let first = &r["observations"][0];
    assert!(first["text"].as_str().unwrap().starts_with("This is Sentinel itself."));
    assert!(first["text"].as_str().unwrap().contains("no digital signature"), "the missing signature is not hidden");
    assert!(r["observations"].as_array().unwrap().iter().all(|o| o["level"] == "ordinary"), "{r:#}");
}
