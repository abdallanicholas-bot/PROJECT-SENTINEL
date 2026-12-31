//! Every action against a pretend Windows computer: what is refused, what is confirmed, what is checked and what is recorded.
//! `unix.rs` has the same for Linux and macOS, which offer fewer actions.
#![cfg(windows)]
use parking_lot::Mutex;
use sentinel_core::{
    actions::{host::*, *},
    collect::{
        mock::{MockProvider, MockState},
        system::{Hardware, LogEvent},
    },
    engine::Engine,
    engines::vuln::NvdSource,
    error::{Error, Result},
    model::*,
};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};

struct Feed;
impl NvdSource for Feed {
    fn page(&self, _: &str, _: usize) -> Result<Value> {
        Ok(json!({ "totalResults": 1, "vulnerabilities": [{ "cve": {
            "id": "CVE-2099-0001", "vulnStatus": "Analyzed", "published": "2099-01-01", "lastModified": "2099-01-02",
            "descriptions": [{ "lang": "en", "value": "Synthetic test record" }],
            "metrics": { "cvssMetricV31": [{ "type": "Primary", "cvssData": { "version": "3.1", "baseScore": 8.1 } }] },
            "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionEndExcluding": "24.07" }] }] }]
        }}]}))
    }
    fn known_exploited(&self) -> Result<Value> {
        Ok(json!({ "catalogVersion": "2099.01.02", "vulnerabilities": [{ "cveID": "CVE-2099-0001", "dateAdded": "2099-01-02", "dueDate": "2099-02-02", "knownRansomwareCampaignUse": "Known" }] }))
    }
}

struct Lab {
    e: Arc<Engine>,
    sys: Arc<MockProvider>,
    host: Arc<MockHost>,
    data: tempfile::TempDir,
}

const RUN: &str = "Registry: current user";
const TOOL: &str = r"C:\Program Files\Tool\tool.exe";

fn open(data: &Path, sys: &Arc<MockProvider>, host: &Arc<MockHost>) -> Arc<Engine> {
    let e = Engine::new(data, sys.clone(), Box::new(Feed), None, Box::new(|_, _| {})).unwrap();
    e.use_host(host.clone());
    e
}

fn lab() -> Lab {
    let p = |pid, name: &str, exe: &str| ProcessInfo { pid, name: name.into(), exe: Some(exe.into()), mem: 1 << 20, start_time: 1000, status: "Running".into(), ..Default::default() };
    let sys = Arc::new(MockProvider(Mutex::new(MockState {
        processes: vec![p(200, "tool.exe", TOOL), p(300, "lsass.exe", r"C:\Windows\System32\lsass.exe")],
        apps: vec![Application {
            key: "desktop:7-zip".into(),
            name: "7-Zip".into(),
            publisher: Some("Igor Pavlov".into()),
            version: Some("23.01".into()),
            install_location: Some(r"C:\Program Files\7-Zip".into()),
            source: "desktop".into(),
            ..Default::default()
        }],
        startup: vec![StartupEntry { name: "Tool".into(), command: TOOL.into(), location: RUN.into(), exe: Some(TOOL.into()), enabled: None }],
        services: vec![
            ServiceInfo { name: "ToolSvc".into(), display_name: "Tool Service".into(), path: Some(TOOL.into()), start: Some("automatic".into()), state: "Running".into(), ..Default::default() },
            ServiceInfo {
                name: "WinSvc".into(),
                display_name: "Windows part".into(),
                path: Some(r"C:\Windows\System32\svchost.exe".into()),
                start: Some("automatic".into()),
                state: "Running".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    })));
    let f = |critical| ProcessFacts { exe: Some(if critical { r"C:\Windows\System32\lsass.exe" } else { TOOL }.into()), start_time: 1000, critical, protected: critical, windows: 1 };
    let host = Arc::new(MockHost::default());
    {
        let mut h = host.0.lock();
        h.processes = [(200, f(false)), (300, f(true))].into();
        h.services = [("ToolSvc".to_string(), true), ("WinSvc".to_string(), true)].into();
        h.tasks = vec![
            TaskInfo { path: r"\Tool Task".into(), name: "Tool Task".into(), enabled: true, ..Default::default() },
            TaskInfo { path: r"\Microsoft\Windows\X".into(), name: "X".into(), enabled: true, windows: true, ..Default::default() },
        ];
        h.firewall.rules = vec![FirewallRule { name: "Core Networking".into(), enabled: true, ..Default::default() }];
    }
    let data = tempfile::tempdir().unwrap();
    let e = open(data.path(), &sys, &host);
    e.refresh_inventory();
    e.tick_processes();
    e.tick_behavior();
    Lab { e, sys, host, data }
}

fn yes(p: &Preview) -> Consent {
    Consent { token: p.token.clone(), understood: true, typed: p.phrase.clone().unwrap_or_default() }
}

impl Lab {
    fn prepare(&self, r: Value) -> Result<Preview> {
        self.e.action_prepare(r, None)
    }
    fn run(&self, r: Value) -> ActionRecord {
        let p = self.prepare(r).unwrap();
        assert_eq!(p.refused, None);
        self.e.action_confirm(&yes(&p)).unwrap()
    }
    fn calls(&self) -> usize {
        self.host.0.lock().calls.len()
    }
}

fn end() -> Value {
    json!({ "action": "process.terminate", "pid": 200, "startTime": 1000 })
}
fn startup(enabled: bool) -> Value {
    json!({ "action": "startup.set", "location": RUN, "name": "Tool", "command": TOOL, "enabled": enabled })
}
fn block(address: &str) -> Value {
    json!({ "action": "firewall.block", "program": null, "address": address, "outbound": true })
}

#[test]
fn a_preview_changes_nothing_and_a_confirmed_action_is_checked_and_recorded() {
    let l = lab();
    let p = l.prepare(end()).unwrap();
    assert_eq!((p.confirm, p.phrase.as_deref(), p.reversible), ("type", Some("tool.exe"), false));
    assert_eq!(l.calls(), 0);
    let a = l.e.action_confirm(&yes(&p)).unwrap();
    assert_eq!((a.status, a.verified), (ActionStatus::Completed, Some(true)));
    let h = l.e.action_history().unwrap();
    assert!(h.len() == 1 && h[0].approved.is_some() && h[0].started.is_some() && h[0].finished.is_some() && h[0].confirmation.is_some());
    let ev = l.e.db.events(&Default::default()).unwrap();
    assert!(ev.iter().any(|e| e.kind == EventKind::ActionRun && e.title.contains("tool.exe")));
}

#[test]
fn success_without_an_effect_is_not_success() {
    let l = lab();
    l.host.0.lock().ignore = true;
    for r in [
        end(),
        startup(false),
        block("203.0.113.5"),
        json!({ "action": "task.set", "path": r"\Tool Task", "enabled": false }),
        json!({ "action": "service.set", "name": "ToolSvc", "automatic": false }),
    ] {
        let a = l.run(r);
        assert_eq!((a.status, a.verified), (ActionStatus::RequiresAttention, Some(false)), "{}", a.action);
    }
}

#[test]
fn an_uncertain_result_can_be_checked_again() {
    let l = lab();
    l.host.0.lock().ignore = true;
    let a = l.run(end());
    l.host.0.lock().processes.remove(&200);
    assert_eq!(l.e.action_recheck(&a.id).unwrap().status, ActionStatus::Completed);
    assert!(l.e.action_recheck(&a.id).is_err(), "only while it is uncertain");
}

#[test]
fn the_backend_decides_which_confirmation_is_enough() {
    let l = lab();
    let p = l.prepare(end()).unwrap();
    for c in [
        Consent { token: p.token.clone(), ..Default::default() },
        Consent { token: p.token.clone(), understood: true, typed: "yes".into() },
        Consent { token: p.token.clone(), understood: false, typed: "tool.exe".into() },
    ] {
        assert!(matches!(l.e.action_confirm(&c), Err(Error::ConfirmationRequired(_))));
    }
    assert_eq!(l.calls(), 0);
    l.e.action_confirm(&yes(&p)).unwrap();
    assert!(matches!(l.e.action_confirm(&yes(&p)), Err(Error::ConfirmationRequired(_))), "a preview works once");
    assert!(l.e.action_confirm(&Consent { token: "made-up".into(), understood: true, typed: "tool.exe".into() }).is_err());
    assert_eq!(l.calls(), 1);
}

#[test]
fn unknown_and_padded_requests_are_refused() {
    let l = lab();
    for r in [
        json!({ "action": "run", "command": "calc.exe" }),
        json!({ "action": "process.terminate", "pid": 200, "startTime": 1000, "force": true }),
        json!({ "action": "process.terminate", "pid": 200 }),
        json!({ "action": "software.update", "appKey": "x".repeat(9000), "version": "1" }),
        block("0.0.0.0"),
        block("127.0.0.1"),
        block("example.com & calc"),
        json!({ "action": "firewall.block", "program": null, "address": null, "outbound": true }),
        json!({ "action": "firewall.set", "name": "Core Networking", "enabled": false }),
        json!({ "action": "firewall.remove", "name": "Core Networking" }),
    ] {
        assert!(l.prepare(r.clone()).is_err(), "{r}");
    }
    assert_eq!((l.calls(), l.e.action_history().unwrap().len()), (0, 0));
}

#[test]
fn windows_itself_is_off_limits() {
    let l = lab();
    for r in [
        json!({ "action": "process.terminate", "pid": 300, "startTime": 1000 }),
        json!({ "action": "process.close", "pid": 300, "startTime": 1000 }),
        json!({ "action": "service.set", "name": "WinSvc", "automatic": false }),
        json!({ "action": "task.set", "path": r"\Microsoft\Windows\X", "enabled": false }),
    ] {
        let p = l.prepare(r).unwrap();
        assert!(p.refused.is_some(), "{}", p.title);
        assert!(l.e.action_confirm(&yes(&p)).is_err(), "a refused preview cannot be confirmed");
    }
    assert_eq!(l.calls(), 0);
}

#[test]
fn a_reused_process_number_is_another_process() {
    let l = lab();
    assert!(l.prepare(json!({ "action": "process.terminate", "pid": 200, "startTime": 999 })).is_err());
    let p = l.prepare(end()).unwrap();
    l.host.0.lock().processes.get_mut(&200).unwrap().start_time = 2000;
    let a = l.e.action_confirm(&yes(&p)).unwrap();
    assert_eq!((a.status, l.calls()), (ActionStatus::Failed, 0), "it is looked up again right before the change");
}

#[test]
fn a_startup_entry_is_switched_off_kept_and_put_back() {
    let l = lab();
    let a = l.run(startup(false));
    assert_eq!(a.status, ActionStatus::Completed);
    assert_eq!(l.sys.0.lock().startup.len(), 1, "the entry itself stays");
    let p = l.e.action_prepare_undo(&a.id).unwrap();
    let u = l.e.action_confirm(&yes(&p)).unwrap();
    assert_eq!((u.status, u.reverses.as_deref()), (ActionStatus::Completed, Some(a.id.as_str())));
    assert!(l.host.0.lock().approved.is_empty(), "exactly as before");
    let first = l.e.action_history().unwrap().into_iter().find(|x| x.id == a.id).unwrap();
    assert_eq!((first.status, first.reversed_by), (ActionStatus::Reversed, Some(u.id)));
    assert!(l.e.action_prepare_undo(&a.id).is_err(), "only once");
}

#[test]
fn a_later_change_by_someone_else_is_not_overwritten() {
    let l = lab();
    let a = l.run(startup(false));
    l.host.0.lock().approved.values_mut().for_each(|v| v[0] = 2);
    assert!(l.e.action_prepare_undo(&a.id).unwrap().refused.is_some());
    let t = l.run(json!({ "action": "task.set", "path": r"\Tool Task", "enabled": false }));
    l.host.0.lock().tasks[0].enabled = true;
    assert!(l.e.action_prepare_undo(&t.id).unwrap().refused.is_some());
}

#[test]
fn firewall_rules_are_created_switched_removed_and_brought_back() {
    let l = lab();
    let a = l.run(block("203.0.113.5"));
    let rules = || l.host.0.lock().firewall.rules.iter().filter(|r| r.own).cloned().collect::<Vec<_>>();
    assert_eq!((a.status, rules().len()), (ActionStatus::Completed, 1));
    assert!(l.prepare(block("203.0.113.5")).unwrap().refused.is_some(), "no second rule for the same thing");
    let name = rules()[0].name.clone();
    l.run(json!({ "action": "firewall.set", "name": name, "enabled": false }));
    assert!(!rules()[0].enabled);
    let r = l.run(json!({ "action": "firewall.remove", "name": name }));
    assert!(rules().is_empty());
    let p = l.e.action_prepare_undo(&r.id).unwrap();
    l.e.action_confirm(&yes(&p)).unwrap();
    assert_eq!(rules()[0].remote, "203.0.113.5");
    assert!(l.host.0.lock().firewall.rules.iter().any(|r| r.name == "Core Networking" && r.enabled), "other rules are untouched");
}

#[test]
fn saying_no_to_windows_is_a_cancelled_action() {
    let l = lab();
    l.host.0.lock().decline = true;
    let a = l.run(block("203.0.113.5"));
    assert_eq!((a.status, a.undo, l.calls()), (ActionStatus::Cancelled, None, 0));
}

#[test]
fn an_interrupted_action_is_not_reported_as_done() {
    let l = lab();
    let a = l.run(end());
    let left = l.prepare(startup(false)).unwrap();
    l.e.db.put_action(&ActionRecord { status: ActionStatus::Running, finished: None, verified: None, ..a.clone() }).unwrap();
    l.e.shutdown();
    let e = open(l.data.path(), &l.sys, &l.host);
    let h = e.action_history().unwrap();
    let of = |id: &str| h.iter().find(|x| x.id == id).unwrap();
    assert_eq!(of(&a.id).status, ActionStatus::RequiresAttention);
    assert_eq!(of(&left.token).status, ActionStatus::Cancelled);
    assert!(e.action_confirm(&yes(&left)).is_err(), "previews do not survive a restart");
}

#[test]
fn closed_previews_are_recorded_as_cancelled() {
    let l = lab();
    let p = l.prepare(end()).unwrap();
    l.e.action_cancel(&p.token).unwrap();
    assert_eq!(l.e.action_history().unwrap()[0].status, ActionStatus::Cancelled);
    assert!(l.e.action_confirm(&yes(&p)).is_err() && l.calls() == 0);
}

#[test]
fn without_a_host_nothing_can_be_changed() {
    let l = lab();
    l.e.use_host(Arc::new(NoHost));
    for r in [end(), startup(false), block("203.0.113.5"), json!({ "action": "task.set", "path": r"\Tool Task", "enabled": false })] {
        assert!(l.prepare(r).is_err());
    }
}

#[test]
fn updates_need_permission_to_go_online_and_uninstalling_needs_the_name() {
    let l = lab();
    assert!(l.prepare(json!({ "action": "software.update", "appKey": "desktop:7-zip", "version": "24.08" })).is_err());
    let r = json!({ "action": "software.uninstall", "appKey": "desktop:7-zip" });
    let p = l.prepare(r).unwrap();
    assert_eq!((p.confirm, p.phrase.as_deref(), p.refused.as_deref()), ("type", Some("7-Zip"), None));
    l.sys.0.lock().apps.clear();
    let a = l.e.action_confirm(&yes(&p)).unwrap();
    assert_eq!((a.status, a.verified), (ActionStatus::Completed, Some(true)));
    assert!(l.host.0.lock().calls[0].starts_with("uninstall"));
}

#[test]
fn snapshots_are_compared_and_startup_and_settings_can_be_put_back() {
    let l = lab();
    let id = l.e.take_snapshot("Before").unwrap()["id"].as_str().unwrap().to_string();
    assert!(l.e.take_snapshot(" ").is_err());
    let mut s = l.e.settings();
    s.retention_days += 1;
    l.e.save_settings(s).unwrap();
    l.sys.0.lock().startup[0].enabled = Some(false);
    l.host.0.lock().approved.insert(format!("{:?}|Tool", Approved::of_location(RUN).unwrap()), vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    l.sys.0.lock().apps[0].version = Some("24.08".into());
    let c = l.e.compare_snapshot(&id, None).unwrap();
    let d = c["differences"].as_array().unwrap();
    let find = |s: &str| d.iter().find(|d| d["section"] == s).unwrap_or_else(|| panic!("{s}: {c}"));
    assert_eq!((find("Software")["change"].as_str(), &find("Software")["restore"]), (Some("modified"), &Value::Null));
    let a = l.run(find("Startup")["restore"].clone());
    assert_eq!(a.status, ActionStatus::Completed);
    let a = l.run(json!({ "action": "settings.restore", "snapshot": id }));
    assert_eq!(a.status, ActionStatus::Completed);
    assert!(l.prepare(json!({ "action": "settings.restore", "snapshot": id })).unwrap().refused.is_some(), "nothing left to change");
    l.e.delete_snapshot(&id).unwrap();
    assert!(l.e.compare_snapshot(&id, None).is_err());
}

#[test]
fn rules_only_tell_and_keep_quiet_afterwards() {
    let l = lab();
    l.sys.0.lock().volumes = vec![VolumeInfo { mount: "C:\\".into(), total: 100, free: 3, ..Default::default() }];
    l.e.tick_volumes();
    l.e.tick_rules();
    l.e.tick_rules();
    let n = |k| l.e.db.events(&Default::default()).unwrap().iter().filter(|e| e.kind == k).count();
    assert_eq!((n(EventKind::RuleTriggered), l.calls()), (1, 0));
    let mut r = l.e.rules().unwrap();
    assert!(r.iter().any(|r| r.last_message.is_some()));
    r.iter_mut().for_each(|r| r.enabled = false);
    r[0].last_triggered = Some(1);
    let saved = l.e.save_rules(r.clone()).unwrap();
    assert_ne!(saved[0].last_triggered, Some(1), "the interface cannot set trigger times");
    r[0].threshold = -1.0;
    assert!(l.e.save_rules(r).is_err());
}

#[test]
fn crashes_from_the_event_log_are_imported_once() {
    let l = lab();
    let ev = |t: i64| LogEvent {
        ts: now_ms() - t,
        log: "Application".into(),
        source: "Application Error".into(),
        event_id: 1000,
        category: "app_crash".into(),
        title: "tool.exe crashed".into(),
        detail: "Faulting module x.dll".into(),
    };
    l.sys.0.lock().log = vec![ev(1000), ev(2000), ev(3000)];
    l.sys.0.lock().hardware = Hardware { read_at: now_ms(), ..Default::default() };
    l.e.tick_health();
    l.e.tick_health();
    let n = l.e.db.events(&Default::default()).unwrap().iter().filter(|e| e.kind == EventKind::Reliability).count();
    assert_eq!(n, 3);
    let f = l.e.findings().unwrap();
    assert!(f.iter().any(|f| f.kind == "crashes" && f.status == FindingStatus::Open));
    let h = l.e.system_health().unwrap();
    assert!(h["current"]["score"].as_u64().unwrap() < 100 && h["history"].as_array().unwrap().len() == 1);
    l.sys.0.lock().failing = vec!["log", "hardware"];
    l.e.refresh_health().unwrap();
    assert_eq!(l.e.system_health().unwrap()["current"]["categories"][2]["score"], Value::Null, "no data is not a good score");
}

#[test]
fn the_catalog_of_exploited_vulnerabilities_marks_matches_and_sources_show_their_age() {
    let l = lab();
    let mut s = l.e.settings();
    s.online_lookups = true;
    l.e.save_settings(s).unwrap();
    assert_eq!(l.e.data_sources().unwrap()["online"][0]["state"], "never");
    l.e.update_vulnerabilities(Some("desktop:7-zip")).unwrap();
    let v = l.e.vulnerabilities().unwrap();
    assert_eq!((&v["matches"][0]["cve"]["knownExploited"], &v["exploited"]["CVE-2099-0001"]["ransomware"]), (&json!(true), &json!(true)));
    let c = v["coverage"].as_array().unwrap().iter().find(|c| c["key"] == "desktop:7-zip").unwrap().clone();
    assert_eq!(c["state"], "covered");
    let d = l.e.data_sources().unwrap();
    assert!(d["online"][0]["state"] == "current" && d["online"][1]["state"] == "current", "{d}");
}

#[test]
fn reviewing_a_finding_keeps_it_open() {
    let l = lab();
    l.sys.0.lock().volumes = vec![VolumeInfo { mount: "C:\\".into(), total: 100, free: 3, ..Default::default() }];
    l.e.tick_volumes();
    let id = r"storage:low:C:\";
    l.e.review_finding(id, Some("investigating")).unwrap();
    l.e.tick_volumes();
    let f = l.e.db.finding(id).unwrap().unwrap();
    assert_eq!((f.status, f.review.as_deref()), (FindingStatus::Open, Some("investigating")));
    assert!(l.e.review_finding(id, Some("anything")).is_err());
}

#[test]
fn diagnostics_contain_no_names_of_programs_files_or_people() {
    let l = lab();
    l.run(end());
    let t = l.e.diagnostics().unwrap().to_string().to_lowercase();
    for private in ["tool.exe", "7-zip", "program files", "test-pc", "users\\\\"] {
        assert!(!t.contains(private), "{private}: {t}");
    }
}
