//! The real readers and the real process actions of Linux and macOS, on the computer that runs the tests.
//! The only programs that are ended are ones that the test itself started.
#![cfg(unix)]
use sentinel_core::{
    actions, collect,
    engine::Engine,
    engines::vuln::NvdSource,
    error::{Error, Result},
    model::*,
};
use serde_json::{json, Value};
use std::{
    process::{Child, Command},
    sync::Arc,
    time::{Duration, Instant},
};

struct Offline;
impl NvdSource for Offline {
    fn page(&self, _: &str, _: usize) -> Result<Value> {
        Err(Error::Network("the test is offline".into()))
    }
}

struct Mine(Child);
impl Drop for Mine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn engine() -> (tempfile::TempDir, Arc<Engine>) {
    let t = tempfile::tempdir().unwrap();
    let e = Engine::new(t.path(), collect::native().unwrap(), Box::new(Offline), None, Box::new(|_, _| {})).unwrap();
    e.use_host(actions::native_host());
    (t, e)
}

fn start(e: &Engine, cmd: &mut Command) -> (Mine, ProcessInfo) {
    let c = Mine(cmd.spawn().unwrap());
    std::thread::sleep(Duration::from_millis(300));
    e.tick_processes();
    let p = e.processes().into_iter().find(|p| p.pid == c.0.id()).expect("the new program is listed");
    (c, p)
}

#[test]
fn a_program_is_closed_and_ended_with_a_checked_result() {
    let (_t, e) = engine();
    for (action, ignores) in [("process.close", false), ("process.close", true), ("process.terminate", true)] {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", if ignores { "trap '' TERM; while :; do sleep 1; done" } else { "while :; do sleep 1; done" }]);
        let (_c, p) = start(&e, &mut c);
        let preview = e.action_prepare(json!({ "action": action, "pid": p.pid, "startTime": p.start_time }), None).unwrap();
        assert_eq!(preview.refused, None);
        let a = e.action_confirm(&actions::Consent { token: preview.token.clone(), understood: true, typed: preview.phrase.clone().unwrap_or_default() }).unwrap();
        let ended = action == "process.terminate" || !ignores;
        assert_eq!(a.verified, Some(ended), "{action} {ignores}: {a:?}");
        assert_eq!(a.status == ActionStatus::Completed, ended);
    }
}

#[test]
fn everything_that_is_not_offered_is_refused() {
    let (_t, e) = engine();
    for r in [
        json!({ "action": "firewall.block", "program": null, "address": "192.0.2.1", "outbound": true }),
        json!({ "action": "startup.set", "location": "Autostart", "name": "x", "command": "x", "enabled": false }),
        json!({ "action": "service.automatic", "name": "x", "automatic": false }),
    ] {
        assert!(e.action_prepare(r.clone(), None).is_err(), "{r}");
    }
    assert!(e.action_definitions().iter().all(|a| ["process.", "settings.", "cleanup."].iter().any(|p| a.id.starts_with(p))));
    assert!(e.firewall_view().is_err());
    let first = e.action_prepare(json!({ "action": "process.terminate", "pid": 1, "startTime": 0 }), None);
    assert!(first.is_err() || first.unwrap().refused.is_some(), "the first process of the system");
}

#[test]
fn the_real_computer_is_read() {
    let p = collect::native().unwrap();
    let s = p.sample().unwrap();
    assert!(s.mem_total > 1 << 28 && s.mem_used > 0 && s.mem_used <= s.mem_total && !s.cores.is_empty() && s.uptime_s > 0, "{s:?}");
    std::thread::sleep(Duration::from_millis(500));
    let s = p.sample().unwrap();
    assert!((0.0..=100.0).contains(&s.cpu));
    let me = p.processes().unwrap().into_iter().find(|p| p.pid == std::process::id()).unwrap();
    assert!(me.exe.is_some() && me.mem > 0 && me.start_time > 0, "{me:?}");
    let v = p.volumes().unwrap();
    assert!(v.iter().any(|v| v.mount == "/" && v.total > v.free && v.free > 0), "{v:?}");
    let specs = p.specs();
    assert!(!specs.os.is_empty() && specs.mem_total > 0 && specs.logical_cores > 0, "{specs:?}");
    // A connection that this test opened itself.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let c = p.connections().unwrap();
    assert!(c.iter().any(|c| c.local_port == port && c.pid == std::process::id()), "port {port}");
    let apps = p.applications().unwrap();
    assert!(!apps.is_empty() && apps.iter().all(|a| !a.key.is_empty() && !a.name.is_empty()));
    assert!(!p.services().unwrap().is_empty());
    p.startup_entries().unwrap();
    assert!(!p.config_state().is_empty());
    println!("{} programs, {} connections, {:?}, {:?}", apps.len(), c.len(), p.hardware(), p.config_state());
}

#[test]
fn every_page_gets_an_answer() {
    let (_t, e) = engine();
    let t = Instant::now();
    e.tick_sample();
    e.refresh_inventory();
    e.tick_processes();
    e.tick_network();
    e.tick_behavior();
    e.tick_volumes();
    e.tick_health();
    e.tick_analysis();
    e.tick_rules();
    e.overview().unwrap();
    e.software().unwrap();
    e.volumes().unwrap();
    e.vulnerabilities().unwrap();
    e.data_sources().unwrap();
    let h = e.system_health().unwrap();
    assert!(h["current"]["score"].is_number() || h["current"].is_object(), "{h:#}");
    assert_eq!(e.startup_manager().unwrap()["tasksError"], Value::Null);
    let s = e.take_snapshot("Test").unwrap();
    println!("{s:#}");
    let id = e.snapshots().unwrap()[0]["id"].as_str().unwrap().to_string();
    e.compare_snapshot(&id, None).unwrap();
    let out = tempfile::tempdir().unwrap();
    assert!(std::fs::read_to_string(e.export_report(24, "html", out.path()).unwrap()).unwrap().contains("<html"));
    e.export_report(24, "json", out.path()).unwrap();
    assert!(matches!(e.export_report(24, "pdf", out.path()), Err(Error::Unavailable(..))));
    // Nothing on a freshly installed computer deserves an alarm.
    let loud: Vec<String> = e.findings().unwrap().into_iter().filter(|f| f.severity >= Severity::High).map(|f| format!("{} {:?}", f.id, f.evidence)).collect();
    assert_eq!(loud, Vec::<String>::new());
    println!("{} findings in {:?}", e.findings().unwrap().len(), t.elapsed());
}
