//! Runs the real collectors on this computer for a while and prints what the interface would receive, as JSON.
//! It reads only: no cleanup, no network lookups, and its database goes to the folder given as the first argument.
//! cargo run -p sentinel-core --example live -- <empty folder> [seconds]
use sentinel_core::{collect::windows::WindowsProvider, db::EventQuery, engine::Engine, engines::vuln::NvdClient, model::now_ms, storage::safety::KnownDirs};
use serde_json::json;
use std::{path::Path, sync::Arc, thread::sleep, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().ok_or("give an empty folder for the database")?;
    let seconds = args.next().map_or(Ok(40), |s| s.parse())?;
    std::fs::create_dir_all(&dir)?;
    let e = Engine::new(Path::new(&dir), Arc::new(WindowsProvider::new()?), Box::new(NvdClient::default()), KnownDirs::from_env(), Box::new(|_, _| {}))?;
    e.start();
    sleep(Duration::from_secs(seconds));
    let app = e.applications()?.iter().max_by_key(|a| a["mem"].as_u64()).and_then(|a| a["key"].as_str().map(String::from)).unwrap_or_default();
    let pid = e.processes().iter().max_by_key(|p| p.mem).map_or(0, |p| p.pid);
    let out = json!({
        "overview": e.overview()?,
        "recent_samples": e.recent_samples(),
        "process_points": e.db.process_points(0, now_ms(), None)?,
        "specs": e.specs(),
        "status": e.status(),
        "processes": e.processes(),
        "process_detail": e.process_detail(pid)?,
        "connections": e.connections(true)?,
        "applications": e.applications()?,
        "app_profile": e.app_profile(&app)?,
        "startup_entries": e.startup_entries(),
        "events": e.db.events(&EventQuery::default())?,
        "findings": e.findings()?,
        "investigations": e.investigations()?,
        "software": e.software()?,
        "vulnerabilities": e.vulnerabilities()?,
        "task": e.task(),
        "volumes": e.volumes()?,
        "scan_status": e.scan_status(),
        "cleanup_candidates": e.cleanup_candidates()?,
        "cleanup_history": e.cleanup_history()?,
        "quarantine": e.quarantine()?,
        "settings": e.settings(),
    });
    e.shutdown();
    println!("{out:#}");
    Ok(())
}
