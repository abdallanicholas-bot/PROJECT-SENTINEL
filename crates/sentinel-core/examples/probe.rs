//! Prints what the management pages would show for this computer. It only reads.
use sentinel_core::{actions::win::WindowsHost, collect::windows::WindowsProvider, engine::Engine, engines::vuln::NvdClient};
use std::{sync::Arc, time::Instant};

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("a folder for the database"));
    std::fs::create_dir_all(&dir).unwrap();
    let e = Engine::new(&dir, Arc::new(WindowsProvider::new().unwrap()), Box::new(NvdClient::default()), None, Box::new(|_, _| {})).unwrap();
    e.use_host(Arc::new(WindowsHost));
    let time = |name: &str, f: &dyn Fn()| {
        let t = Instant::now();
        f();
        eprintln!("{name}: {} ms", t.elapsed().as_millis());
    };
    time("inventory", &|| e.refresh_inventory());
    time("processes", &|| e.tick_processes());
    time("behavior", &|| e.tick_behavior());
    time("drives", &|| e.tick_volumes());
    time("health", &|| e.tick_health());
    time("rules", &|| e.tick_rules());
    let show = |name: &str, v: sentinel_core::error::Result<serde_json::Value>| println!("=== {name}\n{}", v.map_or_else(|x| format!("ERROR {x}"), |v| serde_json::to_string_pretty(&v).unwrap()));
    let t = Instant::now();
    show("health", e.system_health());
    show("startup", e.startup_manager());
    show("firewall", e.firewall_view());
    show("sources", e.data_sources());
    show("diagnostics", e.diagnostics());
    show("snapshot", e.take_snapshot("Probe"));
    let id = e.snapshots().unwrap()[0]["id"].as_str().unwrap().to_string();
    show("compare", e.compare_snapshot(&id, None));
    show("rules", e.rules().map(|r| serde_json::to_value(r).unwrap()));
    show("center", e.action_center());
    eprintln!("views: {} ms", t.elapsed().as_millis());
}
