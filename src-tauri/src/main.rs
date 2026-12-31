//! The desktop shell: window, tray, notifications and the commands the interface can call.
//! All logic lives in `sentinel-core`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod desktop;

use sentinel_core::{
    actions::{self, ActionDef, ActionRecord, Consent, Preview},
    collect,
    db::{Change, EventQuery, Notification, ProcessPoint},
    engine::{Engine, SoftwareItem, TaskState},
    engines::{correlate::Investigation, risk, rules::Rule, selfupdate, vuln::NvdClient},
    error::{Error, Result},
    model::*,
    settings::Settings,
    storage::{catalog::Candidate, cleanup::*, safety::KnownDirs},
};
use serde_json::{json, Value};
use std::{io::Write, path::PathBuf, sync::Arc};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, RunEvent, State, WindowEvent,
};
use tauri_plugin_notification::NotificationExt;

struct Shell {
    /// The reason is kept when the engine could not start, so the interface can show it.
    engine: std::result::Result<Arc<Engine>, String>,
    data_dir: PathBuf,
    reports_dir: PathBuf,
    /// Whether a hidden window can be brought back from the tray.
    tray: bool,
}

type S<'a> = State<'a, Shell>;

impl Shell {
    fn engine(&self) -> Result<&Arc<Engine>> {
        self.engine.as_ref().map_err(|e| Error::Unavailable("Sentinel's monitoring engine", e.clone()))
    }
}

/// Commands that only pass their arguments on to the engine, off the interface thread.
macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty = |$e:ident| $body:expr;)+) => {
        $(#[tauri::command(async)]
        fn $name(state: S<'_>, $($arg: $ty),*) -> Result<$ret> {
            let $e = state.engine()?;
            $body
        })+
    };
}

forward! {
    overview() -> Value = |e| e.overview();
    recent_samples() -> Vec<SystemSample> = |e| Ok(e.recent_samples());
    samples(from: Millis, to: Millis) -> Vec<SystemSample> = |e| e.db.samples(from, to, 600);
    process_points(from: Millis, to: Millis) -> Vec<ProcessPoint> = |e| e.db.process_points(from, to, None);
    specs() -> SystemSpecs = |e| Ok(e.specs());
    status() -> Value = |e| Ok(e.status());
    processes() -> Vec<ProcessInfo> = |e| Ok(e.processes());
    process_detail(pid: u32) -> Value = |e| e.process_detail(pid);
    connections(include_closed: bool) -> Vec<Connection> = |e| e.connections(include_closed);
    address_owner(address: String) -> Value = |e| e.address_owner(&address);
    applications() -> Vec<Value> = |e| e.applications();
    app_profile(key: String) -> Value = |e| e.app_profile(&key);
    startup_entries() -> Vec<Value> = |e| Ok(e.startup_entries());
    events(query: EventQuery) -> Vec<Event> = |e| e.db.events(&query);
    findings() -> Vec<Finding> = |e| e.findings();
    set_finding_status(id: String, status: FindingStatus) -> () = |e| e.set_finding_status(&id, status);
    investigations() -> Vec<Investigation> = |e| e.investigations();
    software() -> Vec<SoftwareItem> = |e| e.software();
    vulnerabilities() -> Value = |e| e.vulnerabilities();
    refresh_inventory() -> () = |e| { e.refresh_inventory(); Ok(()) };
    check_updates() -> usize = |e| e.check_updates();
    sentinel_update() -> selfupdate::Status = |e| e.sentinel_update();
    check_sentinel_update() -> selfupdate::Status = |e| e.check_sentinel_update();
    update_vulnerabilities(key: Option<String>) -> TaskState = |e| e.update_vulnerabilities(key.as_deref());
    task() -> TaskState = |e| Ok(e.task());
    volumes() -> Vec<Value> = |e| e.volumes();
    start_scan(root: String, duplicates: bool) -> () = |e| e.start_scan(&root, duplicates);
    cancel_scan() -> () = |e| { e.cancel_scan(); Ok(()) };
    scan_status() -> Value = |e| Ok(e.scan_status());
    scan_result() -> Value = |e| e.scan_result();
    cleanup_candidates() -> Vec<Candidate> = |e| e.cleanup_candidates();
    cleanup_plan(rules: Vec<String>) -> Plan = |e| e.cleanup_plan(&rules);
    cleanup_execute(confirmation: Confirmation) -> CleanupResult = |e| e.cleanup_execute(&confirmation);
    cleanup_history() -> Vec<CleanupResult> = |e| e.cleanup_history();
    quarantine() -> Value = |e| e.quarantine();
    quarantine_restore(ids: Vec<String>) -> CleanupResult = |e| e.restore(&ids);
    quarantine_purge(ids: Vec<String>, confirmed_count: usize) -> CleanupResult = |e| e.purge(&ids, confirmed_count);
    settings() -> Settings = |e| Ok(e.settings());
    save_settings(settings: Settings) -> Settings = |e| e.save_settings(settings);
    notifications() -> Vec<Notification> = |e| e.db.notifications();
    mark_notifications_read() -> () = |e| e.db.mark_notifications_read();
    clear_notifications() -> () = |e| e.db.clear_notifications();
    clear_history() -> () = |e| e.clear_history();
    action_center() -> Value = |e| e.action_center();
    action_definitions() -> Vec<&'static ActionDef> = |e| Ok(e.action_definitions());
    action_history() -> Vec<ActionRecord> = |e| e.action_history();
    action_prepare(request: Value, finding: Option<String>) -> Preview = |e| e.action_prepare(request, finding);
    action_prepare_undo(id: String) -> Preview = |e| e.action_prepare_undo(&id);
    action_cancel(token: String) -> () = |e| e.action_cancel(&token);
    action_confirm(consent: Consent) -> ActionRecord = |e| e.action_confirm(&consent);
    action_recheck(id: String) -> ActionRecord = |e| e.action_recheck(&id);
    review_finding(id: String, review: Option<String>) -> () = |e| e.review_finding(&id, review.as_deref());
    startup_manager() -> Value = |e| e.startup_manager();
    firewall_view() -> Value = |e| e.firewall_view();
    endpoints() -> Vec<Value> = |e| e.endpoints();
    software_history() -> Vec<Change> = |e| e.software_history();
    system_health() -> Value = |e| e.system_health();
    refresh_health() -> Value = |e| e.refresh_health();
    data_sources() -> Value = |e| e.data_sources();
    own_components() -> Value = |e| Ok(e.own_components());
    snapshots() -> Vec<Value> = |e| e.snapshots();
    take_snapshot(name: String) -> Value = |e| e.take_snapshot(&name);
    compare_snapshot(id: String, with: Option<String>) -> Value = |e| e.compare_snapshot(&id, with.as_deref());
    delete_snapshot(id: String) -> () = |e| e.delete_snapshot(&id);
    rules() -> Vec<Rule> = |e| e.rules();
    save_rules(rules: Vec<Rule>) -> Vec<Rule> = |e| e.save_rules(rules);
    diagnostics() -> Value = |e| e.diagnostics();
}

#[tauri::command(async)]
fn export_report(state: S<'_>, hours: u32, format: String) -> Result<PathBuf> {
    state.engine()?.export_report(hours, &format, &state.reports_dir)
}

#[tauri::command(async)]
fn export_investigation(state: S<'_>, id: String) -> Result<PathBuf> {
    state.engine()?.export_investigation(&id, &state.reports_dir)
}

#[tauri::command(async)]
fn export_snapshot(state: S<'_>, id: String) -> Result<PathBuf> {
    state.engine()?.export_snapshot(&id, &state.reports_dir)
}

#[tauri::command(async)]
fn export_diagnostics(state: S<'_>) -> Result<PathBuf> {
    state.engine()?.export_diagnostics(&state.reports_dir)
}

#[tauri::command(async)]
fn app_info(state: S<'_>) -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "dataDir": state.data_dir,
        "reportsDir": state.reports_dir,
        "profileDir": KnownDirs::from_env().map(|d| d.profile),
        "methodology": risk::methodology(),
        "startupError": state.engine.as_ref().err(),
    })
}

#[tauri::command(async)]
fn reveal(path: String) -> Result<()> {
    desktop::reveal(&path)
}

#[tauri::command(async)]
fn file_properties(app: AppHandle, path: String) -> Result<()> {
    desktop::local_path(&path)?;
    let (tx, rx) = std::sync::mpsc::channel();
    app.run_on_main_thread(move || {
        let _ = tx.send(desktop::properties(&path));
    })
    .map_err(|e| Error::Unavailable("The properties dialog", e.to_string()))?;
    rx.recv().unwrap_or_else(|_| Err(Error::Unavailable("The properties dialog", "the window was closed".into())))
}

#[tauri::command(async)]
fn open_settings_page(page: String) -> Result<()> {
    desktop::open_settings(&page)
}

#[tauri::command(async)]
fn open_web(url: String) -> Result<()> {
    desktop::open_web(&url)
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Panics on background threads would otherwise vanish in a windowed application.
fn log_panics(dir: PathBuf) {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let file = dir.join("sentinel.log");
        // Start over at 1 MB, so the log cannot grow without limit.
        let keep = std::fs::metadata(&file).map_or(true, |m| m.len() < 1_000_000);
        let f = if keep { std::fs::OpenOptions::new().create(true).append(true).open(file) } else { std::fs::File::create(file) };
        if let Ok(mut f) = f {
            let _ = writeln!(f, "{} {info}", now_ms());
        }
        default(info);
    }));
}

fn setup(app: &mut tauri::App, test_dir: Option<PathBuf>) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let data_dir = match &test_dir {
        Some(d) => d.clone(),
        None => app.path().local_data_dir()?.join("ProjectSentinel"),
    };
    let reports_dir = match &test_dir {
        Some(d) => d.join("reports"),
        // Not every Linux desktop names a folder for documents.
        None => app.path().document_dir().or_else(|_| app.path().home_dir().map(|h| h.join("Documents")))?.join("Sentinel Reports"),
    };
    std::fs::create_dir_all(&data_dir)?;
    log_panics(data_dir.clone());

    let handle = app.handle().clone();
    let quiet = test_dir.is_some();
    let emit = Box::new(move |name: &str, v: Value| {
        if name == "notification" && v["desktop"] == true && !quiet {
            let _ = handle.notification().builder().title(v["title"].as_str().unwrap_or_default()).body(v["body"].as_str().unwrap_or_default()).show();
        }
        let _ = handle.emit(name, v);
    });
    let engine = collect::native().and_then(|p| Engine::new(&data_dir, p, Box::new(NvdClient::default()), KnownDirs::from_env(), emit)).map_err(|e| e.to_string());
    if let Ok(e) = &engine {
        e.use_host(actions::native_host());
        e.start();
    }
    let tray = tray(app);
    app.manage(Shell { engine, data_dir, reports_dir, tray: tray.is_ok() });
    // Some Linux systems have no library for tray icons. Sentinel works without one, except for hiding its window there.
    if cfg!(windows) {
        tray?;
    }
    Ok(())
}

fn tray(app: &mut tauri::App) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let open = MenuItem::with_id(app, "open", "Open Project Sentinel", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("Project Sentinel")
        .menu(&Menu::with_items(app, &[&open, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "open" => show(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, .. } = e {
                show(tray.app_handle());
            }
        });
    if let Some(i) = app.default_window_icon() {
        tray = tray.icon(i.clone());
    }
    // The library is loaded only now, and its absence is a panic.
    let hook = std::panic::take_hook();
    if cfg!(target_os = "linux") {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tray.build(app)));
    std::panic::set_hook(hook);
    built.map_err(|_| "there is no library for tray icons")??;
    Ok(())
}

fn main() {
    // The short-lived copy that Windows starts with administrator rights for one operation. It opens no window and no database.
    #[cfg(windows)]
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some(actions::win::ELEVATED_ARG) {
            std::process::exit(actions::win::elevated_main(args.next().as_deref()));
        }
    }
    // Tests run against their own data folder, next to a normal installation.
    let test_dir = std::env::var_os("SENTINEL_DATA_DIR").map(PathBuf::from);
    let mut b = tauri::Builder::default();
    if test_dir.is_none() {
        b = b.plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)));
    }
    let app = b
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| setup(app, test_dir))
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                let shell = w.state::<Shell>();
                if shell.tray && shell.engine().is_ok_and(|e| e.settings().close_to_tray) {
                    api.prevent_close();
                    let _ = w.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            overview,
            recent_samples,
            samples,
            process_points,
            specs,
            status,
            processes,
            process_detail,
            connections,
            address_owner,
            applications,
            app_profile,
            startup_entries,
            events,
            findings,
            set_finding_status,
            investigations,
            software,
            vulnerabilities,
            refresh_inventory,
            check_updates,
            sentinel_update,
            check_sentinel_update,
            update_vulnerabilities,
            task,
            volumes,
            start_scan,
            cancel_scan,
            scan_status,
            scan_result,
            cleanup_candidates,
            cleanup_plan,
            cleanup_execute,
            cleanup_history,
            quarantine,
            quarantine_restore,
            quarantine_purge,
            settings,
            save_settings,
            notifications,
            mark_notifications_read,
            clear_notifications,
            clear_history,
            export_report,
            export_investigation,
            app_info,
            action_center,
            action_definitions,
            action_history,
            action_prepare,
            action_prepare_undo,
            action_cancel,
            action_confirm,
            action_recheck,
            review_finding,
            startup_manager,
            firewall_view,
            endpoints,
            software_history,
            system_health,
            refresh_health,
            data_sources,
            own_components,
            snapshots,
            take_snapshot,
            compare_snapshot,
            delete_snapshot,
            rules,
            save_rules,
            diagnostics,
            export_snapshot,
            export_diagnostics,
            reveal,
            file_properties,
            open_settings_page,
            open_web,
        ])
        .build(tauri::generate_context!())
        .expect("Project Sentinel could not start");
    app.run(|app, e| {
        // A click on the icon in the Dock brings a hidden window back.
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { .. } = e {
            show(app);
        }
        if let RunEvent::Exit = e {
            if let Some(Ok(engine)) = app.try_state::<Shell>().map(|s| s.engine.clone()) {
                engine.shutdown();
            }
        }
    });
}
