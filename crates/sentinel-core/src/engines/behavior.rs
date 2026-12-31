//! Application behavior: process relationships, startup changes, sensitive files and connections.
//! Findings separate what was observed from what it might mean, and name ordinary explanations.
use crate::{
    collect::FileDetails,
    model::*,
    platform::{NAME, SCANNER},
};
use std::collections::{HashMap, HashSet};

#[cfg(unix)]
const DOCUMENT_APPS: &[&str] =
    &["soffice.bin", "evince", "okular", "atril", "xreader", "microsoft word", "microsoft excel", "microsoft powerpoint", "microsoft outlook", "preview", "pages", "numbers"];
#[cfg(unix)]
const SCRIPT_HOSTS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "python3", "perl", "ruby", "osascript", "curl", "wget", "nc"];
#[cfg(windows)]
const DOCUMENT_APPS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "hh.exe"];
#[cfg(windows)]
const SCRIPT_HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"];

/// `(started, stopped)` between two process lists, matched by PID and start time.
pub fn diff<'a>(old: &'a [ProcessInfo], new: &'a [ProcessInfo]) -> (Vec<&'a ProcessInfo>, Vec<&'a ProcessInfo>) {
    let id = |p: &ProcessInfo| (p.pid, p.start_time);
    let (a, b): (HashSet<_>, HashSet<_>) = (old.iter().map(id).collect(), new.iter().map(id).collect());
    (new.iter().filter(|p| !a.contains(&id(p))).collect(), old.iter().filter(|p| !b.contains(&id(p))).collect())
}

/// Folders any program can write to without permission, where installed software rarely runs from.
pub fn transient_location(exe: &str) -> Option<&'static str> {
    let l = exe.to_lowercase();
    if cfg!(unix) {
        // AppImages and freshly opened Mac programs run from a private folder that only looks temporary.
        let private = l.starts_with("/tmp/.mount_") || l.contains("/apptranslocation/");
        return match () {
            _ if private => None,
            _ if ["/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/", "/private/var/folders/"].iter().any(|d| l.starts_with(d)) => Some("the temporary files folder"),
            _ if l.contains("/downloads/") => Some("the Downloads folder"),
            _ if l.contains("/.trash/") || l.contains("/.local/share/trash/") => Some("the Trash"),
            _ if l.starts_with("/users/shared/") => Some("the Shared folder"),
            _ => None,
        };
    }
    if l.contains(r"\appdata\local\temp\") || l.contains(r"\windows\temp\") {
        Some("the temporary files folder")
    } else if l.contains(r"\downloads\") {
        Some("the Downloads folder")
    } else if l.contains(r"\$recycle.bin\") {
        Some("the Recycle Bin")
    } else if l.contains(r"\users\public\") {
        Some("the Public folder")
    } else {
        None
    }
}

fn signature_line(d: Option<&FileDetails>) -> String {
    match d.and_then(|d| d.signature.as_ref()) {
        Some(s) if s.status == "valid" => format!("Digital signature: valid ({})", s.signer.as_deref().unwrap_or("signer unknown")),
        Some(s) => format!("Digital signature: {}. {}", s.status, s.detail),
        None => "Digital signature: not checked".into(),
    }
}

pub fn is_unsigned(d: Option<&FileDetails>) -> bool {
    d.and_then(|d| d.signature.as_ref()).is_some_and(|s| s.status == "unsigned" || s.status == "invalid")
}

/// A document viewer starting a script host is a common step in document-based attacks.
pub fn unusual_child(p: &ProcessInfo, parent: &ProcessInfo) -> Option<Finding> {
    let (c, pn) = (p.name.to_lowercase(), parent.name.to_lowercase());
    if !DOCUMENT_APPS.contains(&pn.as_str()) || !SCRIPT_HOSTS.contains(&c.as_str()) {
        return None;
    }
    Some(
        Finding::new(format!("behavior:child:{pn}:{c}"), Module::Behavior, "unusual_child", format!("{} started {}", parent.app_name, p.name))
            .explain(
                format!("{} (PID {}) started {} (PID {}).", parent.name, parent.pid, p.name, p.pid),
                "Document programs rarely need command tools. Harmful documents sometimes start them, but add-ins, macros and support tools also do this legitimately.",
            )
            .evidence(vec![format!("Parent process: {}", parent.exe.as_deref().unwrap_or(&parent.name)), format!("Child process: {}", p.exe.as_deref().unwrap_or(&p.name))])
            .rate(Severity::Medium, Confidence::Medium, Basis::Inferred, 0.8)
            .steps(&[
                "Think about whether you opened a document or ran a macro at that time.",
                &format!("If you did not expect this, close the document and scan the computer with {SCANNER}."),
                "Avoid enabling macros in files you did not ask for.",
            ])
            .app(&parent.app_key, &parent.app_name),
    )
}

pub fn transient_process(p: &ProcessInfo, d: Option<&FileDetails>, external: bool) -> Option<Finding> {
    let exe = p.exe.as_deref()?;
    let place = transient_location(exe)?;
    // Installers and portable tools do this constantly; only unsigned programs are worth a note.
    if !is_unsigned(d) {
        return None;
    }
    let mut ev = vec![format!("Program: {exe}"), signature_line(d)];
    if external {
        ev.push("The program has a connection to the internet.".into());
    }
    let sev = if external { Severity::Medium } else { Severity::Low };
    Some(
        Finding::new(format!("behavior:transient:{}", exe.to_lowercase()), Module::Behavior, "transient_program", format!("An unsigned program is running from {place}"))
            .explain(
                format!("{} is running from {place} and has no valid digital signature.", p.name),
                "Installers and portable tools often work this way. Unwanted software does too, because these folders need no permission to write to.",
            )
            .evidence(ev)
            .rate(sev, Confidence::Medium, Basis::Inferred, 0.6)
            .steps(&["If you just downloaded or started this program, no action is needed.", &format!("If you do not recognise it, scan the file with {SCANNER}.")])
            .app(&p.app_key, &p.app_name),
    )
}

pub fn startup_diff(old: &[StartupEntry], new: &[StartupEntry]) -> (Vec<StartupEntry>, Vec<StartupEntry>) {
    let id = |s: &StartupEntry| (s.location.clone(), s.name.clone(), s.command.clone());
    let (a, b): (HashSet<_>, HashSet<_>) = (old.iter().map(id).collect(), new.iter().map(id).collect());
    (new.iter().filter(|s| !a.contains(&id(s))).cloned().collect(), old.iter().filter(|s| !b.contains(&id(s))).cloned().collect())
}

pub fn startup_finding(e: &StartupEntry, app: Option<(&str, &str)>, d: Option<&FileDetails>) -> Finding {
    let transient = e.exe.as_deref().and_then(transient_location);
    let sev = match (transient.is_some(), is_unsigned(d)) {
        (true, true) => Severity::High,
        (true, false) | (false, true) => Severity::Medium,
        _ => Severity::Low,
    };
    let mut ev = vec![format!("Location: {}", e.location), format!("Command: {}", e.command), signature_line(d)];
    if let Some(t) = transient {
        ev.push(format!("The program is in {t}, which is unusual for something that starts by itself."));
    }
    let f = Finding::new(format!("behavior:startup:{}:{}", e.location, e.name).to_lowercase(), Module::Behavior, "new_startup", format!("{} now starts with {NAME}", e.name))
        .explain(
            "A new startup entry was registered since Sentinel last looked.",
            "Startup programs run every time you sign in and can slow it down. Many applications add one when installed. Unwanted software uses the same method to stay active.",
        )
        .evidence(ev)
        .rate(sev, if sev >= Severity::Medium { Confidence::Medium } else { Confidence::High }, Basis::Observed, 0.6)
        .steps(&[
            "If you just installed or updated this application, this is expected.",
            match () {
                _ if cfg!(windows) => "To stop it from starting, open Startup apps in Windows Settings and turn it off.",
                _ if cfg!(target_os = "macos") => "To stop it from starting, open Login Items in System Settings and turn it off.",
                _ => "To stop it from starting, turn it off in the startup settings of your desktop.",
            },
        ]);
    match app {
        Some((k, n)) => f.app(k, n),
        None => f,
    }
}

/// Whether a process may be expected to open a browser's private files.
#[cfg(unix)]
pub fn expected_reader(browser: &str, p: &ProcessInfo) -> bool {
    let n = p.name.to_lowercase();
    let own: &[&str] = match browser {
        "Google Chrome" => &["chrome", "google chrome"],
        "Microsoft Edge" => &["msedge", "microsoft edge"],
        "Brave" => &["brave"],
        "Vivaldi" => &["vivaldi"],
        "Chromium" => &["chromium", "chrome"],
        "Mozilla Firefox" => &["firefox", "plugin-container"],
        _ => &[],
    };
    // Search and backup of the system itself, which run from folders that only administrators can change.
    let system = ["mds", "mdworker", "backupd", "tracker-", "localsearch", "baloo_file"].iter().any(|s| n.starts_with(s))
        && p.exe.as_deref().is_none_or(|e| e.starts_with("/usr/") || e.starts_with("/System/"));
    own.iter().any(|o| n.starts_with(o)) || system
}

/// Whether a process may be expected to open a browser's private files.
#[cfg(windows)]
pub fn expected_reader(browser: &str, p: &ProcessInfo) -> bool {
    let n = p.name.to_lowercase();
    let own = match browser {
        "Google Chrome" => n == "chrome.exe",
        "Microsoft Edge" => n == "msedge.exe" || n == "msedgewebview2.exe",
        "Brave" => n == "brave.exe",
        "Vivaldi" => n == "vivaldi.exe",
        "Mozilla Firefox" => n == "firefox.exe",
        _ => false,
    };
    own || ["msmpeng.exe", "searchindexer.exe", "searchprotocolhost.exe", "system"].contains(&n.as_str())
}

pub fn sensitive_finding(browser: &str, what: &str, p: &ProcessInfo, d: Option<&FileDetails>) -> Finding {
    let sev = if is_unsigned(d) { Severity::High } else { Severity::Medium };
    Finding::new(format!("behavior:sensitive:{}:{browser}:{what}", p.app_key).to_lowercase(), Module::Behavior, "sensitive_access", format!("{} opened {browser} {what}", p.app_name))
        .explain(
            format!("{} (PID {}) had the file where {browser} keeps {what} open.", p.name, p.pid),
            "Only the browser itself normally needs this file. Backup, synchronisation, security and browser-import tools also read it. Password-stealing software does as well.",
        )
        .evidence(vec![
            format!("Program: {}", p.exe.as_deref().unwrap_or("path not available")),
            signature_line(d),
            if cfg!(windows) { "Source: Windows Restart Manager, which lists programs that hold a file open.".into() } else { format!("Source: the list of open files that {NAME} keeps.") },
        ])
        .rate(sev, Confidence::Medium, Basis::Observed, 0.9)
        .steps(&[
            "If this is your backup, security or import tool, you can dismiss this finding.",
            &format!("If you do not recognise the program, scan it with {SCANNER}."),
            "If you find it was harmful, change the passwords saved in this browser from another device.",
        ])
        .app(&p.app_key, &p.app_name)
}

pub fn config_diff(old: &[(String, String)], new: &[(String, String)]) -> Vec<(String, String, String)> {
    let o: HashMap<_, _> = old.iter().cloned().collect();
    new.iter().filter_map(|(k, v)| o.get(k).filter(|x| *x != v).map(|x| (k.clone(), x.clone(), v.clone()))).collect()
}

pub fn config_finding(name: &str, before: &str, after: &str) -> Finding {
    // Search paths change with almost every developer tool; sign-in programs almost never do.
    let (sev, why) = match name {
        "Windows sign-in shell" | "Windows sign-in program" => (Severity::High, "This setting controls what runs when you sign in. It should almost never change."),
        "SSH keys that may log in" => (Severity::High, "Whoever has a listed key can sign in to this computer over the network. This file changes only when you or an administrator add a key."),
        "Libraries loaded into every program" => (Severity::High, "A library listed here runs inside every program. Almost no software needs this."),
        "Administrators" => (Severity::Medium, "These accounts can change everything on this computer."),
        "Hosts file" => (Severity::Medium, "This file can redirect website names. Ad blockers, VPNs and developer tools edit it. Harmful software can use it to redirect you."),
        n if n.contains("roxy") => (Severity::Medium, "A proxy can see and route your web traffic. VPNs and workplace tools set this legitimately."),
        _ => (Severity::Info, "Installers of command-line tools change this routinely."),
    };
    let cut = |s: &str| s.chars().take(300).collect::<String>();
    Finding::new(format!("behavior:config:{}", name.to_lowercase()), Module::Behavior, "config_change", format!("A system setting changed: {name}"))
        .explain(format!("{name} is different from when Sentinel last looked."), why)
        .evidence(vec![format!("Before: {}", cut(before)), format!("Now: {}", cut(after)), format!("{NAME} does not record which program made this change.")])
        .rate(sev, Confidence::High, Basis::Observed, 0.7)
        .steps(&["If you just installed or configured something related, this is expected.", "Otherwise, review the setting and undo the change if you did not want it."])
}

#[derive(Debug, Clone, serde::Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub text: String,
    /// `ordinary`, `notable` or `investigate`.
    pub level: String,
    pub basis: Basis,
}

/// The human-readable part of an application's transparency report.
pub fn assess(app: &Application, running: usize, connections: &[Connection], findings: &[Finding], events: &[Event]) -> (Vec<Observation>, String) {
    let mut v = vec![];
    let mut add = |text: String, level: &str, basis| v.push(Observation { text, level: level.into(), basis });
    let count = |k: EventKind| events.iter().filter(|e| e.kind == k).count();
    if running > 0 {
        add(format!("Running now with {running} process{}.", if running == 1 { "" } else { "es" }), "ordinary", Basis::Observed);
    }
    if count(EventKind::ProcessStarted) > 0 {
        add(format!("Started {} times in the recorded period.", count(EventKind::ProcessStarted)), "ordinary", Basis::Observed);
    }
    let hosts: HashSet<_> = connections.iter().filter(|c| c.scope == "internet").filter_map(|c| c.remote_addr.as_ref()).collect();
    if !hosts.is_empty() {
        add(
            format!("Connected to {} internet address{}. Most applications do this for updates, content or sign-in.", hosts.len(), if hosts.len() == 1 { "" } else { "es" }),
            "ordinary",
            Basis::Observed,
        );
    }
    if connections.iter().any(|c| c.state == "Listening" && c.local_addr != "127.0.0.1" && c.local_addr != "::1") {
        add("Accepts connections from other devices on the network. Common for games, media servers and sharing tools.".into(), "notable", Basis::Observed);
    }
    if !app.startup.is_empty() {
        add(format!("Starts with {NAME} ({}).", app.startup.join(", ")), "ordinary", Basis::Observed);
    }
    if !app.services.is_empty() {
        add(format!("Installs background services: {}.", app.services.join(", ")), "ordinary", Basis::Observed);
    }
    match app.signature.as_ref().map(|s| (s.status.as_str(), s.signer.clone())) {
        Some(("valid", s)) => add(format!("Digitally signed by {}.", s.unwrap_or_else(|| "a verified publisher".into())), "ordinary", Basis::Observed),
        Some(("unsigned", _)) => add("Not digitally signed, so its publisher cannot be verified. This is common for small and open-source tools.".into(), "notable", Basis::Observed),
        Some(("invalid", _)) => add(format!("Has a digital signature that {NAME} could not verify."), "investigate", Basis::Observed),
        _ => {}
    }
    for f in findings.iter().filter(|f| f.status == FindingStatus::Open) {
        let level = if f.class == RecommendationClass::RequiresAttention { "investigate" } else { "notable" };
        add(format!("{}. {}", f.title, f.what), level, f.basis);
    }
    let inv = v.iter().filter(|o| o.level == "investigate").count();
    let not = v.iter().filter(|o| o.level == "notable").count();
    let summary = if v.is_empty() {
        format!("Sentinel has not observed any activity from {} yet.", app.name)
    } else if inv > 0 {
        format!("{inv} observation{} about {} deserve{} a closer look. This is not proof that the application is harmful.", if inv == 1 { "" } else { "s" }, app.name, if inv == 1 { "s" } else { "" })
    } else if not > 0 {
        format!("Most of what {} does is ordinary. {not} observation{} may be worth knowing about.", app.name, if not == 1 { "" } else { "s" })
    } else {
        format!("Everything observed about {} is ordinary application behavior.", app.name)
    };
    (v, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, name: &str, exe: &str) -> ProcessInfo {
        ProcessInfo { pid, name: name.into(), exe: Some(exe.into()), app_key: name.into(), app_name: name.into(), start_time: 1, ..Default::default() }
    }
    fn signed(status: &str) -> FileDetails {
        FileDetails { signature: Some(Signature { status: status.into(), ..Default::default() }), ..Default::default() }
    }

    #[test]
    fn a_reused_pid_is_a_stop_and_a_start() {
        let (old, new) = ([proc(5, "a.exe", "a")], [ProcessInfo { start_time: 9, ..proc(5, "b.exe", "b") }]);
        let (s, e) = diff(&old, &new);
        assert_eq!((s[0].name.as_str(), e[0].name.as_str()), ("b.exe", "a.exe"));
    }

    #[cfg(unix)]
    #[test]
    fn places_and_programs_of_this_system_are_known() {
        for (p, place) in [
            ("/tmp/x/tool", true),
            ("/home/me/Downloads/tool", true),
            ("/tmp/.mount_AppXy/usr/bin/app", false),
            ("/private/var/folders/a/AppTranslocation/b/T.app/Contents/MacOS/T", false),
            ("/usr/bin/tool", false),
        ] {
            assert_eq!(transient_location(p).is_some(), place, "{p}");
        }
        assert!(unusual_child(&proc(2, "bash", "/usr/bin/bash"), &proc(1, "soffice.bin", "/usr/lib/libreoffice/program/soffice.bin")).is_some());
        assert!(unusual_child(&proc(2, "bash", "/usr/bin/bash"), &proc(1, "konsole", "/usr/bin/konsole")).is_none());
        assert!(expected_reader("Google Chrome", &proc(1, "Google Chrome Helper", "")) && expected_reader("Google Chrome", &proc(1, "chrome", "")));
        assert!(!expected_reader("Google Chrome", &proc(1, "python3", "/usr/bin/python3")));
        assert!(!expected_reader("Google Chrome", &proc(1, "mdworker", "/home/me/mdworker")), "a name alone is not enough");
        assert_eq!(config_finding("Libraries loaded into every program", "a", "b").severity, Severity::High);
        // Linux files carry no signature, which must not make every one of them suspicious.
        assert!(transient_process(&proc(1, "x", "/tmp/x"), Some(&signed("unknown")), true).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn only_documents_starting_script_hosts_are_unusual() {
        let word = proc(1, "WINWORD.EXE", "w");
        assert!(unusual_child(&proc(2, "powershell.exe", "p"), &word).is_some());
        assert!(unusual_child(&proc(2, "splwow64.exe", "p"), &word).is_none());
        assert!(unusual_child(&proc(2, "powershell.exe", "p"), &proc(1, "explorer.exe", "e")).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn signed_programs_in_temp_are_ordinary() {
        let p = proc(1, "setup.exe", r"C:\Users\me\AppData\Local\Temp\setup.exe");
        assert!(transient_process(&p, Some(&signed("valid")), true).is_none());
        assert!(transient_process(&p, None, true).is_none(), "an unchecked file is not accused");
        let f = transient_process(&p, Some(&signed("unsigned")), true).unwrap();
        assert_eq!((f.severity, f.basis), (Severity::Medium, Basis::Inferred));
        assert!(transient_process(&proc(1, "a.exe", r"C:\Program Files\a.exe"), Some(&signed("unsigned")), true).is_none());
    }

    #[test]
    fn new_startup_entries_scale_with_evidence() {
        let e = |exe: &str| StartupEntry { name: "X".into(), command: exe.into(), location: "Registry".into(), exe: Some(exe.into()), enabled: None };
        let (added, removed) = startup_diff(&[e("a.exe")], &[e("a.exe"), e("b.exe")]);
        assert_eq!((added.len(), removed.len()), (1, 0));
        assert_eq!(startup_finding(&e(r"C:\Program Files\a.exe"), None, Some(&signed("valid"))).severity, Severity::Low);
        #[cfg(windows)]
        assert_eq!(startup_finding(&e(r"C:\Users\u\Downloads\a.exe"), None, Some(&signed("unsigned"))).severity, Severity::High);
        // Toggling the enabled flag is not a new registration.
        let off = StartupEntry { enabled: Some(false), ..e("a.exe") };
        assert!(startup_diff(&[e("a.exe")], &[off]).0.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn browsers_may_read_their_own_files() {
        assert!(expected_reader("Google Chrome", &proc(1, "chrome.exe", "")));
        assert!(!expected_reader("Google Chrome", &proc(1, "msedge.exe", "")));
        assert!(expected_reader("Brave", &proc(1, "MsMpEng.exe", "")));
        assert_eq!(sensitive_finding("Brave", "cookies", &proc(1, "x.exe", ""), Some(&signed("unsigned"))).severity, Severity::High);
    }

    #[test]
    fn configuration_changes_are_rated_by_what_they_control() {
        let s = |k: &str, v: &str| (k.to_string(), v.to_string());
        let d = config_diff(&[s("Hosts file", "a"), s("Same", "1")], &[s("Hosts file", "b"), s("Same", "1"), s("New", "x")]);
        assert_eq!(d, [("Hosts file".to_string(), "a".to_string(), "b".to_string())]);
        assert_eq!(config_finding("User program search path", "a", "b").severity, Severity::Info);
        assert_eq!(config_finding("Windows sign-in shell", "a", "b").severity, Severity::High);
    }

    #[test]
    fn ordinary_behavior_is_described_as_ordinary() {
        let app = Application { name: "ExampleApp".into(), startup: vec!["Run".into()], signature: signed("valid").signature, ..Default::default() };
        let (obs, summary) = assess(&app, 2, &[], &[], &[]);
        assert!(obs.iter().all(|o| o.level == "ordinary"));
        assert!(summary.contains("ordinary application behavior"));
        assert!(assess(&Application::default(), 0, &[], &[], &[]).1.contains("not observed"));
    }
}
