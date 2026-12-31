//! The only way to change something on this computer. Every change is one of the typed [`Request`]s below, is described
//! in [`ACTIONS`], shown in a preview, confirmed, carried out, checked against the state of the system and recorded.
//!
//! There is no request that carries a command: programs, rules and entries are named by what Sentinel found itself, and
//! are looked up again right before the change.
pub mod host;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod win;

use crate::{
    error::{Error, Result},
    model::*,
};
use host::ProcessFacts;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Carries out actions on the system that this program was built for.
pub fn native_host() -> std::sync::Arc<dyn host::ActionHost> {
    #[cfg(windows)]
    return std::sync::Arc::new(win::WindowsHost);
    #[cfg(unix)]
    return std::sync::Arc::new(unix::UnixHost);
}

/// Whether an action exists on this system. The others are neither offered nor accepted.
pub fn supported(id: &str) -> bool {
    cfg!(windows) || ["process.", "settings.", "cleanup."].iter().any(|p| id.starts_with(p))
}

const CLOSE: &str = if cfg!(windows) {
    "Asks the program to close, as if you had clicked its X button."
} else {
    "Asks the program to end by itself. Most programs clean up first, but not every program asks about unsaved work."
};

/// Firewall rules made by Sentinel carry this group. Others are never changed.
pub const FIREWALL_GROUP: &str = "Project Sentinel";
pub const RULE_PREFIX: &str = "Sentinel block ";

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionDef {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub risk: Risk,
    /// `none`, `sometimes` or `always`.
    pub administrator: &'static str,
    pub reversible: bool,
    pub rollback: &'static str,
    pub verification: &'static str,
}

macro_rules! action {
    ($id:literal, $name:literal, $cat:literal, $risk:ident, $admin:literal, $rev:literal, $desc:expr, $verify:literal, $undo:literal) => {
        ActionDef { id: $id, name: $name, description: $desc, category: $cat, risk: Risk::$risk, administrator: $admin, reversible: $rev, rollback: $undo, verification: $verify }
    };
}

pub const ACTIONS: &[ActionDef] = &[
    action!("process.close", "Close program", "process", Moderate, "none", false, CLOSE, "Checks that the process has ended.", "Start the program again yourself."),
    action!(
        "process.terminate",
        "End process",
        "process",
        High,
        "none",
        false,
        "Stops the process at once. The program gets no chance to save anything.",
        "Checks that the process has ended.",
        "Start the program again yourself. Unsaved work is lost."
    ),
    action!(
        "startup.set",
        "Change startup entry",
        "startup",
        Moderate,
        "sometimes",
        true,
        "Turns a startup entry on or off, the same way Task Manager does. The entry itself is kept.",
        "Reads the state back from Windows.",
        "The earlier state is recorded and can be put back."
    ),
    action!(
        "task.set",
        "Change scheduled task",
        "startup",
        Moderate,
        "sometimes",
        true,
        "Turns a scheduled task on or off. The task itself is kept.",
        "Reads the state back from the Task Scheduler.",
        "The earlier state is recorded and can be put back."
    ),
    action!(
        "service.set",
        "Change service start",
        "startup",
        High,
        "always",
        true,
        "Lets a service of an installed program start only when it is needed, or automatically again. A running service keeps running.",
        "Reads the start type back from Windows.",
        "The earlier start type is recorded and can be put back."
    ),
    action!(
        "software.update",
        "Install update",
        "software",
        Moderate,
        "sometimes",
        false,
        "Installs one listed version through the Windows Package Manager, which checks the download against the published checksum.",
        "Reads the installed version again.",
        "Sentinel cannot return to the earlier version. The vendor may offer older versions."
    ),
    action!(
        "software.uninstall",
        "Uninstall program",
        "software",
        High,
        "sometimes",
        false,
        "Starts the uninstaller that the program registered with Windows, through the Windows Package Manager.",
        "Checks that the program is no longer registered.",
        "Install the program again. Settings that the uninstaller removed cannot be brought back."
    ),
    action!(
        "firewall.block",
        "Block in the firewall",
        "firewall",
        Moderate,
        "always",
        true,
        "Adds one blocking rule to Windows Firewall for a program, an address, or both together.",
        "Finds the rule in Windows Firewall.",
        "The rule can be turned off or removed at any time."
    ),
    action!(
        "firewall.set",
        "Change firewall rule",
        "firewall",
        Moderate,
        "always",
        true,
        "Turns a rule that Sentinel created on or off.",
        "Reads the rule back from Windows Firewall.",
        "The rule can be switched back."
    ),
    action!(
        "firewall.remove",
        "Remove firewall rule",
        "firewall",
        Moderate,
        "always",
        true,
        "Removes a rule that Sentinel created.",
        "Checks that the rule is gone.",
        "The rule is recorded and can be created again."
    ),
    action!(
        "settings.restore",
        "Restore Sentinel's settings",
        "sentinel",
        Low,
        "none",
        true,
        "Puts Sentinel's own settings back as they were in a snapshot.",
        "Compares the saved settings with the snapshot.",
        "The current settings are recorded and can be put back."
    ),
    action!(
        "cleanup.run",
        "Clean up files",
        "storage",
        Moderate,
        "none",
        true,
        "Moves files from approved cleanup categories to quarantine.",
        "Counts the files that were moved.",
        "Files in quarantine can be restored. Permanently deleted files cannot."
    ),
    action!(
        "cleanup.restore",
        "Restore files",
        "storage",
        Low,
        "none",
        false,
        "Moves files from quarantine back to where they were.",
        "Counts the files that were restored.",
        "Run the cleanup again."
    ),
    action!(
        "cleanup.purge",
        "Delete quarantined files",
        "storage",
        High,
        "none",
        false,
        "Deletes files from quarantine for good.",
        "Counts the files that were deleted.",
        "Deleted files cannot be restored."
    ),
];

pub fn definition(id: &str) -> Result<&'static ActionDef> {
    ACTIONS.iter().find(|a| a.id == id && supported(id)).ok_or_else(|| Error::Invalid(format!("there is no action called {id}")))
}

/// What the interface can ask for. Unknown actions and missing or extra-long values are refused when this is read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "process.close")]
    ProcessClose { pid: u32, start_time: u64 },
    #[serde(rename = "process.terminate")]
    ProcessTerminate { pid: u32, start_time: u64 },
    #[serde(rename = "startup.set")]
    StartupSet { location: String, name: String, command: String, enabled: bool },
    #[serde(rename = "task.set")]
    TaskSet { path: String, enabled: bool },
    #[serde(rename = "service.set")]
    ServiceSet { name: String, automatic: bool },
    #[serde(rename = "software.update")]
    SoftwareUpdate { app_key: String, version: String },
    #[serde(rename = "software.uninstall")]
    SoftwareUninstall { app_key: String },
    #[serde(rename = "firewall.block")]
    FirewallBlock { program: Option<String>, address: Option<String>, outbound: bool },
    #[serde(rename = "firewall.set")]
    FirewallSet { name: String, enabled: bool },
    #[serde(rename = "firewall.remove")]
    FirewallRemove { name: String },
    #[serde(rename = "settings.restore")]
    SettingsRestore { snapshot: String },
}

impl Request {
    pub fn id(&self) -> &'static str {
        match self {
            Request::ProcessClose { .. } => "process.close",
            Request::ProcessTerminate { .. } => "process.terminate",
            Request::StartupSet { .. } => "startup.set",
            Request::TaskSet { .. } => "task.set",
            Request::ServiceSet { .. } => "service.set",
            Request::SoftwareUpdate { .. } => "software.update",
            Request::SoftwareUninstall { .. } => "software.uninstall",
            Request::FirewallBlock { .. } => "firewall.block",
            Request::FirewallSet { .. } => "firewall.set",
            Request::FirewallRemove { .. } => "firewall.remove",
            Request::SettingsRestore { .. } => "settings.restore",
        }
    }
    /// One change at a time per target.
    pub fn target_id(&self) -> String {
        match self {
            Request::ProcessClose { pid, start_time } | Request::ProcessTerminate { pid, start_time } => format!("process:{pid}:{start_time}"),
            Request::StartupSet { location, name, .. } => format!("startup:{location}:{name}"),
            Request::TaskSet { path, .. } => format!("task:{path}"),
            Request::ServiceSet { name, .. } => format!("service:{name}"),
            Request::SoftwareUpdate { app_key, .. } | Request::SoftwareUninstall { app_key } => format!("software:{app_key}"),
            Request::FirewallBlock { program, address, outbound } => format!("firewall:{}:{}:{outbound}", program.as_deref().unwrap_or("*"), address.as_deref().unwrap_or("*")),
            Request::FirewallSet { name, .. } | Request::FirewallRemove { name } => format!("firewall:{name}"),
            Request::SettingsRestore { .. } => "settings".into(),
        }
    }
}

/// How an action is taken back. Holds what was there before and what the action left behind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum Undo {
    Approved { key: Approved, name: String, before: Option<String>, after: Option<String> },
    Task { path: String, enabled: bool },
    Service { name: String, automatic: bool },
    RemoveRule { name: String },
    AddRule { rule: NewRule },
    SetRule { name: String, enabled: bool },
    Settings { before: serde_json::Value, after: serde_json::Value },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRecord {
    pub id: String,
    pub action: String,
    pub name: String,
    pub category: String,
    pub risk: Risk,
    pub status: ActionStatus,
    pub target: String,
    pub target_id: String,
    pub app_key: Option<String>,
    pub finding_id: Option<String>,
    /// What was asked for, including the values used.
    pub request: serde_json::Value,
    pub created: Millis,
    pub approved: Option<Millis>,
    pub started: Option<Millis>,
    pub finished: Option<Millis>,
    pub confirmation: Option<String>,
    pub administrator: bool,
    pub result: Option<String>,
    /// What the check of the system afterwards found.
    pub verified: Option<bool>,
    pub verification: Option<String>,
    pub error: Option<String>,
    pub undo: Option<Undo>,
    pub undo_note: String,
    /// The action that this one takes back.
    pub reverses: Option<String>,
    pub reversed_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    /// Names this preview in the confirmation. Works once and for five minutes.
    pub token: String,
    pub definition: ActionDef,
    pub title: String,
    pub target: String,
    pub outcome: String,
    pub facts: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub administrator: bool,
    pub undo_note: String,
    pub reversible: bool,
    /// Why this cannot be done. There is no way to confirm such a preview.
    pub refused: Option<String>,
    /// `click`, `check` or `type`.
    pub confirm: &'static str,
    /// The text to type, for high-risk actions.
    pub phrase: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Consent {
    pub token: String,
    pub understood: bool,
    pub typed: String,
}

pub fn confirmation_kind(r: Risk) -> &'static str {
    match r {
        Risk::Informational | Risk::Low => "click",
        Risk::Moderate => "check",
        Risk::High => "type",
    }
}

/// Checks a confirmation against the risk that the backend assigned. Returns the text for the record.
pub fn check_consent(risk: Risk, phrase: Option<&str>, c: &Consent) -> Result<String> {
    match confirmation_kind(risk) {
        "click" => Ok("Confirmed with a click".into()),
        "check" if c.understood => Ok("Confirmed with the checkbox".into()),
        "type" if c.understood && phrase.is_some_and(|p| p.eq_ignore_ascii_case(c.typed.trim())) => Ok(format!("Confirmed by typing \"{}\"", phrase.unwrap_or_default())),
        "type" => Err(Error::ConfirmationRequired(format!("type {} to confirm", phrase.unwrap_or("the name")))),
        _ => Err(Error::ConfirmationRequired("confirm that you understand what will happen".into())),
    }
}

// ---------------------------------------------------------------------- privileged operations

/// The registry keys in which Windows keeps whether a startup entry is turned on.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approved {
    UserRun,
    UserFolder,
    MachineRun,
    MachineRun32,
    MachineFolder,
}

impl Approved {
    pub fn machine(self) -> bool {
        matches!(self, Approved::MachineRun | Approved::MachineRun32 | Approved::MachineFolder)
    }
    /// From the location that the startup collector reports. Entries that run once cannot be turned off.
    pub fn of_location(l: &str) -> Option<Self> {
        Some(match l {
            "Registry: current user" => Approved::UserRun,
            "Registry: all users" => Approved::MachineRun,
            "Registry: all users (32-bit)" => Approved::MachineRun32,
            "Startup folder: current user" => Approved::UserFolder,
            "Startup folder: all users" => Approved::MachineFolder,
            _ => return None,
        })
    }
}

/// The name under which Windows keeps the state: files in the startup folders are listed with their extension.
pub fn approved_name(e: &StartupEntry) -> String {
    if e.location.starts_with("Startup folder") {
        e.command.rsplit('\\').next().unwrap_or(&e.name).to_string()
    } else {
        e.name.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewRule {
    pub name: String,
    pub program: Option<String>,
    pub address: Option<String>,
    pub outbound: bool,
}

/// The complete list of what can run with administrator rights. The elevated process reads one of these, checks it
/// again from scratch, carries it out and ends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Privileged {
    SetApproved { key: Approved, name: String, value: Option<String> },
    SetTask { path: String, enabled: bool },
    SetService { name: String, automatic: bool },
    AddRule { rule: NewRule },
    SetRule { name: String, enabled: bool },
    RemoveRule { name: String },
}

impl Privileged {
    /// Checks that need no access to the system. Runs in the normal and in the elevated process.
    pub fn validate(&self) -> Result<()> {
        match self {
            Privileged::SetApproved { name, value, .. } => {
                text("startup entry", name, 255)?;
                if let Some(v) = value {
                    let b = from_hex(v)?;
                    if b.len() != 12 || !matches!(b[0], 0..=9) {
                        return Err(Error::Invalid("this is not a startup state".into()));
                    }
                }
            }
            Privileged::SetTask { path, .. } => {
                text("task", path, 260)?;
                if !path.starts_with('\\') || path.contains("..") || path.contains('/') {
                    return Err(Error::Invalid("this is not the path of a scheduled task".into()));
                }
                if is_windows_task(path) {
                    return Err(Error::Unsafe("tasks that belong to Windows are not changed".into()));
                }
            }
            Privileged::SetService { name, .. } => {
                if name.is_empty() || name.len() > 256 || name.contains(['/', '\\', '\0', '"']) {
                    return Err(Error::Invalid("this is not the name of a service".into()));
                }
            }
            Privileged::AddRule { rule } => check_rule(rule)?,
            Privileged::SetRule { name, .. } | Privileged::RemoveRule { name } => own_rule_name(name)?,
        }
        Ok(())
    }
}

fn text(what: &str, s: &str, max: usize) -> Result<()> {
    if s.trim().is_empty() || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("this {what} has no usable name")));
    }
    Ok(())
}

fn own_rule_name(name: &str) -> Result<()> {
    text("firewall rule", name, 200)?;
    if !name.starts_with(RULE_PREFIX) || name.contains('|') {
        return Err(Error::Unsafe("only rules that Sentinel created can be changed".into()));
    }
    Ok(())
}

pub fn is_windows_task(path: &str) -> bool {
    path.to_lowercase().starts_with(r"\microsoft\windows\")
}

/// Part of the operating system itself.
pub use crate::platform::in_system as in_windows;

/// A plain path of a program on a local drive.
pub fn check_program(p: &str) -> Result<()> {
    crate::storage::safety::check_syntax(std::path::Path::new(p))?;
    if !p.to_lowercase().ends_with(".exe") {
        return Err(Error::Invalid("this is not a program".into()));
    }
    if p.to_lowercase().contains(r"\windows defender") {
        return Err(Error::Unsafe("this program protects your computer and needs its updates".into()));
    }
    if in_windows(p) {
        return Err(Error::Unsafe("blocking a part of Windows can break updates, sign-in or the network, so Sentinel does not do it".into()));
    }
    Ok(())
}

/// One single address that can be reached over the internet or the local network.
pub fn check_address(a: &str) -> Result<IpAddr> {
    let ip: IpAddr = a.parse().map_err(|_| Error::Invalid("this is not an IP address".into()))?;
    // `::ffff:127.0.0.1` is another way to write 127.0.0.1.
    let ip = ip.to_canonical();
    let special = ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local());
    if special {
        return Err(Error::Unsafe("this address is used by the computer or the network itself".into()));
    }
    Ok(ip)
}

pub fn check_rule(r: &NewRule) -> Result<()> {
    own_rule_name(&r.name)?;
    if r.program.is_none() && r.address.is_none() {
        return Err(Error::Unsafe("a rule without a program or an address would block everything".into()));
    }
    if let Some(p) = &r.program {
        check_program(p)?;
    }
    if let Some(a) = &r.address {
        check_address(a)?;
    }
    Ok(())
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let bad = || Error::Invalid("this value is damaged".into());
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err(bad());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad())).collect()
}

/// The value Task Manager writes: 2 for on, 3 for off followed by the time it was turned off.
pub fn approved_value(enabled: bool, now: Millis) -> Vec<u8> {
    let mut v = vec![if enabled { 2 } else { 3 }, 0, 0, 0];
    let filetime = if enabled { 0 } else { (now + 11_644_473_600_000) * 10_000 };
    v.extend(filetime.to_le_bytes());
    v
}

// ---------------------------------------------------------------------- protected processes

/// Windows stops working, signs you out or loses protection without these.
#[cfg(windows)]
const WINDOWS_CORE: &[&str] = &[
    "system",
    "registry",
    "secure system",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "logonui.exe",
    "ntoskrnl.exe",
    "conhost.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "wudfhost.exe",
];
#[cfg(windows)]
const SECURITY: &[&str] = &["msmpeng.exe", "mssense.exe", "nissrv.exe", "securityhealthservice.exe", "mpdefendercoreservice.exe", "smartscreen.exe", "sgrmbroker.exe"];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Guard {
    pub refused: Option<String>,
    pub warnings: Vec<String>,
}

/// Without these the session ends, or the computer stops.
#[cfg(unix)]
const UNIX_CORE: &[&str] = &[
    "systemd",
    "init",
    "launchd",
    "kernel_task",
    "dbus-daemon",
    "dbus-broker",
    "dbus-broker-launch",
    "xorg",
    "xwayland",
    "gnome-shell",
    "gnome-session-binary",
    "gnome-session-service",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "ksmserver",
    "startplasma-wayland",
    "startplasma-x11",
    "xfce4-session",
    "xfwm4",
    "cinnamon",
    "cinnamon-session-binary",
    "mate-session",
    "sway",
    "hyprland",
    "wayfire",
    "gdm-x-session",
    "gdm-wayland-session",
    "sddm",
    "lightdm",
    "windowserver",
    "loginwindow",
    "pipewire",
    "wireplumber",
];

/// Decides whether a process may be ended. Processes of other accounts, among them the whole system, are refused.
#[cfg(unix)]
pub fn process_policy(p: &ProcessInfo, f: &ProcessFacts, sig: Option<&Signature>, children: usize) -> Guard {
    use crate::platform::{file_name, NAME};
    let no = |s: String| Guard { refused: Some(s), warnings: vec![] };
    if p.own.is_some() {
        return no("This process is part of Sentinel. To stop Sentinel, choose Quit in its menu.".into());
    }
    if p.pid <= 2 || f.critical {
        return no(format!("{NAME} itself depends on this process. Ending it would stop the computer."));
    }
    if f.protected {
        return no("This process belongs to the system or to another account. Sentinel ends only your own programs.".into());
    }
    let Some(exe) = f.exe.as_deref() else {
        return no(format!("{NAME} does not reveal which program this is, so Sentinel cannot tell whether it is safe to end."));
    };
    if p.exe.as_deref().is_some_and(|e| e != exe) {
        return no("This process now runs a different program than the one shown.".into());
    }
    let system = ["/usr/", "/bin/", "/sbin/", "/lib/", "/System/"].iter().any(|d| exe.starts_with(d));
    if system && [p.name.as_str(), file_name(exe)].iter().any(|n| UNIX_CORE.contains(&n.to_lowercase().as_str())) {
        return no("Your desktop session depends on this process. Ending it could sign you out and close every program.".into());
    }
    let mut w = vec![];
    if in_windows(exe) {
        w.push(format!("This program is part of {NAME}. Something may stop working until you sign in again."));
    }
    if !p.services.is_empty() {
        w.push(format!("It runs these services: {}. {NAME} may start it again by itself.", p.services.join(", ")));
    }
    if children > 0 {
        w.push(format!("It started {children} other process{}, which may keep running or end with it.", if children == 1 { "" } else { "es" }));
    }
    match sig.map(|s| s.status.as_str()) {
        Some("invalid") => w.push("Its digital signature is broken.".into()),
        Some("unsigned") => w.push("Its publisher could not be verified, so check that this is the program you mean.".into()),
        _ => {}
    }
    Guard { refused: None, warnings: w }
}

/// Decides whether a process may be ended. Names alone decide nothing: the path, what Windows says about the process
/// and its publisher count.
#[cfg(windows)]
pub fn process_policy(p: &ProcessInfo, f: &ProcessFacts, sig: Option<&Signature>, children: usize) -> Guard {
    let no = |s: &str| Guard { refused: Some(s.into()), warnings: vec![] };
    let name = p.name.to_lowercase();
    if p.own.is_some() {
        return no("This process is part of Sentinel. To stop Sentinel, choose Quit in its menu near the clock.");
    }
    if p.pid <= 4 || f.critical {
        return no("Windows marks this process as critical. Ending it would stop the computer at once.");
    }
    if f.protected {
        return no("Windows protects this process, as it does for security software and its own core.");
    }
    let Some(exe) = f.exe.as_deref() else {
        return no("Windows does not reveal which program this is, so Sentinel cannot tell whether it is safe to end.");
    };
    if p.exe.as_deref().is_some_and(|e| !e.eq_ignore_ascii_case(exe)) {
        return no("This process now runs a different program than the one shown.");
    }
    let windows = in_windows(exe);
    if windows && WINDOWS_CORE.contains(&name.as_str()) {
        return no("This is a core part of Windows. Ending it could sign you out or stop the computer.");
    }
    let microsoft = sig.is_some_and(|s| s.status == "valid" && s.signer.as_deref().is_some_and(|s| s.contains("Microsoft")));
    if SECURITY.contains(&name.as_str()) && (windows || microsoft) {
        return no("This process protects your computer. Change its settings in Windows Security instead.");
    }
    if windows && !p.services.is_empty() {
        return no("This process runs services of Windows. Use the Services tool of Windows if you really need to stop one.");
    }
    let mut w = vec![];
    if WINDOWS_CORE.contains(&name.as_str()) || SECURITY.contains(&name.as_str()) {
        w.push(format!("It has the name of a part of Windows, but runs from {exe}. Harmful programs sometimes do this. Scan the file with Windows Security."));
    } else if name == "explorer.exe" && windows {
        w.push("This is the desktop, the taskbar and all folder windows. They disappear until Windows starts them again.".into());
    } else if windows {
        w.push("This program is part of Windows. Something may stop working until you restart the computer.".into());
    }
    if !p.services.is_empty() {
        w.push(format!("It runs these services: {}. Windows may start it again by itself.", p.services.join(", ")));
    }
    if children > 0 {
        w.push(format!("It started {children} other process{} that will keep running.", if children == 1 { "" } else { "es" }));
    }
    match sig.map(|s| s.status.as_str()) {
        Some("valid") => {}
        Some("invalid") => w.push("Its digital signature is broken.".into()),
        _ => w.push("Its publisher could not be verified, so check that this is the program you mean.".into()),
    }
    Guard { refused: None, warnings: w }
}

// ---------------------------------------------------------------------- Windows Package Manager

#[derive(Debug, Clone, PartialEq)]
pub enum Winget {
    Show {
        id: String,
        version: String,
    },
    Upgrade {
        id: String,
        version: String,
    },
    /// By the name of the uninstall entry.
    Uninstall {
        product_code: String,
    },
    /// By the family name of a Store package.
    UninstallPackage {
        family: String,
    },
}

/// Each value becomes one separate argument. No shell is involved, and nothing that looks like an option is accepted.
pub fn winget_args(w: &Winget) -> Result<Vec<String>> {
    let ok = |s: &str, extra: &str| -> Result<String> {
        let fine = !s.is_empty() && s.len() < 256 && !s.starts_with('-') && s.chars().all(|c| c.is_alphanumeric() || extra.contains(c));
        fine.then(|| s.to_string()).ok_or_else(|| Error::Invalid("this package has an unusual name, so Sentinel does not pass it on".into()))
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(match w {
        Winget::Show { id, version } => v(&["show", "--id", &ok(id, ".+-_")?, "--exact", "--version", &ok(version, ".+-_ ")?, "--source", "winget", "--disable-interactivity"]),
        Winget::Upgrade { id, version } => v(&["upgrade", "--id", &ok(id, ".+-_")?, "--exact", "--version", &ok(version, ".+-_ ")?, "--source", "winget", "--disable-interactivity"]),
        Winget::Uninstall { product_code } => v(&["uninstall", "--product-code", &ok(product_code, ".+-_ {}()&!,'")?, "--interactive"]),
        // Not a winget command: Windows removes Store apps through its own interface, by this checked name.
        Winget::UninstallPackage { family } => v(&["uninstall", "store app", &ok(family, ".-_")?]),
    })
}

/// `Publisher: Igor Pavlov` and similar lines. Other display languages of Windows give an empty list.
pub fn winget_facts(text: &str) -> Vec<(String, String)> {
    const KEYS: &[&str] = &["Version", "Publisher", "Publisher Url", "Homepage", "License", "Release Notes Url", "Installer Type", "Installer Url", "Installer SHA256"];
    let mut out: Vec<(String, String)> = vec![];
    for l in text.lines() {
        let Some((k, v)) = l.trim().split_once(':') else { continue };
        if let Some(k) = KEYS.iter().find(|x| x.eq_ignore_ascii_case(k.trim())) {
            if !v.trim().is_empty() && !out.iter().any(|(o, _)| o == k) {
                out.push((k.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

pub fn same_publisher(a: &str, b: &str) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() > 2 && !["inc", "ltd", "llc", "gmbh", "corp", "corporation", "the", "team", "software"].contains(w))
            .map(Into::into)
            .collect()
    };
    let (a, b) = (words(a), words(b));
    a.iter().any(|w| b.contains(w))
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    #[test]
    fn the_session_and_other_accounts_are_protected() {
        let p = |name: &str, exe: &str| {
            (ProcessInfo { pid: 900, name: name.into(), exe: Some(exe.into()), ..Default::default() }, ProcessFacts { exe: Some(exe.into()), windows: 1, ..Default::default() })
        };
        for (n, e) in [("gnome-shell", "/usr/bin/gnome-shell"), ("Xorg", "/usr/lib/xorg/Xorg"), ("systemd", "/usr/lib/systemd/systemd"), ("WindowServer", "/System/Library/x/WindowServer")] {
            let (i, f) = p(n, e);
            assert!(process_policy(&i, &f, None, 0).refused.is_some(), "{n}");
        }
        let (i, f) = p("gnome-shell", "/home/me/gnome-shell");
        assert!(process_policy(&i, &f, None, 0).refused.is_none(), "a name alone protects nothing");
        let (i, f) = p("game", "/opt/game/game");
        assert_eq!(process_policy(&i, &f, None, 0), Guard::default());
        assert!(process_policy(&i, &ProcessFacts { protected: true, ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&i, &ProcessFacts { exe: Some("/opt/other".into()), ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&i, &ProcessFacts { exe: None, ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&ProcessInfo { own: Some("main".into()), ..i }, &f, None, 0).refused.is_some());
    }

    #[test]
    fn only_actions_of_this_system_exist() {
        let known: Vec<&str> = ACTIONS.iter().map(|a| a.id).filter(|id| definition(id).is_ok()).collect();
        assert_eq!(known, ["process.close", "process.terminate", "settings.restore", "cleanup.run", "cleanup.restore", "cleanup.purge"]);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn p(name: &str, exe: &str) -> (ProcessInfo, ProcessFacts) {
        (ProcessInfo { pid: 900, name: name.into(), exe: Some(exe.into()), ..Default::default() }, ProcessFacts { exe: Some(exe.into()), ..Default::default() })
    }
    fn signed(by: &str) -> Signature {
        Signature { status: "valid".into(), signer: Some(by.into()), detail: String::new() }
    }

    #[test]
    fn every_request_is_registered_and_unknown_ones_are_refused() {
        let r = [
            serde_json::json!({"action":"process.close","pid":1,"startTime":1}),
            serde_json::json!({"action":"startup.set","location":"a","name":"b","command":"c","enabled":false}),
            serde_json::json!({"action":"firewall.block","program":null,"address":"1.1.1.1","outbound":true}),
        ];
        for v in r {
            let r: Request = serde_json::from_value(v.clone()).unwrap();
            assert_eq!(definition(r.id()).unwrap().id, v["action"]);
        }
        for bad in [
            serde_json::json!({"action":"shell.run","command":"calc"}),
            serde_json::json!({"action":"process.close","pid":-1,"startTime":1}),
            serde_json::json!({"action":"process.close","pid":1,"startTime":1,"command":"calc"}),
            serde_json::json!({"action":"software.update","appKey":"x"}),
        ] {
            assert!(serde_json::from_value::<Request>(bad.clone()).is_err(), "{bad}");
        }
        let mut ids: Vec<_> = ACTIONS.iter().map(|a| a.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), ACTIONS.len());
        assert!(ACTIONS.iter().all(|a| !a.description.is_empty() && !a.verification.is_empty() && !a.rollback.is_empty()));
    }

    #[test]
    fn the_risk_decides_which_confirmation_is_enough() {
        let c = |understood, typed: &str| Consent { token: String::new(), understood, typed: typed.into() };
        assert!(check_consent(Risk::Low, None, &c(false, "")).is_ok());
        assert!(check_consent(Risk::Moderate, None, &c(false, "")).is_err());
        assert!(check_consent(Risk::Moderate, None, &c(true, "")).is_ok());
        assert!(check_consent(Risk::High, Some("game.exe"), &c(true, "")).is_err());
        assert!(check_consent(Risk::High, Some("game.exe"), &c(false, "game.exe")).is_err());
        assert!(check_consent(Risk::High, None, &c(true, "")).is_err(), "a high risk without a phrase can never be confirmed");
        assert!(check_consent(Risk::High, Some("game.exe"), &c(true, " Game.EXE ")).is_ok());
    }

    #[test]
    fn processes_that_windows_or_sentinel_needs_are_refused() {
        let ms = signed("Microsoft Windows");
        for n in ["csrss.exe", "lsass.exe", "svchost.exe", "dwm.exe"] {
            let (i, f) = p(n, &format!(r"C:\Windows\System32\{n}"));
            assert!(process_policy(&i, &f, Some(&ms), 0).refused.is_some(), "{n}");
        }
        let (i, f) = p("tool.exe", r"C:\Tools\tool.exe");
        assert!(process_policy(&i, &ProcessFacts { critical: true, ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&i, &ProcessFacts { protected: true, ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&i, &ProcessFacts { exe: None, ..f.clone() }, None, 0).refused.is_some());
        assert!(process_policy(&i, &ProcessFacts { exe: Some(r"C:\Other\x.exe".into()), ..f.clone() }, None, 0).refused.is_some(), "the identity changed");
        assert!(process_policy(&ProcessInfo { own: Some("main".into()), ..i.clone() }, &f, None, 0).refused.is_some());
        let (d, f) = p("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\1\MsMpEng.exe");
        assert!(process_policy(&d, &f, Some(&signed("Microsoft Windows Publisher")), 0).refused.is_some());
    }

    #[test]
    fn protection_and_the_computer_itself_cannot_be_blocked() {
        for p in [r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", r"C:\Program Files\Windows Defender\MpCmdRun.exe", r"C:\Windows\System32\svchost.exe"] {
            assert!(matches!(check_program(p), Err(Error::Unsafe(_))), "{p}");
        }
        for a in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1"] {
            assert!(matches!(check_address(a), Err(Error::Unsafe(_))), "{a}");
        }
        assert!(check_address("203.0.113.7").is_ok());
    }

    #[test]
    fn a_name_alone_protects_nothing() {
        let (i, f) = p("svchost.exe", r"C:\Users\me\AppData\Roaming\svchost.exe");
        let g = process_policy(&i, &f, Some(&Signature { status: "unsigned".into(), ..Default::default() }), 2);
        assert!(g.refused.is_none() && g.warnings[0].contains("name of a part of Windows") && g.warnings.iter().any(|w| w.contains("2 other processes")));
        let (i, f) = p("game.exe", r"D:\Games\game.exe");
        assert_eq!(process_policy(&i, &f, Some(&signed("Studio")), 0), Guard::default());
        let (i, f) = p("explorer.exe", r"C:\Windows\explorer.exe");
        assert!(process_policy(&i, &f, Some(&signed("Microsoft Windows")), 0).warnings[0].contains("taskbar"));
    }

    #[test]
    fn privileged_operations_reject_broad_or_foreign_targets() {
        let rule = |program: Option<&str>, address: Option<&str>| Privileged::AddRule {
            rule: NewRule { name: "Sentinel block x 1".into(), program: program.map(Into::into), address: address.map(Into::into), outbound: true },
        };
        assert!(rule(Some(r"C:\Games\a.exe"), None).validate().is_ok());
        assert!(rule(None, Some("93.184.216.34")).validate().is_ok());
        for bad in [
            rule(None, None),
            rule(None, Some("0.0.0.0")),
            rule(None, Some("127.0.0.1")),
            rule(None, Some("224.0.0.1")),
            rule(None, Some("10.0.0.0/8")),
            rule(None, Some("any")),
            rule(None, Some("1.1.1.1,2.2.2.2")),
            rule(Some(r"C:\Windows\System32\svchost.exe"), None),
            rule(Some(r"\\server\a.exe"), None),
            rule(Some(r"C:\a\..\Windows\x.exe"), None),
            rule(Some(r"C:\a\x.dll"), None),
            Privileged::RemoveRule { name: "Core Networking - DNS".into() },
            Privileged::SetRule { name: "Sentinel block a|b".into(), enabled: false },
            Privileged::SetTask { path: r"\Microsoft\Windows\Defrag\ScheduledDefrag".into(), enabled: false },
            Privileged::SetTask { path: r"..\x".into(), enabled: false },
            Privileged::SetService { name: r"..\Services\x".into(), automatic: true },
            Privileged::SetApproved { key: Approved::MachineRun, name: "x".into(), value: Some("00".into()) },
            Privileged::SetApproved { key: Approved::MachineRun, name: "x\n".into(), value: None },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn package_names_cannot_become_options() {
        let a = winget_args(&Winget::Upgrade { id: "7zip.7zip".into(), version: "24.09".into() }).unwrap();
        assert_eq!(a[..5], ["upgrade", "--id", "7zip.7zip", "--exact", "--version"]);
        assert!(!a.iter().any(|x| x.contains("accept") || x.contains("force")), "terms are not accepted for the user");
        for bad in ["--override", "a b", "a&calc", "a\"b", "", "a|b"] {
            assert!(winget_args(&Winget::Upgrade { id: bad.into(), version: "1".into() }).is_err(), "{bad}");
        }
        assert!(winget_args(&Winget::Uninstall { product_code: "{23170F69-40C1-2702-2409-000001000000}".into() }).is_ok());
        assert!(winget_args(&Winget::Uninstall { product_code: "-x".into() }).is_err());
    }

    #[test]
    fn package_details_are_read_and_publishers_compared() {
        let f = winget_facts(
            "Found 7-Zip [7zip.7zip]\nVersion: 24.09\nPublisher: Igor Pavlov\nInstaller:\n  Installer Type: exe\n  Installer Url: https://www.7-zip.org/a/7z2409-x64.exe\n  Installer SHA256: abc\n",
        );
        assert_eq!(f.len(), 5);
        assert_eq!(f[3], ("Installer Url".to_string(), "https://www.7-zip.org/a/7z2409-x64.exe".to_string()));
        assert!(same_publisher("Igor Pavlov", "igor pavlov") && same_publisher("VideoLAN", "VideoLAN Organization") && !same_publisher("Mozilla Corporation", "Evil Corporation"));
    }

    #[test]
    fn startup_states_match_what_windows_writes() {
        assert_eq!(approved_value(true, 5), [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let off = approved_value(false, 0);
        assert_eq!((off.len(), off[0], i64::from_le_bytes(off[4..].try_into().unwrap())), (12, 3, 116_444_736_000_000_000));
        assert_eq!(from_hex(&to_hex(&off)).unwrap(), off);
        assert!(from_hex("zz").is_err() && from_hex("abc").is_err());
    }
}
