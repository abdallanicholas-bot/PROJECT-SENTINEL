//! Startup registrations, services, configuration values and file-in-use queries.
use super::win::*;
use crate::{
    error::{Error, Result},
    model::*,
};
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::{RestartManager::*, Services::*};
use winreg::{enums::*, RegKey, HKEY};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

/// Windows stores 02/06 for enabled and 03/07 for disabled in the first byte.
pub fn approved_state(bytes: &[u8]) -> Option<bool> {
    bytes.first().map(|b| b & 1 == 0)
}

fn approved(root: HKEY, sub: &str, name: &str) -> Option<bool> {
    let k = RegKey::predef(root).open_subkey(format!(r"{APPROVED}\{sub}")).ok()?;
    approved_state(&k.get_raw_value(name).ok()?.bytes)
}

pub fn entries() -> Vec<StartupEntry> {
    let mut out = vec![];
    for (root, label, path, sub) in [
        (HKEY_CURRENT_USER, "Registry: current user", RUN, "Run"),
        (HKEY_LOCAL_MACHINE, "Registry: all users", RUN, "Run"),
        (HKEY_LOCAL_MACHINE, "Registry: all users (32-bit)", RUN_32, "Run32"),
        (HKEY_CURRENT_USER, "Registry: current user, once", RUN_ONCE, ""),
        (HKEY_LOCAL_MACHINE, "Registry: all users, once", RUN_ONCE, ""),
    ] {
        let Ok(k) = RegKey::predef(root).open_subkey(path) else { continue };
        for (name, _) in k.enum_values().flatten() {
            let Ok(command) = k.get_value::<String, _>(&name) else { continue };
            if command.trim().is_empty() {
                continue;
            }
            let enabled = if sub.is_empty() { None } else { approved(root, sub, &name) };
            out.push(StartupEntry { exe: exe_from_command(&command), enabled, name, command, location: label.into() });
        }
    }
    for (var, root, label) in [("APPDATA", HKEY_CURRENT_USER, "Startup folder: current user"), ("ProgramData", HKEY_LOCAL_MACHINE, "Startup folder: all users")] {
        let Some(dir) = env_dir(var).map(|d| d.join(r"Microsoft\Windows\Start Menu\Programs\Startup")) else { continue };
        for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let file = f.file_name().to_string_lossy().into_owned();
            if file.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = f.path().to_string_lossy().into_owned();
            out.push(StartupEntry {
                name: file.trim_end_matches(".lnk").to_string(),
                exe: file.to_lowercase().ends_with(".exe").then(|| path.clone()),
                command: path,
                location: label.into(),
                enabled: approved(root, "StartupFolder", &file),
            });
        }
    }
    out
}

pub fn start_type(value: u32, delayed: bool) -> Option<&'static str> {
    Some(match value {
        2 if delayed => "delayed",
        2 => "automatic",
        3 => "manual",
        4 => "disabled",
        _ => return None,
    })
}

pub fn services() -> Result<Vec<ServiceInfo>> {
    let mut out = vec![];
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return Err(Error::Unavailable("The service list", std::io::Error::last_os_error().to_string()));
        }
        let mut resume = 0u32;
        let mut buf = vec![0u64; 32 * 1024];
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            );
            let more = ok == 0 && std::io::Error::last_os_error().raw_os_error() == Some(234);
            if ok == 0 && !more {
                break;
            }
            for s in std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize) {
                let st = &s.ServiceStatusProcess;
                out.push(ServiceInfo {
                    name: from_ptr(s.lpServiceName),
                    display_name: from_ptr(s.lpDisplayName),
                    pid: st.dwProcessId,
                    state: match st.dwCurrentState {
                        1 => "Stopped",
                        2 => "Starting",
                        3 => "Stopping",
                        4 => "Running",
                        5..=7 => "Paused",
                        _ => "Unknown",
                    }
                    .into(),
                    path: None,
                    start: None,
                });
            }
            if !more || count == 0 {
                break;
            }
        }
        CloseServiceHandle(scm);
    }
    if let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services") {
        for s in &mut out {
            let Ok(k) = root.open_subkey(&s.name) else { continue };
            s.path = k.get_value::<String, _>("ImagePath").ok().and_then(|p| exe_from_command(&p));
            let delayed = k.get_value::<u32, _>("DelayedAutostart").unwrap_or(0) == 1;
            s.start = k.get_value::<u32, _>("Start").ok().and_then(|v| start_type(v, delayed)).map(Into::into);
        }
    }
    Ok(out)
}

/// Uses the documented Restart Manager to ask which processes hold files open.
/// Only queries are made: Sentinel never asks Restart Manager to stop anything.
pub fn file_users(files: &[PathBuf]) -> Result<Vec<(u32, usize)>> {
    let mut out = vec![];
    for (i, f) in files.iter().enumerate() {
        out.extend(users_of(f)?.into_iter().map(|p| (p, i)));
    }
    Ok(out)
}

fn users_of(file: &Path) -> Result<Vec<u32>> {
    let fail = |e| Error::Unavailable("File usage information", format!("Restart Manager error {e}"));
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 64];
        let rc = RmStartSession(&mut session, 0, key.as_mut_ptr());
        if rc != 0 {
            return Err(fail(rc));
        }
        let name = wide(file);
        let names = [name.as_ptr()];
        let mut rc = RmRegisterResources(session, 1, names.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null());
        let mut pids = vec![];
        if rc == 0 {
            let mut infos: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); 16];
            for _ in 0..3 {
                let (mut need, mut have, mut reasons) = (0u32, infos.len() as u32, 0u32);
                rc = RmGetList(session, &mut need, &mut have, infos.as_mut_ptr(), &mut reasons);
                if rc == 234 {
                    infos = vec![std::mem::zeroed(); need as usize + 8];
                    continue;
                }
                if rc == 0 {
                    pids = infos[..have as usize].iter().map(|i| i.Process.dwProcessId).collect();
                }
                break;
            }
        }
        RmEndSession(session);
        if rc == 0 {
            Ok(pids)
        } else {
            Err(fail(rc))
        }
    }
}

pub fn sensitive_files() -> Vec<(String, String, PathBuf)> {
    let mut out = vec![];
    if let Some(local) = env_dir("LOCALAPPDATA") {
        for (browser, dir) in
            [("Google Chrome", r"Google\Chrome\User Data"), ("Microsoft Edge", r"Microsoft\Edge\User Data"), ("Brave", r"BraveSoftware\Brave-Browser\User Data"), ("Vivaldi", r"Vivaldi\User Data")]
        {
            let base = local.join(dir);
            for profile in std::fs::read_dir(&base).into_iter().flatten().flatten() {
                let n = profile.file_name().to_string_lossy().into_owned();
                if n != "Default" && !n.starts_with("Profile ") {
                    continue;
                }
                for (what, f) in [("saved passwords", "Login Data"), ("cookies", r"Network\Cookies"), ("browsing history", "History")] {
                    out.push((browser.to_string(), what.to_string(), profile.path().join(f)));
                }
            }
        }
    }
    if let Some(roaming) = env_dir("APPDATA") {
        for p in std::fs::read_dir(roaming.join(r"Mozilla\Firefox\Profiles")).into_iter().flatten().flatten() {
            for (what, f) in [("saved passwords", "key4.db"), ("cookies", "cookies.sqlite"), ("browsing history", "places.sqlite")] {
                out.push(("Mozilla Firefox".into(), what.into(), p.path().join(f)));
            }
        }
    }
    out.retain(|(_, _, p)| p.is_file());
    out
}

pub fn config_state() -> Vec<(String, String)> {
    let mut out = vec![];
    if let Some(root) = env_dir("SystemRoot") {
        if let Ok(b) = std::fs::read(root.join(r"System32\drivers\etc\hosts")) {
            let active = String::from_utf8_lossy(&b).lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
            out.push(("Hosts file".into(), format!("{active} active entries, fingerprint {}", &blake3::hash(&b).to_hex()[..12])));
        }
    }
    let text = |root: HKEY, path: &str, name: &str| -> Option<String> {
        let v = RegKey::predef(root).open_subkey(path).ok()?.get_raw_value(name).ok()?;
        Some(v.to_string())
    };
    let inet = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    for (label, root, path, name) in [
        ("Proxy enabled", HKEY_CURRENT_USER, inet, "ProxyEnable"),
        ("Proxy server", HKEY_CURRENT_USER, inet, "ProxyServer"),
        ("Automatic proxy script", HKEY_CURRENT_USER, inet, "AutoConfigURL"),
        ("Windows sign-in shell", HKEY_LOCAL_MACHINE, winlogon, "Shell"),
        ("Windows sign-in program", HKEY_LOCAL_MACHINE, winlogon, "Userinit"),
        ("User program search path", HKEY_CURRENT_USER, "Environment", "Path"),
        ("System program search path", HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path"),
    ] {
        out.push((label.into(), text(root, path, name).unwrap_or_else(|| "not set".into())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_state_byte() {
        assert_eq!(approved_state(&[2, 0, 0]), Some(true));
        assert_eq!(approved_state(&[3, 0, 0]), Some(false));
        assert_eq!(approved_state(&[]), None);
    }

    #[test]
    fn live_services_include_running_ones_with_paths() {
        let s = services().unwrap();
        assert!(s.iter().any(|s| s.state == "Running" && s.pid > 0));
        assert!(s.iter().any(|s| s.path.is_some()));
    }

    #[test]
    fn an_open_file_is_attributed_to_the_process_holding_it() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("held.txt"), d.path().join("free.txt"));
        std::fs::write(&b, "x").unwrap();
        let _held = std::fs::File::create(&a).unwrap();
        let u = file_users(&[a, b]).unwrap();
        assert_eq!(u, vec![(std::process::id(), 0)]);
    }
}
