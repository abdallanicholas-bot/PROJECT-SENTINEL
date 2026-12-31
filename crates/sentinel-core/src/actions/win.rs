//! The real computer behind the action framework: documented Windows interfaces only, no shell and no scripts.
//! Operations that need administrator rights run in a second, short-lived copy of Sentinel that accepts nothing but a [`Privileged`].
use super::{host::*, *};
use crate::{
    collect::{startup, win::*, win_sys::unix_seconds},
    engines::updates,
};
use parking_lot::Mutex;
use std::{collections::HashMap, path::Path, time::Duration};
use windows::{
    core::{Interface, BSTR},
    Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{Com::*, Ole::IEnumVARIANT, TaskScheduler::*, Variant::VARIANT},
    },
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Services::*, Threading::*},
    UI::{Shell::*, WindowsAndMessaging::*},
};
use winreg::{enums::*, RegKey};

/// The argument that starts Sentinel as the elevated helper.
pub const ELEVATED_ARG: &str = "--sentinel-privileged";
const STILL_RUNNING_MS: u32 = 5_000;

#[derive(Default)]
pub struct WindowsHost;

fn win_err(what: &'static str, e: windows::core::Error) -> Error {
    const E_ACCESSDENIED: i32 = 0x80070005u32 as i32;
    const FILE_NOT_FOUND: i32 = 0x80070002u32 as i32;
    match e.code().0 {
        E_ACCESSDENIED => Error::Denied(format!("{what} needs administrator rights")),
        FILE_NOT_FOUND => Error::NotFound(what.into()),
        _ => Error::Unavailable(what, e.message()),
    }
}

fn last(what: &str) -> Error {
    let e = std::io::Error::last_os_error();
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ACCESS_DENIED) => Error::Denied(format!("{what} needs administrator rights")),
        _ => e.into(),
    }
}

fn string(b: BSTR) -> String {
    String::from_utf16_lossy(&b)
}

/// COM objects live and die on one thread of their own.
pub fn com<T: Send>(f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|s| {
        s.spawn(|| unsafe {
            let ok = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
            let r = f();
            if ok {
                CoUninitialize();
            }
            r
        })
        .join()
        .unwrap_or_else(|_| Err(Error::Unavailable("A Windows interface", "it stopped unexpectedly".into())))
    })
}

// ---------------------------------------------------------------------- processes

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, rights: u32) -> Result<Option<Handle>> {
    let h = unsafe { OpenProcess(rights, 0, pid) };
    if !h.is_null() {
        return Ok(Some(Handle(h)));
    }
    match unsafe { GetLastError() } {
        ERROR_INVALID_PARAMETER => Ok(None),
        _ => Err(last("opening this process")),
    }
}

fn started(h: &Handle) -> Option<u64> {
    let mut t = [FILETIME::default(); 4];
    let [c, e, k, u] = &mut t;
    let ok = unsafe { GetProcessTimes(h.0, c, e, k, u) } != 0;
    ok.then(|| unix_seconds((t[0].dwHighDateTime as i64) << 32 | t[0].dwLowDateTime as i64))
}

/// The handle keeps the process number reserved, so what is checked and what is changed is the same process.
fn open_same(pid: u32, start_time: u64, rights: u32) -> Result<Handle> {
    let gone = || Error::NotFound("this process. It ended, or its number now belongs to another program".into());
    let h = open(pid, rights | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?.ok_or_else(gone)?;
    if started(&h) != Some(start_time) || unsafe { WaitForSingleObject(h.0, 0) } == WAIT_OBJECT_0 {
        return Err(gone());
    }
    Ok(h)
}

fn windows_of(pid: u32) -> Vec<HWND> {
    struct Found(u32, Vec<HWND>);
    unsafe extern "system" fn each(w: HWND, p: LPARAM) -> i32 {
        let f = &mut *(p as *mut Found);
        let mut pid = 0;
        GetWindowThreadProcessId(w, &mut pid);
        if pid == f.0 && IsWindowVisible(w) != 0 {
            f.1.push(w);
        }
        1
    }
    let mut f = Found(pid, vec![]);
    unsafe { EnumWindows(Some(each), &mut f as *mut Found as LPARAM) };
    f.1
}

// ---------------------------------------------------------------------- startup states

fn approved_key(k: Approved) -> (RegKey, String) {
    let base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";
    let (root, sub) = match k {
        Approved::UserRun => (HKEY_CURRENT_USER, "Run"),
        Approved::UserFolder => (HKEY_CURRENT_USER, "StartupFolder"),
        Approved::MachineRun => (HKEY_LOCAL_MACHINE, "Run"),
        Approved::MachineRun32 => (HKEY_LOCAL_MACHINE, "Run32"),
        Approved::MachineFolder => (HKEY_LOCAL_MACHINE, "StartupFolder"),
    };
    (RegKey::predef(root), format!("{base}{sub}"))
}

fn set_approved(k: Approved, name: &str, value: Option<Vec<u8>>) -> Result<()> {
    if !startup::entries().iter().any(|e| Approved::of_location(&e.location) == Some(k) && approved_name(e) == name) {
        return Err(Error::NotFound("this startup entry".into()));
    }
    write_approved(&approved_key(k), name, value)
}

fn write_approved((root, path): &(RegKey, String), name: &str, value: Option<Vec<u8>>) -> Result<()> {
    let denied =
        |e: std::io::Error| if e.kind() == std::io::ErrorKind::PermissionDenied { Error::Denied("this startup entry applies to all users and needs administrator rights".into()) } else { e.into() };
    let (key, _) = root.create_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE).map_err(denied)?;
    match value {
        Some(bytes) => key.set_raw_value(name, &winreg::RegValue { bytes: bytes.into(), vtype: REG_BINARY }).map_err(denied),
        None => match key.delete_value(name) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r.map_err(denied),
        },
    }
}

fn read_approved((root, path): &(RegKey, String), name: &str) -> Result<Option<Vec<u8>>> {
    match root.open_subkey(path).and_then(|k| k.get_raw_value(name)) {
        Ok(v) => Ok(Some(v.bytes.to_vec())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------- scheduled tasks

fn scheduler() -> Result<ITaskService> {
    unsafe {
        let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(|e| win_err("The Task Scheduler", e))?;
        let none = VARIANT::default();
        s.Connect(&none, &none, &none, &none).map_err(|e| win_err("The Task Scheduler", e))?;
        Ok(s)
    }
}

/// Text of the first element with this name in the XML that the Task Scheduler writes itself.
pub fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    let t = xml[start..end].trim();
    let t = t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    (!t.is_empty()).then_some(t)
}

fn trigger(xml: &str) -> Option<&'static str> {
    let has = |t: &str| xml.contains(&format!("<{t}>")) || xml.contains(&format!("<{t} "));
    match (has("BootTrigger"), has("LogonTrigger")) {
        (true, _) => Some("When Windows starts"),
        (_, true) => Some("At sign-in"),
        _ => None,
    }
}

fn read_tasks() -> Result<Vec<TaskInfo>> {
    com(|| unsafe {
        let root = scheduler()?.GetFolder(&BSTR::from("\\")).map_err(|e| win_err("The Task Scheduler", e))?;
        let mut out = vec![];
        let mut todo = vec![root];
        while let Some(f) = todo.pop() {
            if let Ok(subs) = f.GetFolders(0) {
                todo.extend(items(subs._NewEnum()).into_iter().filter_map(|v| v.cast::<ITaskFolder>().ok()));
            }
            let Ok(tasks) = f.GetTasks(TASK_ENUM_HIDDEN.0) else { continue };
            for t in items(tasks._NewEnum()).into_iter().filter_map(|v| v.cast::<IRegisteredTask>().ok()) {
                let (Ok(path), Ok(name), Ok(xml)) = (t.Path(), t.Name(), t.Xml()) else { continue };
                let (path, xml) = (string(path), string(xml));
                let Some(trigger) = trigger(&xml) else { continue };
                let last = t.LastRunTime().ok().filter(|d| *d > 30_000.0);
                out.push(TaskInfo {
                    windows: is_windows_task(&path),
                    path,
                    name: string(name),
                    enabled: t.Enabled().is_ok_and(|e| e.as_bool()),
                    author: xml_text(&xml, "Author").filter(|a| !a.starts_with("$(")),
                    exe: xml_text(&xml, "Command").and_then(|c| exe_from_command(&c).or(Some(c))),
                    arguments: xml_text(&xml, "Arguments"),
                    trigger: trigger.into(),
                    // Days since 30 December 1899, in local time. Good enough for "last run".
                    last_run: last.map(|d| ((d - 25_569.0) * 86_400_000.0) as Millis),
                });
            }
        }
        out.sort_by_key(|t| (t.windows, t.path.to_lowercase()));
        Ok(out)
    })
}

/// Everything in a COM collection.
fn items(e: windows::core::Result<windows::core::IUnknown>) -> Vec<IDispatch> {
    let Some(e) = e.ok().and_then(|e| e.cast::<IEnumVARIANT>().ok()) else { return vec![] };
    let mut out = vec![];
    loop {
        let mut v = [VARIANT::default()];
        let mut n = 0;
        if unsafe { e.Next(&mut v, &mut n) }.is_err() || n == 0 {
            return out;
        }
        out.extend(IDispatch::try_from(&v[0]));
    }
}

fn set_task(path: &str, enabled: bool) -> Result<()> {
    com(|| unsafe {
        let t = scheduler()?.GetFolder(&BSTR::from("\\")).and_then(|f| f.GetTask(&BSTR::from(path))).map_err(|e| win_err("This scheduled task", e))?;
        t.SetEnabled(enabled.into()).map_err(|e| win_err("Changing this scheduled task", e))
    })
}

// ---------------------------------------------------------------------- services

/// Why the start type of a service may not be changed.
pub fn service_guard(name: &str) -> Result<()> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{name}")).map_err(|_| Error::NotFound("this service".into()))?;
    let kind: u32 = key.get_value("Type").unwrap_or(0);
    let exe = key.get_value::<String, _>("ImagePath").ok().and_then(|p| exe_from_command(&p));
    check_service(kind, exe.as_deref(), key.get_value::<u32, _>("LaunchProtected").unwrap_or(0), key.get_value::<u32, _>("Start").unwrap_or(4))
}

pub fn check_service(kind: u32, exe: Option<&str>, protected: u32, start: u32) -> Result<()> {
    let Some(exe) = exe else { return Err(Error::Unsafe("the program behind this service is unknown".into())) };
    if kind & 0x30 == 0 {
        return Err(Error::Unsafe("this is a driver".into()));
    }
    if protected != 0 {
        return Err(Error::Unsafe("Windows protects this service, as it does for security software".into()));
    }
    if in_windows(exe) || exe.to_lowercase().contains(r"\windows defender") {
        return Err(Error::Unsafe("this service is part of Windows".into()));
    }
    if !matches!(start, 2 | 3) {
        return Err(Error::Unsafe("this service is turned off or starts in a special way, and Sentinel leaves that alone".into()));
    }
    Ok(())
}

fn set_service(name: &str, automatic: bool) -> Result<()> {
    service_guard(name)?;
    struct S(SC_HANDLE);
    impl Drop for S {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    let null = std::ptr::null();
    unsafe {
        let m = S(OpenSCManagerW(null, null, SC_MANAGER_CONNECT));
        if m.0.is_null() {
            return Err(last("changing services"));
        }
        let s = S(OpenServiceW(m.0, wide(name).as_ptr(), SERVICE_CHANGE_CONFIG));
        if s.0.is_null() {
            return Err(last("changing this service"));
        }
        let start = if automatic { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
        let ok = ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, start, SERVICE_NO_CHANGE, null, null, std::ptr::null_mut(), null, null, null, null);
        if ok == 0 {
            return Err(last("changing this service"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------- firewall

fn policy() -> Result<INetFwPolicy2> {
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(|e| win_err("Windows Firewall", e))
}

fn describe(r: &INetFwRule) -> Option<FirewallRule> {
    let s = |v: windows::core::Result<BSTR>| v.ok().map(string).filter(|s| !s.is_empty());
    unsafe {
        let name = s(r.Name())?;
        let group = s(r.Grouping());
        let bits = r.Profiles().unwrap_or(0);
        let named: Vec<&str> = [(1, "Domain"), (2, "Private"), (4, "Public")].iter().filter(|(b, _)| bits & b != 0).map(|(_, n)| *n).collect();
        Some(FirewallRule {
            own: group.as_deref() == Some(FIREWALL_GROUP) && name.starts_with(RULE_PREFIX),
            name,
            label: None,
            description: s(r.Description()),
            group,
            outbound: r.Direction() == Ok(NET_FW_RULE_DIR_OUT),
            block: r.Action() == Ok(NET_FW_ACTION_BLOCK),
            enabled: r.Enabled().is_ok_and(|e| e.as_bool()),
            program: s(r.ApplicationName()).map(|p: String| expand_env(&p)),
            remote: s(r.RemoteAddresses()).unwrap_or_else(|| "*".into()),
            local_ports: s(r.LocalPorts()).filter(|p| p != "*"),
            protocol: match r.Protocol() {
                Ok(6) => "TCP".into(),
                Ok(17) => "UDP".into(),
                Ok(1) | Ok(58) => "ICMP".into(),
                Ok(256) | Err(_) => "Any".into(),
                Ok(n) => n.to_string(),
            },
            profiles: if named.len() == 3 { "All networks".into() } else { named.join(", ") },
        })
    }
}

/// Removes a Store app for the current user only, the same way the Start menu does.
fn remove_store_app(family: &str) -> Result<String> {
    use windows::{core::HSTRING, Management::Deployment::PackageManager};
    let fail = |e: windows::core::Error| win_err("Removing this app", e);
    com(|| {
        let pm = PackageManager::new().map_err(fail)?;
        for p in pm.FindPackagesByUserSecurityId(&HSTRING::new()).map_err(fail)? {
            let Ok(id) = p.Id() else { continue };
            if !id.FamilyName().is_ok_and(|f| f.to_string_lossy().eq_ignore_ascii_case(family)) {
                continue;
            }
            if p.IsFramework().unwrap_or(true) || p.SignatureKind().is_ok_and(|k| k == windows::ApplicationModel::PackageSignatureKind::System) {
                return Err(Error::Unsafe("this app is part of Windows".into()));
            }
            let r = pm.RemovePackageAsync(&id.FullName().map_err(fail)?).and_then(|o| o.join()).map_err(fail)?;
            let why = r.ErrorText().map(|t| t.to_string_lossy()).unwrap_or_default();
            return if why.is_empty() { Ok("Windows removed the app.".into()) } else { Err(Error::Unavailable("Removing this app", why)) };
        }
        Err(Error::NotFound("this app".into()))
    })
}

/// Store apps name their rules by reference, such as `@{Package?ms-resource://…}`. Windows looks up the readable name.
fn readable(name: &str) -> Option<String> {
    static KNOWN: Mutex<Option<HashMap<String, Option<String>>>> = Mutex::new(None);
    if !name.starts_with('@') {
        return None;
    }
    if let Some(k) = KNOWN.lock().as_ref().and_then(|m| m.get(name)) {
        return k.clone();
    }
    let mut buf = [0u16; 512];
    // SAFETY: the buffer and its length belong together, and the name ends with NUL.
    let ok = unsafe { SHLoadIndirectString(wide(name).as_ptr(), buf.as_mut_ptr(), buf.len() as u32, std::ptr::null()) } == 0;
    let text = Some(from_wide(&buf)).filter(|t| ok && !t.is_empty());
    KNOWN.lock().get_or_insert_default().insert(name.into(), text.clone());
    text
}

fn read_firewall() -> Result<FirewallState> {
    com(|| unsafe {
        let p = policy()?;
        let mut profiles = vec![];
        for (kind, name) in [(NET_FW_PROFILE2_DOMAIN, "Work network (domain)"), (NET_FW_PROFILE2_PRIVATE, "Private networks"), (NET_FW_PROFILE2_PUBLIC, "Public networks")] {
            let on = p.get_FirewallEnabled(kind).map_err(|e| win_err("Windows Firewall", e))?;
            profiles.push((name.to_string(), on.as_bool()));
        }
        let rules = p.Rules().map_err(|e| win_err("Windows Firewall", e))?;
        let mut rules: Vec<FirewallRule> = items(rules._NewEnum()).into_iter().filter_map(|v| v.cast::<INetFwRule>().ok()).filter_map(|r| describe(&r)).collect();
        for r in &mut rules {
            r.label = readable(&r.name);
        }
        rules.sort_by_key(|r| (!r.own, r.label.as_deref().unwrap_or(&r.name).to_lowercase()));
        Ok(FirewallState { profiles, rules })
    })
}

fn change_rules(op: &Privileged) -> Result<()> {
    com(|| unsafe {
        let rules = policy()?.Rules().map_err(|e| win_err("Windows Firewall", e))?;
        // Names are not unique in Windows Firewall, so every rule with this name has to be one of Sentinel's.
        let named = |name: &str| -> Vec<(INetFwRule, bool)> {
            items(rules._NewEnum()).into_iter().filter_map(|v| v.cast::<INetFwRule>().ok()).filter_map(|r| describe(&r).filter(|d| d.name.eq_ignore_ascii_case(name)).map(|d| (r, d.own))).collect()
        };
        let own = |name: &str| -> Result<INetFwRule> {
            match named(name).as_slice() {
                [] => Err(Error::NotFound("this firewall rule".into())),
                [(r, true)] => Ok(r.clone()),
                _ => Err(Error::Unsafe("this firewall rule was not created by Sentinel".into())),
            }
        };
        match op {
            Privileged::AddRule { rule } => {
                if !named(&rule.name).is_empty() {
                    return Err(Error::Invalid("a rule with this name exists already".into()));
                }
                if rule.program.as_deref().is_some_and(|p| !Path::new(p).is_file()) {
                    return Err(Error::NotFound("this program".into()));
                }
                let make = || -> windows::core::Result<()> {
                    let r: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
                    r.SetName(&BSTR::from(&rule.name))?;
                    r.SetDescription(&BSTR::from("Created by Project Sentinel at your request. Remove it in Sentinel or here."))?;
                    if let Some(p) = &rule.program {
                        r.SetApplicationName(&BSTR::from(p))?;
                    }
                    if let Some(a) = &rule.address {
                        r.SetRemoteAddresses(&BSTR::from(a))?;
                    }
                    r.SetDirection(if rule.outbound { NET_FW_RULE_DIR_OUT } else { NET_FW_RULE_DIR_IN })?;
                    r.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
                    r.SetAction(NET_FW_ACTION_BLOCK)?;
                    r.SetGrouping(&BSTR::from(FIREWALL_GROUP))?;
                    r.SetEnabled(true.into())?;
                    rules.Add(&r)
                };
                make().map_err(|e| win_err("Adding a firewall rule", e))
            }
            Privileged::SetRule { name, enabled } => own(name)?.SetEnabled((*enabled).into()).map_err(|e| win_err("Changing a firewall rule", e)),
            Privileged::RemoveRule { name } => {
                own(name)?;
                rules.Remove(&BSTR::from(name)).map_err(|e| win_err("Removing a firewall rule", e))
            }
            _ => Err(Error::Invalid("this is not a firewall operation".into())),
        }
    })
}

// ---------------------------------------------------------------------- elevation

/// Carries out one operation with the rights of the current process.
fn apply(op: &Privileged) -> Result<()> {
    op.validate()?;
    match op {
        Privileged::SetApproved { key, name, value } => set_approved(*key, name, value.as_deref().map(from_hex).transpose()?),
        Privileged::SetTask { path, enabled } => set_task(path, *enabled),
        Privileged::SetService { name, automatic } => set_service(name, *automatic),
        Privileged::AddRule { .. } | Privileged::SetRule { .. } | Privileged::RemoveRule { .. } => change_rules(op),
    }
}

/// Entry point of the elevated copy. Reads one operation, checks it again, carries it out and returns an exit code.
/// Nothing that it does depends on data the normal process has already checked.
pub fn elevated_main(arg: Option<&str>) -> i32 {
    let run = || -> Result<()> {
        let bytes = from_hex(arg.filter(|a| a.len() < 16_000).ok_or_else(|| Error::Invalid("nothing to do".into()))?)?;
        apply(&serde_json::from_slice(&bytes)?)
    };
    match run() {
        Ok(()) => 0,
        Err(Error::Unsafe(_)) => 11,
        Err(Error::Denied(_)) => 12,
        Err(Error::NotFound(_)) => 13,
        Err(Error::Invalid(_) | Error::Json(_)) => 14,
        Err(_) => 15,
    }
}

fn exit_error(code: u32) -> Result<()> {
    Err(match code {
        0 => return Ok(()),
        11 => Error::Unsafe("the check with administrator rights refused this change".into()),
        12 => Error::Denied("even with administrator rights Windows refused the change".into()),
        13 => Error::NotFound("the item. It was removed or renamed in the meantime".into()),
        14 => Error::Invalid("the request was damaged".into()),
        c => Error::Unavailable("The change", format!("Windows reported a problem (code {c})")),
    })
}

fn elevate(op: &Privileged) -> Result<()> {
    let exe = std::env::current_exe()?;
    let (verb, file, args) = (wide("runas"), wide(&exe), wide(format!("{ELEVATED_ARG} {}", to_hex(&serde_json::to_vec(op)?))));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(match unsafe { GetLastError() } {
            ERROR_CANCELLED => Error::Declined,
            _ => last("asking for administrator permission"),
        });
    }
    if info.hProcess.is_null() {
        return Err(Error::Unavailable("The change", "Windows did not report how it ended".into()));
    }
    let h = Handle(info.hProcess);
    if unsafe { WaitForSingleObject(h.0, 60_000) } != WAIT_OBJECT_0 {
        return Err(Error::Unavailable("The change", "it did not finish within a minute".into()));
    }
    let mut code = 1;
    unsafe { GetExitCodeProcess(h.0, &mut code) };
    exit_error(code)
}

impl ActionHost for WindowsHost {
    fn elevated(&self) -> bool {
        crate::collect::windows::elevated()
    }

    fn process(&self, pid: u32) -> Result<Option<ProcessFacts>> {
        let h = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(None),
            // Windows hides even the name of its most protected processes.
            Err(Error::Denied(_)) => return Ok(Some(ProcessFacts { protected: true, ..Default::default() })),
            Err(e) => return Err(e),
        };
        unsafe {
            if WaitForSingleObject(h.0, 0) == WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut buf = [0u16; 1024];
            let mut n = buf.len() as u32;
            let exe = (QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut n) != 0).then(|| from_wide(&buf[..n as usize]));
            let mut critical = 0;
            // When Windows does not answer, the careful assumption is yes.
            let critical = IsProcessCritical(h.0, &mut critical) == 0 || critical != 0;
            let mut level = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
            let known = GetProcessInformation(h.0, ProcessProtectionLevelInfo, &mut level as *mut _ as _, std::mem::size_of_val(&level) as u32) != 0;
            Ok(Some(ProcessFacts { exe, start_time: started(&h).unwrap_or(0), critical, protected: !known || level.ProtectionLevel != PROTECTION_LEVEL_NONE, windows: windows_of(pid).len() }))
        }
    }

    fn close_windows(&self, pid: u32, start_time: u64) -> Result<usize> {
        let _same = open_same(pid, start_time, 0)?;
        Ok(windows_of(pid).into_iter().filter(|w| unsafe { PostMessageW(*w, WM_CLOSE, 0, 0) } != 0).count())
    }

    fn terminate(&self, pid: u32, start_time: u64) -> Result<()> {
        let h = open_same(pid, start_time, PROCESS_TERMINATE).map_err(|e| match e {
            Error::Denied(_) => Error::Denied("this program runs with more rights than Sentinel. Use Task Manager as administrator".into()),
            e => e,
        })?;
        unsafe {
            // Checked again through the same handle, right before the point of no return.
            let mut critical = 1;
            if IsProcessCritical(h.0, &mut critical) == 0 || critical != 0 {
                return Err(Error::Unsafe("Windows marks this process as critical".into()));
            }
            if TerminateProcess(h.0, 1) == 0 {
                return Err(last("ending this process"));
            }
            WaitForSingleObject(h.0, STILL_RUNNING_MS);
        }
        Ok(())
    }

    fn approved(&self, key: Approved, name: &str) -> Result<Option<Vec<u8>>> {
        read_approved(&approved_key(key), name)
    }

    fn tasks(&self) -> Result<Vec<TaskInfo>> {
        read_tasks()
    }

    fn service_automatic(&self, name: &str) -> Result<Option<bool>> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
        Ok(key.ok().and_then(|k| k.get_value::<u32, _>("Start").ok()).map(|s| s == 2))
    }

    fn firewall(&self) -> Result<FirewallState> {
        read_firewall()
    }

    fn winget(&self, w: &Winget) -> Result<String> {
        let args = winget_args(w)?;
        if let Winget::UninstallPackage { family } = w {
            return remove_store_app(family);
        }
        let minutes = if matches!(w, Winget::Show { .. }) { 1 } else { 30 };
        let (code, text) = updates::run(&args.iter().map(String::as_str).collect::<Vec<_>>(), Duration::from_secs(minutes * 60))?;
        if code != Some(0) {
            let last: String = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no details").chars().take(300).collect();
            return Err(Error::Unavailable("Windows Package Manager", format!("{last} (code {:#x})", code.unwrap_or(-1))));
        }
        Ok(text)
    }

    fn privileged(&self, op: &Privileged) -> Result<()> {
        op.validate()?;
        let direct = self.elevated() || matches!(op, Privileged::SetApproved { key, .. } if !key.machine()) || matches!(op, Privileged::SetTask { .. });
        if direct {
            match apply(op) {
                // Tasks of the user need no administrator, those of the computer do. Windows decides.
                Err(Error::Denied(_)) if !self.elevated() => {}
                r => return r,
            }
        }
        elevate(op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::windows::process::CommandExt, process::Command};

    #[test]
    fn a_process_of_our_own_is_identified_and_ended_but_never_a_reused_number() {
        let mut c = Command::new(r"C:\Windows\System32\ping.exe").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).creation_flags(CREATE_NO_WINDOW).spawn().unwrap();
        let (h, pid) = (WindowsHost, c.id());
        let f = h.process(pid).unwrap().unwrap();
        assert!(f.exe.unwrap().to_lowercase().ends_with("ping.exe") && !f.critical && !f.protected);
        assert!(matches!(h.terminate(pid, f.start_time + 5), Err(Error::NotFound(_))), "another start time means another process");
        assert!(matches!(h.close_windows(pid, 1), Err(Error::NotFound(_))));
        assert!(c.try_wait().unwrap().is_none());
        h.terminate(pid, f.start_time).unwrap();
        assert_eq!(h.process(pid).unwrap(), None);
        assert!(c.wait().is_ok());
    }

    #[test]
    fn the_core_of_windows_is_seen_as_critical_or_protected() {
        let mut s = sysinfo::System::new().unwrap();
        s.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut seen = 0;
        for (pid, p) in s.processes() {
            if ["csrss.exe", "wininit.exe", "smss.exe"].iter().any(|n| p.name().eq_ignore_ascii_case(n)) {
                if let Some(f) = WindowsHost.process(pid.as_u32()).unwrap() {
                    seen += 1;
                    assert!(f.critical || f.protected, "{:?}", p.name());
                }
            }
        }
        assert!(seen > 0);
    }

    #[test]
    fn startup_states_are_written_and_put_back_in_a_test_key() {
        let path = format!(r"Software\ProjectSentinelTest\{}", std::process::id());
        let key = (RegKey::predef(HKEY_CURRENT_USER), path.clone());
        assert!(read_approved(&key, "App").unwrap().is_none());
        let off = approved_value(false, now_ms());
        write_approved(&key, "App", Some(off.clone())).unwrap();
        assert_eq!(read_approved(&key, "App").unwrap(), Some(off));
        assert_eq!(startup::approved_state(&read_approved(&key, "App").unwrap().unwrap()), Some(false));
        write_approved(&key, "App", None).unwrap();
        write_approved(&key, "App", None).unwrap();
        assert!(read_approved(&key, "App").unwrap().is_none());
        key.0.delete_subkey_all(&path).unwrap();
        let _ = key.0.delete_subkey(r"Software\ProjectSentinelTest");
    }

    #[test]
    fn unknown_entries_and_damaged_requests_are_refused() {
        let op = Privileged::SetApproved { key: Approved::UserRun, name: "Sentinel test entry that does not exist".into(), value: None };
        assert!(matches!(WindowsHost.privileged(&op), Err(Error::NotFound(_))));
        assert_eq!(elevated_main(None), 14);
        assert_eq!(elevated_main(Some("not hex")), 14);
        assert_eq!(elevated_main(Some(&to_hex(br#"{"op":"run","command":"calc"}"#))), 14);
        assert_eq!(elevated_main(Some(&to_hex(br#"{"op":"remove_rule","name":"Core Networking"}"#))), 11);
        assert_eq!(elevated_main(Some(&to_hex(&serde_json::to_vec(&op).unwrap()))), 13);
        assert!(exit_error(0).is_ok() && exit_error(3).is_err());
    }

    #[test]
    fn firewall_and_tasks_can_be_read_without_administrator_rights() {
        let f = WindowsHost.firewall().unwrap();
        assert!(f.profiles.len() == 3 && f.rules.len() > 10, "{} rules", f.rules.len());
        let t = WindowsHost.tasks().unwrap();
        assert!(t.iter().any(|t| t.windows) && t.iter().all(|t| t.path.starts_with('\\')));
    }

    #[test]
    fn services_of_windows_and_drivers_are_left_alone() {
        assert!(check_service(0x10, Some(r"C:\Program Files\Tool\svc.exe"), 0, 2).is_ok());
        for (kind, exe, protected, start) in [
            (0x1, Some(r"C:\Program Files\Tool\drv.sys"), 0, 2),
            (0x10, Some(r"C:\Program Files\AV\av.exe"), 3, 2),
            (0x20, Some(r"C:\Windows\System32\svchost.exe"), 0, 2),
            (0x10, Some(r"C:\Program Files\Tool\svc.exe"), 0, 4),
            (0x10, None, 0, 2),
        ] {
            assert!(check_service(kind, exe, protected, start).is_err());
        }
        assert!(matches!(service_guard("EventLog"), Err(Error::Unsafe(_))));
    }

    #[test]
    fn task_definitions_are_read() {
        let x = r#"<Task><RegistrationInfo><Author>ACME &amp; Co</Author></RegistrationInfo><Triggers><LogonTrigger id="a"><Enabled>true</Enabled></LogonTrigger></Triggers><Actions><Exec><Command>"C:\A B\a.exe"</Command></Exec></Actions></Task>"#;
        assert_eq!(xml_text(x, "Author").as_deref(), Some("ACME & Co"));
        assert_eq!((trigger(x), trigger("<CalendarTrigger>")), (Some("At sign-in"), None));
        assert_eq!(xml_text(x, "Arguments"), None);
    }

    /// Changes the computer, so it only runs where that is wanted: on the build server, with administrator rights.
    #[test]
    fn a_firewall_rule_is_created_switched_and_removed() {
        if std::env::var_os("SENTINEL_SYSTEM_TESTS").is_none() {
            return;
        }
        let name = format!("{RULE_PREFIX}test {}", std::process::id());
        let find = || WindowsHost.firewall().unwrap().rules.into_iter().find(|r| r.name == name);
        // TEST-NET-3 is reserved for documentation and leads nowhere.
        apply(&Privileged::AddRule { rule: NewRule { name: name.clone(), program: None, address: Some("203.0.113.7".into()), outbound: true } }).unwrap();
        let r = find().unwrap();
        assert!(r.own && r.block && r.enabled && r.outbound && r.remote.starts_with("203.0.113.7"), "{r:?}");
        apply(&Privileged::SetRule { name: name.clone(), enabled: false }).unwrap();
        assert!(!find().unwrap().enabled);
        apply(&Privileged::RemoveRule { name: name.clone() }).unwrap();
        assert!(find().is_none());
        assert!(matches!(apply(&Privileged::RemoveRule { name: name.clone() }), Err(Error::NotFound(_))));
    }
}
