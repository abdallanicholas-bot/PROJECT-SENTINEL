//! Hardware, Windows configuration and the reliability records that Windows keeps in its event logs. Read-only.
use super::win::*;
use crate::{
    actions::win::{com, xml_text},
    error::{Error, Result},
    model::*,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use windows::{
    core::{BSTR, PCWSTR},
    Win32::System::{Com::*, Rpc::*, Variant::*, Wmi::*},
};
use windows_sys::Win32::System::{EventLog::*, Power::*};
use winreg::{enums::*, RegKey};

const MAX_LOG_EVENTS: usize = 400;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEvent {
    pub ts: Millis,
    pub log: String,
    pub source: String,
    pub event_id: u32,
    /// `app_crash`, `app_hang`, `shutdown`, `blue_screen`, `service`, `hardware`, `driver`, `drive` or `update`.
    pub category: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Drive {
    pub name: String,
    pub media: String,
    pub bus: String,
    pub size: u64,
    /// `healthy`, `warning`, `critical`, `unknown` or `unsupported`.
    pub health: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Battery {
    pub percent: Option<u8>,
    pub plugged_in: bool,
    /// Capacity now compared with the capacity when new.
    pub capacity_pct: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    pub name: String,
    /// `on`, `off`, `attention` or `unknown`.
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hardware {
    pub read_at: Millis,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub edition: Option<String>,
    pub release: Option<String>,
    pub graphics: Vec<(String, String)>,
    pub drives: Vec<Drive>,
    pub battery: Option<Battery>,
    pub security: Vec<Protection>,
    pub last_update: Option<(String, String)>,
    /// What could not be read, and why.
    pub missing: Vec<String>,
}

type Row = BTreeMap<String, String>;

/// Runs a fixed query. Nothing in it ever comes from outside this file.
fn wmi(namespace: &str, class: &str, props: &[&str]) -> Result<Vec<Row>> {
    let fail = |e: windows::core::Error| Error::Unavailable("Windows management data", format!("{class}: {}", e.message()));
    com(|| unsafe {
        let loc: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
        let none = BSTR::new();
        let svc = loc.ConnectServer(&BSTR::from(namespace), &none, &none, &none, WBEM_FLAG_CONNECT_USE_MAX_WAIT.0, &none, None::<&IWbemContext>).map_err(fail)?;
        CoSetProxyBlanket(&svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE).map_err(fail)?;
        let q = format!("SELECT {} FROM {class}", props.join(","));
        let rows = svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(q), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None::<&IWbemContext>).map_err(fail)?;
        let mut out = vec![];
        while out.len() < 100 {
            let mut o = [None];
            let mut n = 0;
            let hr = rows.Next(8_000, &mut o, &mut n);
            if hr.is_err() {
                return Err(fail(hr.into()));
            }
            let Some(o) = o[0].take().filter(|_| n > 0) else { break };
            let mut row = Row::new();
            for p in props {
                let mut v = VARIANT::default();
                let name = wide(p);
                if o.Get(PCWSTR(name.as_ptr()), 0, &mut v, None, None).is_ok() && !v.is_empty() && v.vt() != VT_NULL {
                    if let Ok(s) = BSTR::try_from(&v) {
                        row.insert(p.to_string(), String::from_utf16_lossy(&s).trim().to_string());
                    }
                }
            }
            out.push(row);
        }
        Ok(out)
    })
}

pub fn drive_health(status: Option<&str>) -> &'static str {
    match status {
        Some("0") => "healthy",
        Some("1") => "warning",
        Some("2") => "critical",
        Some(_) => "unknown",
        None => "unsupported",
    }
}

/// Windows Security Center packs the state into one number: whether protection is on, and whether its data is current.
pub fn antivirus_state(code: u32) -> (&'static str, &'static str) {
    let on = (code >> 12) & 0xf == 1;
    let current = code & 0xf0 == 0;
    match (on, current) {
        (true, true) => ("on", "On and up to date"),
        (true, false) => ("attention", "On, but its definitions are out of date"),
        _ => ("off", "Turned off"),
    }
}

fn protection() -> Vec<Protection> {
    let p = |name: &str, state: &str, detail: String| Protection { name: name.into(), state: state.into(), detail };
    let mut out = vec![];
    let products = wmi(r"root\SecurityCenter2", "AntiVirusProduct", &["displayName", "productState"]);
    match products {
        Ok(v) if !v.is_empty() => {
            let v: Vec<(String, u32)> = v.iter().filter_map(|r| Some((r.get("displayName")?.clone(), r.get("productState")?.parse().ok()?))).collect();
            // Windows turns its own antivirus off while another one is active, so one active product is enough.
            let best = v.iter().map(|(n, s)| (n, antivirus_state(*s))).min_by_key(|(_, s)| ["on", "attention", "off"].iter().position(|x| *x == s.0));
            if let Some((n, (state, text))) = best {
                out.push(p("Virus protection", state, format!("{n}: {text}")));
            }
        }
        Ok(_) => out.push(p("Virus protection", "unknown", "Windows did not list an antivirus program.".into())),
        Err(e) => out.push(p("Virus protection", "unknown", e.to_string())),
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let dword = |path: &str, name: &str| hklm.open_subkey(path).ok().and_then(|k| k.get_value::<u32, _>(name).ok());
    out.push(match dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") {
        Some(0) => p("User Account Control", "off", "Programs get administrator rights without asking.".into()),
        Some(_) => p("User Account Control", "on", "Windows asks before a program gets administrator rights.".into()),
        None => p("User Account Control", "unknown", "The setting could not be read.".into()),
    });
    out.push(match dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(1) => p("Secure Boot", "on", "Only trusted software can start before Windows.".into()),
        Some(_) => p("Secure Boot", "off", "It can be turned on in the firmware settings of the computer.".into()),
        None => p("Secure Boot", "unknown", "This computer does not report it. Older computers do not support it.".into()),
    });
    out.push(match dword(r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled") {
        Some(1) => p("Memory integrity", "on", "Drivers are checked in a protected area.".into()),
        Some(_) => p("Memory integrity", "off", "You can turn it on under Core isolation in Windows Security.".into()),
        None => p("Memory integrity", "unknown", "Windows does not store a setting for it on this computer.".into()),
    });
    out.push(p("Drive encryption", "unknown", "Windows shows the state of BitLocker only to administrators. See Settings, Privacy & security.".into()));
    out
}

fn battery(missing: &mut Vec<String>) -> Option<Battery> {
    let mut s = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
        missing.push("Battery: Windows did not answer.".into());
        return None;
    }
    // 128: no battery, 255: unknown.
    if s.BatteryFlag & 128 != 0 && s.BatteryFlag != 255 || s.BatteryFlag == 255 {
        return None;
    }
    let one = |class: &str, prop: &str| wmi(r"root\WMI", class, &[prop]).ok()?.first()?.get(prop)?.parse::<f32>().ok().filter(|v| *v > 0.0);
    let capacity = one("BatteryFullChargedCapacity", "FullChargedCapacity").zip(one("BatteryStaticData", "DesignedCapacity"));
    if capacity.is_none() {
        missing.push("Battery wear: this computer does not report it without administrator rights.".into());
    }
    Some(Battery {
        percent: (s.BatteryLifePercent <= 100).then_some(s.BatteryLifePercent),
        plugged_in: s.ACLineStatus == 1,
        capacity_pct: capacity.map(|(full, design)| (full / design * 100.0).min(100.0)),
    })
}

pub fn hardware() -> Hardware {
    let mut missing = vec![];
    let mut rows = |ns: &str, class: &str, props: &[&str]| {
        wmi(ns, class, props).unwrap_or_else(|e| {
            missing.push(e.to_string());
            vec![]
        })
    };
    let get = |r: &Row, k: &str| r.get(k).filter(|s| !s.is_empty()).cloned();
    let pc = rows(r"root\cimv2", "Win32_ComputerSystem", &["Manufacturer", "Model"]);
    let graphics = rows(r"root\cimv2", "Win32_VideoController", &["Name", "DriverVersion"]);
    let disks = rows(r"root\Microsoft\Windows\Storage", "MSFT_PhysicalDisk", &["FriendlyName", "MediaType", "BusType", "Size", "HealthStatus"]);
    let fixes = rows(r"root\cimv2", "Win32_QuickFixEngineering", &["HotFixID", "InstalledOn"]);
    let kind = |v: Option<&String>, names: &[(&str, &str)]| v.and_then(|v| names.iter().find(|(n, _)| n == v)).map_or("Unknown", |(_, t)| t).to_string();
    let drives = disks
        .iter()
        .map(|r| Drive {
            name: get(r, "FriendlyName").unwrap_or_else(|| "Drive".into()),
            media: kind(r.get("MediaType"), &[("3", "Hard disk"), ("4", "SSD"), ("5", "Storage-class memory")]),
            bus: kind(r.get("BusType"), &[("3", "ATA"), ("7", "USB"), ("8", "RAID"), ("10", "SAS"), ("11", "SATA"), ("12", "SD card"), ("17", "NVMe")]),
            size: r.get("Size").and_then(|s| s.parse().ok()).unwrap_or(0),
            health: drive_health(r.get("HealthStatus").map(String::as_str)).into(),
        })
        .collect();
    // Windows writes these dates as month/day/year, whatever the display language is.
    let date = |s: &str| chrono::NaiveDate::parse_from_str(s, "%m/%d/%Y").ok().map(|d| d.to_string());
    let last_update = fixes.iter().filter_map(|r| Some((date(r.get("InstalledOn")?)?, r.get("HotFixID")?.clone()))).max().map(|(d, id)| (id, d));
    let win = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").ok();
    let text = |n: &str| win.as_ref().and_then(|k| k.get_value::<String, _>(n).ok());
    let battery = battery(&mut missing);
    Hardware {
        read_at: now_ms(),
        manufacturer: pc.first().and_then(|r| get(r, "Manufacturer")),
        model: pc.first().and_then(|r| get(r, "Model")),
        edition: text("EditionID"),
        release: text("DisplayVersion"),
        graphics: graphics.iter().filter_map(|r| Some((get(r, "Name")?, get(r, "DriverVersion").unwrap_or_default()))).collect(),
        drives,
        battery,
        security: protection(),
        last_update,
        missing,
    }
}

// ---------------------------------------------------------------------- event logs

const SYSTEM_QUERY: &str = "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='EventLog'] and EventID=6008) \
 or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) \
 or (Provider[@Name='Service Control Manager'] and (EventID=7000 or EventID=7001 or EventID=7009 or EventID=7031 or EventID=7034)) \
 or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2 or Level=3)) \
 or (Provider[@Name='disk'] and (EventID=7 or EventID=51 or EventID=153)) or (Provider[@Name='Microsoft-Windows-Ntfs'] and EventID=55) \
 or (Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=20) \
 or (Provider[@Name='Microsoft-Windows-Kernel-PnP'] and EventID=219) or (Provider[@Name='Display'] and EventID=4101)";
// Asked separately, so that many events of one kind cannot push out the other.
const CRASH_QUERY: &str = "(Provider[@Name='Application Error'] and EventID=1000)";
const HANG_QUERY: &str = "(Provider[@Name='Application Hang'] and EventID=1002)";

struct Evt(EVT_HANDLE);
impl Drop for Evt {
    fn drop(&mut self) {
        unsafe { EvtClose(self.0) };
    }
}

fn read_log(log: &str, filter: &str, days: u32) -> Result<Vec<LogEvent>> {
    let q = format!("*[System[TimeCreated[timediff(@SystemTime) <= {}] and ({filter})]]", i64::from(days) * 86_400_000);
    let mut out = vec![];
    unsafe {
        let set = Evt(EvtQuery(0 as _, wide(log).as_ptr(), wide(&q).as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection));
        if set.0 == 0 as EVT_HANDLE {
            return Err(Error::Unavailable("Windows event log", format!("{log}: {}", std::io::Error::last_os_error())));
        }
        let mut buf = vec![0u16; 32 * 1024];
        while out.len() < MAX_LOG_EVENTS {
            let mut h = [0isize; 16];
            let mut n = 0;
            if EvtNext(set.0, h.len() as u32, h.as_mut_ptr(), 2_000, 0, &mut n) == 0 || n == 0 {
                break;
            }
            for e in h.iter().take(n as usize).map(|e| Evt(*e as EVT_HANDLE)) {
                let (mut used, mut props) = (0, 0);
                if EvtRender(0 as _, e.0, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr() as _, &mut used, &mut props) == 0 {
                    continue;
                }
                out.extend(parse_event(&from_wide(&buf[..(used as usize / 2).min(buf.len())]), log));
            }
        }
    }
    Ok(out)
}

fn attribute(xml: &str, tag: &str, name: &str) -> Option<String> {
    let t = &xml[xml.find(&format!("<{tag} "))?..];
    let t = &t[..t.find('>')?];
    let rest = &t[t.find(&format!("{name}="))? + name.len() + 1..];
    let quote = rest.chars().next()?;
    Some(rest[1..].split(quote).next()?.to_string())
}

fn data(xml: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = xml;
    while let Some(i) = rest.find("<Data") {
        rest = &rest[i..];
        let Some(end) = rest.find('>') else { break };
        if rest[..end].ends_with('/') {
            out.push(String::new());
            rest = &rest[end..];
            continue;
        }
        let Some(close) = rest.find("</Data>").filter(|c| *c > end) else { break };
        let text = xml_text(&format!("<v>{}</v>", &rest[end + 1..close]), "v").unwrap_or_default();
        // `%%1053` stands for the text of a Windows error.
        let code = text.strip_prefix("%%").and_then(|n| n.parse::<i32>().ok());
        out.push(code.map_or(text, |c| std::io::Error::from_raw_os_error(c).to_string().split(" (os error").next().unwrap_or_default().to_string()));
        rest = &rest[close..];
    }
    out
}

/// One event as Windows renders it. The structure does not depend on the display language.
pub fn parse_event(xml: &str, log: &str) -> Option<LogEvent> {
    let source = attribute(xml, "Provider", "Name")?;
    let event_id: u32 = xml_text(xml, "EventID").or_else(|| Some(xml[xml.find("<EventID ")?..].split('>').nth(1)?.split('<').next()?.to_string()))?.parse().ok()?;
    let ts = chrono::DateTime::parse_from_rfc3339(&attribute(xml, "TimeCreated", "SystemTime")?).ok()?.timestamp_millis();
    let d = data(xml);
    let at = |i: usize| d.get(i).map(|s| s.chars().take(200).collect::<String>()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
    let (category, title, detail) = match (source.as_str(), event_id) {
        ("Application Error", _) => ("app_crash", format!("{} crashed", at(0)), format!("Version {}, faulting module {}, code {}", at(1), at(3), at(6))),
        ("Application Hang", _) => ("app_hang", format!("{} stopped responding", at(0)), format!("Version {}", at(1))),
        ("Microsoft-Windows-Kernel-Power", _) => ("shutdown", "Windows was not shut down properly".into(), "The computer lost power, was switched off or stopped responding.".into()),
        ("EventLog", _) => ("shutdown", "The previous shutdown was unexpected".into(), String::new()),
        ("Microsoft-Windows-WER-SystemErrorReporting", _) => ("blue_screen", "Windows stopped with a blue screen".into(), format!("Code {}", at(0))),
        ("Service Control Manager", 7031 | 7034) => ("service", format!("The service {} ended unexpectedly", at(0)), format!("It has done this {} time(s).", at(1))),
        ("Service Control Manager", 7009) => ("service", format!("The service {} did not start in time", at(1)), String::new()),
        ("Service Control Manager", _) => ("service", format!("The service {} could not start", at(0)), at(1)),
        ("Microsoft-Windows-WHEA-Logger", _) => ("hardware", "The hardware reported an error".into(), format!("Event {event_id}. Processor, memory, a card or its connection can cause this.")),
        ("disk", 7) => ("drive", "A drive has a bad block".into(), at(0)),
        ("disk", _) => ("drive", "A drive had trouble reading or writing".into(), at(0)),
        ("Microsoft-Windows-Ntfs", _) => ("drive", "The file system on a drive is damaged".into(), "Windows can check the drive for errors.".into()),
        ("Microsoft-Windows-WindowsUpdateClient", _) => ("update", "A Windows update could not be installed".into(), format!("{} ({})", at(1), at(0))),
        ("Microsoft-Windows-Kernel-PnP", _) => ("driver", "A driver could not be loaded".into(), at(1)),
        ("Display", _) => ("driver", "The graphics driver stopped and recovered".into(), at(0)),
        _ => return None,
    };
    Some(LogEvent { ts, log: log.into(), source, event_id, category: category.into(), title, detail })
}

pub fn log_events(days: u32) -> Result<Vec<LogEvent>> {
    let days = days.clamp(1, 90);
    let mut v = read_log("System", SYSTEM_QUERY, days)?;
    v.extend(read_log("Application", CRASH_QUERY, days)?);
    v.extend(read_log("Application", HANG_QUERY, days)?);
    v.sort_by_key(|e| std::cmp::Reverse(e.ts));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_read_without_depending_on_the_language() {
        let x = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error' Guid='{a}'/><EventID>1000</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-30T10:00:00.1234567Z'/><EventRecordID>5</EventRecordID></System><EventData><Data Name='AppName'>game &amp; co.exe</Data><Data Name='AppVersion'>1.2</Data><Data>x</Data><Data>ntdll.dll</Data><Data/><Data>6</Data><Data>c0000005</Data></EventData></Event>";
        let e = parse_event(x, "Application").unwrap();
        assert_eq!((e.category.as_str(), e.title.as_str(), e.event_id), ("app_crash", "game & co.exe crashed", 1000));
        assert_eq!(e.detail, "Version 1.2, faulting module ntdll.dll, code c0000005");
        assert_eq!(e.ts, 1_798_624_800_123);
        let s = "<Event><System><Provider Name='Service Control Manager'/><EventID Qualifiers='49152'>7034</EventID><TimeCreated SystemTime='2026-12-30T10:00:00Z'/></System><EventData><Data Name='param1'>Tool Service</Data><Data Name='param2'>3</Data></EventData></Event>";
        assert_eq!(parse_event(s, "System").unwrap().title, "The service Tool Service ended unexpectedly");
        assert!(parse_event("<Event/>", "System").is_none() && parse_event("", "System").is_none());
    }

    #[test]
    fn states_that_are_not_known_are_not_called_healthy() {
        assert_eq!([Some("0"), Some("1"), Some("2"), Some("5"), None].map(drive_health), ["healthy", "warning", "critical", "unknown", "unsupported"]);
        assert_eq!(antivirus_state(397_568).0, "on");
        assert_eq!(antivirus_state(397_584).0, "attention");
        assert_eq!(antivirus_state(393_472).0, "off");
    }

    #[test]
    fn this_computer_can_be_read() {
        let h = hardware();
        assert!(h.edition.is_some() && h.security.len() >= 4, "{h:?}");
        log_events(30).unwrap();
    }
}
