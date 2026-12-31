//! Drives, hardware, protection and the reliability records that the system keeps.
use super::{
    super::system::*,
    startup::{group, small_text},
    *,
};
use serde_json::Value;

const LIMIT: Duration = Duration::from_secs(20);

/// Whether a mounted file system is storage that the user knows about.
fn is_user_volume(mount: &str, fs: &str) -> bool {
    if matches!(fs, "squashfs" | "devfs" | "autofs" | "nullfs" | "fuse.portal" | "fuse.gvfsd-fuse" | "ramfs" | "tmpfs" | "efivarfs") {
        return false;
    }
    let hidden = ["/System/Volumes/", "/private/", "/snap/", "/var/snap/", "/var/lib/", "/boot/efi", "/efi", "/dev", "/proc", "/sys"];
    let run = mount.starts_with("/run/") && !mount.starts_with("/run/media/");
    !run && !hidden.iter().any(|h| mount.starts_with(h))
}

pub fn volumes() -> Result<Vec<VolumeInfo>> {
    let d = sysinfo::Disks::new_with_refreshed_list().map_err(|e| Error::Unavailable("Drive information", e.to_string()))?;
    let mut v: Vec<VolumeInfo> = d
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| VolumeInfo {
            mount: d.mount_point().to_string_lossy().into_owned(),
            label: d.name().to_string_lossy().into_owned(),
            fs: d.file_system().to_string_lossy().into_owned(),
            total: d.total_space(),
            free: d.available_space(),
        })
        .filter(|v| is_user_volume(&v.mount, &v.fs))
        .collect();
    // One file system can be mounted in several places. The shortest path stands for all of them.
    v.sort_by(|a, b| (a.mount.len(), &a.mount).cmp(&(b.mount.len(), &b.mount)));
    let mut seen = std::collections::HashSet::new();
    v.retain(|v| seen.insert(if cfg!(target_os = "linux") { v.label.clone() } else { v.mount.clone() }));
    Ok(v)
}

fn p(name: &str, state: &str, detail: impl Into<String>) -> Protection {
    Protection { name: name.into(), state: state.into(), detail: detail.into() }
}

/// The first line of a small file that the kernel provides.
#[cfg(any(target_os = "linux", test))]
fn line(path: impl AsRef<Path>) -> Option<String> {
    let t = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&t).lines().next()?.trim().to_string()).filter(|s| !s.is_empty())
}

#[cfg(any(target_os = "linux", test))]
fn drives(sys: &Path) -> Vec<Drive> {
    let mut out = vec![];
    for e in std::fs::read_dir(sys.join("block")).into_iter().flatten().flatten() {
        let (d, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
        // Optical drives, and everything that is not a device of its own.
        if !d.join("device").exists() || name.starts_with("sr") {
            continue;
        }
        let size = line(d.join("size")).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) * 512;
        if size == 0 {
            continue;
        }
        let real = std::fs::canonicalize(&d).unwrap_or(d.clone()).to_string_lossy().into_owned();
        let bus = match () {
            _ if name.starts_with("nvme") => "NVMe",
            _ if name.starts_with("mmcblk") => "SD card",
            _ if name.starts_with("vd") || name.starts_with("xvd") => "Virtual",
            _ if real.contains("/usb") => "USB",
            _ if real.contains("/ata") => "SATA",
            _ => "Unknown",
        };
        let media = match line(d.join("queue/rotational")).as_deref() {
            Some("0") if bus != "Virtual" => "SSD",
            Some("1") if bus != "Virtual" => "Hard disk",
            _ => "Unknown",
        };
        // The drive tells its own health only to administrators.
        out.push(Drive { name: line(d.join("device/model")).unwrap_or(name), media: media.into(), bus: bus.into(), size, health: "unsupported".into() });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(any(target_os = "linux", test))]
fn battery(sys: &Path) -> Option<Battery> {
    std::fs::read_dir(sys.join("class/power_supply")).ok()?.flatten().map(|e| e.path()).find_map(|d| {
        // Mice and headphones report batteries too.
        if line(d.join("type")).as_deref() != Some("Battery") || line(d.join("scope")).as_deref() == Some("Device") {
            return None;
        }
        let n = |f: &str| line(d.join(f))?.parse::<f32>().ok().filter(|v| *v > 0.0);
        let wear = n("energy_full").zip(n("energy_full_design")).or(n("charge_full").zip(n("charge_full_design")));
        Some(Battery {
            percent: line(d.join("capacity")).and_then(|c| c.parse().ok()).filter(|c| *c <= 100),
            plugged_in: line(d.join("status")).is_some_and(|s| s != "Discharging"),
            capacity_pct: wear.map(|(now, new)| (now / new * 100.0).min(100.0)),
        })
    })
}

/// `lspci -mm`: address, class, vendor and device, each in quotes.
#[cfg(any(target_os = "linux", test))]
fn parse_lspci(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let q: Vec<&str> = l.split('"').collect();
            let class = *q.get(1)?;
            (class.contains("VGA") || class.contains("3D controller") || class.contains("Display controller")).then_some(())?;
            Some((l.split_whitespace().next()?.to_string(), format!("{} {}", q.get(3)?, q.get(5)?)))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn protection() -> Vec<Protection> {
    let mut out = vec![];
    let ufw = small_text(Path::new("/etc/ufw/ufw.conf")).map(|t| t.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")));
    let firewalld = find_tool("firewall-cmd").is_some() && matches!(tool("systemctl", &["is-active", "firewalld.service"], LIMIT), Ok((Some(0), _)));
    out.push(match (ufw, firewalld) {
        (_, true) => p("Firewall", "on", "firewalld is running."),
        (Some(true), _) => p("Firewall", "on", "ufw is turned on."),
        (Some(false), _) => p("Firewall", "off", "ufw is installed but turned off. Rules made in another way are visible only to administrators."),
        _ => p("Firewall", "unknown", "Neither ufw nor firewalld was found. Rules made in another way are visible only to administrators."),
    });
    out.push(match std::fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").ok().and_then(|b| b.get(4).copied()) {
        Some(1) => p("Secure Boot", "on", "Only trusted software can start before Linux."),
        Some(_) => p("Secure Boot", "off", "It can be turned on in the firmware settings of the computer."),
        None => p("Secure Boot", "unknown", "This computer does not report it. Older computers do not support it."),
    });
    out.push(match (line("/sys/fs/selinux/enforce").as_deref(), line("/sys/module/apparmor/parameters/enabled").as_deref()) {
        (Some("1"), _) => p("Program confinement", "on", "SELinux limits what programs may do."),
        (Some(_), _) => p("Program confinement", "attention", "SELinux only records violations and does not prevent them."),
        (_, Some("Y")) => p("Program confinement", "on", "AppArmor limits what some programs may do."),
        _ => p("Program confinement", "off", "Neither SELinux nor AppArmor is active."),
    });
    let encrypted = std::fs::read_dir("/sys/block").into_iter().flatten().flatten().any(|e| line(e.path().join("dm/uuid")).is_some_and(|u| u.starts_with("CRYPT-")));
    out.push(if encrypted { p("Drive encryption", "on", "At least one encrypted volume is in use.") } else { p("Drive encryption", "off", "No encrypted volume is in use.") });
    if let Some(t) = small_text(Path::new("/etc/apt/apt.conf.d/20auto-upgrades")) {
        let on = t.lines().any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\"") && !l.trim_start().starts_with("//"));
        out.push(if on { p("Automatic updates", "on", "Security updates are installed automatically.") } else { p("Automatic updates", "off", "Updates wait until you install them.") });
    }
    out
}

#[cfg(target_os = "linux")]
pub fn hardware() -> Hardware {
    let mut missing = vec!["Drive health: the drives tell it only to administrators.".to_string()];
    let sys = Path::new("/sys");
    let release = small_text(Path::new("/etc/os-release")).unwrap_or_default();
    let os = |k: &str| release.lines().find_map(|l| Some(l.strip_prefix(k)?.strip_prefix('=')?.trim_matches('"').to_string())).filter(|v| !v.is_empty());
    let dmi = |f: &str| line(sys.join("class/dmi/id").join(f));
    let graphics = match tool("lspci", &["-mm"], LIMIT) {
        Ok((_, t)) => parse_lspci(&t)
            .into_iter()
            .map(|(address, name)| {
                let at = if address.matches(':').count() == 1 { format!("0000:{address}") } else { address };
                let driver = std::fs::read_link(sys.join("bus/pci/devices").join(at).join("driver")).ok().and_then(|d| Some(d.file_name()?.to_string_lossy().into_owned()));
                let version = driver.as_ref().and_then(|d| line(sys.join("module").join(d).join("version")));
                (name, [driver, version].into_iter().flatten().collect::<Vec<_>>().join(" "))
            })
            .collect(),
        Err(e) => {
            missing.push(format!("Graphics: {e}"));
            vec![]
        }
    };
    if !std::fs::read_dir("/var/log/journal").into_iter().flatten().flatten().any(|d| std::fs::File::open(d.path().join("system.journal")).is_ok()) {
        missing.push("System journal: your account may read only its own records, so failures of the system can be missing here.".into());
    }
    Hardware {
        read_at: now_ms(),
        manufacturer: dmi("sys_vendor"),
        model: dmi("product_name"),
        edition: os("NAME"),
        release: os("VERSION").or_else(|| os("VERSION_ID")).or_else(|| os("BUILD_ID")),
        graphics,
        drives: drives(sys),
        battery: battery(sys),
        security: protection(),
        last_update: None,
        missing,
    }
}

// ------------------------------------------------------------------ macOS

/// The parts of `system_profiler -json` that are shown.
#[cfg(any(target_os = "macos", test))]
fn parse_profiler(v: &Value) -> Hardware {
    let text = |v: &Value, k: &str| v[k].as_str().map(String::from).filter(|s| !s.is_empty());
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let pc = list("SPHardwareDataType").first().cloned().unwrap_or_default();
    let mut drives = vec![];
    for (kind, bus) in [("SPNVMeDataType", "NVMe"), ("SPSerialATADataType", "SATA")] {
        for d in list(kind).iter().flat_map(|c| c["_items"].as_array().cloned().unwrap_or_default()) {
            let Some(size) = d["size_in_bytes"].as_u64() else { continue };
            drives.push(Drive {
                name: text(&d, "device_model").or_else(|| text(&d, "_name")).unwrap_or_else(|| "Drive".into()).trim().into(),
                media: if bus == "NVMe" || text(&d, "spsata_medium_type").is_some_and(|m| m.contains("Solid")) { "SSD" } else { "Hard disk" }.into(),
                bus: bus.into(),
                size,
                health: match d["smart_status"].as_str() {
                    Some("Verified") => "healthy",
                    Some(s) if s.contains("Fail") => "critical",
                    Some(_) => "unknown",
                    None => "unsupported",
                }
                .into(),
            });
        }
    }
    let wear = list("SPPowerDataType").iter().find_map(|x| text(&x["sppower_battery_health_info"], "sppower_battery_health_maximum_capacity")?.trim_end_matches('%').parse::<f32>().ok());
    Hardware {
        manufacturer: Some("Apple".into()),
        model: [text(&pc, "machine_name"), text(&pc, "machine_model").map(|m| format!("({m})"))].into_iter().flatten().reduce(|a, b| format!("{a} {b}")),
        graphics: list("SPDisplaysDataType").iter().filter_map(|g| Some((text(g, "sppci_model").or_else(|| text(g, "_name"))?, "part of macOS".into()))).collect(),
        drives,
        battery: wear.map(|w| Battery { capacity_pct: Some(w), ..Default::default() }),
        ..Default::default()
    }
}

/// `pmset -g batt`: percent, and whether the computer runs from its charger.
#[cfg(any(target_os = "macos", test))]
fn parse_pmset(text: &str) -> Option<(u8, bool)> {
    let l = text.lines().find(|l| l.contains("InternalBattery"))?;
    let pct = l.split('%').next()?.rsplit(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((pct, text.contains("'AC Power'")))
}

#[cfg(target_os = "macos")]
fn protection() -> Vec<Protection> {
    let ask = |t: &'static str, args: &[&str]| tool(t, args, LIMIT).map(|r| r.1.to_lowercase()).unwrap_or_default();
    let state = |name: &str, text: &str, on: &str, off: &str, yes: &str, no: &str| match () {
        _ if text.contains(off) => p(name, "off", no),
        _ if text.contains(on) => p(name, "on", yes),
        _ => p(name, "unknown", "macOS did not answer."),
    };
    vec![
        state("Firewall", &ask("socketfilterfw", &["--getglobalstate"]), "enabled", "disabled", "macOS checks incoming connections.", "You can turn it on in System Settings, Network."),
        state(
            "System Integrity Protection",
            &ask("csrutil", &["status"]),
            "enabled",
            "disabled",
            "Programs cannot change macOS itself.",
            "Programs with administrator rights can change macOS itself.",
        ),
        state("Gatekeeper", &ask("spctl", &["--status"]), "enabled", "disabled", "macOS checks where new programs come from.", "New programs start without a check of where they come from."),
        state("Drive encryption", &ask("fdesetup", &["status"]), "is on", "is off", "FileVault is on.", "FileVault is off. You can turn it on in System Settings, Privacy & Security."),
    ]
}

#[cfg(target_os = "macos")]
pub fn hardware() -> Hardware {
    let mut missing = vec![];
    let kinds = ["-json", "SPHardwareDataType", "SPDisplaysDataType", "SPNVMeDataType", "SPSerialATADataType", "SPPowerDataType"];
    let v = tool("system_profiler", &kinds, Duration::from_secs(45)).and_then(|r| Ok(serde_json::from_str::<Value>(&r.1)?));
    let mut h = v.map(|v| parse_profiler(&v)).unwrap_or_else(|e| {
        missing.push(format!("Hardware: {e}"));
        Hardware::default()
    });
    let power = tool("pmset", &["-g", "batt"], LIMIT).ok().and_then(|r| parse_pmset(&r.1));
    let wear = h.battery.take().and_then(|b| b.capacity_pct);
    h.battery = power.map(|(percent, plugged_in)| Battery { percent: Some(percent), plugged_in, capacity_pct: wear });
    let history = plist::Value::from_file("/Library/Receipts/InstallHistory.plist").ok();
    h.last_update = history
        .as_ref()
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let d = e.as_dictionary()?;
            d.get("processName")?.as_string()?.contains("softwareupdate").then_some(())?;
            let day = d.get("date")?.as_date()?.to_xml_format().get(..10)?.to_string();
            Some((format!("{} {}", d.get("displayName")?.as_string()?, d.get("displayVersion").and_then(|v| v.as_string()).unwrap_or("")).trim().to_string(), day))
        })
        .max_by(|a, b| a.1.cmp(&b.1));
    if h.drives.is_empty() {
        missing.push("Drive health: macOS did not report a built-in drive.".into());
    }
    h.edition = Some("macOS".into());
    h.release = sysinfo::System::os_version().ok();
    (h.read_at, h.security, h.missing) = (now_ms(), protection(), missing);
    h
}

// ------------------------------------------------------------------ reliability records

const CORE_DUMP: &str = "fc2e22bc6ee647b6b90729ab34a250b1";
const UNIT_FAILED: &str = "d9b373ed55a64feb8242e02dbe79a49c";
const START_FAILED: &str = "be02cf6855d2428ba40df7e9d022f03d";

/// One line of `journalctl -o json`.
fn parse_journal(l: &str) -> Option<LogEvent> {
    let v: Value = serde_json::from_str(l).ok()?;
    let text = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(|s| s.chars().take(300).collect::<String>());
    let ts = text("__REALTIME_TIMESTAMP")?.parse::<i64>().ok()? / 1000;
    let message = text("MESSAGE").unwrap_or_default();
    let (category, source, title, detail) = match text("MESSAGE_ID").as_deref() {
        Some(CORE_DUMP) => {
            let exe = text("COREDUMP_EXE").or_else(|| text("COREDUMP_COMM"))?;
            let signal = text("COREDUMP_SIGNAL_NAME").map_or(String::new(), |s| format!(", signal {s}"));
            ("app_crash", "systemd-coredump", format!("{} crashed", crate::platform::file_name(&exe)), format!("{exe}{signal}"))
        }
        Some(UNIT_FAILED | START_FAILED) => {
            let unit = text("UNIT").or_else(|| text("USER_UNIT"))?;
            ("service", "systemd", format!("The service {} failed", unit.trim_end_matches(".service")), message)
        }
        _ if text("_TRANSPORT").as_deref() != Some("kernel") => return None,
        _ if message.contains("Out of memory: Killed process") => {
            let name = message.split_once('(').and_then(|(_, r)| r.split(')').next()).unwrap_or("a program").to_string();
            ("memory", "kernel", format!("Linux ended {name} because the memory was full"), message)
        }
        _ if message.contains("I/O error, dev ") && !message.contains("dev loop") && !message.contains("dev sr") => ("drive", "kernel", "A drive had trouble reading or writing".into(), message),
        _ if message.contains("EXT4-fs error") || message.contains("XFS") && message.contains("orruption") || message.contains("BTRFS error") => {
            ("drive", "kernel", "The file system on a drive is damaged".into(), message)
        }
        _ if message.contains("[Hardware Error]") && message.contains("CPU") => ("hardware", "kernel", "The hardware reported an error".into(), message),
        _ => return None,
    };
    Some(LogEvent { ts, log: "Journal".into(), source: source.into(), event_id: 0, category: category.into(), title, detail })
}

/// The first line of a macOS crash report describes it.
fn parse_report(first: &str) -> Option<LogEvent> {
    let v: Value = serde_json::from_str(first).ok()?;
    let ts = chrono::DateTime::parse_from_str(v["timestamp"].as_str()?, "%Y-%m-%d %H:%M:%S%.f %z").ok()?.timestamp_millis();
    let name = v["app_name"].as_str().or(v["name"].as_str()).unwrap_or("A program");
    let (category, title, detail) = match v["bug_type"].as_str()? {
        "309" | "109" => ("app_crash", format!("{name} crashed"), format!("Version {}", v["app_version"].as_str().filter(|s| !s.is_empty()).unwrap_or("unknown"))),
        "210" => ("blue_screen", "macOS stopped because of a serious error".into(), "A report of a kernel panic was written.".into()),
        _ => return None,
    };
    Some(LogEvent { ts, log: "Crash reports".into(), source: "ReportCrash".into(), event_id: 0, category: category.into(), title, detail })
}

fn reports(dirs: &[PathBuf], since: Millis) -> Vec<LogEvent> {
    let mut out = vec![];
    for f in dirs.iter().flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "ips")) {
        let mut head = vec![];
        if std::fs::File::open(&f).is_ok_and(|f| f.take(16 * 1024).read_to_end(&mut head).is_ok()) {
            out.extend(parse_report(String::from_utf8_lossy(&head).lines().next().unwrap_or_default()).filter(|e| e.ts >= since));
        }
    }
    out
}

pub fn log_events(days: u32) -> Result<Vec<LogEvent>> {
    let days = days.clamp(1, 90);
    let mut v = if cfg!(target_os = "macos") {
        let mut dirs = vec![PathBuf::from("/Library/Logs/DiagnosticReports")];
        dirs.extend(home().map(|h| h.join("Library/Logs/DiagnosticReports")));
        reports(&dirs, now_ms() - i64::from(days) * 86_400_000)
    } else {
        let since = format!("--since=-{days}days");
        let read = |most: &str, matches: &[&str]| {
            let mut args = vec!["-o", "json", "-q", "-r", "--no-pager", "-n", most, &since];
            args.push("--output-fields=MESSAGE,MESSAGE_ID,UNIT,USER_UNIT,COREDUMP_EXE,COREDUMP_COMM,COREDUMP_SIGNAL_NAME,_TRANSPORT");
            args.extend(matches);
            tool("journalctl", &args, LIMIT).map(|r| r.1.lines().filter_map(parse_journal).collect::<Vec<_>>())
        };
        let ids = [CORE_DUMP, UNIT_FAILED, START_FAILED].map(|i| format!("MESSAGE_ID={i}"));
        let mut v = read("400", &ids.iter().map(String::as_str).collect::<Vec<_>>())?;
        v.extend(read("2000", &["_TRANSPORT=kernel", "PRIORITY=0", "PRIORITY=1", "PRIORITY=2", "PRIORITY=3"])?);
        v
    };
    v.sort_by_key(|e| std::cmp::Reverse(e.ts));
    // One failure of a service is recorded twice within moments, and a failing drive repeats itself many times a second.
    v.dedup_by(|a, b| a.title == b.title && a.category != "app_crash" && b.ts - a.ts < 2_000);
    Ok(v)
}

// ------------------------------------------------------------------ signatures

/// What `codesign` prints about a file, and whether it found the file unchanged.
#[cfg(any(target_os = "macos", test))]
pub fn parse_codesign(text: &str, intact: Option<bool>) -> Signature {
    let s = |status: &str, signer: Option<String>, detail: &str| Signature { status: status.into(), signer, detail: detail.into() };
    if text.contains("not signed at all") {
        return s("unsigned", None, "This file has no digital signature.");
    }
    let signer = text.lines().find_map(|l| l.strip_prefix("Authority=")).map(|a| a.split_once(": ").map_or(a, |(_, n)| n).to_string());
    match (signer, intact) {
        (_, Some(false)) => s("invalid", None, "The file has changed since it was signed, or its signature is not accepted."),
        (None, _) if text.contains("Signature=adhoc") || text.contains("adhoc") => s("unsigned", None, "The signature names no publisher (ad hoc)."),
        (Some(n), Some(true)) => s("valid", Some(n), "macOS confirmed the signature."),
        _ => s("unknown", None, "The signature could not be checked."),
    }
}

#[cfg(target_os = "macos")]
pub fn signature(path: &Path) -> Signature {
    let Some(f) = path.to_str().filter(|_| path.is_absolute()) else { return Signature { status: "unknown".into(), ..Default::default() } };
    let shown = tool_all("codesign", &["-d", "--verbose=2", f], LIMIT).map(|r| r.1).unwrap_or_default();
    let intact = if shown.contains("Authority=") { tool_all("codesign", &["--verify", f], LIMIT).ok().and_then(|r| Some(r.0? == 0)) } else { None };
    parse_codesign(&shown, intact)
}
#[cfg(target_os = "linux")]
pub fn signature(_: &Path) -> Signature {
    Signature { status: "unknown".into(), signer: None, detail: "Linux programs carry no signature of their own. The package they come from is signed instead.".into() }
}

/// Reads one group of an ini-like file, or nothing.
pub fn desktop_entry(p: &Path) -> std::collections::BTreeMap<String, String> {
    small_text(p).map(|t| group(&t, "Desktop Entry")).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_of_the_system_itself_are_left_out() {
        for m in ["/", "/home", "/media/me/usb", "/run/media/me/usb", "/Volumes/Data", "/boot"] {
            assert!(is_user_volume(m, "ext4"), "{m}");
        }
        for (m, f) in [("/snap/core/1", "squashfs"), ("/System/Volumes/VM", "apfs"), ("/run/user/1000/doc", "fuse.portal"), ("/boot/efi", "vfat"), ("/dev", "devfs")] {
            assert!(!is_user_volume(m, f), "{m}");
        }
        let v = volumes().unwrap();
        assert!(v.iter().any(|v| v.mount == "/" && v.free <= v.total), "{v:?}");
    }

    #[test]
    fn drives_and_batteries_come_from_the_kernel() {
        let d = tempfile::tempdir().unwrap();
        let put = |p: &str, t: &str| {
            let p = d.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        put("block/nvme0n1/device/model", "Fast SSD  \n");
        put("block/nvme0n1/size", "2000\n");
        put("block/nvme0n1/queue/rotational", "0\n");
        put("block/loop0/size", "2000\n");
        put("block/sdb/device/model", "Empty reader\n");
        put("block/sdb/size", "0\n");
        let v = drives(d.path());
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].name.as_str(), v[0].media.as_str(), v[0].size, v[0].health.as_str()), ("Fast SSD", "SSD", 1_024_000, "unsupported"));
        put("class/power_supply/mouse/type", "Battery\n");
        put("class/power_supply/mouse/scope", "Device\n");
        assert_eq!(battery(d.path()), None);
        for (f, t) in [("type", "Battery"), ("capacity", "80"), ("status", "Discharging"), ("energy_full", "45"), ("energy_full_design", "50")] {
            put(&format!("class/power_supply/BAT0/{f}"), t);
        }
        assert_eq!(battery(d.path()), Some(Battery { percent: Some(80), plugged_in: false, capacity_pct: Some(90.0) }));
    }

    #[test]
    fn records_of_the_journal_are_understood() {
        let line = |body: &str| parse_journal(&format!(r#"{{"__REALTIME_TIMESTAMP":"1700000000000000",{body}}}"#));
        let c = line(&format!(r#""MESSAGE_ID":"{CORE_DUMP}","COREDUMP_EXE":"/opt/game/game","COREDUMP_SIGNAL_NAME":"SIGSEGV","MESSAGE":"x""#)).unwrap();
        assert_eq!((c.ts, c.category.as_str(), c.title.as_str(), c.detail.as_str()), (1_700_000_000_000, "app_crash", "game crashed", "/opt/game/game, signal SIGSEGV"));
        assert_eq!(line(&format!(r#""MESSAGE_ID":"{UNIT_FAILED}","UNIT":"cups.service","MESSAGE":"failed""#)).unwrap().title, "The service cups failed");
        let k = |m: &str| line(&format!(r#""_TRANSPORT":"kernel","MESSAGE":"{m}""#)).map(|e| e.category);
        assert_eq!(k("Out of memory: Killed process 12 (chrome) total-vm:1kB"), Some("memory".into()));
        assert_eq!(k("I/O error, dev sda, sector 5 op 0x0:(READ)"), Some("drive".into()));
        assert_eq!(k("I/O error, dev sr0, sector 5"), None);
        assert_eq!(k("usb 1-1: device descriptor read/64, error -71"), None);
        assert!(line(r#""MESSAGE":"I/O error, dev sda, sector 5""#).is_none(), "only the kernel can report this");
        assert!(parse_journal("").is_none() && parse_journal("{}").is_none());
    }

    #[test]
    fn mac_reports_are_understood() {
        let e = parse_report(r#"{"app_name":"Tool","timestamp":"2026-12-30 10:00:00.00 +0100","app_version":"1.2","bug_type":"309"}"#).unwrap();
        assert_eq!((e.title.as_str(), e.detail.as_str(), e.ts), ("Tool crashed", "Version 1.2", 1_798_621_200_000));
        assert!(parse_report(r#"{"timestamp":"2026-12-30 10:00:00.00 +0100","bug_type":"288"}"#).is_none());
        assert_eq!(parse_pmset("Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123)\t95%; discharging; 4:10 remaining present: true\n"), Some((95, false)));
        assert_eq!(parse_pmset("Now drawing from 'AC Power'\n"), None);
        let h = parse_profiler(&serde_json::json!({
            "SPHardwareDataType": [{ "machine_name": "MacBook Pro", "machine_model": "Mac15,3" }],
            "SPDisplaysDataType": [{ "sppci_model": "Apple M3" }],
            "SPNVMeDataType": [{ "_items": [{ "_name": "APPLE SSD", "size_in_bytes": 1000, "smart_status": "Verified" }] }],
            "SPPowerDataType": [{ "sppower_battery_health_info": { "sppower_battery_health_maximum_capacity": "93%" } }],
        }));
        assert_eq!((h.model.as_deref(), h.graphics[0].0.as_str(), h.drives[0].health.as_str(), h.battery.unwrap().capacity_pct), (Some("MacBook Pro (Mac15,3)"), "Apple M3", "healthy", Some(93.0)));
    }

    #[test]
    fn signatures_need_a_publisher_and_an_unchanged_file() {
        let signed = "Identifier=x\nAuthority=Developer ID Application: Tool Inc (ABC)\nAuthority=Apple Root CA\n";
        let v = parse_codesign(signed, Some(true));
        assert_eq!((v.status.as_str(), v.signer.as_deref()), ("valid", Some("Tool Inc (ABC)")));
        assert_eq!(parse_codesign(signed, Some(false)).status, "invalid");
        assert_eq!(parse_codesign(signed, None).status, "unknown");
        assert_eq!(parse_codesign("Signature=adhoc\n", None).status, "unsigned");
        assert_eq!(parse_codesign("x: code object is not signed at all", None).status, "unsigned");
    }

    #[test]
    fn this_computer_can_be_read() {
        let h = hardware();
        assert!(h.security.len() >= 4 && h.release.is_some(), "{h:?}");
        assert_eq!(
            parse_lspci("00:02.0 \"VGA compatible controller\" \"Intel\" \"UHD 620\" -r07 \"Dell\" \"x\"\n00:1f.3 \"Audio device\" \"Intel\" \"y\"\n"),
            [("00:02.0".to_string(), "Intel UHD 620".to_string())]
        );
        log_events(30).unwrap();
    }
}
