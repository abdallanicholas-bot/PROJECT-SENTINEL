//! Installed applications: uninstall registry, Store packages and developer tools on PATH.
use super::{sigs, win::*};
use crate::model::*;
use std::{collections::HashSet, path::Path};
use winreg::{enums::*, RegKey, HKEY};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

/// Raw values of one uninstall entry, separated from registry access so parsing can be tested.
#[derive(Debug, Default, Clone)]
pub struct UninstallEntry {
    pub key: String,
    pub display_name: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub location: Option<String>,
    pub date: Option<String>,
    pub icon: Option<String>,
    pub uninstall: Option<String>,
    pub size_kb: Option<u32>,
    pub system_component: bool,
    pub parent: Option<String>,
}

fn clean(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().trim_matches('\0').trim().to_string()).filter(|s| !s.is_empty())
}

/// `20250301` becomes `2025-03-01`; other formats are locale dependent, so they are dropped.
pub fn install_date(s: &str) -> Option<String> {
    chrono::NaiveDate::parse_from_str(s.trim(), "%Y%m%d").ok().filter(|_| s.trim().len() == 8).map(|d| d.to_string())
}

pub fn from_uninstall(e: UninstallEntry) -> Option<Application> {
    let name = clean(e.display_name)?;
    // Patches belong to a parent product.
    if clean(e.parent).is_some() {
        return None;
    }
    let mut exes = vec![];
    if let Some(icon) = clean(e.icon) {
        let p = icon.rsplit_once(',').map_or(icon.as_str(), |(a, b)| if b.trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) { a } else { &icon });
        let p = expand_env(p.trim().trim_matches('"'));
        let low = p.to_lowercase();
        if low.ends_with(".exe") && !low.contains("unins") && !low.contains(r"\installer\") && Path::new(&p).is_absolute() {
            exes.push(p);
        }
    }
    let mut location = clean(e.location).map(|l| expand_env(l.trim_matches('"')).trim_end_matches('\\').to_string()).filter(|l| Path::new(l).is_absolute() && l.len() > 3);
    let mut notes = vec![];
    if location.is_none() {
        location = exes.first().and_then(|x| Path::new(x).parent()).map(|p| p.to_string_lossy().into_owned()).filter(|p| p.len() > 3 && !p.to_lowercase().contains(r"\windows\"));
    }
    if let Some(l) = &location {
        if !Path::new(l).exists() {
            notes.push("The registered installation folder no longer exists. This may be a leftover entry.".to_string());
        }
    }
    if clean(e.uninstall).is_none() && !e.system_component {
        notes.push("No uninstaller is registered.".into());
    }
    Some(Application {
        key: format!("desktop:{}", e.key.to_lowercase()),
        name,
        publisher: clean(e.publisher),
        version: clean(e.version),
        install_location: location,
        install_date: e.date.as_deref().and_then(install_date),
        source: "desktop".into(),
        executables: exes,
        size: e.size_kb.map(|k| u64::from(k) * 1024),
        notes,
        system_component: e.system_component,
        ..Default::default()
    })
}

fn registry(root: HKEY, path: &str) -> Vec<Application> {
    let Ok(base) = RegKey::predef(root).open_subkey(path) else { return vec![] };
    base.enum_keys()
        .flatten()
        .filter_map(|key| {
            let k = base.open_subkey(&key).ok()?;
            let s = |n: &str| k.get_value::<String, _>(n).ok();
            from_uninstall(UninstallEntry {
                display_name: s("DisplayName"),
                publisher: s("Publisher"),
                version: s("DisplayVersion"),
                location: s("InstallLocation"),
                date: s("InstallDate"),
                icon: s("DisplayIcon"),
                uninstall: s("UninstallString").or_else(|| s("QuietUninstallString")),
                size_kb: k.get_value::<u32, _>("EstimatedSize").ok(),
                system_component: k.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1,
                parent: s("ParentKeyName"),
                key,
            })
        })
        .collect()
}

fn store_packages() -> Vec<Application> {
    use ::windows::{core::HSTRING, Management::Deployment::PackageManager, Win32::System::Com::*};
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
    let run = || -> ::windows::core::Result<Vec<Application>> {
        let pm = PackageManager::new()?;
        let mut out = vec![];
        for p in pm.FindPackagesByUserSecurityId(&HSTRING::new())? {
            if p.IsFramework().unwrap_or(false) || p.IsResourcePackage().unwrap_or(false) {
                continue;
            }
            let Ok(id) = p.Id() else { continue };
            let raw = id.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
            let name = p.DisplayName().map(|s| s.to_string_lossy()).ok().filter(|s| !s.is_empty() && !s.starts_with("ms-resource")).unwrap_or_else(|| raw.clone());
            let location = p.InstalledPath().ok().map(|s| s.to_string_lossy()).filter(|s| !s.is_empty());
            out.push(Application {
                key: format!("store:{}", id.FamilyName()?.to_string_lossy().to_lowercase()),
                name,
                publisher: p.PublisherDisplayName().ok().map(|s| s.to_string_lossy()).filter(|s| !s.is_empty() && !s.starts_with("ms-resource")),
                version: id.Version().ok().map(|v| format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision)),
                system_component: location.as_deref().is_some_and(|l| l.to_lowercase().contains(r"\windows\")),
                install_location: location,
                source: "store".into(),
                ..Default::default()
            });
        }
        Ok(out)
    };
    run().unwrap_or_default()
}

const TOOLS: &[(&str, &str)] = &[
    ("git.exe", "Git"),
    ("node.exe", "Node.js"),
    ("python.exe", "Python"),
    ("java.exe", "Java"),
    ("go.exe", "Go"),
    ("rustc.exe", "Rust"),
    ("dotnet.exe", ".NET"),
    ("docker.exe", "Docker CLI"),
    ("pwsh.exe", "PowerShell"),
    ("ffmpeg.exe", "FFmpeg"),
    ("cmake.exe", "CMake"),
    ("gcc.exe", "GCC"),
    ("php.exe", "PHP"),
    ("ruby.exe", "Ruby"),
    ("deno.exe", "Deno"),
    ("bun.exe", "Bun"),
    ("kubectl.exe", "kubectl"),
    ("terraform.exe", "Terraform"),
];

/// Developer tools found on PATH. Versions come from file resources: nothing is executed.
fn tools(known: &[Application]) -> Vec<Application> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        for (exe, name) in TOOLS {
            let p = dir.join(exe);
            let Ok(meta) = std::fs::metadata(&p) else { continue };
            // Zero-length files are Store redirect stubs, not installed tools.
            if meta.len() == 0 || !seen.insert(*exe) {
                continue;
            }
            let low = p.to_string_lossy().to_lowercase();
            let covered = known.iter().any(|a| a.install_location.as_ref().is_some_and(|l| low.starts_with(&(l.to_lowercase() + "\\"))));
            if covered {
                continue;
            }
            let d = sigs::version_info(&p);
            out.push(Application {
                key: format!("tool:{}", exe.trim_end_matches(".exe")),
                name: name.to_string(),
                publisher: d.company,
                notes: if d.version.is_none() { vec!["This file does not state its version. Sentinel does not run tools to ask them.".into()] } else { vec![] },
                version: d.version,
                install_location: p.parent().map(|p| p.to_string_lossy().into_owned()),
                source: "tool".into(),
                executables: vec![p.to_string_lossy().into_owned()],
                ..Default::default()
            });
        }
    }
    out
}

/// Merges entries that describe the same installation and notes likely duplicates.
pub fn consolidate(apps: Vec<Application>) -> Vec<Application> {
    let mut out: Vec<Application> = vec![];
    for a in apps {
        match out.iter_mut().find(|b| b.name.eq_ignore_ascii_case(&a.name) && b.version == a.version && b.source == a.source) {
            Some(b) => {
                b.install_location = b.install_location.take().or(a.install_location);
                b.publisher = b.publisher.take().or(a.publisher);
                b.system_component &= a.system_component;
            }
            None => out.push(a),
        }
    }
    let keys: Vec<(String, Option<String>)> = out.iter().map(|a| (base_name(&a.name), a.version.clone())).collect();
    for i in 0..out.len() {
        let others: Vec<String> = keys
            .iter()
            .enumerate()
            .filter(|(j, k)| *j != i && !out[i].system_component && k.0 == keys[i].0 && k.1 != keys[i].1 && out[*j].source == out[i].source)
            .filter_map(|(_, k)| k.1.clone())
            .collect();
        if !others.is_empty() {
            out[i].notes.push(format!("Other installed versions with the same name: {}. Side-by-side versions can be intentional.", others.join(", ")));
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// Name without version numbers and architecture, so `Foo 1.2 (x64)` equals `Foo 1.3 (x64)`.
pub fn base_name(name: &str) -> String {
    name.to_lowercase()
        .split(|c: char| c.is_whitespace() || "()-_,".contains(c))
        .filter(|w| !w.is_empty() && !w.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn discover() -> Vec<Application> {
    let mut apps = registry(HKEY_LOCAL_MACHINE, UNINSTALL);
    apps.extend(registry(HKEY_LOCAL_MACHINE, UNINSTALL_32));
    apps.extend(registry(HKEY_CURRENT_USER, UNINSTALL));
    apps.extend(store_packages());
    let t = tools(&apps);
    apps.extend(t);
    consolidate(apps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, version: &str) -> UninstallEntry {
        UninstallEntry { key: format!("{name}{version}"), display_name: Some(name.into()), version: Some(version.into()), uninstall: Some("u".into()), ..Default::default() }
    }

    #[test]
    fn uninstall_entries_are_parsed() {
        let a = from_uninstall(UninstallEntry { icon: Some(r#""C:\Apps\Foo\foo.exe",0"#.into()), date: Some("20250301".into()), size_kb: Some(2), ..entry(" Foo ", "1.0") }).unwrap();
        assert_eq!(a.name, "Foo");
        assert_eq!(a.executables, [r"C:\Apps\Foo\foo.exe"]);
        assert_eq!(a.install_location.as_deref(), Some(r"C:\Apps\Foo"));
        assert_eq!(a.install_date.as_deref(), Some("2025-03-01"));
        assert_eq!(a.size, Some(2048));
        assert!(a.notes[0].contains("no longer exists"));
    }

    #[test]
    fn patches_and_nameless_entries_are_skipped() {
        assert!(from_uninstall(UninstallEntry { parent: Some("Office".into()), ..entry("KB1", "1") }).is_none());
        assert!(from_uninstall(UninstallEntry { display_name: Some("  ".into()), ..entry("x", "1") }).is_none());
    }

    #[test]
    fn dates_in_other_formats_are_not_guessed() {
        assert_eq!(install_date("3/4/2025"), None);
        assert_eq!(install_date("20251301"), None);
    }

    #[test]
    fn duplicates_merge_and_side_by_side_versions_are_noted() {
        let v: Vec<_> = [entry("Foo 1.0", "1.0"), entry("Foo 1.0", "1.0"), entry("Foo 2.0", "2.0"), entry("Bar", "1.0")].into_iter().filter_map(from_uninstall).collect();
        let c = consolidate(v);
        assert_eq!(c.len(), 3);
        assert!(c.iter().find(|a| a.name == "Foo 1.0").unwrap().notes.iter().any(|n| n.contains("2.0")));
        assert!(c.iter().find(|a| a.name == "Bar").unwrap().notes.is_empty());
    }

    #[test]
    fn live_discovery_finds_software() {
        let a = discover();
        assert!(a.iter().any(|a| a.source == "desktop"), "expected at least one desktop application");
        assert!(a.iter().any(|a| a.source == "store"), "expected at least one Store package");
        let keys: HashSet<_> = a.iter().map(|a| &a.key).collect();
        assert_eq!(keys.len(), a.len(), "keys are unique");
    }
}
