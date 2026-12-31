//! Available updates, as reported by the Windows Package Manager (winget).
//! Reading the list changes nothing. Installing an update is an action that the user confirms, see [`crate::actions`].
use super::version;
#[cfg(windows)]
use crate::collect::win::env_dir;
use crate::{
    error::{Error, Result},
    model::*,
    platform::PACKAGES,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
#[cfg(windows)]
use std::{
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    time::Instant,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub name: String,
    pub id: String,
    pub installed: String,
    pub available: String,
    pub app_key: Option<String>,
    /// False when winget does not know the installed version, so the update may already be present.
    pub certain: bool,
}

fn is_rule(l: &str) -> bool {
    l.len() > 20 && l.chars().all(|c| c == '-')
}

/// Parses winget's table. Column positions come from the header, whatever its language.
pub fn parse(text: &str) -> Vec<UpdateInfo> {
    let lines: Vec<&str> = text.split(['\n', '\r']).map(|l| l.trim_end()).filter(|l| !l.trim().is_empty()).collect();
    let mut out: Vec<UpdateInfo> = vec![];
    let mut starts: Vec<usize> = vec![];
    for (i, line) in lines.iter().enumerate() {
        if is_rule(line) {
            let head: Vec<char> = if i > 0 { lines[i - 1].chars().collect() } else { vec![] };
            starts = (0..head.len()).filter(|&c| !head[c].is_whitespace() && (c == 0 || head[c - 1].is_whitespace())).collect();
            continue;
        }
        // Rows only follow a header; a header itself is recognised by the rule below it.
        if starts.len() < 4 || lines.get(i + 1).is_some_and(|l| is_rule(l)) {
            continue;
        }
        let row: Vec<char> = line.chars().collect();
        let col = |n: usize| -> String {
            let (a, b) = (starts[n].min(row.len()), starts.get(n + 1).copied().unwrap_or(row.len()).min(row.len()));
            row[a..b].iter().collect::<String>().trim().to_string()
        };
        let (name, id, installed, available) = (col(0), col(1), col(2), col(3));
        // Summary lines do not have a package id and an available version.
        if name.is_empty() || id.is_empty() || id.contains(' ') || !version::is_known(Some(&available)) {
            continue;
        }
        let certain = version::is_older(&installed, &available);
        if !certain && version::is_known(Some(&installed)) {
            continue;
        }
        if !out.iter().any(|u| u.id == id && u.installed == installed) {
            out.push(UpdateInfo { name, id, installed, available, app_key: None, certain });
        }
    }
    out
}

/// Links updates to installed applications. winget may shorten long names with an ellipsis.
pub fn link(updates: &mut [UpdateInfo], apps: &[Application]) {
    for u in updates {
        // Packages of Linux and Homebrew have a name that the inventory uses too.
        let package = |a: &&Application| ["pkg", "brew"].iter().any(|k| a.key.strip_prefix(&format!("{k}:{}", u.id)).is_some_and(|r| r.is_empty() || r.starts_with([':', '@'])));
        if let Some(a) = apps.iter().find(package) {
            u.app_key = Some(a.key.clone());
            continue;
        }
        let n = u.name.to_lowercase();
        let cut = n.strip_suffix('…').map(|s| s.trim_end().to_string());
        let same_name = |a: &&Application| {
            let an = a.name.to_lowercase();
            cut.as_ref().map_or(an == n, |c| an.starts_with(c.as_str()))
        };
        let same_version = |a: &&Application| a.version.as_deref().is_some_and(|v| version::compare(v, &u.installed) == Some(std::cmp::Ordering::Equal));
        u.app_key = apps.iter().filter(same_name).find(same_version).or_else(|| apps.iter().find(same_name)).map(|a| a.key.clone());
    }
}

#[cfg(windows)]
pub fn winget_path() -> Option<std::path::PathBuf> {
    // The fixed per-user alias location: PATH is not searched, so nothing can stand in for it.
    env_dir("LOCALAPPDATA").map(|d| d.join(r"Microsoft\WindowsApps\winget.exe")).filter(|p| std::fs::symlink_metadata(p).is_ok())
}

/// Runs winget with separate arguments and returns its exit code and output.
#[cfg(windows)]
pub fn run(args: &[&str], limit: Duration) -> Result<(Option<i32>, String)> {
    let exe = winget_path().ok_or_else(|| Error::Unavailable("Windows Package Manager", "winget is not installed. It is part of App Installer in the Microsoft Store.".into()))?;
    let mut child = Command::new(exe).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).creation_flags(0x0800_0000).spawn()?;
    let mut pipe = child.stdout.take().ok_or_else(|| Error::Unavailable("Windows Package Manager", "no output".into()))?;
    let reader = std::thread::spawn(move || {
        let mut buf = vec![];
        let _ = std::io::Read::read_to_end(&mut pipe, &mut buf);
        buf
    });
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Unavailable("Windows Package Manager", format!("it did not finish within {} minutes", limit.as_secs() / 60)));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let text = String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned();
    Ok((status.code(), text))
}

/// `apt list --upgradable`: `name/source version arch [upgradable from: version]`.
#[cfg(any(unix, test))]
fn parse_apt(text: &str) -> Vec<UpdateInfo> {
    text.lines()
        .filter_map(|l| {
            let (name, rest) = l.split_once('/')?;
            let available = rest.split_whitespace().nth(1)?;
            let installed = rest.split_once("[upgradable from: ")?.1.trim_end_matches(']');
            Some(UpdateInfo { name: name.into(), id: name.into(), installed: installed.into(), available: available.into(), app_key: None, certain: true })
        })
        .collect()
}

/// `brew outdated --json=v2`
#[cfg(any(unix, test))]
fn parse_brew(text: &str) -> Result<Vec<UpdateInfo>> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    let all = ["formulae", "casks"].iter().flat_map(|k| v[k].as_array().cloned().unwrap_or_default());
    Ok(all
        .filter_map(|p| {
            let name = p["name"].as_str()?.to_string();
            let installed = p["installed_versions"].as_array().and_then(|v| v.last()).or(Some(&p["installed_versions"])).and_then(|v| v.as_str())?;
            Some(UpdateInfo { id: name.clone(), name, installed: installed.into(), available: p["current_version"].as_str()?.into(), app_key: None, certain: true })
        })
        .collect())
}

/// Reads the list that the package manager already has. It downloads nothing and changes nothing.
#[cfg(unix)]
pub fn check() -> Result<Vec<UpdateInfo>> {
    use crate::collect::unix::{find_tool, tool};
    let limit = Duration::from_secs(120);
    let failed = |name: &str, code: Option<i32>| Error::Unavailable(PACKAGES, format!("{name} ended with code {}", code.map_or("unknown".into(), |c| c.to_string())));
    if find_tool("brew").is_some() {
        return match tool("brew", &["outdated", "--json=v2"], limit)? {
            // Code 1 means that something is outdated.
            (Some(0 | 1), t) => parse_brew(&t),
            (code, _) => Err(failed("brew", code)),
        };
    }
    if find_tool("apt").is_some() {
        return match tool("apt", &["list", "--upgradable"], limit)? {
            (Some(0), t) => Ok(parse_apt(&t)),
            (code, _) => Err(failed("apt", code)),
        };
    }
    Err(Error::Unavailable(
        PACKAGES,
        if cfg!(target_os = "macos") {
            "Homebrew is not installed. The App Store and the programs themselves show their own updates."
        } else {
            "Sentinel can read updates only from apt and Homebrew. Use the update tool of your distribution."
        }
        .into(),
    ))
}

#[cfg(windows)]
pub fn check() -> Result<Vec<UpdateInfo>> {
    let (code, text) = run(&["upgrade", "--include-unknown", "--disable-interactivity", "--source", "winget"], Duration::from_secs(120))?;
    let v = parse(&text);
    // This exit code means "no applicable update", which is good news rather than a failure.
    let none = code == Some(0x8A15002Bu32 as i32);
    if v.is_empty() && code != Some(0) && !none {
        let last: String = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no details").chars().take(200).collect();
        return Err(Error::Unavailable("Windows Package Manager", format!("{last}. If it asks you to accept source terms, run \"winget upgrade\" once in a terminal.")));
    }
    Ok(v)
}

pub fn finding(app: &Application, u: &UpdateInfo) -> Finding {
    Finding::new(format!("update:{}", app.key), Module::Software, "outdated", format!("An update is available for {}", app.name))
        .explain(format!("Version {} is installed and {} is available.", u.installed, u.available), "Updates often fix security problems and errors. Nothing is installed until you choose to.")
        .evidence(vec![format!("{PACKAGES} lists {} {}", u.id, u.available)])
        .rate(Severity::Low, if u.certain { Confidence::High } else { Confidence::Low }, Basis::Observed, 0.6)
        .steps(&[
            "Review and install the update here, update from inside the application, or use the vendor's website.",
            &format!("Advanced: run \"winget upgrade --id {} --exact\" in a terminal.", u.id),
        ])
        .app(&app.key, &app.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_of_other_package_managers_are_understood() {
        let apt = parse_apt("Listing... Done\nfirefox/stable-security 140.1-1 amd64 [upgradable from: 139.0-1]\nbroken line\n");
        assert_eq!(apt.iter().map(|u| (u.id.as_str(), u.installed.as_str(), u.available.as_str())).collect::<Vec<_>>(), [("firefox", "139.0-1", "140.1-1")]);
        let brew = parse_brew(
            r#"{"formulae":[{"name":"git","installed_versions":["2.1","2.2"],"current_version":"2.3"}],"casks":[{"name":"vlc","installed_versions":"3.0","current_version":"3.1"},{"name":"odd"}]}"#,
        )
        .unwrap();
        assert_eq!(brew.iter().map(|u| (u.id.as_str(), u.installed.as_str(), u.available.as_str())).collect::<Vec<_>>(), [("git", "2.2", "2.3"), ("vlc", "3.0", "3.1")]);
        assert!(parse_brew("no json").is_err());
        let app = |key: &str| Application { key: key.into(), name: "x".into(), ..Default::default() };
        let mut u = apt;
        link(&mut u, &[app("pkg:firefox-esr"), app("pkg:firefox")]);
        assert_eq!(u[0].app_key.as_deref(), Some("pkg:firefox"));
    }

    const OUT: &str = "\r   - \r\r\nName                    Id                  Version       Available  Source\r\r\n-----------------------------------------------------------------------------\r\r\nRoblox Player for Nick  Roblox.Roblox       Unknown       0.747      winget\r\r\nSABnzbd 5.1.3           SABnzbdTeam.SABnzbd 5.1.3         5.2.0      winget\r\r\nUbisoft Connect         Ubisoft.Connect     < 175.4       175.4      winget\r\r\nVery long application … Foo.Long            1.0           1.1        winget\r\r\n22 upgrades available.\r\n";

    #[test]
    fn table_is_parsed_and_uncertain_rows_are_marked() {
        let v = parse(OUT);
        assert_eq!(v.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(), ["Roblox.Roblox", "SABnzbdTeam.SABnzbd", "Ubisoft.Connect", "Foo.Long"]);
        assert_eq!((v[1].installed.as_str(), v[1].available.as_str(), v[1].certain), ("5.1.3", "5.2.0", true));
        assert!(!v[0].certain && !v[2].certain);
        assert!(parse("No installed package found matching input criteria.").is_empty());
    }

    #[test]
    fn updates_link_to_the_right_installed_version() {
        let mut v = parse(OUT);
        let a = |k: &str, n: &str, ver: &str| Application { key: k.into(), name: n.into(), version: Some(ver.into()), ..Default::default() };
        link(&mut v, &[a("old", "SABnzbd 5.1.3", "4.0"), a("sab", "SABnzbd 5.1.3", "5.1.3"), a("long", "Very long application name", "1.0")]);
        assert_eq!(v[1].app_key.as_deref(), Some("sab"));
        assert_eq!(v[3].app_key.as_deref(), Some("long"));
        assert_eq!(v[0].app_key, None);
    }
}
