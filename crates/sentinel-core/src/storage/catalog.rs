//! The approved cleanup categories. Cleanup can only ever touch files that match one of these
//! rules; there is no way to add a location at run time.
use super::safety::{self, is_link, KnownDirs};
use crate::{model::Severity, settings::Settings};
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub id: String,
    pub app: String,
    /// `temporary`, `cache`, `package_cache`, `log` or `crash_dump`.
    pub category: String,
    pub title: String,
    pub root: PathBuf,
    pub reason: String,
    pub consequence: String,
    pub risk: Severity,
    pub min_age_days: u32,
    /// Only files with these extensions, if any are listed.
    pub extensions: Vec<String>,
    /// The application created this folder purely as a cache.
    pub cache_owned: bool,
    /// Programs that must be closed first.
    pub processes: Vec<String>,
    /// Folder names below the root that are left alone.
    pub skip: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    #[serde(flatten)]
    pub rule: Rule,
    pub files: u64,
    pub size: u64,
    pub reversible: bool,
    /// Set when a program has to be closed first.
    pub blocked_by: Option<String>,
    /// Folders or files that could not be read, so the total may be too low.
    pub unreadable: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
}

fn rule(id: String, app: &str, category: &str, title: String, root: PathBuf) -> Rule {
    let (reason, consequence) = match category {
        "temporary" => ("Programs leave temporary files behind when they close unexpectedly or are updated.", "None expected. Files that are in use or recent are left alone."),
        "cache" => ("Copies of data that the application can download or create again.", "The application may load more slowly the first time, and it will build the cache again."),
        "package_cache" => ("Downloaded packages kept to speed up future installs.", "Future installs download these packages again, which needs an internet connection."),
        "log" => ("Old diagnostic logs that the application no longer needs.", "Older log entries will not be available if you need to troubleshoot this application."),
        _ => ("Memory snapshots saved when a program crashed.", "Developers cannot use these snapshots to diagnose past crashes."),
    };
    Rule {
        id,
        app: app.into(),
        category: category.into(),
        title,
        root,
        reason: reason.into(),
        consequence: consequence.into(),
        risk: if category == "temporary" { Severity::Low } else { Severity::Info },
        min_age_days: 0,
        extensions: vec![],
        cache_owned: matches!(category, "cache" | "package_cache"),
        processes: vec![],
        skip: vec![],
    }
}

fn subdirs(p: &Path) -> Vec<PathBuf> {
    fs::read_dir(p).into_iter().flatten().flatten().filter(|e| e.metadata().is_ok_and(|m| m.is_dir() && !is_link(&m))).map(|e| e.path()).collect()
}

/// The Chromium cache folders inside each profile of a browser.
fn chromium(out: &mut Vec<Rule>, base: &Path, app: &str, folders: &[&str], processes: &[&str]) {
    for p in subdirs(base) {
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if name != "Default" && !name.starts_with("Profile ") {
            continue;
        }
        for c in folders {
            let id = format!("{}:{name}:{c}", processes[0]);
            out.push(Rule { processes: processes.iter().map(|p| p.to_string()).collect(), ..rule(id, app, "cache", format!("{app} {} ({name})", c.to_lowercase()), p.join(c)) });
        }
    }
}

/// Linux and macOS keep the same caches in other places. Nothing outside the folders of the user is ever listed.
#[cfg(unix)]
pub fn rules(d: &KnownDirs, s: &Settings) -> Vec<Rule> {
    let mac = cfg!(target_os = "macos");
    let pick = |linux: &'static str, macos: &'static str| if mac { macos } else { linux };
    let mut out = vec![];
    for (app, dir, processes) in [
        ("Google Chrome", pick("google-chrome", "Google/Chrome"), &["chrome", "Google Chrome"][..]),
        ("Microsoft Edge", pick("microsoft-edge", "Microsoft Edge"), &["msedge", "Microsoft Edge"]),
        ("Brave", "BraveSoftware/Brave-Browser", &["brave", "Brave Browser"]),
        ("Vivaldi", pick("vivaldi", "Vivaldi"), &["vivaldi-bin", "vivaldi"]),
        ("Chromium", pick("chromium", "Chromium"), &["chromium", "chromium-browser"]),
    ] {
        chromium(&mut out, &d.local.join(dir), app, &["Cache", "Code Cache"], processes);
        // Graphics data stays in the profile itself.
        chromium(&mut out, &d.roaming.join(dir), app, &["GPUCache"], processes);
    }
    for p in subdirs(&d.local.join(pick("mozilla/firefox", "Firefox/Profiles"))) {
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        out.push(Rule { processes: vec!["firefox".into(), "firefox-bin".into()], ..rule(format!("firefox:{name}"), "Mozilla Firefox", "cache", "Mozilla Firefox cache".into(), p.join("cache2")) });
    }
    for (app, dir, processes) in [
        ("Discord", "discord", &["Discord"][..]),
        ("Slack", "Slack", &["slack"]),
        ("Visual Studio Code", "Code", &["code", "Electron", "Code Helper"]),
        ("Postman", "Postman", &["postman"]),
        ("Notion", "Notion", &["notion"]),
        ("Obsidian", "obsidian", &["obsidian"]),
        ("GitHub Desktop", "GitHub Desktop", &["GitHub Desktop"]),
    ] {
        for c in ["Cache", "Code Cache", "GPUCache"] {
            let id = format!("{}:{c}", processes[0].to_lowercase());
            out.push(Rule { processes: processes.iter().map(|p| p.to_string()).collect(), ..rule(id, app, "cache", format!("{app} {}", c.to_lowercase()), d.roaming.join(dir).join(c)) });
        }
    }
    for (id, app, dir) in [("vscode-logs", "Visual Studio Code", "Code/logs"), ("discord-logs", "Discord", "discord/logs"), ("slack-logs", "Slack", "Slack/logs")] {
        out.push(Rule { min_age_days: s.log_min_age_days, extensions: vec!["log".into(), "old".into()], ..rule(id.into(), app, "log", format!("Old {app} logs"), d.roaming.join(dir)) });
    }
    for (id, app, dir, processes) in [
        ("pip-http", "pip (Python)", "pip/http-v2", &["python3", "pip", "pip3"][..]),
        ("pip-http-old", "pip (Python)", "pip/http", &["python3", "pip", "pip3"]),
        ("yarn", "Yarn", pick("yarn/v6", "Yarn/v6"), &["node"]),
        ("homebrew", "Homebrew", "Homebrew/downloads", &["brew", "ruby"]),
    ] {
        out.push(Rule { processes: processes.iter().map(|p| p.to_string()).collect(), ..rule(id.into(), app, "package_cache", format!("{app} download cache"), d.local.join(dir)) });
    }
    if !mac {
        for size in ["normal", "large", "x-large", "xx-large", "fail"] {
            out.push(rule(format!("thumbnails:{size}"), "File manager", "cache", format!("Preview pictures ({size})"), d.local.join("thumbnails").join(size)));
        }
    }
    out.retain(|r| r.root.is_dir() && safety::check_root(&r.root, d).is_ok());
    out
}

/// Every rule whose folder exists and passes the root safety check.
#[cfg(windows)]
pub fn rules(d: &KnownDirs, s: &Settings) -> Vec<Rule> {
    let mut out = vec![Rule {
        min_age_days: s.temp_min_age_days,
        // This tool keeps long-lived working folders in Temp.
        skip: vec!["claude".into()],
        ..rule("temp".into(), "Windows and applications", "temporary", "Old temporary files".into(), d.temp.clone())
    }];
    out.push(Rule {
        min_age_days: 7,
        extensions: vec!["dmp".into(), "mdmp".into(), "hdmp".into()],
        ..rule("crashdumps".into(), "Windows", "crash_dump", "Program crash dumps".into(), d.local.join("CrashDumps"))
    });

    // Chromium browsers: caches live inside each profile.
    for (app, dir, exe) in [
        ("Google Chrome", r"Google\Chrome\User Data", "chrome.exe"),
        ("Microsoft Edge", r"Microsoft\Edge\User Data", "msedge.exe"),
        ("Brave", r"BraveSoftware\Brave-Browser\User Data", "brave.exe"),
        ("Vivaldi", r"Vivaldi\User Data", "vivaldi.exe"),
    ] {
        chromium(&mut out, &d.local.join(dir), app, &["Cache", "Code Cache", "GPUCache"], &[exe]);
    }
    for p in subdirs(&d.local.join(r"Mozilla\Firefox\Profiles")) {
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        out.push(Rule { processes: vec!["firefox.exe".into()], ..rule(format!("firefox:{name}"), "Mozilla Firefox", "cache", "Mozilla Firefox cache".into(), p.join("cache2")) });
    }
    // Electron applications keep the same cache folders in roaming application data.
    for (app, dir, exe) in [
        ("Discord", "discord", "discord.exe"),
        ("Slack", "Slack", "slack.exe"),
        ("Visual Studio Code", "Code", "code.exe"),
        ("Microsoft Teams (classic)", r"Microsoft\Teams", "teams.exe"),
        ("Postman", "Postman", "postman.exe"),
        ("Notion", "Notion", "notion.exe"),
        ("Obsidian", "obsidian", "obsidian.exe"),
        ("GitHub Desktop", "GitHub Desktop", "githubdesktop.exe"),
    ] {
        for c in ["Cache", "Code Cache", "GPUCache"] {
            out.push(Rule { processes: vec![exe.into()], ..rule(format!("{exe}:{c}"), app, "cache", format!("{app} {}", c.to_lowercase()), d.roaming.join(dir).join(c)) });
        }
    }
    for (id, app, dir) in
        [("vscode-logs", "Visual Studio Code", r"Code\logs"), ("discord-logs", "Discord", r"discord\logs"), ("slack-logs", "Slack", r"Slack\logs"), ("npm-logs", "npm", r"npm-cache\_logs")]
    {
        out.push(Rule {
            min_age_days: s.log_min_age_days,
            extensions: vec!["log".into(), "old".into()],
            ..rule(id.into(), app, "log", format!("Old {app} logs"), if id == "npm-logs" { d.local.join(dir) } else { d.roaming.join(dir) })
        });
    }
    for (id, app, dir, exes) in [
        ("npm", "npm", r"npm-cache\_cacache", &["node.exe"][..]),
        ("pip", "pip (Python)", r"pip\cache", &["python.exe", "pip.exe"]),
        ("yarn", "Yarn", r"Yarn\Cache", &["node.exe"]),
        ("nuget", "NuGet", r"NuGet\v3-cache", &["devenv.exe", "dotnet.exe"]),
    ] {
        out.push(Rule { processes: exes.iter().map(|e| e.to_string()).collect(), ..rule(id.into(), app, "package_cache", format!("{app} download cache"), d.local.join(dir)) });
    }
    out.push(rule("d3d".into(), "Windows graphics", "cache", "DirectX shader cache".into(), d.local.join("D3DSCache")));
    out.retain(|r| r.root.is_dir() && safety::check_root(&r.root, d).is_ok());
    out
}

/// Lists the files a rule covers. Links are never entered; every file passes the safety check.
/// Returns the files and the number of places that could not be read.
pub fn entries(r: &Rule, d: &KnownDirs, now: SystemTime) -> (Vec<Entry>, u64) {
    let (mut out, mut unreadable) = (vec![], 0);
    let max_time = now.checked_sub(Duration::from_secs(u64::from(r.min_age_days) * 86_400)).unwrap_or(SystemTime::UNIX_EPOCH);
    let mut stack = vec![r.root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            unreadable += 1;
            continue;
        };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else {
                unreadable += 1;
                continue;
            };
            if is_link(&m) {
                continue;
            }
            let path = e.path();
            if m.is_dir() {
                if !r.skip.iter().any(|s| e.file_name().to_string_lossy().eq_ignore_ascii_case(s)) {
                    stack.push(path);
                }
                continue;
            }
            let ext = path.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if !r.extensions.is_empty() && !r.extensions.contains(&ext) {
                continue;
            }
            // Both dates must be old: extracting an archive keeps old modification dates.
            let newest = [m.modified().ok(), m.created().ok()].into_iter().flatten().max().unwrap_or(now);
            if r.min_age_days > 0 && newest > max_time {
                continue;
            }
            if let Ok(c) = safety::check_file(&path, &r.root, d, r.cache_owned) {
                out.push(Entry { path: c.path, size: c.size, modified: c.modified });
            }
        }
    }
    (out, unreadable)
}

pub fn blocked_by(r: &Rule, running: &[String]) -> Option<String> {
    r.processes.iter().find(|p| running.iter().any(|x| x.eq_ignore_ascii_case(p))).cloned()
}

/// Measures each rule. Rules with nothing to clean are left out.
pub fn candidates(d: &KnownDirs, s: &Settings, running: &[String]) -> Vec<Candidate> {
    use rayon::prelude::*;
    let now = SystemTime::now();
    let mut v: Vec<Candidate> = rules(d, s)
        .into_par_iter()
        .filter_map(|r| {
            let (e, unreadable) = entries(&r, d, now);
            let size = e.iter().map(|e| e.size).sum();
            (size > 0).then(|| Candidate { files: e.len() as u64, size, reversible: true, blocked_by: blocked_by(&r, running), unreadable, rule: r })
        })
        .collect();
    v.sort_by_key(|c| std::cmp::Reverse(c.size));
    v
}

#[cfg(test)]
mod tests {
    use super::{super::safety::tests::*, *};

    #[cfg(windows)]
    fn age(p: &Path, days: i64) {
        let t = SystemTime::now() - Duration::from_secs(days as u64 * 86_400);
        fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
    }

    #[cfg(windows)]
    /// Creation dates cannot be set portably, so "now" is moved forward instead.
    fn later(days: u64) -> SystemTime {
        SystemTime::now() + Duration::from_secs(days * 86_400)
    }

    #[cfg(windows)]
    #[test]
    fn only_old_ordinary_temporary_files_are_listed() {
        let (_t, d) = sandbox();
        let old = file(&d.temp.join(r"x\old.tmp"), 100);
        file(&d.temp.join("report.docx"), 100);
        file(&d.temp.join("holiday.jpg"), 100);
        junction(&d.temp.join("j"), &d.profile.join("Documents"));
        file(&d.profile.join(r"Documents\inside.tmp"), 100);
        let r = rules(&d, &Settings::default()).into_iter().find(|r| r.id == "temp").unwrap();
        assert!(entries(&r, &d, SystemTime::now()).0.is_empty(), "new files stay");
        let (e, _) = entries(&r, &d, later(10));
        assert_eq!(e.iter().map(|e| e.path.clone()).collect::<Vec<_>>(), std::slice::from_ref(&old));
        // An old modification date on a file that was only just created is not enough.
        age(&old, 400);
        assert!(entries(&r, &d, SystemTime::now()).0.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn caches_of_this_system_are_recognised_but_profile_data_is_not() {
        let (_t, d) = sandbox();
        let dir = if cfg!(target_os = "macos") { "Google/Chrome/Default" } else { "google-chrome/Default" };
        file(&d.local.join(dir).join("Cache/Cache_Data/f_1"), 10);
        file(&d.roaming.join(dir).join("Login Data"), 10);
        file(&d.roaming.join(dir).join("Bookmarks"), 10);
        file(&d.local.join("pip/http-v2/a/b"), 20);
        file(&d.local.join("unknown-tool/data"), 30);
        file(&d.roaming.join("Code/logs/new.log"), 40);
        let c = candidates(&d, &Settings::default(), &["chrome".into()]);
        assert_eq!(
            c.iter().map(|c| (c.rule.app.as_str(), c.size, c.blocked_by.is_some())).collect::<Vec<_>>(),
            [("pip (Python)", 20, false), ("Google Chrome", 10, true)],
            "new logs and unknown folders stay"
        );
        assert!(!rules(&d, &Settings::default()).iter().any(|r| r.category == "temporary"));
    }

    #[cfg(windows)]
    #[test]
    fn browser_caches_are_recognised_but_profile_data_is_not() {
        let (_t, d) = sandbox();
        let p = d.local.join(r"Google\Chrome\User Data\Default");
        file(&p.join(r"Cache\Cache_Data\f_1"), 10);
        file(&p.join("Login Data"), 10);
        file(&p.join("Bookmarks"), 10);
        let c = candidates(&d, &Settings::default(), &["CHROME.EXE".into()]);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].files, c[0].size, c[0].rule.app.as_str()), (1, 10, "Google Chrome"));
        assert_eq!(c[0].blocked_by.as_deref(), Some("chrome.exe"));
    }

    #[test]
    fn a_cache_folder_replaced_by_a_junction_is_ignored() {
        let (_t, d) = sandbox();
        file(&d.profile.join(rel(r"Documents\precious")), 10);
        fs::create_dir_all(d.roaming.join("discord")).unwrap();
        junction(&d.roaming.join(rel(r"discord\Cache")), &d.profile.join("Documents"));
        assert!(!rules(&d, &Settings::default()).iter().any(|r| r.app == "Discord"));
    }

    #[test]
    fn every_rule_explains_itself() {
        let (_t, d) = sandbox();
        for r in rules(&d, &Settings::default()) {
            assert!(!r.reason.is_empty() && !r.consequence.is_empty() && !r.title.is_empty());
        }
    }
}
