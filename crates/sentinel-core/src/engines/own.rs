//! Sentinel's own identity. Its processes, files and startup entries must not look like those of a stranger,
//! and a stranger must not pass as Sentinel by using its name.
//!
//! A file is recognised by what it contains, or by several independent facts that agree. A name never counts on its own.
//! Recognition only removes misleading security findings. Resource use, crashes and changed files are still reported.
use crate::{collect::FileDetails, error::Result, model::*, storage::safety::is_inside};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub const PRODUCT: &str = "Project Sentinel";
/// The uninstall entry that the installer creates.
pub const INSTALL_KEY: &str = if cfg!(windows) {
    "desktop:project sentinel"
} else if cfg!(target_os = "macos") {
    "app:app.projectsentinel.desktop"
} else {
    "pkg:project-sentinel"
};
const EXE: &str = if cfg!(windows) { "project-sentinel.exe" } else { "project-sentinel" };
#[cfg(windows)]
const WEBVIEW: &str = "msedgewebview2.exe";
const KEEP_BUILDS: usize = 20;

/// A build of Sentinel that has run on this computer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Build {
    pub version: String,
    pub hash: String,
    pub size: u64,
    pub path: String,
    pub first_seen: Millis,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "verdict")]
pub enum Verdict {
    /// Sentinel, with the facts that show it.
    Own {
        evidence: Vec<String>,
        confidence: Confidence,
    },
    /// A file that was Sentinel and has different content now.
    Changed {
        reason: String,
    },
    /// Uses Sentinel's name, but nothing else confirms it.
    Unverified {
        reason: String,
    },
    Other,
}

impl Verdict {
    pub fn is_own(&self) -> bool {
        matches!(self, Verdict::Own { .. })
    }
}

type Stamp = (u64, Option<SystemTime>);

pub struct Own {
    pub pid: u32,
    pub exe: PathBuf,
    pub version: String,
    /// Content of the running program when it started.
    pub hash: Option<String>,
    pub size: u64,
    /// Folders that Sentinel created for its data.
    pub folders: Vec<PathBuf>,
    builds: Mutex<Vec<Build>>,
    hashes: Mutex<HashMap<PathBuf, (Stamp, Option<String>)>>,
}

fn low(p: &Path) -> String {
    crate::platform::fold(p.to_string_lossy().trim_start_matches(r"\\?\"))
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    low(a) == low(b)
}

fn stamp(p: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(p).ok().filter(|m| m.is_file())?;
    Some((m.len(), m.modified().ok()))
}

impl Own {
    /// The program that is running now.
    pub fn running(folders: Vec<PathBuf>) -> Self {
        Self::of(std::env::current_exe().unwrap_or_default(), std::process::id(), env!("CARGO_PKG_VERSION"), folders)
    }

    pub fn of(exe: PathBuf, pid: u32, version: &str, folders: Vec<PathBuf>) -> Self {
        let mut own = Self { pid, version: version.into(), hash: None, size: 0, folders, exe, builds: Default::default(), hashes: Default::default() };
        own.hash = own.content(&own.exe);
        own.size = stamp(&own.exe).map_or(0, |s| s.0);
        own
    }

    /// Remembers earlier builds, and adds this one unless the same version had other content before.
    /// Returns the updated list to store.
    pub fn load(&self, mut known: Vec<Build>) -> Vec<Build> {
        if let Some(hash) = &self.hash {
            let changed = known.iter().any(|b| b.version == self.version && same_path(Path::new(&b.path), &self.exe) && b.hash != *hash);
            if !changed && !known.iter().any(|b| b.hash == *hash && same_path(Path::new(&b.path), &self.exe)) {
                known.push(Build { version: self.version.clone(), hash: hash.clone(), size: self.size, path: self.exe.to_string_lossy().into_owned(), first_seen: now_ms() });
            }
        }
        let extra = known.len().saturating_sub(KEEP_BUILDS);
        known.drain(..extra);
        *self.builds.lock() = known.clone();
        known
    }

    /// Content hash, read again only when the file's size or date has changed.
    fn content(&self, p: &Path) -> Option<String> {
        let now = stamp(p)?;
        if let Some((_, h)) = self.hashes.lock().get(p).filter(|(s, _)| *s == now) {
            return h.clone();
        }
        let h = crate::storage::cleanup::hash(p).ok().map(|h| h.to_hex().to_string());
        let mut m = self.hashes.lock();
        if m.len() > 500 {
            m.clear();
        }
        m.insert(p.to_path_buf(), (now, h.clone()));
        h
    }

    /// `installed` is the uninstall entry of Sentinel, and `details` the version resource of the file.
    pub fn judge(&self, exe: &str, installed: Option<&Application>, details: &FileDetails) -> Verdict {
        let path = Path::new(exe);
        let running = same_path(path, &self.exe);
        let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let product = details.product.as_deref() == Some(PRODUCT);
        let claims = product || name.contains("sentinel") && (name.contains("project") || name.trim_end_matches(".exe") == "sentinel");
        let builds = self.builds.lock().clone();
        let size = stamp(path).map(|s| s.0);
        // Hashing every program would be slow, so only files that could match are read.
        let candidate = running || claims || size.is_some_and(|s| s == self.size || builds.iter().any(|b| b.size == s));
        if !candidate {
            return Verdict::Other;
        }
        let hash = self.content(path);
        if running {
            return match (&self.hash, &hash) {
                (Some(a), Some(b)) if a != b => Verdict::Changed { reason: "The program file is different from the one that was started.".into() },
                _ => Verdict::Own { evidence: vec!["This is the program that is running and showing you this window.".into()], confidence: Confidence::High },
            };
        }
        if hash.is_some() && hash == self.hash {
            return Verdict::Own { evidence: vec!["Its content is identical to the running program.".into()], confidence: Confidence::High };
        }
        if let Some(b) = builds.iter().find(|b| Some(&b.hash) == hash.as_ref()) {
            return Verdict::Own { evidence: vec![format!("Its content is identical to Sentinel {}, which ran on this computer before.", b.version)], confidence: Confidence::High };
        }
        if let Some(b) = builds.iter().find(|b| same_path(Path::new(&b.path), path) && details.version.as_deref() == Some(b.version.as_str())) {
            return Verdict::Changed { reason: format!("It says it is still version {}, but its content has changed since Sentinel recorded it.", b.version) };
        }
        let folder = installed.filter(|a| a.key == INSTALL_KEY && a.name == PRODUCT).and_then(|a| a.install_location.as_deref());
        let in_folder = folder.is_some_and(|f| path.parent().is_some_and(|p| same_path(p, Path::new(f.trim_end_matches('\\')))));
        if cfg!(unix)
            && installed.is_some_and(|a| a.key == INSTALL_KEY && a.name == PRODUCT && a.executables.iter().any(|e| same_path(Path::new(e), path)))
            && ["/usr/", "/Applications/"].iter().any(|d| exe.starts_with(d))
        {
            return Verdict::Own {
                evidence: vec!["The system lists it as the program of the installed Project Sentinel.".into(), "It is in a folder that needs administrator rights to change.".into()],
                confidence: Confidence::Medium,
            };
        }
        let invalid = details.signature.as_ref().is_some_and(|s| s.status == "invalid");
        if cfg!(windows) && in_folder && name == EXE && product && !invalid {
            return Verdict::Own {
                evidence: vec![
                    "It is in the folder that the installer of Project Sentinel registered with Windows.".into(),
                    "Its version information names Project Sentinel.".into(),
                    "Its file name is the one the installer uses.".into(),
                ],
                confidence: Confidence::Medium,
            };
        }
        if claims {
            return Verdict::Unverified { reason: "It uses Sentinel's name, but its content, folder and registration do not confirm that it is Sentinel.".into() };
        }
        Verdict::Other
    }

    /// Whether a path is one of the folders or files that Sentinel created.
    pub fn is_own_file(&self, p: &Path) -> bool {
        same_path(p, &self.exe) || self.folders.iter().any(|f| same_path(p, f) || is_inside(p, f))
    }

    /// The running program compared with its own start and with earlier runs of the same version.
    pub fn integrity(&self) -> Option<Finding> {
        let now = self.content(&self.exe);
        let earlier = self.builds.lock().iter().find(|b| b.version == self.version && same_path(Path::new(&b.path), &self.exe)).cloned();
        let what = match (&self.hash, &now, earlier) {
            (Some(a), Some(b), _) if a != b => "The program file of Sentinel was replaced while Sentinel was running.".to_string(),
            (Some(a), _, Some(e)) if e.hash != *a => format!("The program file of Sentinel {} is not the one that ran here before under the same version.", self.version),
            _ => return None,
        };
        Some(
            Finding::new("own:integrity", Module::Behavior, "own_integrity", "Sentinel's own program file has changed")
                .explain(what, "An update always has a new version number. Reinstalling a different build of the same version, an update that is waiting for a restart, or another program changing the file all look like this.")
                .evidence(vec![
                    format!("File: {}", self.exe.display()),
                    format!("Content when Sentinel started: {}", self.hash.as_deref().map_or("not readable", |h| &h[..16])),
                    format!("Content now: {}", now.as_deref().map_or("not readable", |h| &h[..16])),
                ])
                .rate(Severity::High, Confidence::Medium, Basis::Observed, 0.8)
                .steps(&["If you just installed or updated Sentinel, restart it.", "Otherwise, install Sentinel again from its page on GitHub and compare the download with the published checksum."])
                .app(INSTALL_KEY, PRODUCT),
        )
    }
}

/// Every process that belongs to Sentinel: verified programs, and what they started from protected Windows locations.
/// `verified` tells whether a program file is Sentinel.
pub fn processes(procs: &[ProcessInfo], verified: &dyn Fn(&ProcessInfo) -> bool) -> HashMap<u32, &'static str> {
    let mut out: HashMap<u32, &'static str> = procs.iter().filter(|p| verified(p)).map(|p| (p.pid, "main")).collect();
    // Helpers can start helpers, so this repeats until nothing is added.
    loop {
        let more: Vec<(u32, &'static str)> =
            procs.iter().filter(|p| !out.contains_key(&p.pid) && p.ppid.is_some_and(|x| out.contains_key(&x))).filter_map(|p| helper_role(p).map(|r| (p.pid, r))).collect();
        if more.is_empty() {
            return out;
        }
        out.extend(more);
    }
}

/// The web view of Linux runs in helpers that Sentinel starts. macOS starts them itself, for every program alike.
#[cfg(unix)]
fn helper_role(p: &ProcessInfo) -> Option<&'static str> {
    let exe = p.exe.as_deref()?;
    let image = std::env::var("APPDIR").ok().filter(|d| d.len() > 5).is_some_and(|d| Path::new(exe).starts_with(d));
    let name = crate::platform::file_name(exe);
    (image || exe.starts_with("/usr/")).then_some(())?;
    matches!(name, "WebKitWebProcess" | "WebKitNetworkProcess" | "WebKitGPUProcess" | "bwrap" | "xdg-dbus-proxy").then_some("web view")
}

/// What a program started by Sentinel does for it. Only programs in folders that need administrator rights to change,
/// or the fixed location of winget, are recognised.
#[cfg(windows)]
fn helper_role(p: &ProcessInfo) -> Option<&'static str> {
    let exe = p.exe.as_deref()?.to_lowercase();
    let protected = exe.starts_with(r"c:\program files") || exe.get(1..).is_some_and(|r| r.starts_with(r":\program files") || r.starts_with(r":\windows\"));
    match p.name.to_lowercase().as_str() {
        WEBVIEW if protected => Some("web view"),
        "msedge.exe" if protected => Some("report printer"),
        "winget.exe" | "conhost.exe" if protected => Some("package manager"),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    pub name: String,
    /// `program`, `helper`, `folder`, `dependency`, `changed` or `unverified`.
    pub role: String,
    pub path: Option<String>,
    pub version: Option<String>,
    pub detail: String,
    pub evidence: Vec<String>,
    pub confidence: Option<Confidence>,
}

/// Third-party code inside Sentinel or required by it, in the shape that vulnerability matching uses.
pub fn dependencies(webview: Option<&Application>) -> Vec<Application> {
    let mut v = vec![Application {
        key: "own:sqlite".into(),
        name: "SQLite (inside Project Sentinel)".into(),
        publisher: Some("SQLite".into()),
        version: Some(rusqlite::version().into()),
        source: "component".into(),
        ..Default::default()
    }];
    v.extend(webview.map(|w| Application { key: "own:webview2".into(), name: "WebView2 (used by Project Sentinel)".into(), source: "component".into(), ..w.clone() }));
    v
}

/// Reads what was recorded about earlier builds. Damaged data counts as none.
pub fn stored(db: &crate::db::Db) -> Vec<Build> {
    db.get("own_builds").ok().flatten().unwrap_or_default()
}

pub fn store(db: &crate::db::Db, b: &[Build]) -> Result<()> {
    db.set("own_builds", &b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Pc {
        _t: tempfile::TempDir,
        dir: PathBuf,
        own: Own,
        app: Application,
    }

    fn details(product: Option<&str>, version: &str) -> FileDetails {
        FileDetails { product: product.map(Into::into), version: Some(version.into()), ..Default::default() }
    }

    fn pc() -> Pc {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("Project Sentinel");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(t.path().join("data")).unwrap();
        let exe = dir.join(EXE);
        fs::write(&exe, "the real program").unwrap();
        let own = Own::of(exe, 500, "1.2.0", vec![t.path().join("data")]);
        own.load(vec![]);
        let app = Application { key: INSTALL_KEY.into(), name: PRODUCT.into(), install_location: Some(dir.to_string_lossy().into_owned()), ..Default::default() };
        Pc { dir, own, app, _t: t }
    }

    fn file(p: &Path, text: &str) -> String {
        let p = &crate::storage::safety::tests::rel(&p.to_string_lossy());
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn the_running_program_and_identical_copies_are_recognised() {
        let pc = pc();
        let me = pc.own.exe.to_string_lossy().into_owned();
        let shown = if cfg!(target_os = "linux") { me } else { me.to_uppercase() };
        assert!(pc.own.judge(&shown, None, &details(None, "")).is_own());
        let copy = file(&pc.dir.join(r"..\Downloads\portable.exe"), "the real program");
        assert!(pc.own.judge(&copy, None, &details(None, "")).is_own(), "a portable copy has the same content");
    }

    #[test]
    fn an_unrelated_program_renamed_to_sentinel_is_not_trusted() {
        let pc = pc();
        for name in [EXE, "Project Sentinel.exe", "Sentinel.exe"] {
            let fake = file(&pc.dir.join("..").join("Temp").join(name), "something else!!");
            let v = pc.own.judge(&fake, Some(&pc.app), &details(None, "1.2.0"));
            assert!(matches!(v, Verdict::Unverified { .. }), "{name}: {v:?}");
        }
    }

    #[test]
    fn copied_version_information_is_not_enough() {
        let pc = pc();
        let fake = file(&pc.dir.join(r"..\Temp\project-sentinel.exe"), "a program that lies");
        assert!(!pc.own.judge(&fake, Some(&pc.app), &details(Some(PRODUCT), "1.2.0")).is_own());
        // In the right folder, but Windows says that the signature is broken.
        let d = FileDetails { signature: Some(Signature { status: "invalid".into(), ..Default::default() }), ..details(Some(PRODUCT), "9.9.9") };
        let other = Own::of(pc.dir.join("other.exe"), 1, "1.2.0", vec![]);
        assert!(!other.judge(&pc.own.exe.to_string_lossy(), Some(&pc.app), &d).is_own());
    }

    #[test]
    fn products_of_other_companies_with_sentinel_in_their_name_are_simply_others() {
        let pc = pc();
        let f = file(&pc.dir.join(r"..\Ubisoft\SentinelService.exe"), "anti-cheat");
        assert_eq!(pc.own.judge(&f, None, &details(Some("Ubisoft Sentinel"), "1")), Verdict::Other);
    }

    #[test]
    fn an_installed_older_version_is_recognised_by_several_facts_together() {
        let pc = pc();
        // The portable program runs, and version 1.1.0 is installed.
        let portable = Own::of(PathBuf::from(file(&pc.dir.join(r"..\portable\Project Sentinel.exe"), "newer")), 9, "1.2.0", vec![]);
        let v = portable.judge(&pc.own.exe.to_string_lossy(), Some(&pc.app), &details(Some(PRODUCT), "1.1.0"));
        // Without version information in program files, only the content counts outside the folders of the system.
        assert!(cfg!(unix) || matches!(&v, Verdict::Own { evidence, confidence: Confidence::Medium } if evidence.len() == 3), "{v:?}");
        assert!(!portable.judge(&pc.own.exe.to_string_lossy(), None, &details(Some(PRODUCT), "1.1.0")).is_own(), "without the registration it stays unverified");
    }

    #[test]
    fn a_changed_program_file_is_reported_and_no_longer_trusted() {
        let pc = pc();
        assert!(pc.own.integrity().is_none());
        fs::write(&pc.own.exe, "tampered program").unwrap();
        fs::File::options().write(true).open(&pc.own.exe).unwrap().set_modified(SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
        let f = pc.own.integrity().expect("an integrity warning");
        assert_eq!((f.kind.as_str(), f.severity), ("own_integrity", Severity::High));
        assert!(matches!(pc.own.judge(&pc.own.exe.to_string_lossy(), Some(&pc.app), &details(Some(PRODUCT), "1.2.0")), Verdict::Changed { .. }));
    }

    #[test]
    fn different_content_under_the_same_version_is_noticed_at_the_next_start() {
        let pc = pc();
        let known = pc.own.load(vec![]);
        fs::write(&pc.own.exe, "patched while closed").unwrap();
        let again = Own::of(pc.own.exe.clone(), 501, "1.2.0", vec![]);
        assert_eq!(again.load(known.clone()), known, "the changed file does not become the new reference");
        assert!(again.integrity().is_some());
        let update = Own::of(pc.own.exe.clone(), 502, "1.3.0", vec![]);
        update.load(known);
        assert!(update.integrity().is_none(), "an update has a new version");
    }

    #[cfg(unix)]
    #[test]
    fn web_view_helpers_belong_to_sentinel_only_when_sentinel_started_them() {
        let p = |pid, ppid, exe: &str| ProcessInfo { pid, ppid, name: "x".into(), exe: Some(exe.into()), ..Default::default() };
        let web = "/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitWebProcess";
        let v = [p(500, None, "/usr/bin/project-sentinel"), p(501, Some(500), web), p(600, Some(7), web), p(503, Some(500), "/home/x/WebKitWebProcess"), p(504, Some(500), "/usr/bin/bash")];
        let mut pids: Vec<u32> = processes(&v, &|p| p.pid == 500).into_keys().collect();
        pids.sort();
        assert_eq!(pids, [500, 501]);
    }

    #[cfg(windows)]
    #[test]
    fn helpers_belong_to_sentinel_only_when_sentinel_started_them() {
        let p = |pid, ppid, exe: &str| ProcessInfo { pid, ppid, name: exe.rsplit('\\').next().unwrap().into(), exe: Some(exe.into()), ..Default::default() };
        let web = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe";
        let v = [
            p(500, None, r"C:\S\project-sentinel.exe"),
            p(501, Some(500), web),
            p(502, Some(501), web),
            p(600, Some(7), web),
            p(503, Some(500), r"C:\Users\x\msedgewebview2.exe"),
            p(504, Some(500), r"C:\Windows\System32\cmd.exe"),
        ];
        let own = processes(&v, &|p| p.pid == 500);
        let mut pids: Vec<u32> = own.keys().copied().collect();
        pids.sort();
        assert_eq!(pids, [500, 501, 502]);
    }

    #[test]
    fn own_folders_are_known_by_path_and_not_by_name() {
        let pc = pc();
        assert!(pc.own.is_own_file(&pc.own.folders[0].join("sentinel.db")));
        assert!(!pc.own.is_own_file(&pc.dir.join("..").join("elsewhere").join("data").join("sentinel.db")));
    }
}
