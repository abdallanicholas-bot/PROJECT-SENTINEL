//! Startup entries, services, settings and open files.
use super::*;
use std::collections::BTreeMap;

/// The keys of one group of an ini-like file, such as `[Desktop Entry]`. Translations (`Name[de]`) are left out.
pub fn group(text: &str, name: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut inside = false;
    for l in text.lines().map(str::trim) {
        if let Some(g) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            inside = g == name;
        } else if let Some((k, v)) = l.split_once('=').filter(|_| inside && !l.starts_with('#')) {
            if !k.contains('[') {
                out.entry(k.trim().to_string()).or_insert_with(|| v.trim().to_string());
            }
        }
    }
    out
}

/// The first word of a command line, which may be quoted.
pub fn first_word(command: &str) -> String {
    let c = command.trim_start();
    let mut out = String::new();
    let (mut quote, mut chars) = (None, c.chars());
    while let Some(ch) = chars.next() {
        match (ch, quote) {
            ('\\', q) if q != Some('\'') => out.extend(chars.next()),
            (q @ ('"' | '\''), None) => quote = Some(q),
            (q, Some(o)) if q == o => quote = None,
            (w, None) if w.is_whitespace() => break,
            (c, _) => out.push(c),
        }
    }
    out
}

/// The program that a command starts, as an absolute path.
pub fn program(command: &str) -> Option<PathBuf> {
    let w = first_word(command);
    if w.is_empty() {
        return None;
    }
    let p = Path::new(&w);
    if p.is_absolute() {
        return Some(p.into());
    }
    (!w.contains('/')).then(|| ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/snap/bin"].iter().map(|d| Path::new(d).join(&w)).find(|p| p.is_file())).flatten()
}

/// The program after links were followed, because running processes report the real file.
pub fn real(p: PathBuf) -> PathBuf {
    // Every snap command is a link to `snap` itself, which says nothing about the program.
    if p.starts_with("/snap") {
        return p;
    }
    std::fs::canonicalize(&p).unwrap_or(p)
}

fn entry(name: &str, command: &str, location: &str, enabled: Option<bool>) -> StartupEntry {
    StartupEntry { name: name.into(), command: command.into(), location: location.into(), exe: program(command).map(|p| real(p).to_string_lossy().into_owned()), enabled }
}

/// One file of an autostart folder. `None` when the current desktop does not use it.
fn autostart(text: &str, file: &str, location: &str, desktop: Option<&str>) -> Option<StartupEntry> {
    let g = group(text, "Desktop Entry");
    let lists = |key: &str| g.get(key).map(|v| v.split(';').any(|d| desktop.is_some_and(|x| x.split(':').any(|x| x.eq_ignore_ascii_case(d)))));
    if desktop.is_some() && (lists("OnlyShowIn") == Some(false) || lists("NotShowIn") == Some(true)) {
        return None;
    }
    let off = |k: &str, v: &str| g.get(k).is_some_and(|x| x.eq_ignore_ascii_case(v));
    let enabled = !off("Hidden", "true") && !off("X-GNOME-Autostart-enabled", "false");
    let name = g.get("Name").cloned().unwrap_or_else(|| file.trim_end_matches(".desktop").into());
    Some(entry(&name, g.get("Exec").map_or("", String::as_str), location, Some(enabled)))
}

/// The program of a systemd service. Characters in front of the path change how it is started, not what is started.
fn exec_start(text: &str) -> Option<String> {
    group(text, "Service").get("ExecStart").map(|c| c.trim_start_matches(['@', '-', ':', '+', '!']).to_string()).filter(|c| !c.is_empty())
}

fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == extension)).collect();
    v.sort();
    v
}

/// Reads a small text file. Links to devices and huge files do not belong in these folders.
pub fn small_text(p: &Path) -> Option<String> {
    let m = std::fs::metadata(p).ok()?;
    (m.is_file() && m.len() < 1 << 20).then(|| std::fs::read(p).ok()).flatten().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn linux_entries(home: Option<&Path>, system: &Path, desktop: Option<&str>) -> Vec<StartupEntry> {
    let mut out = BTreeMap::new();
    let own = home.map(|h| h.join(".config/autostart"));
    // A file of the user replaces the file with the same name that applies to everyone.
    for (dir, location) in [(Some(system.join("etc/xdg/autostart")), "Autostart for all users"), (own, "Autostart")] {
        for f in dir.iter().flat_map(|d| files(d, "desktop")) {
            let name = f.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if let Some(t) = small_text(&f) {
                out.insert(name.clone(), autostart(&t, &name, location, desktop));
            }
        }
    }
    let mut out: Vec<StartupEntry> = out.into_values().flatten().filter(|e| !e.command.is_empty()).collect();
    for wants in home.iter().flat_map(|h| files(&h.join(".config/systemd/user"), "wants")) {
        for f in files(&wants, "service") {
            let Some(command) = small_text(&f).and_then(|t| exec_start(&t)) else { continue };
            out.push(entry(&f.file_stem().unwrap_or_default().to_string_lossy(), &command, "User service", Some(true)));
        }
    }
    out
}

/// One file of a LaunchAgents or LaunchDaemons folder.
fn launch_item(v: &plist::Value, location: &str) -> Option<StartupEntry> {
    let d = v.as_dictionary()?;
    let text = |k: &str| d.get(k).and_then(|v| v.as_string()).map(String::from);
    let args: Vec<String> = d.get("ProgramArguments").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_string().map(String::from)).collect()).unwrap_or_default();
    let exe = text("Program").or_else(|| args.first().cloned())?;
    let command = if args.len() > 1 { std::iter::once(exe.clone()).chain(args[1..].iter().cloned()).collect::<Vec<_>>().join(" ") } else { exe.clone() };
    let off = d.get("Disabled").and_then(|v| v.as_boolean()) == Some(true);
    Some(StartupEntry {
        name: text("Label").unwrap_or_else(|| exe.clone()),
        command,
        location: location.into(),
        exe: Path::new(&exe).is_absolute().then(|| real(PathBuf::from(&exe)).to_string_lossy().into_owned()),
        // The system can also keep a switch elsewhere, which it shows only to administrators.
        enabled: off.then_some(false),
    })
}

fn mac_entries(home: Option<&Path>, system: &Path) -> Vec<StartupEntry> {
    let mut out = vec![];
    let folders = [
        (home.map(|h| h.join("Library/LaunchAgents")), "Login agent"),
        (Some(system.join("Library/LaunchAgents")), "Login agent for all users"),
        (Some(system.join("Library/LaunchDaemons")), "Background service"),
    ];
    for (dir, location) in folders {
        for f in dir.iter().flat_map(|d| files(d, "plist")) {
            out.extend(plist::Value::from_file(&f).ok().and_then(|v| launch_item(&v, location)));
        }
    }
    out
}

pub fn entries() -> Vec<StartupEntry> {
    let h = home();
    let mut v = if cfg!(target_os = "macos") {
        mac_entries(h.as_deref(), Path::new("/"))
    } else {
        linux_entries(h.as_deref(), Path::new("/"), std::env::var("XDG_CURRENT_DESKTOP").ok().filter(|d| !d.is_empty()).as_deref())
    };
    v.sort_by(|a, b| (&a.location, &a.name, &a.command).cmp(&(&b.location, &b.name, &b.command)));
    v
}

fn parse_systemctl(text: &str) -> Vec<ServiceInfo> {
    text.split("\n\n")
        .filter_map(|block| {
            let f: BTreeMap<&str, &str> = block.lines().filter_map(|l| l.split_once('=')).collect();
            let id = f.get("Id")?.strip_suffix(".service")?;
            if f.get("LoadState").is_some_and(|s| *s == "not-found") {
                return None;
            }
            let path = f.get("ExecStart").and_then(|e| e.split_once("path=")).and_then(|(_, r)| r.split(" ;").next()).map(|p| p.trim().to_string()).filter(|p| p.starts_with('/'));
            Some(ServiceInfo {
                name: id.into(),
                display_name: f.get("Description").filter(|d| !d.is_empty()).unwrap_or(&id).to_string(),
                pid: f.get("MainPID").and_then(|p| p.parse().ok()).unwrap_or(0),
                state: match f.get("ActiveState").copied() {
                    Some("active" | "reloading") => "Running",
                    Some("activating") => "Starting",
                    Some("deactivating") => "Stopping",
                    Some("failed") => "Failed",
                    _ => "Stopped",
                }
                .into(),
                path,
                start: match f.get("UnitFileState").copied() {
                    Some("enabled" | "enabled-runtime") => Some("automatic".into()),
                    // Something else starts these when it needs them.
                    Some("static" | "indirect" | "generated" | "alias" | "linked" | "linked-runtime" | "transient") => Some("manual".into()),
                    Some("disabled" | "masked" | "masked-runtime") => Some("disabled".into()),
                    _ => None,
                },
            })
        })
        .collect()
}

/// `launchctl list`: process number, last exit code and label, separated by tabs.
fn parse_launchctl(text: &str) -> Vec<ServiceInfo> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (pid, _, label) = (f.next()?, f.next()?, f.next()?.trim());
            // These stand for open applications, under a name that changes with every start.
            if label.is_empty() || label.starts_with("application.") {
                return None;
            }
            let pid: u32 = pid.parse().unwrap_or(0);
            Some(ServiceInfo { name: label.into(), display_name: label.into(), pid, state: if pid > 0 { "Running" } else { "Stopped" }.into(), path: None, start: None })
        })
        .collect()
}

pub fn services() -> Result<Vec<ServiceInfo>> {
    let limit = Duration::from_secs(10);
    let mut v = if cfg!(target_os = "macos") {
        parse_launchctl(&tool("launchctl", &["list"], limit)?.1)
    } else {
        const FIELDS: &str = "--property=Id,Description,LoadState,ActiveState,MainPID,UnitFileState,ExecStart";
        let (code, text) = tool("systemctl", &["show", "*.service", "--no-pager", FIELDS], limit)?;
        if code != Some(0) {
            return Err(Error::Unavailable("The list of services", "systemd does not run on this computer".into()));
        }
        parse_systemctl(&text)
    };
    v.sort_by_key(|s| s.display_name.to_lowercase());
    Ok(v)
}

/// Sees the processes of the current user. Files of other users stay hidden without administrator rights.
pub fn file_users(files: &[PathBuf]) -> Result<Vec<(u32, usize)>> {
    if files.is_empty() {
        return Ok(vec![]);
    }
    let real: Vec<PathBuf> = files.iter().map(|f| std::fs::canonicalize(f).unwrap_or_else(|_| f.clone())).collect();
    let mut out = vec![];
    let mut add = |pid: u32, p: &Path| {
        if let Some(i) = real.iter().position(|r| r == p) {
            if !out.contains(&(pid, i)) {
                out.push((pid, i));
            }
        }
    };
    #[cfg(target_os = "linux")]
    net::open_files(&mut add);
    #[cfg(target_os = "macos")]
    {
        let mut args = vec!["-nP", "-Fpn", "--"];
        args.extend(real.iter().filter_map(|p| p.to_str()));
        let (_, text) = tool("lsof", &args, Duration::from_secs(15))?;
        let mut pid = 0;
        for l in text.lines() {
            if let Some(p) = l.strip_prefix('p') {
                pid = p.parse().unwrap_or(0);
            } else if let Some(n) = l.strip_prefix('n').filter(|_| pid != 0) {
                add(pid, Path::new(n));
            }
        }
    }
    Ok(out)
}

pub fn sensitive_files() -> Vec<(String, String, PathBuf)> {
    let Some(h) = home() else { return vec![] };
    let mut out = vec![];
    let (base, chromium, firefox) = if cfg!(target_os = "macos") {
        (
            h.join("Library/Application Support"),
            [("Google Chrome", "Google/Chrome"), ("Microsoft Edge", "Microsoft Edge"), ("Brave", "BraveSoftware/Brave-Browser"), ("Vivaldi", "Vivaldi"), ("Chromium", "Chromium")],
            vec!["Library/Application Support/Firefox/Profiles"],
        )
    } else {
        (
            h.join(".config"),
            [("Google Chrome", "google-chrome"), ("Microsoft Edge", "microsoft-edge"), ("Brave", "BraveSoftware/Brave-Browser"), ("Vivaldi", "vivaldi"), ("Chromium", "chromium")],
            vec![".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"],
        )
    };
    for (browser, dir) in chromium {
        for p in std::fs::read_dir(base.join(dir)).into_iter().flatten().flatten() {
            let n = p.file_name().to_string_lossy().into_owned();
            if n != "Default" && !n.starts_with("Profile ") {
                continue;
            }
            for (what, f) in [("saved passwords", "Login Data"), ("cookies", "Network/Cookies"), ("cookies", "Cookies"), ("browsing history", "History")] {
                out.push((browser.to_string(), what.to_string(), p.path().join(f)));
            }
        }
    }
    for p in firefox.iter().flat_map(|d| std::fs::read_dir(h.join(d)).into_iter().flatten().flatten()) {
        for (what, f) in [("saved passwords", "key4.db"), ("cookies", "cookies.sqlite"), ("browsing history", "places.sqlite")] {
            out.push(("Mozilla Firefox".into(), what.into(), p.path().join(f)));
        }
    }
    out.retain(|(_, _, p)| p.is_file());
    out
}

/// Number of active lines and a fingerprint. The content itself is not stored.
fn lines_state(b: &[u8]) -> String {
    let active = String::from_utf8_lossy(b).lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
    format!("{active} active entries, fingerprint {}", &blake3::hash(b).to_hex()[..12])
}

/// Members of the groups whose members may become administrator.
fn administrators(group: &str) -> String {
    let mut v: Vec<&str> = group
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 4 && matches!(f[0], "sudo" | "wheel" | "admin")).then(|| f[3].split(','))
        })
        .flatten()
        .filter(|n| !n.is_empty())
        .collect();
    v.sort();
    v.dedup();
    if v.is_empty() {
        "none listed".into()
    } else {
        v.join(", ")
    }
}

pub fn config_state() -> Vec<(String, String)> {
    let mut out = vec![];
    if let Ok(b) = std::fs::read("/etc/hosts") {
        out.push(("Hosts file".into(), lines_state(&b)));
    }
    if let Some(h) = home() {
        // A missing file counts as empty, so that its creation is noticed.
        out.push(("SSH keys that may log in".into(), lines_state(&std::fs::read(h.join(".ssh/authorized_keys")).unwrap_or_default())));
    }
    #[cfg(target_os = "linux")]
    {
        out.push(("Libraries loaded into every program".into(), lines_state(&std::fs::read("/etc/ld.so.preload").unwrap_or_default())));
        if let Ok(g) = std::fs::read_to_string("/etc/group") {
            out.push(("Administrators".into(), administrators(&g)));
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok((Some(0), t)) = tool("dscl", &[".", "-read", "/Groups/admin", "GroupMembership"], Duration::from_secs(5)) {
        out.push(("Administrators".into(), administrators(&format!("admin:*:80:{}", t.trim_start_matches("GroupMembership:").split_whitespace().collect::<Vec<_>>().join(",")))));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_give_their_program() {
        assert_eq!(first_word(r#""/opt/my app/run" --x"#), "/opt/my app/run");
        assert_eq!(first_word(r"/opt/my\ app/run -x"), "/opt/my app/run");
        assert_eq!(first_word("  sh -c 'a b'"), "sh");
        assert!(program("").is_none() && program("relative/tool").is_none());
        assert!(program("sh -c x").is_some());
    }

    #[test]
    fn autostart_files_of_the_user_win_and_can_switch_off() {
        let d = tempfile::tempdir().unwrap();
        let (home, sys) = (d.path().join("home"), d.path().join("sys"));
        let put = |p: PathBuf, t: &str| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        put(sys.join("etc/xdg/autostart/a.desktop"), "[Desktop Entry]\nName=Tool\nName[de]=Werkzeug\nExec=/opt/tool/run %U\n[Other]\nName=No\n");
        put(sys.join("etc/xdg/autostart/kde.desktop"), "[Desktop Entry]\nName=K\nExec=/x\nOnlyShowIn=KDE;\n");
        let user = home.join(".config/autostart/a.desktop");
        assert_eq!(linux_entries(Some(&home), &sys, Some("ubuntu:GNOME")).iter().map(|e| (e.name.as_str(), e.enabled)).collect::<Vec<_>>(), [("Tool", Some(true))]);
        put(user, "[Desktop Entry]\nName=Tool\nExec=/opt/tool/run\nHidden=true\n");
        put(home.join(".config/systemd/user/default.target.wants/sync.service"), "[Unit]\nDescription=x\n[Service]\nExecStart=-/opt/sync/syncd --user\n");
        let e = linux_entries(Some(&home), &sys, None);
        assert!(e.iter().any(|e| e.name == "Tool" && e.location == "Autostart" && e.enabled == Some(false)));
        let s = e.iter().find(|e| e.location == "User service").unwrap();
        assert_eq!((s.name.as_str(), s.command.as_str(), s.exe.as_deref()), ("sync", "/opt/sync/syncd --user", Some("/opt/sync/syncd")));
    }

    #[test]
    fn launch_agents_are_read() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("Library/LaunchAgents");
        std::fs::create_dir_all(&dir).unwrap();
        let x = |body: &str| format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>{body}</dict></plist>");
        std::fs::write(dir.join("a.plist"), x("<key>Label</key><string>com.x.agent</string><key>ProgramArguments</key><array><string>/opt/x/agent</string><string>--quiet</string></array>")).unwrap();
        std::fs::write(dir.join("b.plist"), x("<key>Label</key><string>off</string><key>Program</key><string>/opt/y</string><key>Disabled</key><true/>")).unwrap();
        std::fs::write(dir.join("broken.plist"), "nonsense").unwrap();
        let e = mac_entries(Some(d.path()), Path::new("/nonexistent"));
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].name.as_str(), e[0].command.as_str(), e[0].exe.as_deref(), e[0].enabled), ("com.x.agent", "/opt/x/agent --quiet", Some("/opt/x/agent"), None));
        assert_eq!(e[1].enabled, Some(false));
    }

    #[test]
    fn service_lists_are_read() {
        let s = parse_systemctl("ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }\nId=ssh.service\nDescription=OpenBSD Secure Shell server\nLoadState=loaded\nActiveState=active\nMainPID=812\nUnitFileState=enabled\n\nId=gone.service\nLoadState=not-found\nActiveState=inactive\n\nId=x.service\nDescription=\nLoadState=loaded\nActiveState=failed\nMainPID=0\nUnitFileState=static\n");
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].name.as_str(), s[0].pid, s[0].state.as_str(), s[0].path.as_deref(), s[0].start.as_deref()), ("ssh", 812, "Running", Some("/usr/sbin/sshd"), Some("automatic")));
        assert_eq!((s[1].display_name.as_str(), s[1].state.as_str(), s[1].start.as_deref()), ("x", "Failed", Some("manual")));
        let l = parse_launchctl("PID\tStatus\tLabel\n-\t0\tcom.apple.x\n412\t0\tcom.tool.agent\n500\t0\tapplication.com.app.1.2\n");
        assert_eq!(l.iter().map(|s| (s.name.as_str(), s.pid)).collect::<Vec<_>>(), [("com.apple.x", 0), ("com.tool.agent", 412)]);
    }

    #[test]
    fn open_files_name_their_process() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        std::fs::write(&b, "x").unwrap();
        let _open = std::fs::File::create(&a).unwrap();
        assert_eq!(file_users(&[b, a]).unwrap(), [(std::process::id(), 1)]);
        assert!(file_users(&[]).unwrap().is_empty());
    }

    #[test]
    fn settings_are_described_without_their_content() {
        assert_eq!(administrators("root:x:0:\nsudo:x:27:zoe,adam\nadmin:x:1:adam\nusers:x:100:eve\n"), "adam, zoe");
        assert!(lines_state(b"# c\n\nssh-ed25519 SECRET me\n").starts_with("1 active entries") && !lines_state(b"SECRET").contains("SECRET"));
        assert!(config_state().iter().any(|(n, _)| n == "Hosts file"));
    }
}
