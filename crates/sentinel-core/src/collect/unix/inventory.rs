//! Installed applications of Linux and macOS.
//!
//! Where a version comes from decides what it can be used for. A Linux distribution repairs security problems without
//! changing the version number of the vendor, so its packages get the source `package`, and nothing is concluded from
//! their version. Versions from the vendor itself, Flatpak, Snap, the App bundle or Homebrew follow the vendor.
use super::{
    super::inventory::consolidate,
    startup::{program, real},
    system::desktop_entry,
    *,
};
use std::collections::{BTreeMap, HashMap, HashSet};

const LIMIT: Duration = Duration::from_secs(30);

/// Identifiers that name one product of one vendor: Linux package, Flatpak, Snap or Homebrew name, or macOS bundle.
/// The name and publisher are the ones that the vulnerability table knows.
const KNOWN: &[(&str, &str, &str)] = &[
    ("pkg:project-sentinel", "Project Sentinel", "Project Sentinel contributors"),
    ("app:app.projectsentinel.desktop", "Project Sentinel", "Project Sentinel contributors"),
    ("pkg:google-chrome-stable", "Google Chrome", "Google"),
    ("pkg:microsoft-edge-stable", "Microsoft Edge", "Microsoft"),
    ("pkg:brave-browser", "Brave", "Brave Software"),
    ("pkg:code", "Microsoft Visual Studio Code", "Microsoft"),
    ("pkg:opera-stable", "Opera Stable", "Opera"),
    ("pkg:vivaldi-stable", "Vivaldi", "Vivaldi Technologies"),
    ("pkg:slack-desktop", "Slack", "Slack Technologies"),
    ("pkg:discord", "Discord", "Discord"),
    ("pkg:zoom", "Zoom", "Zoom"),
    ("pkg:signal-desktop", "Signal", "Signal"),
    ("pkg:docker-desktop", "Docker Desktop", "Docker"),
    ("pkg:anydesk", "AnyDesk", "AnyDesk"),
    ("pkg:teamviewer", "TeamViewer", "TeamViewer"),
    ("pkg:plexmediaserver", "Plex Media Server", "Plex"),
    ("pkg:spotify-client", "Spotify", "Spotify"),
    ("pkg:1password", "1Password", "AgileBits"),
    ("flatpak:org.mozilla.firefox", "Mozilla Firefox", "Mozilla"),
    ("flatpak:org.mozilla.Thunderbird", "Mozilla Thunderbird", "Mozilla"),
    ("flatpak:org.mozilla.thunderbird", "Mozilla Thunderbird", "Mozilla"),
    ("flatpak:org.videolan.VLC", "VLC media player", "VideoLAN"),
    ("flatpak:org.telegram.desktop", "Telegram Desktop", "Telegram"),
    ("flatpak:org.libreoffice.LibreOffice", "LibreOffice", "The Document Foundation"),
    ("flatpak:org.gimp.GIMP", "GIMP", "The GIMP Team"),
    ("flatpak:org.inkscape.Inkscape", "Inkscape", "Inkscape"),
    ("flatpak:org.blender.Blender", "Blender", "Blender Foundation"),
    ("flatpak:org.audacityteam.Audacity", "Audacity", "Audacity Team"),
    ("flatpak:org.keepassxc.KeePassXC", "KeePassXC", "KeePassXC Team"),
    ("flatpak:org.qbittorrent.qBittorrent", "qBittorrent", "The qBittorrent project"),
    ("flatpak:org.wireshark.Wireshark", "Wireshark", "Wireshark"),
    ("flatpak:org.filezillaproject.Filezilla", "FileZilla", "Tim Kosse"),
    ("snap:firefox", "Mozilla Firefox", "Mozilla"),
    ("snap:thunderbird", "Mozilla Thunderbird", "Mozilla"),
    ("snap:vlc", "VLC media player", "VideoLAN"),
    ("snap:code", "Microsoft Visual Studio Code", "Microsoft"),
    ("snap:telegram-desktop", "Telegram Desktop", "Telegram"),
    ("snap:libreoffice", "LibreOffice", "The Document Foundation"),
    ("snap:brave", "Brave", "Brave Software"),
    ("app:org.mozilla.firefox", "Mozilla Firefox", "Mozilla"),
    ("app:org.mozilla.thunderbird", "Mozilla Thunderbird", "Mozilla"),
    ("app:com.brave.Browser", "Brave", "Brave Software"),
    ("app:com.microsoft.VSCode", "Microsoft Visual Studio Code", "Microsoft"),
    ("app:com.google.Chrome", "Google Chrome", "Google"),
    ("app:com.microsoft.edgemac", "Microsoft Edge", "Microsoft"),
    ("app:org.videolan.vlc", "VLC media player", "VideoLAN"),
    ("app:us.zoom.xos", "Zoom", "Zoom"),
    ("app:com.operasoftware.Opera", "Opera Stable", "Opera"),
    ("app:org.telegram.desktop", "Telegram Desktop", "Telegram"),
    ("app:com.docker.docker", "Docker Desktop", "Docker"),
    ("app:com.hnc.Discord", "Discord", "Discord"),
    ("app:org.libreoffice.script", "LibreOffice", "The Document Foundation"),
    ("app:org.virtualbox.app.VirtualBox", "Oracle VirtualBox", "Oracle"),
    ("app:org.keepassxc.keepassxc", "KeePassXC", "KeePassXC Team"),
    ("brew:git", "Git", "git-scm.com"),
    ("brew:git-lfs", "Git LFS", "GitHub"),
    ("brew:node", "Node.js", "Node.js"),
    ("brew:go", "Go programming language", "go.dev"),
    ("brew:ffmpeg", "FFmpeg", "FFmpeg"),
    ("brew:nmap", "Nmap", "Nmap Project"),
    ("brew:putty", "PuTTY", "Simon Tatham"),
];

fn app(id: String, name: &str, version: Option<&str>, source: &str) -> Application {
    let known = KNOWN.iter().find(|(k, ..)| *k == id.split('@').next().unwrap_or(&id));
    Application {
        name: known.map_or(name, |k| k.1).into(),
        publisher: known.map(|k| k.2.into()),
        key: id,
        version: version.map(str::trim).filter(|v| !v.is_empty()).map(Into::into),
        source: source.into(),
        ..Default::default()
    }
}

/// `1:131.0.6778.85-1` is version 131.0.6778.85 of the vendor: the epoch and the revision belong to the package.
fn vendor_version(v: &str) -> &str {
    let v = v.split_once(':').map_or(v, |(_, r)| r);
    v.rsplit_once('-').map_or(v, |(a, _)| a)
}

const DISTRIBUTION: &str = "Installed and kept up to date by your Linux distribution. It repairs security problems without changing the version number, so Sentinel does not judge this version.";

/// A folder that holds this program alone.
fn own_folder(exe: &Path) -> Option<String> {
    let dir = exe.parent()?;
    let shared = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/games", "/usr/lib", "/usr/libexec", "/opt", "/snap/bin"].iter().any(|d| dir == Path::new(d));
    (!shared && !dir.ends_with("bin")).then(|| dir.to_string_lossy().into_owned())
}

struct Package {
    name: String,
    version: String,
}

/// `dpkg -S`: `package:arch: /path`, one line per file. Several packages can share a file.
fn parse_dpkg_owners(text: &str) -> HashMap<String, String> {
    text.lines().filter_map(|l| l.split_once(": /")).map(|(p, f)| (format!("/{f}"), p.split([',', ':']).next().unwrap_or(p).trim().to_string())).collect()
}

/// Which package each file belongs to.
fn owners(files: &[String]) -> HashMap<String, Package> {
    if files.is_empty() {
        return HashMap::new();
    }
    let args = |first: &[&'static str]| -> Vec<String> { first.iter().map(|s| s.to_string()).chain(files.iter().cloned()).collect() };
    let run = |name: &'static str, a: Vec<String>| tool(name, &a.iter().map(String::as_str).collect::<Vec<_>>(), LIMIT).map(|r| r.1).unwrap_or_default();
    if find_tool("dpkg-query").is_some() {
        let of = parse_dpkg_owners(&run("dpkg-query", args(&["-S", "--"])));
        let list = run("dpkg-query", vec!["-W".into(), "-f=${Package}\\t${Version}\\n".into()]);
        let versions: HashMap<&str, &str> = list.lines().filter_map(|l| l.split_once('\t')).collect();
        return of.into_iter().filter_map(|(f, p)| Some((f, Package { version: versions.get(p.as_str())?.to_string(), name: p }))).collect();
    }
    if find_tool("rpm").is_some() {
        let mut out = HashMap::new();
        // One line per file, in the order they were asked for.
        for (f, l) in files.iter().zip(run("rpm", args(&["-qf", "--qf", "%{NAME}\\t%{VERSION}\\n", "--"])).lines()) {
            if let Some((name, version)) = l.split_once('\t') {
                out.insert(f.clone(), Package { name: name.into(), version: version.into() });
            }
        }
        return out;
    }
    // `/usr/share/applications/x.desktop is owned by tool 1.2-1`
    run("pacman", args(&["-Qo", "--"]))
        .lines()
        .filter_map(|l| {
            let (f, r) = l.split_once(" is owned by ")?;
            let (name, version) = r.split_once(' ')?;
            Some((f.to_string(), Package { name: name.into(), version: version.into() }))
        })
        .collect()
}

fn menu_entries(dirs: &[PathBuf]) -> Vec<(String, BTreeMap<String, String>)> {
    let mut out = vec![];
    let mut seen = HashSet::new();
    for f in dirs.iter().flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "desktop")) {
        let e = desktop_entry(&f);
        let is = |k: &str| e.get(k).is_some_and(|v| v == "true");
        if e.get("Type").is_some_and(|t| t != "Application") || is("NoDisplay") || is("Hidden") || !e.contains_key("Name") || !seen.insert(f.file_name().map(|n| n.to_owned())) {
            continue;
        }
        out.push((f.to_string_lossy().into_owned(), e));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// `flatpak list --app --columns=application,version,name`
fn parse_flatpak(text: &str) -> Vec<Application> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (id, version, name) = (f.next()?.trim(), f.next()?, f.next()?.trim());
            id.contains('.').then(|| Application { install_location: Some(format!("/var/lib/flatpak/app/{id}")), ..app(format!("flatpak:{id}"), name, Some(version), "flatpak") })
        })
        .collect()
}

/// `snap list`: name, version, revision, channel, publisher and notes in columns.
fn parse_snap(text: &str) -> Vec<Application> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (name, notes) = (*f.first()?, *f.last()?);
            if f.len() < 6 || notes.split(',').any(|n| matches!(n, "base" | "core" | "snapd" | "gadget" | "kernel" | "disabled")) {
                return None;
            }
            let a = app(format!("snap:{name}"), name, f.get(1).copied(), "snap");
            let publisher = a.publisher.clone().or_else(|| Some(f[4].trim_end_matches(['*', '✓', '✪']).to_string()));
            // A version such as `131.0-2` carries the revision of the package.
            Some(Application { publisher, version: a.version.as_deref().map(|v| vendor_version(v).into()), install_location: Some(format!("/snap/{name}")), ..a })
        })
        .collect()
}

fn linux() -> Vec<Application> {
    let mut out = vec![];
    let h = home();
    let mut dirs = vec![PathBuf::from("/usr/share/applications"), "/usr/local/share/applications".into()];
    dirs.extend(h.iter().map(|h| h.join(".local/share/applications")));
    let entries = menu_entries(&dirs);
    let owner = owners(&entries.iter().map(|e| e.0.clone()).collect::<Vec<_>>());
    for (file, e) in entries {
        let name = e.get("Name").map_or("", String::as_str);
        let exe = e.get("Exec").and_then(|c| program(c)).map(real);
        // Shells and interpreters start many programs, so they cannot stand for one of them.
        let exe = exe.filter(|p| p.is_file() && !matches!(p.file_name().and_then(|n| n.to_str()), Some("sh" | "dash" | "bash" | "env" | "gjs-console" | "flatpak" | "snap" | "xdg-open")));
        let exe = exe.filter(|p| !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("python") || n.to_string_lossy().starts_with("perl")));
        let mut a = match owner.get(&file) {
            Some(p) => {
                let id = format!("pkg:{}", p.name);
                if KNOWN.iter().any(|(k, ..)| *k == id) {
                    app(id, name, Some(vendor_version(&p.version)), "desktop")
                } else {
                    // One package can bring several programs.
                    let key = if out.iter().any(|a: &Application| a.key == id) { format!("{id}:{name}") } else { id };
                    Application { notes: vec![DISTRIBUTION.into()], ..app(key, name, Some(&p.version), "package") }
                }
            }
            None => app(format!("desktop:{}", crate::platform::file_name(&file).trim_end_matches(".desktop")), name, e.get("X-AppImage-Version").map(String::as_str), "desktop"),
        };
        a.install_location = exe.as_deref().and_then(own_folder);
        a.executables = exe.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        out.push(a);
    }
    if find_tool("flatpak").is_some() {
        out.extend(tool("flatpak", &["list", "--app", "--columns=application,version,name"], LIMIT).map(|r| parse_flatpak(&r.1)).unwrap_or_default());
    }
    if find_tool("snap").is_some() {
        out.extend(tool("snap", &["list"], LIMIT).map(|r| parse_snap(&r.1)).unwrap_or_default());
    }
    out.extend(upstream_tools(Path::new("/usr/local/go"), h.as_deref()));
    out
}

/// Tools that people install from the vendor instead of a package.
fn upstream_tools(go: &Path, home: Option<&Path>) -> Vec<Application> {
    let mut out = vec![];
    if let Some(v) = std::fs::read_to_string(go.join("VERSION")).ok().and_then(|t| t.lines().next()?.strip_prefix("go").map(String::from)) {
        let exe = go.join("bin/go").to_string_lossy().into_owned();
        out.push(Application {
            publisher: Some("go.dev".into()),
            install_location: Some(go.to_string_lossy().into_owned()),
            executables: vec![exe],
            ..app("tool:go".into(), "Go programming language", Some(&v), "tool")
        });
    }
    for d in home.iter().flat_map(|h| std::fs::read_dir(h.join(".nvm/versions/node")).into_iter().flatten().flatten()) {
        let n = d.file_name().to_string_lossy().into_owned();
        let (Some(v), exe) = (n.strip_prefix('v'), d.path().join("bin/node")) else { continue };
        if exe.is_file() {
            out.push(Application {
                publisher: Some("Node.js".into()),
                install_location: Some(d.path().to_string_lossy().into_owned()),
                executables: vec![exe.to_string_lossy().into_owned()],
                ..app(format!("tool:node@{v}"), "Node.js", Some(v), "tool")
            });
        }
    }
    out
}

/// What an application bundle says about itself.
fn bundle(dir: &Path) -> Option<Application> {
    let v = plist::Value::from_file(dir.join("Contents/Info.plist")).ok()?;
    let d = v.as_dictionary()?;
    let text = |k: &str| d.get(k).and_then(|v| v.as_string()).filter(|s| !s.is_empty()).map(String::from);
    let file = dir.file_stem()?.to_string_lossy().into_owned();
    let id = text("CFBundleIdentifier").unwrap_or_else(|| file.clone());
    let name = text("CFBundleDisplayName").or_else(|| text("CFBundleName")).unwrap_or(file);
    let version = text("CFBundleShortVersionString").or_else(|| text("CFBundleVersion"));
    let exe = text("CFBundleExecutable").map(|e| dir.join("Contents/MacOS").join(e).to_string_lossy().into_owned());
    let apple = id.starts_with("com.apple.");
    let a = app(format!("app:{id}"), &name, version.as_deref(), "desktop");
    Some(Application {
        publisher: a.publisher.clone().or(apple.then(|| "Apple".into())),
        install_location: Some(dir.to_string_lossy().into_owned()),
        executables: exe.into_iter().collect(),
        system_component: dir.starts_with("/System"),
        ..a
    })
}

fn bundles(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "app") {
            out.push(p);
        } else if depth > 0 && e.file_type().is_ok_and(|t| t.is_dir()) {
            bundles(&p, depth - 1, out);
        }
    }
}

/// The formulas that the user asked for. The many libraries they need are not listed.
fn homebrew(cellar: &Path) -> Vec<Application> {
    let mut out = vec![];
    for formula in std::fs::read_dir(cellar).into_iter().flatten().flatten() {
        let name = formula.file_name().to_string_lossy().into_owned();
        for v in std::fs::read_dir(formula.path()).into_iter().flatten().flatten() {
            let receipt = std::fs::read(v.path().join("INSTALL_RECEIPT.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
            if !receipt.is_some_and(|r| r["installed_on_request"] == true) {
                continue;
            }
            let version = v.file_name().to_string_lossy().into_owned();
            // `3.13.1_2` is the second revision of the package for 3.13.1.
            let upstream = version.split('_').next().unwrap_or(&version);
            let id = format!("brew:{name}");
            let mut a = app(id.clone(), &name, Some(upstream), "homebrew");
            if let Some(line) = name.strip_prefix("python@") {
                (a.name, a.publisher) = (format!("Python {line}"), Some("Python Software Foundation".into()));
            } else if name.starts_with("node@") {
                a.name = "Node.js".into();
            }
            out.push(Application { key: format!("{id}@{version}"), install_location: Some(v.path().to_string_lossy().into_owned()), ..a });
        }
    }
    out
}

fn mac() -> Vec<Application> {
    let mut found = vec![];
    for d in ["/Applications", "/System/Applications"] {
        bundles(Path::new(d), 2, &mut found);
    }
    if let Some(h) = home() {
        bundles(&h.join("Applications"), 2, &mut found);
    }
    let mut out: Vec<Application> = found.iter().filter_map(|d| bundle(d)).collect();
    for c in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
        out.extend(homebrew(Path::new(c)));
    }
    out
}

pub fn discover() -> Vec<Application> {
    let v = consolidate(if cfg!(target_os = "macos") { mac() } else { linux() });
    // The same program in two places is one entry each, but the key must stay unique.
    let mut seen: HashMap<String, usize> = HashMap::new();
    v.into_iter()
        .map(|mut a| {
            let n = seen.entry(a.key.clone()).or_default();
            *n += 1;
            if *n > 1 {
                a.key = format!("{}#{n}", a.key);
            }
            a
        })
        .collect()
}

/// The bundle that a program is part of, if it is one of macOS.
fn enclosing_bundle(path: &Path) -> Option<&Path> {
    path.ancestors().filter(|p| p.extension().is_some_and(|e| e == "app")).last()
}

pub fn file_details(path: &Path) -> FileDetails {
    let b = enclosing_bundle(path).and_then(bundle);
    let signed_by = b.as_ref().and_then(|b| b.publisher.clone());
    FileDetails {
        path: path.to_string_lossy().into_owned(),
        size: std::fs::metadata(path).ok().map(|m| m.len()),
        product: b.as_ref().map(|b| b.name.clone()),
        company: signed_by,
        version: b.and_then(|b| b.version),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_of_packages_become_versions_of_the_vendor() {
        assert_eq!(vendor_version("1:131.0.6778.85-1"), "131.0.6778.85");
        assert_eq!(vendor_version("2.4"), "2.4");
        let o = parse_dpkg_owners("google-chrome-stable: /usr/share/applications/google-chrome.desktop\nlibx:amd64, liby: /usr/share/applications/x.desktop\ndpkg-query: no path found\n");
        assert_eq!(o["/usr/share/applications/google-chrome.desktop"], "google-chrome-stable");
        assert_eq!(o["/usr/share/applications/x.desktop"], "libx");
        assert_eq!(o.len(), 2);
    }

    #[test]
    fn flatpak_and_snap_lists_are_read() {
        let f = parse_flatpak("org.mozilla.firefox\t146.0\tFirefox\norg.x.Tool\t\tTool\nbroken\n");
        assert_eq!((f.len(), f[0].name.as_str(), f[0].version.as_deref(), f[0].publisher.as_deref()), (2, "Mozilla Firefox", Some("146.0"), Some("Mozilla")));
        assert_eq!(f[1].version, None);
        let s = parse_snap("Name      Version   Rev    Tracking       Publisher   Notes\ncore22    20240111  1122   latest/stable  canonical**  base\nfirefox   146.0-2   3836   latest/stable  mozilla**   -\ntool      1.0       5      latest/stable  someone     classic\n");
        assert_eq!(
            s.iter().map(|a| (a.key.as_str(), a.version.as_deref(), a.publisher.as_deref())).collect::<Vec<_>>(),
            [("snap:firefox", Some("146.0"), Some("Mozilla")), ("snap:tool", Some("1.0"), Some("someone"))]
        );
    }

    #[test]
    fn bundles_and_formulas_are_read() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("Suite/Tool.app/Contents");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("Info.plist"), "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.x.tool</string><key>CFBundleName</key><string>Tool</string><key>CFBundleShortVersionString</key><string>2.1</string><key>CFBundleExecutable</key><string>tool</string></dict></plist>").unwrap();
        let mut v = vec![];
        bundles(d.path(), 2, &mut v);
        let a = bundle(&v[0]).unwrap();
        assert_eq!((a.key.as_str(), a.name.as_str(), a.version.as_deref(), a.system_component), ("app:com.x.tool", "Tool", Some("2.1"), false));
        assert!(a.executables[0].ends_with("Tool.app/Contents/MacOS/tool"));
        let details = file_details(&c.join("Frameworks/Helper.app/Contents/MacOS/helper"));
        assert_eq!(details.product.as_deref(), Some("Tool"), "helpers belong to the outer bundle");
        let put = |f: &str, asked: bool| {
            let p = d.path().join("Cellar").join(f);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("INSTALL_RECEIPT.json"), format!("{{\"installed_on_request\":{asked}}}")).unwrap();
        };
        put("git/2.50.1", true);
        put("python@3.13/3.13.1_2", true);
        put("openssl@3/3.5.0", false);
        let mut b: Vec<_> = homebrew(&d.path().join("Cellar")).into_iter().map(|a| (a.key, a.name, a.version.unwrap())).collect();
        b.sort();
        assert_eq!(b, [("brew:git@2.50.1", "Git", "2.50.1"), ("brew:python@3.13@3.13.1_2", "Python 3.13", "3.13.1")].map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())));
    }

    #[test]
    fn tools_from_the_vendor_are_found() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("go")).unwrap();
        std::fs::write(d.path().join("go/VERSION"), "go1.25.1\ntime 2025\n").unwrap();
        std::fs::create_dir_all(d.path().join(".nvm/versions/node/v22.1.0/bin")).unwrap();
        std::fs::write(d.path().join(".nvm/versions/node/v22.1.0/bin/node"), "").unwrap();
        let v = upstream_tools(&d.path().join("go"), Some(d.path()));
        assert_eq!(v.iter().map(|a| a.version.as_deref().unwrap()).collect::<Vec<_>>(), ["1.25.1", "22.1.0"]);
        assert_eq!(own_folder(Path::new("/opt/tool/run")).as_deref(), Some("/opt/tool"));
        assert_eq!(own_folder(Path::new("/usr/bin/run")), None);
    }

    #[test]
    fn keys_are_unique_on_this_computer() {
        let v = discover();
        let keys: HashSet<&String> = v.iter().map(|a| &a.key).collect();
        assert_eq!(keys.len(), v.len());
    }
}
