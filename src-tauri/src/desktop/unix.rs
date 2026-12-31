//! macOS opens things with `open`, Linux with `xdg-open` and its file manager. Nothing here runs a file: only its folder opens.
use super::failed;
use sentinel_core::{
    error::{Error, Result},
    storage::safety::check_syntax,
};
use std::{
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

/// Pages of System Settings. Linux desktops have no common address for theirs.
#[cfg(target_os = "macos")]
pub const SETTINGS_PAGES: &[(&str, &str)] = &[
    ("security", "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension"),
    ("startup", "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"),
    ("update", "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"),
    ("storage", "x-apple.systempreferences:com.apple.settings.Storage"),
    ("network", "x-apple.systempreferences:com.apple.Network-Settings.extension"),
];
#[cfg(not(target_os = "macos"))]
pub const SETTINGS_PAGES: &[(&str, &str)] = &[];

/// An AppImage points its own program at the libraries inside it. Other programs must not get those.
fn without_app_image(c: &mut Command) {
    let Some(dir) = std::env::var("APPDIR").ok().filter(|d| d.len() > 1) else { return };
    for (k, v) in std::env::vars().filter(|(_, v)| v.contains(&dir)) {
        let rest: Vec<&str> = v.split(':').filter(|p| !p.contains(&dir)).collect();
        if rest.is_empty() {
            c.env_remove(k);
        } else {
            c.env(k, rest.join(":"));
        }
    }
}

fn run(program: &str, args: &[&str], what: &'static str) -> Result<()> {
    let mut c = Command::new(program);
    without_app_image(&mut c);
    let mut child = c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|_| failed(what))?;
    for _ in 0..30 {
        if let Some(s) = child.try_wait()? {
            return if s.success() { Ok(()) } else { Err(failed(what)) };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Some desktops keep the command alive for as long as the browser runs.
    std::thread::spawn(move || child.wait());
    Ok(())
}

const OPEN: &str = if cfg!(target_os = "macos") { "/usr/bin/open" } else { "xdg-open" };

pub fn open(uri: &str) -> Result<()> {
    run(OPEN, &[uri], "This page")
}

/// An existing file or folder, given by its full path.
pub fn local_path(path: &str) -> Result<&Path> {
    let p = Path::new(path);
    if path != "/" && check_syntax(p).is_err() {
        return Err(Error::Invalid("this is not a local path".into()));
    }
    if !p.exists() {
        return Err(Error::NotFound(format!("{path}. It may have been moved or removed")));
    }
    Ok(p)
}

/// Shows the item selected in its folder.
pub fn reveal(path: &str) -> Result<()> {
    let p = local_path(path)?;
    const WHAT: &str = "This folder";
    if cfg!(target_os = "macos") {
        return run(OPEN, &["-R", path], WHAT);
    }
    let uri = tauri::Url::from_file_path(p).map_err(|()| failed(WHAT))?;
    // A comma would start a second item.
    let items = format!("array:string:{}", uri.as_str().replace(',', "%2C"));
    let ask = ["--session", "--print-reply", "--dest=org.freedesktop.FileManager1", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1.ShowItems", &items, "string:"];
    // Not every file manager can select an item. Opening the folder works everywhere.
    run("dbus-send", &ask, WHAT).or_else(|_| {
        let folder = if p.is_dir() { p } else { p.parent().unwrap_or(p) };
        run(OPEN, &[&folder.to_string_lossy()], WHAT)
    })
}

pub fn properties(_: &str) -> Result<()> {
    Err(Error::Unavailable("The properties dialog", "it exists only on Windows".into()))
}
