//! Path safety. Every file is checked here when it is listed and again right before it is moved.
//! The rules only ever allow: anything not recognised as an approved cache, log or temporary
//! file is refused.
use crate::error::{Error, Result};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::path::{Component, Prefix};
use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

#[cfg(windows)]
const REPARSE_POINT: u32 = 0x400;
#[cfg(windows)]
const SYSTEM: u32 = 0x4;

/// Folder names that mark personal or irreplaceable data wherever they appear.
const PROTECTED_NAMES: &[&str] = &[
    "documents",
    "my documents",
    "pictures",
    "photos",
    "videos",
    "music",
    "desktop",
    "downloads",
    "onedrive",
    "dropbox",
    "google drive",
    "icloud drive",
    "saved games",
    "savegames",
    "savegame",
    "saves",
    "save",
    "savedata",
    "mods",
    "worlds",
    "screenshots",
    "steamapps",
    "backup",
    "backups",
    "windows",
    "system32",
    "syswow64",
    "winsxs",
    "program files",
    "program files (x86)",
    "programdata",
    ".git",
    ".ssh",
    ".gnupg",
    "source",
    "repos",
    "projects",
];

/// File types people create themselves. They are refused even inside temporary folders.
const PROTECTED_EXTENSIONS: &[&str] = &[
    "doc", "docx", "docm", "dot", "dotx", "xls", "xlsx", "xlsm", "csv", "ppt", "pptx", "pdf", "odt", "ods", "odp", "rtf", "txt", "md", "tex", "one", "pages", "numbers", "key", "jpg", "jpeg", "png",
    "gif", "bmp", "tif", "tiff", "webp", "heic", "raw", "cr2", "cr3", "nef", "arw", "dng", "svg", "psd", "ai", "xcf", "kra", "clip", "blend", "fbx", "obj", "mp4", "mov", "avi", "mkv", "wmv", "webm",
    "mp3", "wav", "flac", "m4a", "ogg", "aup3", "flp", "als", "prproj", "aep", "drp", "veg", "sav", "save", "sl2", "ess", "pak", "esp", "esm", "jar", "mcworld", "rbxl", "rbxlx", "zip", "7z", "rar",
    "tar", "gz", "iso", "bak", "pst", "ost", "eml", "msg", "kdbx", "pfx", "p12", "pem", "ppk", "wallet", "dat", "c", "cpp", "h", "cs", "rs", "py", "js", "ts", "tsx", "jsx", "java", "go", "lua",
    "php", "rb", "sql", "ipynb", "html", "css", "sln", "csproj", "vcxproj",
];

/// The user's standard folders. Injected so that tests never touch the real ones.
#[derive(Debug, Clone)]
pub struct KnownDirs {
    pub profile: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub temp: PathBuf,
    /// Files and folders that cleanup must never touch, such as those of Sentinel itself.
    pub protected: Vec<PathBuf>,
}

impl KnownDirs {
    /// Linux: caches in `~/.cache` and settings in `~/.config`. macOS: `~/Library/Caches` and `~/Library/Application Support`.
    /// Shared temporary folders such as `/tmp` hold files of every user and of the system, so they are never cleaned.
    #[cfg(unix)]
    pub fn from_env() -> Option<Self> {
        let profile = crate::collect::unix::home().filter(|h| h.components().count() > 1)?;
        let base = |var: &str, standard: &str| {
            std::env::var_os(var).map(PathBuf::from).filter(|p| cfg!(target_os = "linux") && p.is_absolute() && is_inside(p, &profile)).unwrap_or_else(|| profile.join(standard))
        };
        let (local, roaming) = if cfg!(target_os = "macos") { ("Library/Caches", "Library/Application Support") } else { (".cache", ".config") };
        let (local, roaming) = (base("XDG_CACHE_HOME", local), base("XDG_CONFIG_HOME", roaming));
        Some(Self { temp: local.join("Temp"), local, roaming, profile, protected: vec![] })
    }

    #[cfg(windows)]
    pub fn from_env() -> Option<Self> {
        use crate::collect::win::env_dir;
        let local = env_dir("LOCALAPPDATA")?;
        // The standard location, not %TEMP%: a redirected TEMP could point anywhere.
        Some(Self { profile: env_dir("USERPROFILE")?, roaming: env_dir("APPDATA")?, temp: local.join("Temp"), local, protected: vec![] })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
}

fn refuse<T>(p: &Path, why: &str) -> Result<T> {
    Err(Error::Unsafe(format!("{} ({why})", p.display())))
}

/// Rejects anything but a plain, absolute path. This runs before any file access.
#[cfg(unix)]
pub fn check_syntax(p: &Path) -> Result<()> {
    let Some(s) = p.to_str().filter(|s| !s.is_empty() && !s.chars().any(char::is_control)) else {
        return refuse(p, "the path is empty or not valid text");
    };
    let Some(rest) = s.strip_prefix('/') else {
        return refuse(p, "the path is not absolute");
    };
    // Checked on the text, because Path::components silently normalises some of these.
    for part in rest.split('/') {
        match part {
            ".." | "." => return refuse(p, "relative parts are not allowed"),
            "" => return refuse(p, "the path contains an empty part"),
            _ => {}
        }
    }
    Ok(())
}

/// Rejects anything but a plain, absolute drive path. This runs before any file access.
#[cfg(windows)]
pub fn check_syntax(p: &Path) -> Result<()> {
    let s = p.to_string_lossy();
    if s.is_empty() || s.contains('\0') || p.to_str().is_none() {
        return refuse(p, "the path is empty or not valid text");
    }
    let mut parts = p.components();
    match parts.next() {
        Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_)) => {}
        _ => return refuse(p, "only paths on a local drive are allowed"),
    }
    if parts.next() != Some(Component::RootDir) {
        return refuse(p, "the path is not absolute");
    }
    // Checked on the text, because Path::components silently normalises some of these.
    for part in s[2..].split(['\\', '/']).skip(1) {
        if part == ".." || part == "." {
            return refuse(p, "relative parts are not allowed");
        }
        if part.is_empty() {
            return refuse(p, "the path contains an empty part");
        }
        if part.contains([':', '*', '?', '"', '<', '>', '|']) {
            return refuse(p, "the path contains characters that have a special meaning");
        }
        if part.ends_with(['.', ' ']) {
            return refuse(p, "Windows would change the end of this name");
        }
    }
    Ok(())
}

/// "Is strictly inside", compared folder by folder. Upper and lower case differ only on Linux.
pub fn is_inside(child: &Path, parent: &Path) -> bool {
    let low = |p: &Path| p.components().map(|c| crate::platform::fold(&c.as_os_str().to_string_lossy())).collect::<Vec<_>>();
    let (c, p) = (low(child), low(parent));
    c.len() > p.len() && c[..p.len()] == p[..]
}

fn plain(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(r) if !r.starts_with("UNC") => PathBuf::from(r),
        _ => p,
    }
}

pub fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    return m.file_attributes() & REPARSE_POINT != 0;
    #[cfg(unix)]
    return m.file_type().is_symlink();
}

/// Whether a cleanup root itself is acceptable: a real folder, deep enough, in the user's
/// application data, reached without links.
pub fn check_root(root: &Path, dirs: &KnownDirs) -> Result<PathBuf> {
    check_syntax(root)?;
    let is_temp = root == dirs.temp;
    let parent = [&dirs.local, &dirs.roaming].into_iter().find(|b| is_inside(root, b));
    let Some(base) = parent else { return refuse(root, "it is outside the application data folders") };
    let depth = root.components().count() - base.components().count();
    if depth < 2 && !is_temp && !root.file_name().is_some_and(|n| ["crashdumps", "npm-cache", "d3dscache"].contains(&n.to_string_lossy().to_lowercase().as_str())) {
        return refuse(root, "it is too broad");
    }
    if let Some(n) = protected_name(root, base) {
        return refuse(root, &format!("it contains the protected folder name \"{n}\""));
    }
    let mut cur = base.clone();
    for c in root.components().skip(base.components().count()) {
        cur.push(c);
        let m = fs::symlink_metadata(&cur)?;
        if is_link(&m) || !m.is_dir() {
            return refuse(&cur, "it is a link or not a folder");
        }
    }
    let real = plain(fs::canonicalize(root)?);
    if !is_inside(&real, &plain(fs::canonicalize(base)?)) {
        return refuse(root, "it leads outside the application data folders");
    }
    Ok(real)
}

fn protected_name(p: &Path, below: &Path) -> Option<String> {
    p.components().skip(below.components().count()).map(|c| c.as_os_str().to_string_lossy().to_lowercase()).find(|c| PROTECTED_NAMES.contains(&c.as_str()))
}

pub fn has_protected_extension(p: &Path) -> bool {
    p.extension().is_some_and(|e| PROTECTED_EXTENSIONS.contains(&e.to_string_lossy().to_lowercase().as_str()))
}

/// Full check of one file against the root of the rule that proposed it.
/// `cache_owned` means the application created the whole folder as its cache, so file types
/// such as images and data files inside it are not the user's own.
pub fn check_file(path: &Path, root: &Path, dirs: &KnownDirs, cache_owned: bool) -> Result<Checked> {
    check_syntax(path)?;
    let real_root = check_root(root, dirs)?;
    if !is_inside(path, root) {
        return refuse(path, "it is outside the approved folder");
    }
    if dirs.protected.iter().any(|p| is_inside(path, p) || path.as_os_str().eq_ignore_ascii_case(p)) {
        return refuse(path, "it belongs to Sentinel");
    }
    // Folder names only: a file that happens to be called "save" is judged by its extension.
    if let Some(n) = path.parent().and_then(|p| protected_name(p, root)) {
        return refuse(path, &format!("it is in a protected folder named \"{n}\""));
    }
    if !cache_owned && has_protected_extension(path) {
        return refuse(path, "this file type is treated as personal data");
    }
    let mut cur = root.to_path_buf();
    for c in path.components().skip(root.components().count()) {
        cur.push(c);
        if is_link(&fs::symlink_metadata(&cur)?) {
            return refuse(&cur, "links are never followed or removed");
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() {
        return refuse(path, "it is not a regular file");
    }
    #[cfg(windows)]
    if m.file_attributes() & SYSTEM != 0 {
        return refuse(path, "it is marked as a system file");
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::uid(&m) != crate::collect::unix::uid() {
        return refuse(path, "it belongs to another account");
    }
    // The resolved location must agree with the one that was approved.
    if !is_inside(&plain(fs::canonicalize(path)?), &real_root) {
        return refuse(path, "it leads outside the approved folder");
    }
    Ok(Checked { path: path.to_path_buf(), size: m.len(), modified: m.modified()? })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Test paths are written the way of Windows.
    pub fn rel(p: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) { p.to_string() } else { p.replace('\\', "/") })
    }

    /// A synthetic user profile in a temporary directory.
    pub fn sandbox() -> (tempfile::TempDir, KnownDirs) {
        let t = tempfile::tempdir().unwrap();
        // The long form of the path, since the temporary directory may use 8.3 names.
        let base = plain(fs::canonicalize(t.path()).unwrap()).join("home");
        let d = KnownDirs { local: base.join(rel(r"AppData\Local")), roaming: base.join(rel(r"AppData\Roaming")), temp: base.join(rel(r"AppData\Local\Temp")), profile: base, protected: vec![] };
        for p in [&d.temp, &d.roaming, &d.profile.join("Documents"), &d.local.join(rel(r"App\Cache"))] {
            fs::create_dir_all(p).unwrap();
        }
        (t, d)
    }
    pub fn file(p: &Path, n: usize) -> PathBuf {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![7u8; n]).unwrap();
        p.to_path_buf()
    }
    /// Junctions need no special permission, unlike symbolic links.
    #[cfg(unix)]
    pub fn junction(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }
    #[cfg(windows)]
    pub fn junction(link: &Path, target: &Path) {
        let s = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_unix_paths_are_rejected() {
        for p in ["", "relative", "./a", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\0b", "/a\nb", "~/a", r"C:\a"] {
            assert!(matches!(check_syntax(Path::new(p)), Err(Error::Unsafe(_))), "{p:?} must be refused");
        }
        assert!(check_syntax(Path::new("/home/me/.cache/a b: c*.tmp")).is_ok());
        assert_eq!(is_inside(Path::new("/Home/me"), Path::new("/home")), cfg!(target_os = "macos"));
    }

    #[cfg(unix)]
    #[test]
    fn the_real_folders_are_private_ones() {
        let d = KnownDirs::from_env().unwrap();
        assert!(is_inside(&d.local, &d.profile) && is_inside(&d.roaming, &d.profile) && !d.temp.starts_with("/tmp"));
        for r in ["/", "/tmp", "/var/tmp", "/usr/share", "/etc"] {
            assert!(check_root(Path::new(r), &d).is_err(), "{r}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn invalid_paths_are_rejected() {
        for p in [
            "",
            "relative.txt",
            r"C:relative.txt",
            r"\rooted.txt",
            r"\\server\share\a",
            r"\\?\C:\a",
            r"\\.\PhysicalDrive0",
            r"C:\a\..\Windows\x",
            r"C:\a\.\b",
            r"C:\a\\b",
            r"C:\a\b.txt:stream",
            r"C:\a\b.txt.",
            r"C:\a\b ",
            r"C:\a\*",
            "C:/a/../b",
            "C:\\a\0b",
        ] {
            assert!(matches!(check_syntax(Path::new(p)), Err(Error::Unsafe(_))), "{p:?} must be refused");
        }
        assert!(check_syntax(Path::new(r"C:\Users\me\AppData\Local\Temp\a b.tmp")).is_ok());
    }

    #[test]
    fn an_ordinary_cache_file_is_accepted() {
        let (_t, d) = sandbox();
        let root = d.local.join(rel(r"App\Cache"));
        let f = file(&root.join("f_0001"), 10);
        assert_eq!(check_file(&f, &root, &d, true).unwrap().size, 10);
    }

    #[test]
    fn protected_and_broad_roots_cannot_be_cleaned() {
        let (_t, d) = sandbox();
        for r in [d.profile.clone(), d.profile.join("Documents"), d.local.clone(), d.roaming.clone(), rel(r"C:\"), rel(r"C:\Windows\Temp"), rel(r"C:\Program Files\X\Cache")] {
            assert!(check_root(&r, &d).is_err(), "{}", r.display());
        }
        for n in [r"Game\Saves", r"Game\mods", r"App\Backups", r"Google Drive\Cache"] {
            let r = d.local.join(rel(n));
            fs::create_dir_all(&r).unwrap();
            assert!(check_root(&r, &d).is_err(), "{n}");
        }
        fs::create_dir_all(d.local.join("Vendor")).unwrap();
        assert!(check_root(&d.local.join("Vendor"), &d).is_err(), "a whole vendor folder is too broad");
        assert!(check_root(&d.temp, &d).is_ok());
    }

    #[test]
    fn personal_files_in_temporary_folders_are_refused() {
        let (_t, d) = sandbox();
        for n in ["thesis.docx", "photo.JPG", "game.sav", "work.zip", r"Documents\a.tmp", r"saves\slot1.tmp", r"repo\.git\objects\ab"] {
            let f = file(&d.temp.join(rel(n)), 1);
            assert!(check_file(&f, &d.temp, &d, false).is_err(), "{n}");
        }
        assert!(check_file(&file(&d.temp.join("a.tmp"), 1), &d.temp, &d, false).is_ok());
    }

    #[test]
    fn files_outside_the_root_are_refused() {
        let (_t, d) = sandbox();
        let root = d.local.join(rel(r"App\Cache"));
        let sibling = file(&d.local.join(rel(r"App\Cache2\x")), 1);
        assert!(check_file(&sibling, &root, &d, true).is_err(), "a shared name prefix is not containment");
        assert!(check_file(&root.join(rel(r"..\..\..\..\Documents\a")), &root, &d, true).is_err());
        assert!(check_file(&root, &root, &d, true).is_err(), "the root itself is never an item");
    }

    #[test]
    fn junctions_cannot_bypass_the_restrictions() {
        let (_t, d) = sandbox();
        let docs = d.profile.join("Documents");
        let secret = file(&docs.join("data"), 5);
        let root = d.local.join(rel(r"App\Cache"));
        junction(&root.join("link"), &docs);
        assert!(check_file(&root.join(rel(r"link\data")), &root, &d, true).is_err());
        assert!(check_file(&root.join("link"), &root, &d, true).is_err(), "the junction itself is not removed either");
        // A junction in place of the cache folder.
        let fake = d.local.join(rel(r"App\Fake"));
        junction(&fake, &docs);
        assert!(check_root(&fake, &d).is_err());
        // A junction higher up.
        junction(&d.local.join("Moved"), &d.profile);
        assert!(check_root(&d.local.join(rel(r"Moved\Documents")), &d).is_err());
        fs::create_dir_all(d.profile.join("Stuff")).unwrap();
        assert!(check_root(&d.local.join(rel(r"Moved\Stuff")), &d).is_err());
        assert!(secret.exists());
    }

    #[test]
    fn symbolic_links_to_files_are_refused() {
        let (_t, d) = sandbox();
        let target = file(&d.profile.join(rel(r"Documents\t")), 1);
        let link = d.temp.join("l.tmp");
        // Creating symbolic links needs Developer Mode or elevation.
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&target, &link);
        match made {
            Ok(()) => assert!(check_file(&link, &d.temp, &d, false).is_err()),
            Err(e) => eprintln!("symbolic link not created ({e}); junction tests cover the same check"),
        }
    }
}
