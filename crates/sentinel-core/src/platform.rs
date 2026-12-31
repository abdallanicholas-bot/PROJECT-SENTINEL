//! The few facts about the operating system that shared code needs: what it is called and how its paths look.

#[cfg(windows)]
pub const NAME: &str = "Windows";
#[cfg(target_os = "macos")]
pub const NAME: &str = "macOS";
#[cfg(all(unix, not(target_os = "macos")))]
pub const NAME: &str = "Linux";

/// What to use to look at a suspicious file.
#[cfg(windows)]
pub const SCANNER: &str = "Windows Security";
#[cfg(unix)]
pub const SCANNER: &str = "an antivirus program";

/// Where lists of newer software versions come from.
#[cfg(windows)]
pub const PACKAGES: &str = "Windows Package Manager";
#[cfg(target_os = "macos")]
pub const PACKAGES: &str = "Homebrew";
#[cfg(all(unix, not(target_os = "macos")))]
pub const PACKAGES: &str = "Your package manager";

/// The last part of a path that was recorded on this computer.
pub fn file_name(path: &str) -> &str {
    path.rsplit(if cfg!(windows) { &['\\', '/'][..] } else { &['/'][..] }).next().unwrap_or(path)
}

/// A path in the form used for comparisons. Only Linux tells upper and lower case apart.
pub fn fold(path: &str) -> String {
    if cfg!(windows) {
        path.to_lowercase().replace('/', "\\")
    } else if cfg!(target_os = "macos") {
        path.to_lowercase()
    } else {
        path.to_string()
    }
}

/// Whether a program belongs to the operating system itself, judged by a folder that needs administrator rights to change.
pub fn in_system(exe: &str) -> bool {
    let e = exe.to_lowercase();
    if cfg!(windows) {
        return e.get(1..).is_some_and(|r| r.starts_with(r":\windows\"));
    }
    if cfg!(target_os = "macos") {
        return ["/system/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/sbin/", "/bin/"].iter().any(|p| e.starts_with(p));
    }
    ["/usr/lib/systemd/", "/lib/systemd/", "/usr/libexec/", "/usr/sbin/", "/sbin/"].iter().any(|p| e.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_this_system_are_understood() {
        if cfg!(windows) {
            assert_eq!(file_name(r"C:\a b\c.exe"), "c.exe");
            assert!(in_system(r"C:\Windows\System32\x.exe") && !in_system(r"C:\Program Files\x.exe"));
        } else {
            assert_eq!(file_name("/opt/a b/c"), "c");
            assert!(in_system("/usr/libexec/x") && !in_system("/opt/x") && !in_system("/home/me/usr/sbin/x"));
        }
        assert_eq!(fold("/A/b") == "/A/b", cfg!(all(unix, not(target_os = "macos"))));
    }
}
