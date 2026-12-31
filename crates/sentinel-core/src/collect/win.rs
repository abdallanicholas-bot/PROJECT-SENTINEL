//! Small helpers over the raw Windows API.
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::PathBuf};

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Expands `%NAME%` references without starting a shell. Unknown names are left as they are.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let tail = &rest[a + 1..];
        match tail.find('%') {
            Some(b) if b > 0 => match std::env::var(&tail[..b]) {
                Ok(v) => {
                    out.push_str(&v);
                    rest = &tail[b + 1..];
                }
                Err(_) => {
                    out.push('%');
                    rest = tail;
                }
            },
            _ => {
                out.push('%');
                rest = tail;
            }
        }
    }
    out + rest
}

pub fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Extracts the executable from a command line such as `"C:\a b\c.exe" /x`.
pub fn exe_from_command(cmd: &str) -> Option<String> {
    let cmd = expand_env(cmd.trim());
    let cmd = cmd.strip_prefix(r"\??\").unwrap_or(&cmd).to_string();
    if let Some(rest) = cmd.strip_prefix('"') {
        return rest.split('"').next().filter(|s| !s.is_empty()).map(Into::into);
    }
    // Unquoted: the path runs up to the first ".exe" followed by a space or the end.
    let lower = cmd.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(".exe") {
        let end = from + i + 4;
        if end == cmd.len() || cmd[end..].starts_with([' ', ',', '\t']) {
            return Some(cmd[..end].to_string());
        }
        from = end;
    }
    cmd.split_whitespace().next().map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_resolve_to_executables() {
        let e = |s| exe_from_command(s).unwrap();
        assert_eq!(e(r#""C:\Program Files\A\a.exe" --min"#), r"C:\Program Files\A\a.exe");
        assert_eq!(e(r"C:\Program Files\A\a.exe /background"), r"C:\Program Files\A\a.exe");
        assert_eq!(e(r"C:\x.exe.d\b.exe"), r"C:\x.exe.d\b.exe");
        assert_eq!(e("rundll32 foo.dll,Bar"), "rundll32");
        assert_eq!(exe_from_command("  "), None);
    }

    #[test]
    fn environment_references_expand_without_a_shell() {
        std::env::set_var("SENTINEL_T", "v");
        assert_eq!(expand_env(r"a\%SENTINEL_T%\b"), r"a\v\b");
        assert_eq!(expand_env("100% of %NOPE_X% & calc"), "100% of %NOPE_X% & calc");
    }
}
