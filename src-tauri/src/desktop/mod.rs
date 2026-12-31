//! The few places where Sentinel asks the system to open something for the user. Nothing here runs a scanned file.
use sentinel_core::{
    error::{Error, Result},
    platform::NAME,
};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;
#[cfg(unix)]
use unix as system;
#[cfg(windows)]
use win as system;

pub use system::{local_path, properties, reveal};
use system::{open, SETTINGS_PAGES};

fn failed(what: &'static str) -> Error {
    Error::Unavailable(what, format!("{NAME} could not open it"))
}

pub fn settings_uri(page: &str) -> Result<&'static str> {
    SETTINGS_PAGES.iter().find(|(n, _)| *n == page).map(|(_, u)| *u).ok_or_else(|| Error::Invalid("unknown settings page".into()))
}

pub fn open_settings(page: &str) -> Result<()> {
    open(settings_uri(page)?)
}

/// Only web pages over HTTPS. The address is normalised by the URL parser first.
pub fn web_url(url: &str) -> Result<String> {
    let u = tauri::Url::parse(url).map_err(|_| Error::Invalid("this is not a web address".into()))?;
    if u.scheme() != "https" || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() || url.len() > 2000 {
        return Err(Error::Invalid("only https web pages can be opened".into()));
    }
    Ok(u.to_string())
}

pub fn open_web(url: &str) -> Result<()> {
    open(&web_url(url)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_pages_open() {
        assert_eq!(web_url("https://nvd.nist.gov/vuln/detail/CVE-2024-1").unwrap(), "https://nvd.nist.gov/vuln/detail/CVE-2024-1");
        for bad in
            ["http://example.test", "file:///C:/Windows/System32/calc.exe", "javascript:alert(1)", "calc.exe", r"C:\Windows\notepad.exe", "ms-settings:privacy", "https://user:pw@example.test", ""]
        {
            assert!(web_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_listed_settings_pages_open() {
        #[cfg(windows)]
        assert_eq!(settings_uri("startup").unwrap(), "ms-settings:startupapps");
        assert!(settings_uri("ms-settings:privacy").is_err());
        assert!(settings_uri("calc").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn only_existing_local_paths_are_revealed() {
        assert!(local_path("/usr/bin").is_ok() && local_path("/").is_ok());
        for bad in ["usr/bin", "", "-R", "/usr/../usr", "/usr/bin\n", "https://x.test", "/does-not-exist-sentinel"] {
            assert!(local_path(bad).is_err(), "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_existing_local_paths_are_revealed() {
        assert!(local_path(r"C:\Windows").is_ok());
        for bad in [r"\\server\share\x", "C:", "relative", r"C:\Windows\explorer.exe:stream", r"C:\Windows /select", "https://x.test", r"C:\does-not-exist-sentinel"] {
            assert!(local_path(bad).is_err(), "{bad}");
        }
    }
}
