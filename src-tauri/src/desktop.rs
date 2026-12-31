//! The few places where Sentinel asks Windows to open something for the user.
//! Nothing here runs a scanned file: Explorer selects it or shows its properties.
use sentinel_core::error::{Error, Result};
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path, ptr::null};
use windows_sys::Win32::{
    System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED},
    UI::{
        Shell::{SHObjectProperties, SHOpenFolderAndSelectItems, SHParseDisplayName, ShellExecuteW, SHOP_FILEPATH},
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

/// Windows settings pages the interface may open, by name.
pub const SETTINGS_PAGES: &[(&str, &str)] = &[
    ("security", "windowsdefender:"),
    ("startup", "ms-settings:startupapps"),
    ("apps", "ms-settings:appsfeatures"),
    ("update", "ms-settings:windowsupdate"),
    ("storage", "ms-settings:storagesense"),
    ("network", "ms-settings:network-status"),
    ("firewall", "windowsdefender://network/"),
    ("privacy", "ms-settings:privacy"),
    ("camera", "ms-settings:privacy-webcam"),
    ("microphone", "ms-settings:privacy-microphone"),
    ("location", "ms-settings:privacy-location"),
];

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn failed(what: &'static str) -> Error {
    Error::Unavailable(what, "Windows could not open it".into())
}

fn open(uri: &str) -> Result<()> {
    let (verb, file) = (wide("open"), wide(uri));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) };
    if r as isize > 32 {
        Ok(())
    } else {
        Err(failed("This page"))
    }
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

/// An existing file or folder on a local drive.
pub fn local_path(path: &str) -> Result<&Path> {
    let p = Path::new(path);
    let b = path.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    if !drive || path.contains(['"', '/', '\0', '*', '?']) || path[2..].contains(':') {
        return Err(Error::Invalid("this is not a local path".into()));
    }
    if !p.exists() {
        return Err(Error::NotFound(format!("{path}. It may have been moved or removed")));
    }
    Ok(p)
}

/// Opens the parent folder in Explorer with the item selected.
pub fn reveal(path: &str) -> Result<()> {
    let w = wide(local_path(path)?);
    // SAFETY: COM is initialised for this thread, `pidl` is freed exactly once and pointers stay valid.
    unsafe {
        let com = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut pidl = std::ptr::null_mut();
        let mut ok = SHParseDisplayName(w.as_ptr(), std::ptr::null_mut(), &mut pidl, 0, std::ptr::null_mut()) >= 0;
        if ok {
            ok = SHOpenFolderAndSelectItems(pidl, 0, null(), 0) >= 0;
            CoTaskMemFree(pidl as *const _);
        }
        if com {
            CoUninitialize();
        }
        if ok {
            Ok(())
        } else {
            Err(failed("This folder"))
        }
    }
}

/// The Windows properties dialog. It has to be called on the main thread, which pumps its messages.
pub fn properties(path: &str) -> Result<()> {
    let w = wide(local_path(path)?);
    // SAFETY: the path is NUL-terminated and outlives the call.
    if unsafe { SHObjectProperties(std::ptr::null_mut(), SHOP_FILEPATH as u32, w.as_ptr(), null()) } != 0 {
        Ok(())
    } else {
        Err(failed("The properties dialog"))
    }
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
        assert_eq!(settings_uri("startup").unwrap(), "ms-settings:startupapps");
        assert!(settings_uri("ms-settings:privacy").is_err());
        assert!(settings_uri("calc").is_err());
    }

    #[test]
    fn only_existing_local_paths_are_revealed() {
        assert!(local_path(r"C:\Windows").is_ok());
        for bad in [r"\\server\share\x", "C:", "relative", r"C:\Windows\explorer.exe:stream", r"C:\Windows /select", "https://x.test", r"C:\does-not-exist-sentinel"] {
            assert!(local_path(bad).is_err(), "{bad}");
        }
    }
}
