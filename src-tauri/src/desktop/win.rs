//! Explorer selects a file or shows its properties. Nothing here runs it.
use super::failed;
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

pub fn open(uri: &str) -> Result<()> {
    let (verb, file) = (wide("open"), wide(uri));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) };
    if r as isize > 32 {
        Ok(())
    } else {
        Err(failed("This page"))
    }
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
