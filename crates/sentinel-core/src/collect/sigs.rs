//! File version resources and Authenticode verification. Files are read, never executed.
use super::{win::*, FileDetails};
use crate::model::Signature;
use std::{ffi::c_void, fs::File, os::windows::io::AsRawHandle, path::Path, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Security::{
            Cryptography::{Catalog::*, *},
            WinTrust::*,
        },
        Storage::FileSystem::*,
    },
};

const ACTION_GENERIC_VERIFY_V2: GUID = GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);
const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;

pub fn version_info(path: &Path) -> FileDetails {
    let mut out = FileDetails { path: path.to_string_lossy().into_owned(), size: path.metadata().ok().map(|m| m.len()), ..Default::default() };
    unsafe {
        let w = wide(path);
        let size = GetFileVersionInfoSizeW(w.as_ptr(), ptr::null_mut());
        if size == 0 {
            return out;
        }
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, buf.as_mut_ptr().cast()) == 0 {
            return out;
        }
        let block = buf.as_ptr().cast::<c_void>();
        let query = |sub: &str| {
            let (mut p, mut len) = (ptr::null_mut::<c_void>(), 0u32);
            (VerQueryValueW(block, wide(sub).as_ptr(), &mut p, &mut len) != 0 && !p.is_null() && len > 0).then_some((p, len))
        };
        let mut langs = vec![];
        if let Some((p, len)) = query(r"\VarFileInfo\Translation") {
            let pairs = std::slice::from_raw_parts(p.cast::<u16>(), len as usize / 2);
            langs.extend(pairs.as_chunks::<2>().0.iter().map(|c| format!("{:04x}{:04x}", c[0], c[1])));
        }
        langs.extend(["040904b0".to_string(), "040904e4".into(), "000004b0".into()]);
        let text = |name: &str| {
            langs.iter().find_map(|l| {
                let (p, len) = query(&format!(r"\StringFileInfo\{l}\{name}"))?;
                let s = from_wide(std::slice::from_raw_parts(p.cast::<u16>(), len as usize)).trim().to_string();
                (!s.is_empty()).then_some(s)
            })
        };
        out.company = text("CompanyName");
        out.product = text("ProductName");
        out.description = text("FileDescription");
        out.version = text("ProductVersion").filter(|v| v.starts_with(|c: char| c.is_ascii_digit())).or_else(|| {
            let (p, len) = query(r"\")?;
            if (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
                return None;
            }
            let f = &*p.cast::<VS_FIXEDFILEINFO>();
            Some(format!("{}.{}.{}.{}", f.dwFileVersionMS >> 16, f.dwFileVersionMS & 0xffff, f.dwFileVersionLS >> 16, f.dwFileVersionLS & 0xffff))
        });
    }
    out
}

unsafe fn trust(choice: u32, union: WINTRUST_DATA_0) -> (i32, Option<String>) {
    let mut data: WINTRUST_DATA = std::mem::zeroed();
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = choice;
    data.Anonymous = union;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // Verification must never cause network traffic.
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    let mut action = ACTION_GENERIC_VERIFY_V2;
    let status = WinVerifyTrust(ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    let mut signer = None;
    let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
    if !prov.is_null() {
        let sg = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if !sg.is_null() && (*sg).csCertChain > 0 && !(*sg).pasCertChain.is_null() {
            let cert = (*(*sg).pasCertChain).pCert;
            let mut buf = [0u16; 256];
            if CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, ptr::null(), buf.as_mut_ptr(), 256) > 1 {
                signer = Some(from_wide(&buf));
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    (status, signer)
}

/// Windows components are usually signed through a security catalog rather than in the file.
unsafe fn catalog_trust(path: &Path) -> Option<(i32, Option<String>)> {
    let file = File::open(path).ok()?;
    let handle = file.as_raw_handle();
    for alg in ["SHA256", "SHA1"] {
        let mut admin = 0isize;
        if CryptCATAdminAcquireContext2(&mut admin, ptr::null(), wide(alg).as_ptr(), ptr::null(), 0) == 0 {
            continue;
        }
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        let mut result = None;
        if CryptCATAdminCalcHashFromFileHandle2(admin, handle.cast(), &mut len, hash.as_mut_ptr(), 0) != 0 {
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, ptr::null_mut());
            if cat != 0 {
                let mut info: CATALOG_INFO = std::mem::zeroed();
                info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                    let tag = wide(hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect::<String>());
                    let member = wide(path);
                    let mut ci: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                    ci.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                    ci.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
                    ci.pcwszMemberTag = tag.as_ptr();
                    ci.pcwszMemberFilePath = member.as_ptr();
                    ci.hMemberFile = handle.cast();
                    ci.pbCalculatedFileHash = hash.as_mut_ptr();
                    ci.cbCalculatedFileHash = len;
                    ci.hCatAdmin = admin;
                    result = Some(trust(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut ci }));
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if result.is_some() {
            return result;
        }
    }
    None
}

pub fn signature(path: &Path) -> Signature {
    if !path.is_file() {
        return Signature { status: "unknown".into(), signer: None, detail: "The file could not be read.".into() };
    }
    let w = wide(path);
    let (mut status, mut signer) = unsafe {
        let mut fi: WINTRUST_FILE_INFO = std::mem::zeroed();
        fi.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        fi.pcwszFilePath = w.as_ptr();
        trust(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut fi })
    };
    let mut via = "embedded signature";
    if [TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN].contains(&status) {
        if let Some((s, n)) = unsafe { catalog_trust(path) } {
            (status, signer, via) = (s, n, "Windows security catalog");
        }
    }
    match status {
        0 => Signature { status: "valid".into(), signer, detail: format!("Verified through its {via}. Revocation was not checked online.") },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            Signature { status: "unsigned".into(), signer: None, detail: "No digital signature was found. Many legitimate small or open-source tools are unsigned.".into() }
        }
        e => {
            Signature { status: "invalid".into(), signer, detail: format!("Windows could not verify the signature (0x{:08X}). It may be expired, untrusted, or the file may have changed.", e as u32) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_binaries_verify_and_plain_files_are_unsigned() {
        let root = std::env::var("SystemRoot").unwrap();
        // notepad-class binaries are catalog signed; kernel32 has an embedded signature.
        for f in [r"System32\cmd.exe", r"System32\kernel32.dll"] {
            let s = signature(&Path::new(&root).join(f));
            assert_eq!(s.status, "valid", "{f}: {}", s.detail);
            assert!(s.signer.unwrap().contains("Microsoft"));
        }
        let me = std::env::current_exe().unwrap();
        assert_eq!(signature(&me).status, "unsigned");
        assert_eq!(signature(Path::new(r"C:\no\such.exe")).status, "unknown");
    }

    #[test]
    fn version_resource_is_read() {
        let v = version_info(&Path::new(&std::env::var("SystemRoot").unwrap()).join(r"System32\cmd.exe"));
        assert!(v.company.unwrap().contains("Microsoft"));
        assert!(v.version.unwrap().starts_with("10."));
    }
}
