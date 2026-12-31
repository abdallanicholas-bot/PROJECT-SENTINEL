//! Shared application identity: maps a process or file to one application key used everywhere.
use crate::{
    model::*,
    platform::{fold, in_system},
};
use std::collections::HashMap;

const SEPARATOR: &str = if cfg!(windows) { "\\" } else { "/" };

#[derive(Default)]
pub struct AppIndex {
    /// Lower-case install folder with trailing separator, longest first.
    folders: Vec<(String, usize)>,
    exes: HashMap<String, usize>,
    apps: Vec<Application>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub key: String,
    pub name: String,
    pub publisher: Option<String>,
}

/// Folders shared by many products say nothing about which one a file belongs to.
#[cfg(unix)]
fn is_shared_folder(folder: &str) -> bool {
    let t = folder.trim_end_matches('/').to_lowercase();
    let depth = t.matches('/').count();
    let shared = [
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/libexec",
        "/usr/share",
        "/usr/games",
        "/usr/local",
        "/usr/local/bin",
        "/snap/bin",
        "/system/applications",
        "/system/library",
        "/opt/homebrew",
        "/opt/homebrew/bin",
    ];
    depth <= 1 || shared.contains(&t.as_str()) || (t.starts_with("/home/") || t.starts_with("/users/")) && depth <= 2
}

/// Folders shared by many products say nothing about which one a file belongs to.
#[cfg(windows)]
fn is_shared_folder(low: &str) -> bool {
    let t = low.trim_end_matches('\\');
    let depth = t.matches('\\').count();
    depth == 0
        || t.ends_with(r"\program files")
        || t.ends_with(r"\program files (x86)")
        || t.ends_with(r"\programdata")
        || t.ends_with(r"\appdata\local")
        || t.ends_with(r"\appdata\roaming")
        || t.ends_with(r"\appdata\local\programs")
        || t.ends_with(r"\windows")
        || t.ends_with(r"\system32")
        || t.ends_with(r"\common files")
        || (t.contains(r"\users\") && depth <= 2)
}

impl AppIndex {
    pub fn new(apps: Vec<Application>) -> Self {
        let mut folders = vec![];
        let mut exes = HashMap::new();
        for (i, a) in apps.iter().enumerate() {
            if let Some(l) = &a.install_location {
                let l = fold(l).trim_end_matches(SEPARATOR).to_string() + SEPARATOR;
                if !is_shared_folder(&l) {
                    folders.push((l, i));
                }
            }
            for e in &a.executables {
                exes.entry(fold(e)).or_insert(i);
            }
        }
        folders.sort_by_key(|(f, i)| (std::cmp::Reverse(f.len()), apps[*i].system_component));
        Self { folders, exes, apps }
    }

    pub fn apps(&self) -> &[Application] {
        &self.apps
    }

    pub fn by_key(&self, key: &str) -> Option<&Application> {
        self.apps.iter().find(|a| a.key == key)
    }

    pub fn find(&self, exe: &str) -> Option<&Application> {
        let low = fold(exe);
        self.exes.get(&low).or_else(|| self.folders.iter().find(|(f, _)| low.starts_with(f)).map(|(_, i)| i)).map(|i| &self.apps[*i])
    }

    /// `product` and `company` come from the executable's version resource.
    pub fn identify(&self, name: &str, exe: Option<&str>, product: Option<&str>, company: Option<&str>) -> Identity {
        if let Some(exe) = exe {
            if let Some(a) = self.find(exe) {
                return Identity { key: a.key.clone(), name: a.name.clone(), publisher: a.publisher.clone().or(company.map(Into::into)) };
            }
            if in_system(exe) {
                return Identity { key: format!("{}:{}", if cfg!(windows) { "windows" } else { "system" }, name.to_lowercase()), name: name.into(), publisher: company.map(Into::into) };
            }
            let label = product.filter(|p| p.len() > 1).map_or_else(|| name.trim_end_matches(".exe").to_string(), Into::into);
            return Identity { key: format!("exe:{}", if cfg!(windows) { exe.to_lowercase() } else { exe.to_string() }), name: label, publisher: company.map(Into::into) };
        }
        Identity { key: format!("process:{}", name.to_lowercase()), name: name.into(), publisher: None }
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    #[test]
    fn programs_are_found_by_file_and_by_their_own_folder() {
        let app =
            |key: &str, dir: Option<&str>, exe: &str| Application { key: key.into(), name: key.into(), install_location: dir.map(Into::into), executables: vec![exe.into()], ..Default::default() };
        let i = AppIndex::new(vec![
            app("chrome", Some("/opt/google/chrome"), "/opt/google/chrome/google-chrome"),
            app("editor", Some("/usr/local/bin"), "/usr/local/bin/editor"),
            app("tool", Some("/Applications/Tool.app"), "/Applications/Tool.app/Contents/MacOS/Tool"),
        ]);
        let id = |p: &str| i.identify("x", Some(p), None, None).key;
        assert_eq!(id("/opt/google/chrome/chrome"), "chrome");
        assert_eq!(id("/usr/local/bin/editor"), "editor");
        assert_eq!(id("/usr/local/bin/other"), "exe:/usr/local/bin/other", "a shared folder belongs to nobody");
        assert_eq!(id("/opt/google/chrome2/x"), "exe:/opt/google/chrome2/x");
        assert_eq!(id("/Applications/Tool.app/Contents/Frameworks/Helper"), "tool");
        assert_eq!(i.identify("polkitd", Some("/usr/libexec/polkitd"), None, None).key, "system:polkitd");
        assert_eq!(i.identify("kthreadd", None, None, None).key, "process:kthreadd");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn app(key: &str, loc: &str) -> Application {
        Application { key: key.into(), name: key.to_uppercase(), install_location: Some(loc.into()), ..Default::default() }
    }

    #[test]
    fn the_most_specific_folder_wins() {
        let i = AppIndex::new(vec![app("suite", r"C:\Program Files\Suite"), app("tool", r"C:\Program Files\Suite\Tool\"), app("bad", r"C:\Program Files")]);
        let id = |p: &str| i.identify("x.exe", Some(p), None, None).key;
        assert_eq!(id(r"c:\program files\suite\TOOL\x.exe"), "tool");
        assert_eq!(id(r"C:\Program Files\Suite\x.exe"), "suite");
        assert_eq!(id(r"C:\Program Files\SuiteOther\x.exe"), r"exe:c:\program files\suiteother\x.exe", "shared folders and prefixes never match");
    }

    #[test]
    fn unknown_and_protected_processes_keep_an_honest_identity() {
        let i = AppIndex::default();
        assert_eq!(i.identify("svchost.exe", Some(r"C:\Windows\System32\svchost.exe"), None, None).key, "windows:svchost.exe");
        assert_eq!(i.identify("Secure System", None, None, None).key, "process:secure system");
        assert_eq!(i.identify("a.exe", Some(r"D:\p\a.exe"), Some("Product A"), Some("Co")).name, "Product A");
    }
}
