//! Installed applications: what every system's own inventory has in common.
use crate::model::*;

#[cfg(unix)]
pub use super::unix::inventory::discover;
#[cfg(windows)]
pub use super::win_inventory::discover;

/// Merges entries that describe the same installation and notes likely duplicates.
pub fn consolidate(apps: Vec<Application>) -> Vec<Application> {
    let mut out: Vec<Application> = vec![];
    for a in apps {
        match out.iter_mut().find(|b| b.name.eq_ignore_ascii_case(&a.name) && b.version == a.version && b.source == a.source) {
            Some(b) => {
                b.install_location = b.install_location.take().or(a.install_location);
                b.publisher = b.publisher.take().or(a.publisher);
                b.system_component &= a.system_component;
            }
            None => out.push(a),
        }
    }
    let keys: Vec<(String, Option<String>)> = out.iter().map(|a| (base_name(&a.name), a.version.clone())).collect();
    for i in 0..out.len() {
        let others: Vec<String> = keys
            .iter()
            .enumerate()
            .filter(|(j, k)| *j != i && !out[i].system_component && k.0 == keys[i].0 && k.1 != keys[i].1 && out[*j].source == out[i].source)
            .filter_map(|(_, k)| k.1.clone())
            .collect();
        if !others.is_empty() {
            out[i].notes.push(format!("Other installed versions with the same name: {}. Side-by-side versions can be intentional.", others.join(", ")));
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// Name without version numbers and architecture, so `Foo 1.2 (x64)` equals `Foo 1.3 (x64)`.
pub fn base_name(name: &str) -> String {
    name.to_lowercase()
        .split(|c: char| c.is_whitespace() || "()-_,".contains(c))
        .filter(|w| !w.is_empty() && !w.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}
