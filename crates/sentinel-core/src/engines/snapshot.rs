//! Snapshots of the configuration of this computer: lists of names and values that can be compared.
//! They describe what is installed and how it is set up. They contain no files and are not a backup.
use crate::{
    actions::{host::*, Approved, Request},
    collect::system::Hardware,
    model::*,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub type Section = BTreeMap<String, String>;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub id: String,
    pub name: String,
    pub ts: Millis,
    pub app_version: String,
    pub sections: BTreeMap<String, Section>,
    pub settings: Value,
    /// Parts that could not be read when the snapshot was taken.
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Difference {
    pub section: String,
    pub item: String,
    /// `added`, `removed` or `modified`.
    pub change: &'static str,
    pub before: Option<String>,
    pub after: Option<String>,
    /// The action that returns this item to the state in the older snapshot, where Sentinel can do that.
    pub restore: Option<Request>,
}

const SEP: &str = " · ";

fn on(b: bool) -> &'static str {
    if b {
        "On"
    } else {
        "Off"
    }
}

pub fn software(apps: &[Application]) -> Section {
    apps.iter().filter(|a| a.source != "observed").map(|a| (a.name.clone(), a.version.clone().unwrap_or_else(|| "Unknown version".into()))).collect()
}

pub fn startup(entries: &[StartupEntry], tasks: &[TaskInfo]) -> Section {
    let e = entries.iter().map(|e| (format!("{}{SEP}{}", e.location, e.name), format!("{}{SEP}{}", on(e.enabled != Some(false)), e.command)));
    let t = tasks.iter().filter(|t| !t.windows).map(|t| (format!("Scheduled task{SEP}{}", t.path), format!("{}{SEP}{}", on(t.enabled), t.exe.as_deref().unwrap_or("not a program"))));
    e.chain(t).collect()
}

pub fn services(s: &[ServiceInfo]) -> Section {
    s.iter().map(|s| (s.name.clone(), format!("{}{SEP}{}", s.start.as_deref().unwrap_or("unknown"), s.path.as_deref().unwrap_or("unknown")))).collect()
}

pub fn firewall(f: &FirewallState) -> Section {
    let mut out: Section = f.profiles.iter().map(|(n, o)| (format!("Firewall for {}", n.to_lowercase()), on(*o).to_string())).collect();
    for r in &f.rules {
        let text = [on(r.enabled), if r.block { "Block" } else { "Allow" }, if r.outbound { "outgoing" } else { "incoming" }, r.program.as_deref().unwrap_or("every program"), &r.remote].join(SEP);
        // Several rules may share a name.
        out.entry(r.name.clone()).and_modify(|v| *v = format!("{v}; {text}")).or_insert(text);
    }
    out
}

pub fn hardware(h: &Hardware, s: &SystemSpecs) -> Section {
    let mut out = Section::from([
        ("Processor".to_string(), s.cpu_model.clone()),
        ("Memory".into(), format!("{:.0} GB", s.mem_total as f64 / (1u64 << 30) as f64)),
        ("Computer".into(), [h.manufacturer.as_deref(), h.model.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" ")),
    ]);
    out.extend(h.graphics.iter().map(|(n, d)| (format!("Graphics: {n}"), format!("Driver {d}"))));
    out.extend(h.drives.iter().map(|d| (format!("Drive: {}", d.name), format!("{}{SEP}{:.0} GB{SEP}{}", d.media, d.size as f64 / 1e9, d.health))));
    out
}

pub fn windows(h: &Hardware, s: &SystemSpecs, config: &[(String, String)]) -> Section {
    let mut out: Section = config.iter().cloned().collect();
    out.insert(format!("{} version", crate::platform::NAME), format!("{} {}", s.os, s.os_build));
    out.extend(h.security.iter().map(|p| (p.name.clone(), p.detail.clone())));
    out
}

pub fn settings(v: &Value) -> Section {
    let mut out = Section::new();
    fn walk(prefix: &str, v: &Value, out: &mut Section) {
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| walk(&if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, v, out)),
            Value::String(s) => drop(out.insert(prefix.into(), s.clone())),
            v => drop(out.insert(prefix.into(), v.to_string())),
        }
    }
    walk("", v, &mut out);
    out
}

/// What it takes to return one item to its older value. Only switches that Sentinel can also set are offered.
fn restore(section: &str, item: &str, before: &str, after: &str) -> Option<Request> {
    let (b, a) = (before.split(SEP).collect::<Vec<_>>(), after.split(SEP).collect::<Vec<_>>());
    if b.first() == a.first() {
        return None;
    }
    match section {
        "Startup" => {
            // Only the switch may differ. Another command would be another program.
            if b[1..] != a[1..] {
                return None;
            }
            let (location, name) = item.split_once(SEP)?;
            let enabled = *b.first()? == "On";
            if location == "Scheduled task" {
                return Some(Request::TaskSet { path: name.into(), enabled });
            }
            Approved::of_location(location)?;
            Some(Request::StartupSet { location: location.into(), name: name.into(), command: a[1..].join(SEP), enabled })
        }
        "Services" => {
            let automatic = |s: &str| match s {
                "automatic" | "delayed" => Some(true),
                "manual" => Some(false),
                _ => None,
            };
            let (old, new) = (automatic(b.first()?)?, automatic(a.first()?)?);
            (old != new && b[1..] == a[1..] && !crate::actions::in_windows(a.get(1)?)).then(|| Request::ServiceSet { name: item.into(), automatic: old })
        }
        "Firewall" if item.starts_with(crate::actions::RULE_PREFIX) && b[1..] == a[1..] => Some(Request::FirewallSet { name: item.into(), enabled: *b.first()? == "On" }),
        _ => None,
    }
}

pub fn compare(old: &Snapshot, new: &Snapshot) -> Vec<Difference> {
    let mut out = vec![];
    for (name, a) in &old.sections {
        // A part that one of them does not contain cannot be compared, and is not "all removed".
        let Some(b) = new.sections.get(name) else { continue };
        for (k, v) in a {
            match b.get(k) {
                None => out.push(Difference { section: name.clone(), item: k.clone(), change: "removed", before: Some(v.clone()), after: None, restore: None }),
                Some(w) if w != v => out.push(Difference {
                    section: name.clone(),
                    item: k.clone(),
                    change: "modified",
                    before: Some(v.clone()),
                    after: Some(w.clone()),
                    restore: restore(name, k, v, w).filter(|r| crate::actions::supported(r.id())),
                }),
                _ => {}
            }
        }
        out.extend(b.iter().filter(|(k, _)| !a.contains_key(*k)).map(|(k, w)| Difference {
            section: name.clone(),
            item: k.clone(),
            change: "added",
            before: None,
            after: Some(w.clone()),
            restore: None,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(section: &str, items: &[(&str, &str)]) -> Snapshot {
        Snapshot { sections: BTreeMap::from([(section.to_string(), items.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect())]), ..Default::default() }
    }

    #[test]
    fn differences_are_added_removed_and_modified() {
        let d = compare(&snap("Software", &[("A", "1"), ("B", "1"), ("C", "1")]), &snap("Software", &[("A", "1"), ("B", "2"), ("D", "1")]));
        assert_eq!(d.iter().map(|d| (d.item.as_str(), d.change)).collect::<Vec<_>>(), [("B", "modified"), ("C", "removed"), ("D", "added")]);
        assert!(d.iter().all(|d| d.restore.is_none()), "software is never put back automatically");
        assert!(compare(&snap("Software", &[("A", "1")]), &snap("Services", &[])).is_empty(), "missing parts are not differences");
    }

    #[test]
    fn only_switches_can_be_put_back() {
        let run = format!("Registry: current user{SEP}Tool");
        let d = compare(&snap("Startup", &[(&run, &format!("On{SEP}C:\\t.exe"))]), &snap("Startup", &[(&run, &format!("Off{SEP}C:\\t.exe"))]));
        let back = Request::StartupSet { location: "Registry: current user".into(), name: "Tool".into(), command: r"C:\t.exe".into(), enabled: true };
        assert_eq!(d[0].restore, cfg!(windows).then_some(back), "only where Sentinel can set it");
        let d = compare(&snap("Startup", &[(&run, &format!("On{SEP}C:\\t.exe"))]), &snap("Startup", &[(&run, &format!("Off{SEP}C:\\other.exe"))]));
        assert_eq!(d[0].restore, None, "another command is another program");
        let rule = "Core Networking";
        let d = compare(&snap("Firewall", &[(rule, "On · Allow")]), &snap("Firewall", &[(rule, "Off · Allow")]));
        assert_eq!(d[0].restore, None, "rules of others stay untouched");
        let d = compare(&snap("Services", &[("Svc", "automatic · C:\\Windows\\x.exe")]), &snap("Services", &[("Svc", "manual · C:\\Windows\\x.exe")]));
        assert_eq!(d[0].restore, None, "services of Windows stay untouched");
    }
}
