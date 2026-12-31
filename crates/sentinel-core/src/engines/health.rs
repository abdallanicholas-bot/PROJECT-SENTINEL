//! A health score that can be followed by hand: each category starts at 100 and loses the points listed next to it.
//! A category without data gets no score and is left out of the total.
use crate::{
    collect::system::{Hardware, LogEvent},
    model::*,
};
use serde::{Deserialize, Serialize};

pub const RELIABILITY_DAYS: i64 = 7;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Category {
    pub name: String,
    pub score: Option<u32>,
    /// Share of the total, in percent.
    pub weight: u32,
    pub reasons: Vec<(String, u32)>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub day: String,
    pub score: Option<u32>,
    /// The one problem that limits the total, if there is one.
    #[serde(default)]
    pub limited_by: Option<String>,
    pub categories: Vec<Category>,
}

pub struct Input<'a> {
    pub findings: &'a [Finding],
    pub volumes: &'a [VolumeInfo],
    pub hardware: Option<&'a Hardware>,
    pub log: Option<&'a [LogEvent]>,
    pub firewall: Option<&'a [(String, bool)]>,
    pub vulnerabilities_checked: bool,
    pub now: Millis,
}

fn finding_points(f: &Finding) -> u32 {
    let p = match f.severity {
        Severity::Critical => 40,
        Severity::High => 25,
        Severity::Medium => 12,
        Severity::Low => 4,
        Severity::Info => 0,
    };
    if f.confidence == Confidence::Low {
        p / 2
    } else {
        p
    }
}

pub fn evaluate(i: &Input) -> Health {
    let findings = |m: Module, skip: &str| -> Vec<(String, u32)> {
        i.findings.iter().filter(|f| f.status == FindingStatus::Open && f.module == m && f.kind != skip).map(|f| (f.title.clone(), finding_points(f))).filter(|(_, p)| *p > 0).collect()
    };
    let category = |name: &str, weight: u32, reasons: Vec<(String, u32)>, note: Option<String>| Category {
        name: name.into(),
        score: Some(100 - reasons.iter().map(|r| r.1).sum::<u32>().min(100)),
        weight,
        reasons,
        note,
    };
    let empty = |name: &str, weight: u32, note: &str| Category { name: name.into(), score: None, weight, reasons: vec![], note: Some(note.into()) };

    let mut security = findings(Module::Behavior, "");
    for (n, _) in i.firewall.iter().flat_map(|f| f.iter()).filter(|(_, on)| !on) {
        security.push((format!("Windows Firewall is off for {}", n.to_lowercase()), 25));
    }
    for p in i.hardware.iter().flat_map(|h| &h.security) {
        match (p.name.as_str(), p.state.as_str()) {
            ("Virus protection", "off") => security.push(("Virus protection is off".into(), 40)),
            ("Virus protection", "attention") => security.push(("Virus definitions are out of date".into(), 15)),
            ("User Account Control", "off") => security.push(("User Account Control is off".into(), 20)),
            _ => {}
        }
    }

    let since = i.now - RELIABILITY_DAYS * 86_400_000;
    let reliability = match i.log {
        None => empty("Reliability", 20, if cfg!(windows) { "The event log of Windows could not be read." } else { "The records of the system could not be read." }),
        Some(log) => {
            let mut r = vec![];
            for (cat, one, many, points, most) in [
                ("blue_screen", if cfg!(windows) { "blue screen" } else { "system crash" }, if cfg!(windows) { "blue screens" } else { "system crashes" }, 25, 50),
                ("memory", "time that the memory was full", "times that the memory was full", 5, 20),
                ("hardware", "hardware error", "hardware errors", 15, 45),
                ("shutdown", "unexpected shutdown", "unexpected shutdowns", 10, 30),
                ("app_crash", "program crash", "program crashes", 3, 24),
                ("app_hang", "program that stopped responding", "programs that stopped responding", 2, 12),
                ("service", "service failure", "service failures", 2, 12),
                ("driver", "driver problem", "driver problems", 4, 16),
                ("update", "failed system update", "failed system updates", 3, 12),
            ] {
                let mut times: Vec<Millis> = log.iter().filter(|e| e.category == cat && e.ts >= since).map(|e| e.ts).collect();
                times.sort();
                // Windows records one shutdown in two events within a few minutes.
                times.dedup_by(|a, b| cat == "shutdown" && *a - *b < 600_000);
                let n = times.len() as u32;
                if n > 0 {
                    r.push((format!("{n} {} in {RELIABILITY_DAYS} days", if n == 1 { one } else { many }), (n * points).min(most)));
                }
            }
            category("Reliability", 20, r, None)
        }
    };

    let mut storage = findings(Module::Storage, "");
    for d in i.hardware.iter().flat_map(|h| &h.drives) {
        match d.health.as_str() {
            "warning" => storage.push((format!("{} reports a warning", d.name), 40)),
            "critical" => storage.push((format!("{} is failing. Back up your files", d.name), 80)),
            _ => {}
        }
    }
    let drive_errors = i.log.map_or(0, |l| l.iter().filter(|e| e.category == "drive" && e.ts >= since).count() as u32);
    if drive_errors > 0 {
        storage.push((format!("{drive_errors} drive errors in {RELIABILITY_DAYS} days"), (drive_errors * 5).min(40)));
    }
    let unread = i.hardware.map_or(0, |h| h.drives.iter().filter(|d| matches!(d.health.as_str(), "unknown" | "unsupported")).count());
    let storage_note =
        (unread > 0).then(|| format!("{unread} drive{} not report {} health, which is not counted.", if unread == 1 { " does" } else { "s do" }, if unread == 1 { "its" } else { "their" }));

    let categories = vec![
        category("Security", 30, security, None),
        category(
            "Software",
            20,
            findings(Module::Software, ""),
            (!i.vulnerabilities_checked).then(|| "Known vulnerabilities have not been checked, so this only counts what is known without them.".into()),
        ),
        reliability,
        category("Performance", 15, findings(Module::Performance, ""), None),
        if i.volumes.is_empty() { empty("Storage", 15, "The drives could not be read.") } else { category("Storage", 15, storage, storage_note) },
    ];
    let known: Vec<(u32, u32)> = categories.iter().filter_map(|c| Some((c.score?, c.weight))).collect();
    let weight: u32 = known.iter().map(|k| k.1).sum();
    let score = (weight > 0).then(|| (f64::from(known.iter().map(|(s, w)| s * w).sum::<u32>()) / f64::from(weight)).round() as u32);
    // An average hides a single serious problem, so the worst one sets an upper limit.
    let worst = categories.iter().flat_map(|c| &c.reasons).max_by_key(|r| r.1);
    let limit = worst.and_then(|(t, p)| match p {
        40.. => Some((59, t)),
        25.. => Some((84, t)),
        _ => None,
    });
    let limited_by = limit.filter(|(l, _)| score.is_some_and(|s| s > *l)).map(|(_, t)| t.clone());
    let score = score.map(|s| s.min(limit.map_or(100, |l| l.0)));
    let day = chrono::DateTime::from_timestamp_millis(i.now).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string()).unwrap_or_default();
    Health { day, score, limited_by, categories }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(findings: &'a [Finding], volumes: &'a [VolumeInfo], log: Option<&'a [LogEvent]>) -> Input<'a> {
        Input { findings, volumes, hardware: None, log, firewall: None, vulnerabilities_checked: true, now: 100 * 86_400_000 }
    }
    fn event(category: &str, ts: Millis) -> LogEvent {
        LogEvent { ts, category: category.into(), ..Default::default() }
    }

    #[test]
    fn every_lost_point_has_a_reason() {
        let now = 100 * 86_400_000;
        let f = [Finding::new("a", Module::Behavior, "x", "Something").rate(Severity::High, Confidence::High, Basis::Observed, 0.5)];
        let v = [VolumeInfo::default()];
        let log = [event("app_crash", now - 1000), event("app_crash", now - 2000), event("app_crash", now - 30 * 86_400_000), event("shutdown", now - 5000), event("shutdown", now - 4000)];
        let h = evaluate(&input(&f, &v, Some(&log)));
        for c in &h.categories {
            assert_eq!(c.score.unwrap(), 100 - c.reasons.iter().map(|r| r.1).sum::<u32>());
        }
        assert_eq!(h.categories[0].score, Some(75));
        assert_eq!(h.categories[2].reasons, [("1 unexpected shutdown in 7 days".to_string(), 10), ("2 program crashes in 7 days".to_string(), 6)]);
        assert_eq!((h.score, h.limited_by.as_deref()), (Some(84), Some("Something")), "the average would be 89");
    }

    #[test]
    fn one_critical_problem_is_not_averaged_away_and_only_open_ones_count() {
        let bad = Finding::new("a", Module::Software, "vulnerability", "Bad").rate(Severity::Critical, Confidence::High, Basis::Observed, 1.0);
        let mut done = bad.clone();
        done.status = FindingStatus::Resolved;
        let v = [VolumeInfo::default()];
        let score = |f: &[Finding]| evaluate(&input(f, &v, Some(&[]))).score.unwrap();
        assert_eq!(score(&[]), 100);
        assert_eq!(score(&[done]), 100);
        assert_eq!(score(std::slice::from_ref(&bad)), 59);
        let mut all = vec![];
        for m in [Module::Behavior, Module::Software, Module::Performance, Module::Storage] {
            all.extend(vec![Finding { module: m, ..bad.clone() }; 5]);
        }
        assert!(score(&all) < 40);
    }

    #[test]
    fn missing_data_is_not_a_good_score() {
        let h = evaluate(&input(&[], &[], None));
        assert_eq!((h.categories[2].score, h.categories[4].score), (None, None));
        assert!(h.categories[2].note.is_some());
        assert_eq!(h.score, Some(100), "computed from the categories that have data");
    }

    #[test]
    fn a_failing_drive_outweighs_free_space() {
        let v = [VolumeInfo::default()];
        let hw = Hardware { drives: vec![crate::collect::system::Drive { name: "Disk".into(), health: "critical".into(), ..Default::default() }], ..Default::default() };
        let h = evaluate(&Input { hardware: Some(&hw), ..input(&[], &v, Some(&[])) });
        assert_eq!(h.categories[4].score, Some(20));
    }
}
