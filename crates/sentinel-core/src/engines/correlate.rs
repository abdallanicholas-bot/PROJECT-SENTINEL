//! Central intelligence: combines findings and events from all modules into investigations.
use crate::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub uncertainty: String,
    pub app_key: Option<String>,
    pub app_name: Option<String>,
    pub score: u32,
    pub severity: Severity,
    pub confidence: Confidence,
    pub modules: Vec<Module>,
    pub findings: Vec<Finding>,
    pub timeline: Vec<Event>,
    /// Parts of the timeline in which nothing was recorded.
    pub gaps: Vec<(Millis, Millis)>,
    pub next_steps: Vec<String>,
    pub first_seen: Millis,
    pub last_seen: Millis,
}

/// Findings below this score only matter in combination.
const SINGLE_MIN: u32 = 50;
/// How far before the first finding related activity is still relevant.
const LEAD_MS: i64 = 15 * 60_000;

/// `events` should contain recent events of any application, in any order.
pub fn investigate(findings: &[Finding], events: &[Event]) -> Vec<Investigation> {
    let mut groups: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.status == FindingStatus::Open) {
        groups.entry(f.app_key.clone().unwrap_or_else(|| format!("system:{}", f.id))).or_default().push(f);
    }
    let mut out: Vec<Investigation> = groups
        .into_iter()
        .filter_map(|(key, mut fs)| {
            fs.sort_by_key(|f| std::cmp::Reverse(f.score));
            let kinds: HashSet<&str> = fs.iter().map(|f| f.kind.as_str()).collect();
            // "Outdated" and "vulnerable" are two views of the same fact.
            let distinct = kinds.len() - usize::from(kinds.contains("outdated") && kinds.contains("vulnerability"));
            if distinct < 2 && fs[0].score < SINGLE_MIN {
                return None;
            }
            Some(build(key, fs, events))
        })
        .collect();
    out.sort_by_key(|i| (std::cmp::Reverse(i.score), i.id.clone()));
    out
}

fn build(key: String, fs: Vec<&Finding>, events: &[Event]) -> Investigation {
    let lead = fs[0];
    let app_name = lead.app_name.clone();
    let mut modules: Vec<Module> = vec![];
    for f in &fs {
        if !modules.contains(&f.module) {
            modules.push(f.module);
        }
    }
    let first_seen = fs.iter().map(|f| f.first_seen).min().unwrap_or(0);
    let last_seen = fs.iter().map(|f| f.last_seen).max().unwrap_or(0);
    let mut timeline: Vec<Event> = events
        .iter()
        // What the user did about it belongs to the story, however much later it was.
        .filter(|e| e.ts >= first_seen - LEAD_MS && (e.ts <= last_seen + 60_000 || e.kind == EventKind::ActionRun))
        .filter(|e| {
            (lead.app_key.is_some() && e.app_key == lead.app_key)
                || (modules.contains(&Module::Performance) && matches!(e.kind, EventKind::CpuSpike | EventKind::MemoryPressure | EventKind::DiskSpike))
        })
        .cloned()
        .collect();
    timeline.sort_by_key(|e| (e.ts, e.id));
    // Keep both ends: how it began and what is happening now.
    if timeline.len() > 60 {
        timeline = [&timeline[..30], &timeline[timeline.len() - 30..]].concat();
    }
    let started = timeline.iter().filter(|e| e.kind == EventKind::ProcessStarted).count();

    // Independent modules agreeing adds a little weight; it never turns a guess into a certainty.
    let cap = if lead.confidence == Confidence::Low { 39 } else { 100 };
    let score = (lead.score + 5 * (modules.len() as u32 - 1)).min(cap);
    let who = app_name.clone().unwrap_or_else(|| "your system".into());
    let title = if fs.len() == 1 { lead.title.clone() } else { format!("{} related findings about {who}", fs.len()) };
    let mut summary = lead.what.clone();
    for f in fs.iter().skip(1) {
        summary += &format!(" In addition: {}", f.what);
    }
    if started > 1 && modules.contains(&Module::Performance) {
        summary += &format!(" {who} also started {started} processes around the same time.");
    }
    let software = modules.contains(&Module::Software);
    let uncertainty = match (modules.len() > 1, software) {
        (true, true) => format!(
            "These observations concern the same application, but Sentinel has no evidence that one caused another. An outdated or vulnerable version does not mean that {who} has been compromised."
        ),
        (true, false) => "These observations concern the same application in the same period. That can be a coincidence, and it does not prove a common cause.".to_string(),
        _ if fs.iter().any(|f| f.basis == Basis::Inferred) => "Part of this is Sentinel's interpretation of what it measured. Consider what you were doing at the time.".to_string(),
        _ => "This was measured directly. The cause can still be ordinary, such as work you started yourself.".to_string(),
    };
    let mut next_steps: Vec<String> = vec![];
    for s in fs.iter().flat_map(|f| f.next_steps.iter().take(2)) {
        if !next_steps.contains(s) {
            next_steps.push(s.clone());
        }
    }
    next_steps.truncate(6);
    Investigation {
        id: format!("inv:{key}"),
        title,
        summary,
        uncertainty,
        app_key: lead.app_key.clone(),
        app_name,
        score,
        severity: fs.iter().map(|f| f.severity).max().unwrap_or(Severity::Info),
        confidence: lead.confidence,
        modules,
        findings: fs.into_iter().cloned().collect(),
        timeline,
        gaps: vec![],
        next_steps,
        first_seen,
        last_seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::risk;

    fn f(id: &str, module: Module, kind: &str, sev: Severity, conf: Confidence, app: Option<&str>) -> Finding {
        let mut x = Finding::new(id, module, kind, id).explain(format!("{id} happened."), "").rate(sev, conf, Basis::Observed, 1.0).steps(&["Same step"]);
        if let Some(a) = app {
            x = x.app(a, a);
        }
        (x.first_seen, x.last_seen) = (1_000_000, 1_000_000);
        risk::score(&mut x, Default::default());
        x
    }

    #[test]
    fn findings_from_three_modules_become_one_investigation() {
        let fs = [
            f("memory", Module::Performance, "memory_pressure", Severity::Medium, Confidence::High, Some("ex")),
            f("child", Module::Behavior, "unusual_child", Severity::Low, Confidence::Medium, Some("ex")),
            f("old", Module::Software, "outdated", Severity::Low, Confidence::High, Some("ex")),
            f("other", Module::Software, "outdated", Severity::Low, Confidence::High, Some("elsewhere")),
        ];
        let ev = [
            Event::new(EventKind::ProcessStarted, Severity::Info, "a", "").app("ex").at(900_000),
            Event::new(EventKind::ProcessStarted, Severity::Info, "b", "").app("ex").at(950_000),
            Event::new(EventKind::ProcessStarted, Severity::Info, "unrelated", "").app("zzz").at(950_000),
        ];
        let i = investigate(&fs, &ev);
        assert_eq!(i.len(), 1);
        assert_eq!((i[0].findings.len(), i[0].modules.len(), i[0].timeline.len()), (3, 3, 2));
        assert_eq!(i[0].score, 60);
        assert!(i[0].summary.contains("started 2 processes"));
        assert!(i[0].uncertainty.contains("does not mean") && i[0].uncertainty.contains("compromised"));
        assert_eq!(i[0].next_steps, ["Same step"]);
    }

    #[test]
    fn what_the_user_did_later_belongs_to_the_timeline() {
        let ts = 1_000_000;
        let mut a = f("a", Module::Performance, "cpu", Severity::High, Confidence::High, Some("x"));
        (a.first_seen, a.last_seen) = (ts, ts);
        let ev = |k| Event::new(k, Severity::Info, "later", "").app("x").at(ts + 3_600_000);
        let i = investigate(&[a], &[ev(EventKind::ActionRun), ev(EventKind::ProcessStarted)]);
        assert_eq!(i[0].timeline.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::ActionRun]);
    }

    #[test]
    fn minor_or_duplicate_facts_do_not_become_investigations() {
        let low = f("old", Module::Software, "outdated", Severity::Low, Confidence::High, Some("a"));
        assert!(investigate(std::slice::from_ref(&low), &[]).is_empty());
        let v = f("cve", Module::Software, "vulnerability", Severity::Low, Confidence::High, Some("a"));
        assert!(investigate(&[low, v], &[]).is_empty());
        let mut done = f("x", Module::Software, "vulnerability", Severity::Critical, Confidence::High, Some("a"));
        done.status = FindingStatus::Dismissed;
        assert!(investigate(&[done], &[]).is_empty());
    }

    #[test]
    fn combining_guesses_does_not_create_certainty() {
        let fs: Vec<_> = [Module::Software, Module::Behavior, Module::Performance].iter().map(|m| f(m.as_str(), *m, m.as_str(), Severity::Critical, Confidence::Low, Some("a"))).collect();
        assert!(investigate(&fs, &[])[0].score <= 39);
    }

    #[test]
    fn system_wide_findings_are_not_merged_with_each_other() {
        let fs = [f("cpu", Module::Performance, "sustained_cpu", Severity::High, Confidence::High, None), f("disk", Module::Storage, "low_space", Severity::High, Confidence::High, None)];
        assert_eq!(investigate(&fs, &[]).len(), 2);
    }
}
