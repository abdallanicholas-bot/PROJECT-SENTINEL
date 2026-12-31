//! Maintenance rules: conditions that the user can see, change and turn off. A rule only tells the user something.
//! It never changes the computer.
use crate::{
    error::{Error, Result},
    model::*,
};
use serde::{Deserialize, Serialize};

pub const KINDS: &[&str] = &["storage_free", "update_available", "repeated_crashes", "new_startup", "high_memory", "stale_vulnerabilities"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub kind: String,
    /// Percent, count or days, depending on the kind.
    pub threshold: f64,
    pub enabled: bool,
    /// Hours until the same rule may speak again.
    pub quiet_hours: u32,
    #[serde(default)]
    pub last_triggered: Option<Millis>,
    #[serde(default)]
    pub last_message: Option<String>,
}

pub fn defaults() -> Vec<Rule> {
    let r = |id: &str, name: &str, threshold: f64, enabled: bool, quiet_hours: u32| Rule {
        id: id.into(),
        name: name.into(),
        kind: id.into(),
        threshold,
        enabled,
        quiet_hours,
        last_triggered: None,
        last_message: None,
    };
    vec![
        r("storage_free", "A drive is running out of space", 10.0, true, 24),
        r("repeated_crashes", "A program keeps crashing", 3.0, true, 24),
        r("high_memory", "Memory is nearly full", 92.0, true, 6),
        r("new_startup", if cfg!(windows) { "Something new starts with Windows" } else { "Something new starts by itself" }, 1.0, true, 1),
        r("update_available", "Updates are available", 1.0, true, 72),
        r("stale_vulnerabilities", "Vulnerability data is old", 14.0, true, 72),
    ]
}

/// What the interface may store. Trigger times always come from the engine.
pub fn validate(rules: &[Rule]) -> Result<()> {
    let bad = |s: &str| Err(Error::Invalid(s.into()));
    if rules.len() > 50 {
        return bad("there can be at most 50 rules");
    }
    let mut ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != rules.len() {
        return bad("two rules have the same identity");
    }
    for r in rules {
        if r.id.is_empty() || r.id.len() > 64 || r.name.trim().is_empty() || r.name.chars().count() > 80 || r.name.chars().any(char::is_control) {
            return bad("each rule needs a name of up to 80 characters");
        }
        let (lo, hi) = match r.kind.as_str() {
            "storage_free" | "high_memory" => (1.0, 99.0),
            "repeated_crashes" => (2.0, 100.0),
            "stale_vulnerabilities" => (1.0, 365.0),
            "update_available" | "new_startup" => (1.0, 100.0),
            _ => return bad("this kind of rule does not exist"),
        };
        if !(lo..=hi).contains(&r.threshold) {
            return Err(Error::Invalid(format!("the limit of \"{}\" must be between {lo} and {hi}", r.name)));
        }
        if !(1..=720).contains(&r.quiet_hours) {
            return bad("the pause between messages must be between 1 and 720 hours");
        }
    }
    Ok(())
}

/// What the rules look at.
#[derive(Default)]
pub struct Facts {
    pub volumes: Vec<VolumeInfo>,
    pub mem_pct: f32,
    /// Name of the updated program.
    pub updates: Vec<String>,
    /// Program and number of crashes during the last seven days.
    pub crashes: Vec<(String, u32)>,
    /// New startup entries since the given time.
    pub startup: Vec<(Millis, String)>,
    pub vulnerabilities_updated: Option<Millis>,
    pub online: bool,
}

/// The message, or `None` when there is nothing to say.
pub fn check(r: &Rule, f: &Facts, now: Millis) -> Option<String> {
    let list = |v: Vec<String>| {
        let more = v.len().saturating_sub(3);
        let s = v.into_iter().take(3).collect::<Vec<_>>().join(", ");
        if more > 0 {
            format!("{s} and {more} more")
        } else {
            s
        }
    };
    match r.kind.as_str() {
        "storage_free" => {
            let v: Vec<String> = f
                .volumes
                .iter()
                .filter(|v| v.total > 0 && v.free as f64 / v.total as f64 * 100.0 < r.threshold)
                .map(|v| format!("{} has {:.0}% free", v.mount, v.free as f64 / v.total as f64 * 100.0))
                .collect();
            (!v.is_empty()).then(|| format!("{}.", list(v)))
        }
        "high_memory" => (f64::from(f.mem_pct) >= r.threshold).then(|| format!("{:.0}% of the memory is in use.", f.mem_pct)),
        "update_available" => (f.updates.len() as f64 >= r.threshold).then(|| format!("Updates for {}.", list(f.updates.clone()))),
        "repeated_crashes" => {
            let v: Vec<String> = f.crashes.iter().filter(|(_, n)| f64::from(*n) >= r.threshold).map(|(n, c)| format!("{n} crashed {c} times")).collect();
            (!v.is_empty()).then(|| format!("{} in the last seven days.", list(v)))
        }
        "new_startup" => {
            let since = r.last_triggered.unwrap_or(now - 86_400_000);
            let v: Vec<String> = f.startup.iter().filter(|(t, _)| *t > since).map(|(_, n)| n.clone()).collect();
            (v.len() as f64 >= r.threshold).then(|| format!("{}.", list(v)))
        }
        "stale_vulnerabilities" if f.online => {
            let days = f.vulnerabilities_updated.map(|t| (now - t) / 86_400_000);
            match days {
                None => Some("Vulnerability data has never been downloaded.".into()),
                Some(d) => (d as f64 >= r.threshold).then(|| format!("Vulnerability data is {d} days old.")),
            }
        }
        _ => None,
    }
}

pub fn quiet(r: &Rule, now: Millis) -> bool {
    r.last_triggered.is_some_and(|t| now - t < i64::from(r.quiet_hours) * 3_600_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: &str) -> Rule {
        defaults().into_iter().find(|r| r.kind == kind).unwrap()
    }

    #[test]
    fn the_defaults_are_valid_and_cover_every_kind() {
        validate(&defaults()).unwrap();
        assert!(KINDS.iter().all(|k| defaults().iter().any(|r| r.kind == *k)));
    }

    #[test]
    fn invalid_rules_are_refused() {
        for f in [(|r: &mut Rule| r.kind = "run_command".into()) as fn(&mut Rule), |r| r.threshold = f64::NAN, |r| r.threshold = 0.0, |r| r.name = " ".into(), |r| r.quiet_hours = 0] {
            let mut r = rule("storage_free");
            f(&mut r);
            assert!(validate(&[r]).is_err());
        }
        assert!(validate(&[rule("storage_free"), rule("storage_free")]).is_err());
        assert!(serde_json::from_str::<Rule>(r#"{"id":"a","name":"a","kind":"new_startup","threshold":1,"enabled":true,"quietHours":1,"command":"calc"}"#).is_err());
    }

    #[test]
    fn rules_speak_only_when_their_limit_is_reached() {
        let now = 1000 * 86_400_000;
        let v = |free| VolumeInfo { mount: "C:\\".into(), total: 100, free, ..Default::default() };
        let f = Facts {
            volumes: vec![v(5), v(50)],
            mem_pct: 91.0,
            crashes: vec![("a.exe".into(), 2), ("b.exe".into(), 4)],
            startup: vec![(now - 5, "Tool".into())],
            updates: vec![],
            vulnerabilities_updated: Some(now - 20 * 86_400_000),
            online: true,
        };
        let say = |k: &str| check(&rule(k), &f, now);
        assert_eq!(say("storage_free").as_deref(), Some("C:\\ has 5% free."));
        assert_eq!(say("high_memory"), None);
        assert_eq!(say("repeated_crashes").as_deref(), Some("b.exe crashed 4 times in the last seven days."));
        assert_eq!(say("new_startup").as_deref(), Some("Tool."));
        assert_eq!(say("update_available"), None);
        assert_eq!(say("stale_vulnerabilities").as_deref(), Some("Vulnerability data is 20 days old."));
        assert_eq!(check(&rule("stale_vulnerabilities"), &Facts { online: false, ..Default::default() }, now), None, "no nagging while lookups are off");
        let spoke = Rule { last_triggered: Some(now - 1000), ..rule("storage_free") };
        assert!(quiet(&spoke, now) && !quiet(&spoke, now + 25 * 3_600_000));
    }
}
