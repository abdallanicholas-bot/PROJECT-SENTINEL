//! User preferences, validated on every write and stored as one JSON row.
use crate::{
    error::{Error, Result},
    model::Severity,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub theme: String,
    pub sample_interval_ms: u64,
    pub process_interval_ms: u64,
    pub network_interval_ms: u64,
    pub behavior_interval_ms: u64,
    pub retention_days: u32,
    pub max_events: u32,
    pub monitor_behavior: bool,
    pub monitor_network: bool,
    pub watch_folders: bool,
    /// Allows lookups about software and addresses. Each one runs only on request.
    pub online_lookups: bool,
    pub resolve_hostnames: bool,
    /// Daily check for a new version of Sentinel. `None` until the user has answered the question.
    pub check_for_updates: Option<bool>,
    pub include_uncertain_matches: bool,
    pub notifications: NotificationPrefs,
    pub quarantine_days: u32,
    pub quarantine_max_gb: u32,
    pub temp_min_age_days: u32,
    pub log_min_age_days: u32,
    pub close_to_tray: bool,
    pub overview_cards: Vec<String>,
    pub thresholds: Thresholds,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct NotificationPrefs {
    pub desktop: bool,
    pub performance: bool,
    pub behavior: bool,
    pub software: bool,
    pub storage: bool,
    pub min_severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Thresholds {
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub disk_pct: f32,
    pub sustained_seconds: u32,
    pub storage_free_pct: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self { cpu_pct: 85.0, mem_pct: 88.0, disk_pct: 90.0, sustained_seconds: 60, storage_free_pct: 10.0 }
    }
}

impl Default for NotificationPrefs {
    fn default() -> Self {
        Self { desktop: true, performance: true, behavior: true, software: true, storage: true, min_severity: Severity::Medium }
    }
}

pub const OVERVIEW_CARDS: &[&str] = &["resources", "charts", "recommendations", "security", "storage", "events"];

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            sample_interval_ms: 2000,
            process_interval_ms: 4000,
            network_interval_ms: 6000,
            behavior_interval_ms: 60_000,
            retention_days: 14,
            max_events: 50_000,
            monitor_behavior: true,
            monitor_network: true,
            // macOS asks for permission for each of these folders, which should not be the first thing Sentinel does.
            watch_folders: !cfg!(target_os = "macos"),
            online_lookups: false,
            resolve_hostnames: false,
            check_for_updates: None,
            include_uncertain_matches: false,
            notifications: Default::default(),
            quarantine_days: 30,
            quarantine_max_gb: 10,
            temp_min_age_days: 7,
            log_min_age_days: 30,
            close_to_tray: false,
            overview_cards: OVERVIEW_CARDS.iter().map(|s| s.to_string()).collect(),
            thresholds: Default::default(),
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        fn range<T: PartialOrd + std::fmt::Display>(name: &str, v: T, lo: T, hi: T) -> Result<()> {
            if v < lo || v > hi || v.partial_cmp(&lo).is_none() {
                return Err(Error::Invalid(format!("{name} must be between {lo} and {hi}")));
            }
            Ok(())
        }
        if !["dark", "light", "system"].contains(&self.theme.as_str()) {
            return Err(Error::Invalid("theme must be dark, light or system".into()));
        }
        range("Sampling interval", self.sample_interval_ms, 1000, 60_000)?;
        range("Process interval", self.process_interval_ms, 2000, 120_000)?;
        range("Network interval", self.network_interval_ms, 2000, 300_000)?;
        range("Behavior interval", self.behavior_interval_ms, 15_000, 3_600_000)?;
        range("Retention", self.retention_days, 1, 365)?;
        range("Event limit", self.max_events, 1000, 500_000)?;
        range("Quarantine period", self.quarantine_days, 1, 365)?;
        range("Quarantine size", self.quarantine_max_gb, 1, 500)?;
        // A floor of one day keeps files that a running installer still needs out of reach.
        range("Temporary file age", self.temp_min_age_days, 1, 365)?;
        range("Log file age", self.log_min_age_days, 7, 365)?;
        let t = &self.thresholds;
        range("CPU threshold", t.cpu_pct, 30.0, 100.0)?;
        range("Memory threshold", t.mem_pct, 50.0, 99.0)?;
        range("Disk threshold", t.disk_pct, 30.0, 100.0)?;
        range("Sustained duration", t.sustained_seconds, 10, 3600)?;
        range("Free space threshold", t.storage_free_pct, 1.0, 50.0)?;
        if let Some(bad) = self.overview_cards.iter().find(|c| !OVERVIEW_CARDS.contains(&c.as_str())) {
            return Err(Error::Invalid(format!("unknown overview card {bad}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_private() {
        let s = Settings::default();
        s.validate().unwrap();
        assert!(!s.online_lookups, "no network access until the user turns it on");
        assert!(!s.resolve_hostnames);
        assert_eq!(s.check_for_updates, None, "the user is asked first");
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        for f in [
            (|s: &mut Settings| s.sample_interval_ms = 10) as fn(&mut Settings),
            |s| s.temp_min_age_days = 0,
            |s| s.theme = "neon".into(),
            |s| s.thresholds.cpu_pct = f32::NAN,
            |s| s.overview_cards = vec!["nope".into()],
        ] {
            let mut s = Settings::default();
            f(&mut s);
            assert!(s.validate().is_err());
        }
    }

    #[test]
    fn missing_fields_fall_back_to_defaults() {
        let s: Settings = serde_json::from_str(r#"{"theme":"light"}"#).unwrap();
        assert_eq!(s.theme, "light");
        assert_eq!(s.retention_days, 14);
    }
}
