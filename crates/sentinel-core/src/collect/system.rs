//! Hardware, system settings and reliability records, in the shape shared by every system. Read-only.
use crate::model::*;
use serde::{Deserialize, Serialize};

#[cfg(unix)]
pub use super::unix::system::{hardware, log_events};
#[cfg(windows)]
pub use super::win_system::{hardware, log_events};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEvent {
    pub ts: Millis,
    pub log: String,
    pub source: String,
    pub event_id: u32,
    /// `app_crash`, `app_hang`, `shutdown`, `blue_screen`, `service`, `hardware`, `driver`, `drive` or `update`.
    pub category: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Drive {
    pub name: String,
    pub media: String,
    pub bus: String,
    pub size: u64,
    /// `healthy`, `warning`, `critical`, `unknown` or `unsupported`.
    pub health: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Battery {
    pub percent: Option<u8>,
    pub plugged_in: bool,
    /// Capacity now compared with the capacity when new.
    pub capacity_pct: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    pub name: String,
    /// `on`, `off`, `attention` or `unknown`.
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hardware {
    pub read_at: Millis,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub edition: Option<String>,
    pub release: Option<String>,
    pub graphics: Vec<(String, String)>,
    pub drives: Vec<Drive>,
    pub battery: Option<Battery>,
    pub security: Vec<Protection>,
    pub last_update: Option<(String, String)>,
    /// What could not be read, and why.
    pub missing: Vec<String>,
}
