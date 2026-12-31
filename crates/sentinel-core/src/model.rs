//! Types shared by every engine: identities, severities, samples, events and findings.
use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch.
pub type Millis = i64;

pub fn now_ms() -> Millis {
    chrono::Utc::now().timestamp_millis()
}

macro_rules! text_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident = $txt:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name { $(#[serde(rename = $txt)] $var),+ }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $(Self::$var => $txt),+ } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($txt => Some(Self::$var),)+ _ => None } }
        }
    };
}

text_enum!(Severity { Info = "info", Low = "low", Medium = "medium", High = "high", Critical = "critical" });
text_enum!(Confidence { Low = "low", Medium = "medium", High = "high" });
text_enum!(
    /// Whether a statement was directly measured or is Sentinel's interpretation.
    Basis { Observed = "observed", Inferred = "inferred" }
);
text_enum!(Module { Performance = "performance", Behavior = "behavior", Software = "software", Storage = "storage" });
text_enum!(RecommendationClass { Informational = "informational", Recommended = "recommended", RequiresAttention = "requires_attention" });
text_enum!(FindingStatus { Open = "open", Resolved = "resolved", Dismissed = "dismissed" });
text_enum!(
    /// How much can go wrong. Decides which confirmation the backend demands.
    Risk { Informational = "informational", Low = "low", Moderate = "moderate", High = "high" }
);
text_enum!(ActionStatus {
    Pending = "pending",
    Approved = "approved",
    Running = "running",
    Completed = "completed",
    Failed = "failed",
    Cancelled = "cancelled",
    Reversed = "reversed",
    RequiresAttention = "requires_attention",
});
text_enum!(EventKind {
    ProcessStarted = "process_started",
    ProcessStopped = "process_stopped",
    ProcessRestarted = "process_restarted",
    CpuSpike = "cpu_spike",
    MemoryPressure = "memory_pressure",
    DiskSpike = "disk_spike",
    ConnectionOpened = "connection_opened",
    StartupAdded = "startup_added",
    StartupRemoved = "startup_removed",
    SensitiveAccess = "sensitive_access",
    FolderActivity = "folder_activity",
    ConfigChanged = "config_changed",
    AppInstalled = "app_installed",
    AppRemoved = "app_removed",
    AppUpdated = "app_updated",
    FindingOpened = "finding_opened",
    FindingResolved = "finding_resolved",
    CleanupRun = "cleanup_run",
    StorageScan = "storage_scan",
    Collector = "collector",
    ActionRun = "action_run",
    RuleTriggered = "rule_triggered",
    SnapshotTaken = "snapshot_taken",
    Reliability = "reliability",
});

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SystemSample {
    pub ts: Millis,
    pub cpu: f32,
    pub cores: Vec<f32>,
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_available: u64,
    pub commit_used: Option<u64>,
    pub commit_limit: Option<u64>,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    /// Percentage of time physical disks were busy. `None` when the counter is unavailable.
    pub disk_active: Option<f32>,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub gpu: Option<f32>,
    pub process_count: u32,
    pub uptime_s: u64,
}

impl SystemSample {
    pub fn mem_pct(&self) -> f32 {
        pct(self.mem_used, self.mem_total)
    }
    pub fn commit_pct(&self) -> Option<f32> {
        Some(pct(self.commit_used?, self.commit_limit?))
    }
    /// 0-100: how constrained the system is, driven by its most constrained resource.
    pub fn pressure(&self) -> f32 {
        let mem = ((self.mem_pct() - 60.0) * 2.5).clamp(0.0, 100.0);
        let commit = self.commit_pct().map_or(0.0, |c| ((c - 70.0) * 3.3).clamp(0.0, 100.0));
        let cpu = ((self.cpu - 50.0) * 2.0).clamp(0.0, 100.0);
        let disk = self.disk_active.map_or(0.0, |d| ((d - 60.0) * 2.5).clamp(0.0, 100.0));
        mem.max(commit).max(cpu).max(disk)
    }
}

pub fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0) as f32
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    /// Only set when the recorded parent is really older than the child (PIDs are reused).
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub app_key: String,
    pub app_name: String,
    pub publisher: Option<String>,
    /// Share of total CPU capacity, 0-100.
    pub cpu: f32,
    pub mem: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub connections: u32,
    /// Seconds since the Unix epoch.
    pub start_time: u64,
    pub status: String,
    pub services: Vec<String>,
    /// What this process does for Sentinel, when it was verified to belong to Sentinel.
    #[serde(default)]
    pub own: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VolumeInfo {
    pub mount: String,
    pub label: String,
    pub fs: String,
    pub total: u64,
    pub free: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SystemSpecs {
    pub host_name: String,
    pub os: String,
    pub os_build: String,
    pub cpu_model: String,
    pub physical_cores: u32,
    pub logical_cores: u32,
    pub mem_total: u64,
    pub arch: String,
    pub elevated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub id: i64,
    pub ts: Millis,
    pub kind: EventKind,
    pub severity: Severity,
    pub app_key: Option<String>,
    pub pid: Option<u32>,
    pub title: String,
    pub detail: String,
}

impl Event {
    pub fn new(kind: EventKind, severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { id: 0, ts: now_ms(), kind, severity, app_key: None, pid: None, title: title.into(), detail: detail.into() }
    }
    pub fn app(mut self, key: impl Into<String>) -> Self {
        self.app_key = Some(key.into());
        self
    }
    pub fn pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }
    pub fn at(mut self, ts: Millis) -> Self {
        self.ts = ts;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScorePart {
    pub label: String,
    pub value: f32,
}

/// A potential problem, in the shape shared by all four modules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Stable identity: the same problem always yields the same id.
    pub id: String,
    pub module: Module,
    pub kind: String,
    pub title: String,
    pub what: String,
    pub why: String,
    pub evidence: Vec<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub basis: Basis,
    /// 0-1: how much of the system or user data is affected if the finding is right.
    pub impact: f32,
    pub score: u32,
    pub score_parts: Vec<ScorePart>,
    pub class: RecommendationClass,
    pub next_steps: Vec<String>,
    pub app_key: Option<String>,
    pub app_name: Option<String>,
    pub first_seen: Millis,
    pub last_seen: Millis,
    pub status: FindingStatus,
    /// What the user did with an open finding: `acknowledged` or `investigating`.
    #[serde(default)]
    pub review: Option<String>,
}

impl Finding {
    pub fn new(id: impl Into<String>, module: Module, kind: &str, title: impl Into<String>) -> Self {
        let ts = now_ms();
        Self {
            id: id.into(),
            module,
            kind: kind.into(),
            title: title.into(),
            what: String::new(),
            why: String::new(),
            evidence: vec![],
            severity: Severity::Info,
            confidence: Confidence::Medium,
            basis: Basis::Observed,
            impact: 0.5,
            score: 0,
            score_parts: vec![],
            class: RecommendationClass::Informational,
            next_steps: vec![],
            app_key: None,
            app_name: None,
            first_seen: ts,
            last_seen: ts,
            status: FindingStatus::Open,
            review: None,
        }
    }
    pub fn explain(mut self, what: impl Into<String>, why: impl Into<String>) -> Self {
        self.what = what.into();
        self.why = why.into();
        self
    }
    pub fn evidence(mut self, items: Vec<String>) -> Self {
        self.evidence = items;
        self
    }
    pub fn rate(mut self, severity: Severity, confidence: Confidence, basis: Basis, impact: f32) -> Self {
        self.severity = severity;
        self.confidence = confidence;
        self.basis = basis;
        self.impact = impact;
        self
    }
    pub fn steps(mut self, steps: &[&str]) -> Self {
        self.next_steps = steps.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn app(mut self, key: &str, name: &str) -> Self {
        self.app_key = Some(key.into());
        self.app_name = Some(name.into());
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Application {
    pub key: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    /// ISO date, e.g. `2025-03-01`.
    pub install_date: Option<String>,
    /// `desktop`, `store`, `tool` or `observed` (seen running, but not registered as installed).
    pub source: String,
    pub executables: Vec<String>,
    pub startup: Vec<String>,
    pub services: Vec<String>,
    pub signature: Option<Signature>,
    pub size: Option<u64>,
    pub notes: Vec<String>,
    /// Windows components and runtimes the vendor marks as system parts.
    pub system_component: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    /// `valid`, `unsigned`, `invalid` or `unknown`.
    pub status: String,
    pub signer: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub exe: Option<String>,
    /// `None` when Windows records no explicit state.
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub pid: u32,
    pub process: String,
    pub app_key: Option<String>,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: String,
    pub scope: String,
    pub hostname: Option<String>,
    pub first_seen: Millis,
    pub last_seen: Millis,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub pid: u32,
    pub state: String,
    pub path: Option<String>,
    /// `automatic`, `delayed`, `manual` or `disabled`. `None` when Windows does not say.
    #[serde(default)]
    pub start: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentages_never_divide_by_zero() {
        assert_eq!(pct(5, 0), 0.0);
        assert_eq!(pct(1, 4), 25.0);
    }

    #[test]
    fn pressure_follows_the_most_constrained_resource() {
        let mut s = SystemSample { cpu: 10.0, mem_total: 100, mem_used: 40, ..Default::default() };
        assert_eq!(s.pressure(), 0.0);
        s.mem_used = 96;
        assert!((s.pressure() - 90.0).abs() < 0.1);
        s.mem_used = 40;
        s.disk_active = Some(100.0);
        assert_eq!(s.pressure(), 100.0);
    }

    #[test]
    fn enums_round_trip_through_text() {
        assert_eq!(Severity::parse(Severity::High.as_str()), Some(Severity::High));
        assert_eq!(EventKind::parse("startup_added"), Some(EventKind::StartupAdded));
        assert_eq!(Severity::parse("bogus"), None);
        assert!(Severity::Critical > Severity::Low);
    }
}
