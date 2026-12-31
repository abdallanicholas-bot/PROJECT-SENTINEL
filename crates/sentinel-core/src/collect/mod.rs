//! System Collector: everything Sentinel reads from Windows goes through [`SystemProvider`].
//! The real implementation is [`windows::WindowsProvider`]; tests use [`mock::MockProvider`].
pub mod inventory;
pub mod mock;
pub mod net;
pub mod sigs;
pub mod startup;
pub mod sys;
pub mod system;
pub mod win;
pub mod windows;

use crate::{error::Result, model::*};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FileDetails {
    pub path: String,
    pub company: Option<String>,
    pub product: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    pub size: Option<u64>,
    pub signature: Option<Signature>,
}

/// Read-only access to the operating system. No method changes system state.
/// Each source can fail on its own; the engine records the failure and carries on.
pub trait SystemProvider: Send + Sync {
    fn specs(&self) -> SystemSpecs;
    fn sample(&self) -> Result<SystemSample>;
    /// Processes without application identity; the engine fills that in.
    fn processes(&self) -> Result<Vec<ProcessInfo>>;
    fn volumes(&self) -> Result<Vec<VolumeInfo>>;
    fn connections(&self) -> Result<Vec<Connection>>;
    fn services(&self) -> Result<Vec<ServiceInfo>>;
    fn startup_entries(&self) -> Result<Vec<StartupEntry>>;
    fn applications(&self) -> Result<Vec<Application>>;
    /// Version resource only: cheap enough to call for every new process.
    fn file_details(&self, path: &Path) -> FileDetails;
    /// Version resource plus signature verification: slower, called on demand.
    fn verify_file(&self, path: &Path) -> FileDetails;
    /// Which processes currently hold any of these files open: `(pid, index into files)`.
    fn file_users(&self, files: &[PathBuf]) -> Result<Vec<(u32, usize)>>;
    /// Files that hold browser secrets and history: `(browser, what it holds, path)`.
    fn sensitive_files(&self) -> Vec<(String, String, PathBuf)>;
    /// Security-relevant configuration values: `(name, current value)`.
    fn config_state(&self) -> Vec<(String, String)>;
    fn reverse_dns(&self, addr: &str) -> Option<String>;
    fn hardware(&self) -> Result<system::Hardware>;
    /// Crashes, failures and errors that Windows recorded during the last days, newest first.
    fn log_events(&self, days: u32) -> Result<Vec<system::LogEvent>>;
}
