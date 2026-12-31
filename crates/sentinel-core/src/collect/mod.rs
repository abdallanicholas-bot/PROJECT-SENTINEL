//! System Collector: everything Sentinel reads from the operating system goes through [`SystemProvider`].
//! [`native`] gives the real implementation for this system; tests use [`mock::MockProvider`].
pub mod inventory;
pub mod mock;
pub mod net;
pub mod startup;
pub mod system;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod win;
#[cfg(windows)]
pub mod win_inventory;
#[cfg(windows)]
pub mod win_net;
#[cfg(windows)]
pub mod win_sigs;
#[cfg(windows)]
pub mod win_startup;
#[cfg(windows)]
pub mod win_sys;
#[cfg(windows)]
pub mod win_system;
#[cfg(windows)]
pub mod windows;

use crate::{error::Result, model::*};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The provider for the system that this program was built for.
pub fn native() -> Result<std::sync::Arc<dyn SystemProvider>> {
    #[cfg(windows)]
    return Ok(std::sync::Arc::new(windows::WindowsProvider::new()?));
    #[cfg(unix)]
    return Ok(std::sync::Arc::new(unix::UnixProvider::new()?));
}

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
