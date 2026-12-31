//! Scriptable provider for tests. It is never constructed by the application itself.
use super::*;
use crate::error::Error;
use parking_lot::Mutex;

#[derive(Default)]
pub struct MockState {
    pub sample: SystemSample,
    pub processes: Vec<ProcessInfo>,
    pub volumes: Vec<VolumeInfo>,
    pub connections: Vec<Connection>,
    pub services: Vec<ServiceInfo>,
    pub startup: Vec<StartupEntry>,
    pub apps: Vec<Application>,
    pub sensitive: Vec<(String, String, PathBuf)>,
    pub file_users: Vec<(u32, usize)>,
    pub config: Vec<(String, String)>,
    pub signature: Option<Signature>,
    pub hardware: system::Hardware,
    pub log: Vec<system::LogEvent>,
    /// Version resources by lower-case path.
    pub details: std::collections::HashMap<String, FileDetails>,
    /// Names of sources that should fail, e.g. `sample` or `connections`.
    pub failing: Vec<&'static str>,
}

#[derive(Default)]
pub struct MockProvider(pub Mutex<MockState>);

impl MockProvider {
    fn read<T>(&self, name: &'static str, f: impl Fn(&MockState) -> T) -> Result<T> {
        let s = self.0.lock();
        if s.failing.contains(&name) {
            return Err(Error::Unavailable(name, "simulated failure".into()));
        }
        Ok(f(&s))
    }
}

impl SystemProvider for MockProvider {
    fn specs(&self) -> SystemSpecs {
        SystemSpecs { host_name: "TEST-PC".into(), os: "Windows 11 Test".into(), logical_cores: 8, mem_total: self.0.lock().sample.mem_total, ..Default::default() }
    }
    fn sample(&self) -> Result<SystemSample> {
        self.read("sample", |s| s.sample.clone())
    }
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        self.read("processes", |s| s.processes.clone())
    }
    fn volumes(&self) -> Result<Vec<VolumeInfo>> {
        self.read("volumes", |s| s.volumes.clone())
    }
    fn connections(&self) -> Result<Vec<Connection>> {
        self.read("connections", |s| s.connections.clone())
    }
    fn services(&self) -> Result<Vec<ServiceInfo>> {
        self.read("services", |s| s.services.clone())
    }
    fn startup_entries(&self) -> Result<Vec<StartupEntry>> {
        self.read("startup", |s| s.startup.clone())
    }
    fn applications(&self) -> Result<Vec<Application>> {
        self.read("applications", |s| s.apps.clone())
    }
    fn file_details(&self, path: &Path) -> FileDetails {
        let p = path.to_string_lossy().into_owned();
        FileDetails { path: p.clone(), ..self.0.lock().details.get(&p.to_lowercase()).cloned().unwrap_or_default() }
    }
    fn verify_file(&self, path: &Path) -> FileDetails {
        let d = self.file_details(path);
        FileDetails { signature: self.0.lock().signature.clone(), ..d }
    }
    fn file_users(&self, _: &[PathBuf]) -> Result<Vec<(u32, usize)>> {
        self.read("file_users", |s| s.file_users.clone())
    }
    fn sensitive_files(&self) -> Vec<(String, String, PathBuf)> {
        self.0.lock().sensitive.clone()
    }
    fn config_state(&self) -> Vec<(String, String)> {
        self.0.lock().config.clone()
    }
    fn reverse_dns(&self, _: &str) -> Option<String> {
        None
    }
    fn hardware(&self) -> Result<system::Hardware> {
        self.read("hardware", |s| s.hardware.clone())
    }
    fn log_events(&self, _: u32) -> Result<Vec<system::LogEvent>> {
        self.read("log", |s| s.log.clone())
    }
}
