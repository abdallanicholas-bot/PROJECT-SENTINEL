//! The real provider, delegating to the Windows collectors.
use super::{win_sigs as sigs, win_sys as sys, *};
use sysinfo::{Disks, System};
use winreg::{enums::*, RegKey};

pub struct WindowsProvider {
    sampler: sys::Sampler,
}

impl WindowsProvider {
    pub fn new() -> Result<Self> {
        Ok(Self { sampler: sys::Sampler::new()? })
    }
}

pub fn elevated() -> bool {
    // Only administrators can open the service manager with full access.
    use windows_sys::Win32::System::Services::*;
    unsafe {
        let h = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if h.is_null() {
            return false;
        }
        CloseServiceHandle(h);
        true
    }
}

impl SystemProvider for WindowsProvider {
    fn specs(&self) -> SystemSpecs {
        let cur = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").ok();
        let get = |n: &str| cur.as_ref().and_then(|k| k.get_value::<String, _>(n).ok()).unwrap_or_default();
        let ubr: u32 = cur.as_ref().and_then(|k| k.get_value("UBR").ok()).unwrap_or(0);
        let cpu = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            .and_then(|k| k.get_value::<String, _>("ProcessorNameString"))
            .unwrap_or_else(|_| "Unknown processor".into());
        SystemSpecs {
            host_name: System::host_name().unwrap_or_default(),
            os: format!("{} {}", System::long_os_version().unwrap_or_else(|_| "Windows".into()), get("DisplayVersion")).trim().to_string(),
            os_build: format!("{}.{ubr}", get("CurrentBuild")),
            cpu_model: cpu.trim().to_string(),
            physical_cores: System::physical_core_count().unwrap_or(0) as u32,
            logical_cores: std::thread::available_parallelism().map_or(0, |n| n.get() as u32),
            mem_total: self.sampler.sample().map(|s| s.mem_total).unwrap_or(0),
            arch: System::cpu_arch(),
            elevated: elevated(),
        }
    }
    fn sample(&self) -> Result<SystemSample> {
        self.sampler.sample()
    }
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        self.sampler.processes()
    }
    fn volumes(&self) -> Result<Vec<VolumeInfo>> {
        let d = Disks::new_with_refreshed_list().map_err(|e| crate::error::Error::Unavailable("Drive information", e.to_string()))?;
        let mut v: Vec<VolumeInfo> = d
            .iter()
            .filter(|d| d.total_space() > 0)
            .map(|d| VolumeInfo {
                mount: d.mount_point().to_string_lossy().into_owned(),
                label: d.name().to_string_lossy().into_owned(),
                fs: d.file_system().to_string_lossy().into_owned(),
                total: d.total_space(),
                free: d.available_space(),
            })
            .collect();
        v.sort_by(|a, b| a.mount.cmp(&b.mount));
        v.dedup_by(|a, b| a.mount == b.mount);
        Ok(v)
    }
    fn connections(&self) -> Result<Vec<Connection>> {
        net::connections()
    }
    fn services(&self) -> Result<Vec<ServiceInfo>> {
        startup::services()
    }
    fn startup_entries(&self) -> Result<Vec<StartupEntry>> {
        Ok(startup::entries())
    }
    fn applications(&self) -> Result<Vec<Application>> {
        Ok(inventory::discover())
    }
    fn file_details(&self, path: &Path) -> FileDetails {
        sigs::version_info(path)
    }
    fn verify_file(&self, path: &Path) -> FileDetails {
        FileDetails { signature: Some(sigs::signature(path)), ..sigs::version_info(path) }
    }
    fn file_users(&self, files: &[PathBuf]) -> Result<Vec<(u32, usize)>> {
        startup::file_users(files)
    }
    fn sensitive_files(&self) -> Vec<(String, String, PathBuf)> {
        startup::sensitive_files()
    }
    fn config_state(&self) -> Vec<(String, String)> {
        startup::config_state()
    }
    fn reverse_dns(&self, addr: &str) -> Option<String> {
        net::reverse_dns(addr)
    }
    fn hardware(&self) -> Result<system::Hardware> {
        Ok(system::hardware())
    }
    fn log_events(&self, days: u32) -> Result<Vec<system::LogEvent>> {
        system::log_events(days)
    }
}
