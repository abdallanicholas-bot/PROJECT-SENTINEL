//! The provider for Linux and macOS. It reads what the system publishes to every user and starts only the system's own
//! tools, from fixed folders, with fixed arguments. Nothing here needs administrator rights.
pub mod inventory;
pub mod net;
pub mod sampler;
pub mod startup;
pub mod system;

use super::*;
use crate::error::Error;
use parking_lot::Mutex;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Folders that only an administrator, or Homebrew, can write to. PATH is not searched, so nothing can stand in for a tool.
const TOOL_FOLDERS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/libexec/ApplicationFirewall", "/opt/homebrew/bin", "/usr/local/bin"];

pub fn find_tool(name: &str) -> Option<PathBuf> {
    TOOL_FOLDERS.iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
}

/// Runs a tool of the system and returns its exit code and output. English output, so that it can be read on every computer.
pub fn tool(name: &'static str, args: &[&str], limit: Duration) -> Result<(Option<i32>, String)> {
    run(name, args, limit, false)
}

/// Like [`tool`], for tools that print their answer as an error message.
pub fn tool_all(name: &'static str, args: &[&str], limit: Duration) -> Result<(Option<i32>, String)> {
    run(name, args, limit, true)
}

fn run(name: &'static str, args: &[&str], limit: Duration, errors: bool) -> Result<(Option<i32>, String)> {
    let exe = find_tool(name).ok_or_else(|| Error::Unavailable(name, "this tool is not installed".into()))?;
    let mut c = Command::new(exe);
    c.args(args).env_clear().env("LC_ALL", "C").env("PATH", TOOL_FOLDERS.join(":")).env("HOMEBREW_NO_AUTO_UPDATE", "1").env("HOMEBREW_NO_ANALYTICS", "1");
    // Everything else stays out, above all the library folder of an AppImage, which breaks other programs.
    for k in ["HOME", "USER", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    let mut child = c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(if errors { Stdio::piped() } else { Stdio::null() }).spawn()?;
    let mut pipe = child.stdout.take().ok_or_else(|| Error::Unavailable(name, "no output".into()))?;
    let reader = std::thread::spawn(move || {
        let mut buf = vec![];
        let _ = pipe.read_to_end(&mut buf);
        buf
    });
    let other = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut buf = vec![];
            let _ = p.read_to_end(&mut buf);
            buf
        })
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Unavailable(name, format!("it did not answer within {} seconds", limit.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut out = reader.join().unwrap_or_default();
    out.extend(other.and_then(|o| o.join().ok()).unwrap_or_default());
    Ok((status.code(), String::from_utf8_lossy(&out).into_owned()))
}

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute())
}

pub fn uid() -> u32 {
    // SAFETY: this call has no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// A list that needs a separate program to read is kept for a while, because it is asked for every few seconds.
const SERVICES_VALID: Duration = Duration::from_secs(30);

pub struct UnixProvider {
    sampler: sampler::Sampler,
    services: Mutex<Option<(Instant, Vec<ServiceInfo>)>>,
}

impl UnixProvider {
    pub fn new() -> Result<Self> {
        Ok(Self { sampler: sampler::Sampler::new()?, services: Mutex::new(None) })
    }
}

impl SystemProvider for UnixProvider {
    fn specs(&self) -> SystemSpecs {
        self.sampler.specs()
    }
    fn sample(&self) -> Result<SystemSample> {
        self.sampler.sample()
    }
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        self.sampler.processes()
    }
    fn volumes(&self) -> Result<Vec<VolumeInfo>> {
        system::volumes()
    }
    fn connections(&self) -> Result<Vec<Connection>> {
        net::connections()
    }
    fn services(&self) -> Result<Vec<ServiceInfo>> {
        let mut kept = self.services.lock();
        if let Some((_, s)) = kept.as_ref().filter(|(t, _)| t.elapsed() < SERVICES_VALID) {
            return Ok(s.clone());
        }
        let s = startup::services()?;
        *kept = Some((Instant::now(), s.clone()));
        Ok(s)
    }
    fn startup_entries(&self) -> Result<Vec<StartupEntry>> {
        Ok(startup::entries())
    }
    fn applications(&self) -> Result<Vec<Application>> {
        Ok(inventory::discover())
    }
    fn file_details(&self, path: &Path) -> FileDetails {
        inventory::file_details(path)
    }
    fn verify_file(&self, path: &Path) -> FileDetails {
        FileDetails { signature: Some(system::signature(path)), ..inventory::file_details(path) }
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
    fn hardware(&self) -> Result<super::system::Hardware> {
        Ok(system::hardware())
    }
    fn log_events(&self, days: u32) -> Result<Vec<super::system::LogEvent>> {
        system::log_events(days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_run_from_fixed_folders_and_are_stopped_when_they_hang() {
        assert_eq!(tool("echo", &["a b", "$HOME"], Duration::from_secs(5)).unwrap(), (Some(0), "a b $HOME\n".into()), "no shell is involved");
        assert!(matches!(tool("no-such-tool-sentinel", &[], Duration::from_secs(1)), Err(Error::Unavailable(..))));
        let t = Instant::now();
        assert!(tool("sleep", &["20"], Duration::from_millis(200)).is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
