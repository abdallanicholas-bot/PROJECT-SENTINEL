//! Carries out actions on Linux and macOS. Only processes of the current user can be ended, which needs no
//! administrator rights. Everything else that Sentinel changes on Windows is refused here.
use super::{host::*, *};
use crate::{collect::unix::uid, platform::NAME};

pub struct UnixHost;

fn unavailable<T>() -> Result<T> {
    Err(Error::Unavailable("This change", format!("Sentinel does not offer it on {NAME}")))
}

#[cfg(target_os = "linux")]
fn facts(pid: u32) -> Option<ProcessFacts> {
    use std::os::unix::fs::MetadataExt;
    let dir = format!("/proc/{pid}");
    let owner = std::fs::metadata(&dir).ok()?.uid();
    let stat = std::fs::read_to_string(format!("{dir}/stat")).ok()?;
    // A process that has ended stays in the list until its parent takes notice.
    if matches!(stat[stat.rfind(')')? + 1..].split_whitespace().next(), Some("Z" | "X")) {
        return None;
    }
    let exe = std::fs::read_link(format!("{dir}/exe")).ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
    Some(ProcessFacts { exe, start_time: crate::collect::unix::sampler::started(pid)?, critical: pid <= 2, protected: owner != uid(), windows: 1 })
}

#[cfg(target_os = "macos")]
fn facts(pid: u32) -> Option<ProcessFacts> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};
    let mut s = System::new().ok()?;
    let id = Pid::from_u32(pid);
    s.refresh_processes_specifics(ProcessesToUpdate::Some(&[id]), true, ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_user(UpdateKind::Always));
    let p = s.process(id).filter(|p| p.status() != ProcessStatus::Zombie)?;
    Some(ProcessFacts {
        exe: p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| e.starts_with('/')),
        start_time: p.start_time(),
        critical: pid <= 1,
        protected: p.user_id().is_none_or(|u| **u != uid()),
        windows: 1,
    })
}

/// Checks that this is still the same process of the same user, and sends it one signal.
fn signal(pid: u32, start_time: u64, sig: i32) -> Result<()> {
    let gone = || Error::NotFound("this process. It has probably ended".into());
    let id = i32::try_from(pid).ok().filter(|p| *p > 1).ok_or_else(|| Error::Unsafe("this process belongs to the system".into()))?;
    // On Linux the handle names the process itself, so its number cannot pass to another one between check and signal.
    // SAFETY: plain system calls with numbers; the handle is closed once.
    #[cfg(target_os = "linux")]
    let handle = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) } as i32;
    let send = || {
        let f = facts(pid).filter(|f| f.start_time == start_time).ok_or_else(gone)?;
        if f.critical || f.protected {
            return Err(Error::Unsafe("this process belongs to the system or to another account".into()));
        }
        #[cfg(target_os = "linux")]
        if handle >= 0 {
            return Ok(unsafe { libc::syscall(libc::SYS_pidfd_send_signal, handle, sig, std::ptr::null::<libc::siginfo_t>(), 0) } as i32);
        }
        Ok(unsafe { libc::kill(id, sig) })
    };
    let r = send().and_then(|rc| if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().into()) });
    #[cfg(target_os = "linux")]
    if handle >= 0 {
        unsafe { libc::close(handle) };
    }
    r.map_err(|e| match e {
        Error::Io(e) if e.raw_os_error() == Some(libc::ESRCH) => gone(),
        Error::Io(e) if e.raw_os_error() == Some(libc::EPERM) => Error::Denied("this program runs with more rights than Sentinel".into()),
        e => e,
    })
}

impl ActionHost for UnixHost {
    fn elevated(&self) -> bool {
        uid() == 0
    }
    fn process(&self, pid: u32) -> Result<Option<ProcessFacts>> {
        Ok(facts(pid))
    }
    /// Every program understands the request to end, with or without a window.
    fn close_windows(&self, pid: u32, start_time: u64) -> Result<usize> {
        signal(pid, start_time, libc::SIGTERM).map(|()| 1)
    }
    fn terminate(&self, pid: u32, start_time: u64) -> Result<()> {
        signal(pid, start_time, libc::SIGKILL)?;
        // The end is not immediate, and the result is checked right after this.
        for _ in 0..50 {
            if facts(pid).is_none_or(|f| f.start_time != start_time) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(())
    }
    fn approved(&self, _: Approved, _: &str) -> Result<Option<Vec<u8>>> {
        unavailable()
    }
    fn tasks(&self) -> Result<Vec<TaskInfo>> {
        // Neither system has an equivalent of the Task Scheduler. What starts by itself is listed under startup and services.
        Ok(vec![])
    }
    fn firewall(&self) -> Result<FirewallState> {
        unavailable()
    }
    fn service_automatic(&self, _: &str) -> Result<Option<bool>> {
        unavailable()
    }
    fn winget(&self, _: &Winget) -> Result<String> {
        unavailable()
    }
    fn privileged(&self, _: &Privileged) -> Result<()> {
        unavailable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    /// A program that this test started, and that ends with it.
    struct Mine(Child);
    impl Drop for Mine {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn sleeper() -> (Mine, u32, u64) {
        let c = Mine(Command::new("/bin/sleep").arg("60").spawn().unwrap());
        let pid = c.0.id();
        for _ in 0..100 {
            // Right after the start it is still a copy of this test.
            if let Some(f) = facts(pid).filter(|f| f.exe.as_deref().is_some_and(|e| !e.contains("sentinel"))) {
                return (c, pid, f.start_time);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the program did not start");
    }

    #[test]
    fn a_program_is_asked_to_end_and_ended() {
        for close in [true, false] {
            let (_c, pid, start) = sleeper();
            let f = UnixHost.process(pid).unwrap().unwrap();
            assert!(!f.critical && !f.protected && f.exe.is_some(), "{f:?}");
            assert!(matches!(UnixHost.terminate(pid, start + 1), Err(Error::NotFound(_))), "another start time is another process");
            if close {
                assert_eq!(UnixHost.close_windows(pid, start).unwrap(), 1);
                std::thread::sleep(std::time::Duration::from_millis(300));
            } else {
                UnixHost.terminate(pid, start).unwrap();
            }
            assert_eq!(UnixHost.process(pid).unwrap(), None);
        }
    }

    #[test]
    fn processes_of_the_system_and_other_changes_are_refused() {
        let first = UnixHost.process(1).unwrap().unwrap();
        assert!(first.critical);
        assert!(matches!(UnixHost.terminate(1, first.start_time), Err(Error::Unsafe(_))));
        assert!(matches!(UnixHost.terminate(0, 0), Err(Error::Unsafe(_))) && matches!(UnixHost.terminate(u32::MAX, 0), Err(Error::Unsafe(_))));
        assert!(UnixHost.firewall().is_err() && UnixHost.privileged(&Privileged::RemoveRule { name: "Sentinel block x".into() }).is_err());
        assert!(definition("firewall.block").is_err() && definition("process.close").is_ok());
    }
}
