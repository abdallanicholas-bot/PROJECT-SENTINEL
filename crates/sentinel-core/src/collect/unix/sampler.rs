//! CPU, memory, disk, network and process sampling.
use super::*;
use std::sync::atomic::{AtomicU32, Ordering};
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

struct State {
    sys: System,
    nets: Networks,
    disks: Disks,
    last: Instant,
}

pub struct Sampler {
    state: Mutex<State>,
    procs: Mutex<(System, Instant)>,
    count: AtomicU32,
}

/// Bytes read and written, and milliseconds busy, since the computer started.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct DiskTotals {
    read: u64,
    written: u64,
    busy_ms: u64,
}
type Disks = std::collections::HashMap<String, DiskTotals>;

/// `/proc/diskstats` counts in sectors of 512 bytes, whatever the drive uses.
#[cfg(any(target_os = "linux", test))]
fn parse_diskstats(text: &str, physical: impl Fn(&str) -> bool) -> Disks {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| f.get(i)?.parse::<u64>().ok();
            let name = *f.get(2)?;
            physical(name).then_some(())?;
            Some((name.to_string(), DiskTotals { read: n(5)? * 512, written: n(9)? * 512, busy_ms: n(12)? }))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn disk_totals() -> Disks {
    // Partitions, loop devices and encrypted layers repeat what the drive below them already counts.
    std::fs::read_to_string("/proc/diskstats").map(|t| parse_diskstats(&t, |n| Path::new("/sys/block").join(n).join("device").exists())).unwrap_or_default()
}

/// Several volumes share one drive, and each reports the traffic of the whole drive.
#[cfg(target_os = "macos")]
fn disk_totals() -> Disks {
    let mut out = Disks::new();
    let Ok(d) = sysinfo::Disks::new_with_refreshed_list() else { return out };
    for d in d.iter() {
        let u = d.usage();
        out.insert(d.name().to_string_lossy().into_owned(), DiskTotals { read: u.total_read_bytes, written: u.total_written_bytes, busy_ms: 0 });
    }
    let most = out.values().copied().max_by_key(|t| t.read + t.written);
    most.map(|t| Disks::from([("drive".to_string(), t)])).unwrap_or_default()
}

/// Bytes per second over all drives, and the busy share of the busiest one.
fn disk_rates(before: &Disks, now: &Disks, secs: f64) -> (f64, f64, f32) {
    let mut r = (0.0, 0.0, 0f32);
    for (n, b) in now {
        let Some(a) = before.get(n) else { continue };
        r.0 += b.read.saturating_sub(a.read) as f64 / secs;
        r.1 += b.written.saturating_sub(a.written) as f64 / secs;
        r.2 = r.2.max((b.busy_ms.saturating_sub(a.busy_ms) as f64 / secs / 10.0).clamp(0.0, 100.0) as f32);
    }
    r
}

/// Loopback, containers, bridges and tunnels repeat traffic that a real adapter already counted.
pub fn is_virtual_adapter(name: &str) -> bool {
    name == "lo"
        || ["lo0", "docker", "veth", "br-", "bridge", "virbr", "vnet", "tun", "tap", "utun", "wg", "awdl", "llw", "gif", "stf", "anpi", "ap1", "podman", "cni", "flannel"]
            .iter()
            .any(|v| name.starts_with(v))
}

/// AMD publishes how busy the graphics chip is. Others need tools of their vendor.
#[cfg(target_os = "linux")]
fn gpu() -> Option<f32> {
    let cards = std::fs::read_dir("/sys/class/drm").ok()?;
    cards.flatten().filter_map(|c| std::fs::read_to_string(c.path().join("device/gpu_busy_percent")).ok()?.trim().parse::<f32>().ok()).reduce(f32::max)
}
#[cfg(target_os = "macos")]
fn gpu() -> Option<f32> {
    None
}

/// Field 22 of `/proc/<pid>/stat`. The name in field 2 may contain spaces and brackets.
#[cfg(any(target_os = "linux", test))]
fn parse_start_ticks(stat: &str) -> Option<u64> {
    stat[stat.rfind(')')? + 1..].split_whitespace().nth(19)?.parse().ok()
}

/// When a process started, in seconds since the Unix epoch. The start of the computer is read once, because adjusting the
/// clock moves it, and the same process must keep the same time.
#[cfg(target_os = "linux")]
pub fn started(pid: u32) -> Option<u64> {
    static BOOT: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        let t = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        t.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()).unwrap_or(0)
    });
    // SAFETY: sysconf only reads a constant of the system.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    Some(*BOOT + parse_start_ticks(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)? / hz)
}
#[cfg(target_os = "macos")]
pub fn started(pid: u32) -> Option<u64> {
    let mut s = System::new().ok()?;
    let pid = sysinfo::Pid::from_u32(pid);
    s.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
    s.process(pid).map(|p| p.start_time())
}

fn refresh(s: &mut System) {
    // The program is read every time: a process can replace its own program, and does so right after it was created.
    let what = ProcessRefreshKind::nothing().with_memory().with_cpu().with_disk_usage().with_exe(UpdateKind::Always).without_tasks();
    s.refresh_processes_specifics(ProcessesToUpdate::All, true, what);
}

/// The system cuts names after 15 characters. The file name of the program completes them.
fn full_name(name: &str, exe: Option<&str>) -> String {
    match exe.map(crate::platform::file_name) {
        Some(f) if name.len() >= 15 && f.starts_with(name) => f.to_string(),
        _ => name.to_string(),
    }
}

fn unavailable(e: impl std::fmt::Display) -> Error {
    Error::Unavailable("System information", e.to_string())
}

impl Sampler {
    pub fn new() -> Result<Self> {
        let mut sys = System::new().map_err(unavailable)?;
        sys.refresh_cpu_usage();
        let mut procs = System::new().map_err(unavailable)?;
        refresh(&mut procs);
        let count = AtomicU32::new(procs.processes().len() as u32);
        let nets = Networks::new_with_refreshed_list().map_err(unavailable)?;
        Ok(Self { state: Mutex::new(State { sys, nets, disks: disk_totals(), last: Instant::now() }), procs: Mutex::new((procs, Instant::now())), count })
    }

    pub fn specs(&self) -> SystemSpecs {
        let st = self.state.lock();
        SystemSpecs {
            host_name: System::host_name().unwrap_or_default(),
            os: System::long_os_version().unwrap_or_else(|_| crate::platform::NAME.into()),
            os_build: System::kernel_version().unwrap_or_default(),
            cpu_model: st.sys.cpus().first().map(|c| c.brand().trim().to_string()).filter(|b| !b.is_empty()).unwrap_or_else(|| "Unknown processor".into()),
            physical_cores: System::physical_core_count().unwrap_or(0) as u32,
            logical_cores: std::thread::available_parallelism().map_or(0, |n| n.get() as u32),
            mem_total: {
                let mut s = System::new().ok();
                s.iter_mut().for_each(|s| s.refresh_memory());
                s.map_or(0, |s| s.total_memory())
            },
            arch: System::cpu_arch(),
            elevated: uid() == 0,
        }
    }

    pub fn sample(&self) -> Result<SystemSample> {
        let mut st = self.state.lock();
        st.sys.refresh_cpu_usage();
        st.sys.refresh_memory();
        st.nets.refresh(true);
        let secs = st.last.elapsed().as_secs_f64().max(0.001);
        st.last = Instant::now();
        let (rx, tx) = st.nets.iter().filter(|(n, _)| !is_virtual_adapter(&n.to_string_lossy())).fold((0u64, 0u64), |a, (_, d)| (a.0 + d.received(), a.1 + d.transmitted()));
        let now = disk_totals();
        let (read, write, busy) = disk_rates(&st.disks, &now, secs);
        let known = !now.is_empty();
        st.disks = now;
        let total = st.sys.total_memory();
        if total == 0 {
            return Err(unavailable("the amount of memory is unknown"));
        }
        let available = st.sys.available_memory().min(total);
        Ok(SystemSample {
            ts: now_ms(),
            cpu: st.sys.global_cpu_usage().clamp(0.0, 100.0),
            cores: st.sys.cpus().iter().map(|c| c.usage().clamp(0.0, 100.0)).collect(),
            mem_total: total,
            mem_used: total - available,
            mem_available: available,
            // Both systems promise programs more memory than there is, so this says nothing about a shortage.
            commit_used: None,
            commit_limit: None,
            disk_read_bps: read,
            disk_write_bps: write,
            disk_active: (known && cfg!(target_os = "linux")).then_some(busy),
            net_rx_bps: rx as f64 / secs,
            net_tx_bps: tx as f64 / secs,
            gpu: gpu(),
            process_count: self.count.load(Ordering::Relaxed),
            uptime_s: System::uptime().unwrap_or(0),
        })
    }

    pub fn processes(&self) -> Result<Vec<ProcessInfo>> {
        let mut st = self.procs.lock();
        refresh(&mut st.0);
        let secs = st.1.elapsed().as_secs_f64().max(0.001);
        st.1 = Instant::now();
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f32;
        let all = st.0.processes();
        let started: std::collections::HashMap<u32, u64> =
            all.iter().filter_map(|(pid, p)| Some((pid.as_u32(), if cfg!(target_os = "linux") { started(pid.as_u32())? } else { p.start_time() }))).collect();
        let mut out: Vec<ProcessInfo> = all
            .values()
            .filter(|p| p.thread_kind().is_none())
            .filter_map(|p| {
                let pid = p.pid().as_u32();
                let ppid = p.parent().map(|p| p.as_u32()).filter(|v| *v != 0);
                // On Linux, process 2 stands for the kernel, and its many workers come and go all the time.
                if pid == 0 || cfg!(target_os = "linux") && (pid == 2 || ppid == Some(2)) {
                    return None;
                }
                let start_time = *started.get(&pid)?;
                // An updated program keeps running from a file that is already gone.
                let exe = p.exe().filter(|e| e.is_absolute()).map(|e| e.to_string_lossy().trim_end_matches(" (deleted)").to_string());
                let io = p.disk_usage();
                Some(ProcessInfo {
                    pid,
                    ppid: ppid.filter(|pp| started.get(pp).is_some_and(|t| *t <= start_time)),
                    name: full_name(&p.name().to_string_lossy(), exe.as_deref()),
                    exe,
                    cpu: (p.cpu_usage() / cores).clamp(0.0, 100.0),
                    mem: p.memory(),
                    disk_read_bps: io.read_bytes as f64 / secs,
                    disk_write_bps: io.written_bytes as f64 / secs,
                    start_time,
                    status: p.status().to_string(),
                    ..Default::default()
                })
            })
            .collect();
        out.sort_by_key(|p| p.pid);
        if out.is_empty() {
            return Err(Error::Unavailable("The process list", "the system returned no processes".into()));
        }
        self.count.store(out.len() as u32, Ordering::Relaxed);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_counters_become_rates_and_partitions_are_not_counted_twice() {
        let line = |r: u64, w: u64, ms: u64| format!("   8  0 sda 10 0 {r} 5 10 0 {w} 5 0 {ms} 9 0 0 0 0\n   8  1 sda1 10 0 {r} 5 10 0 {w} 5 0 {ms} 9\n");
        let of = |t: String| parse_diskstats(&t, |n| n == "sda");
        let (a, b) = (of(line(0, 100, 0)), of(line(4000, 100, 1000)));
        assert_eq!(disk_rates(&a, &b, 2.0), (1_024_000.0, 0.0, 50.0));
        assert_eq!(disk_rates(&Disks::new(), &b, 2.0), (0.0, 0.0, 0.0), "a new drive does not show its lifetime total");
    }

    #[test]
    fn names_with_brackets_do_not_shift_the_start_time() {
        let rest = (3..=30).map(|i| if i == 3 { "S".to_string() } else { i.to_string() }).collect::<Vec<_>>().join(" ");
        assert_eq!(parse_start_ticks(&format!("7 (a) b (c) {rest}")), Some(22));
        assert_eq!(parse_start_ticks("7 (x"), None);
        assert_eq!(full_name("gnome-terminal-", Some("/usr/libexec/gnome-terminal-server")), "gnome-terminal-server");
        assert_eq!(full_name("python", Some("/usr/bin/python3")), "python");
    }

    #[test]
    fn the_running_computer_gives_plausible_values() {
        let s = Sampler::new().unwrap();
        std::thread::sleep(Duration::from_millis(400));
        let x = s.sample().unwrap();
        assert!(x.mem_total > 0 && x.mem_used > 0 && x.mem_used < x.mem_total);
        assert!((0.0..=100.0).contains(&x.cpu) && !x.cores.is_empty() && x.process_count > 2 && x.uptime_s > 0);
        let p = s.processes().unwrap();
        let me = p.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(me.mem > 0 && now_ms() as u64 / 1000 - me.start_time < 600);
        assert_eq!(me.exe.as_deref().map(|e| std::fs::canonicalize(e).unwrap()), std::env::current_exe().ok().map(|e| std::fs::canonicalize(e).unwrap()));
        assert_eq!(started(me.pid), Some(me.start_time), "both ways to read the start time agree");
        let c = s.specs();
        assert!(c.logical_cores > 0 && c.mem_total > 0 && !c.os.is_empty());
    }

    #[test]
    fn a_busy_process_shows_its_share() {
        let s = Sampler::new().unwrap();
        s.processes().unwrap();
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(700) {
            std::hint::black_box(0);
        }
        let me = s.processes().unwrap().into_iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(me.cpu > 0.0 && me.cpu <= 100.0, "{}", me.cpu);
    }
}
