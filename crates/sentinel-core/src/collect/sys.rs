//! CPU, memory, disk, network, GPU and process sampling.
use super::win::*;
use crate::{
    error::{Error, Result},
    model::*,
};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc, time::Instant};
use sysinfo::{Networks, ProcessesToUpdate, System};
use windows_sys::Win32::System::{Performance::*, ProcessStatus::*};

/// A PDH query. Every counter is optional: machines without GPU counters still get the rest.
struct Pdh {
    query: PDH_HQUERY,
    disk_active: Option<PDH_HCOUNTER>,
    disk_read: Option<PDH_HCOUNTER>,
    disk_write: Option<PDH_HCOUNTER>,
    gpu: Option<PDH_HCOUNTER>,
}
// SAFETY: PDH handles may be used from any thread; access is serialised by a mutex.
unsafe impl Send for Pdh {}

impl Pdh {
    fn open() -> Option<Self> {
        unsafe {
            let mut query: PDH_HQUERY = std::mem::zeroed();
            if PdhOpenQueryW(std::ptr::null(), 0, &mut query) != 0 {
                return None;
            }
            let add = |path: &str| {
                let mut c: PDH_HCOUNTER = std::mem::zeroed();
                (PdhAddEnglishCounterW(query, wide(path).as_ptr(), 0, &mut c) == 0).then_some(c)
            };
            let s = Self {
                query,
                disk_active: add(r"\PhysicalDisk(*)\% Idle Time"),
                disk_read: add(r"\PhysicalDisk(_Total)\Disk Read Bytes/sec"),
                disk_write: add(r"\PhysicalDisk(_Total)\Disk Write Bytes/sec"),
                gpu: add(r"\GPU Engine(*)\Utilization Percentage"),
            };
            PdhCollectQueryData(query);
            Some(s)
        }
    }

    fn value(c: Option<PDH_HCOUNTER>) -> Option<f64> {
        unsafe {
            let mut v: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
            let ok = PdhGetFormattedCounterValue(c?, PDH_FMT_DOUBLE, std::ptr::null_mut(), &mut v) == 0 && v.CStatus <= 1;
            ok.then_some(v.Anonymous.doubleValue)
        }
    }

    fn array(c: Option<PDH_HCOUNTER>) -> Option<Vec<(String, f64)>> {
        unsafe {
            let c = c?;
            let (mut size, mut count) = (0u32, 0u32);
            PdhGetFormattedCounterArrayW(c, PDH_FMT_DOUBLE, &mut size, &mut count, std::ptr::null_mut());
            if size == 0 {
                return None;
            }
            // u64 storage keeps the buffer aligned for the item struct.
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let items = buf.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
            if PdhGetFormattedCounterArrayW(c, PDH_FMT_DOUBLE, &mut size, &mut count, items) != 0 {
                return None;
            }
            Some(std::slice::from_raw_parts(items, count as usize).iter().filter(|i| i.FmtValue.CStatus <= 1).map(|i| (from_ptr(i.szName), i.FmtValue.Anonymous.doubleValue)).collect())
        }
    }
}

impl Drop for Pdh {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// Busy percentage of the busiest physical disk, from per-disk idle time.
pub fn busiest_disk(idle: &[(String, f64)]) -> Option<f32> {
    idle.iter().filter(|(n, _)| n != "_Total").map(|(_, v)| (100.0 - v).clamp(0.0, 100.0) as f32).reduce(f32::max)
}

/// Task Manager's rule: add up processes per engine type, then report the busiest engine type.
pub fn busiest_gpu_engine(items: &[(String, f64)]) -> Option<f32> {
    let mut sums = std::collections::HashMap::<&str, f64>::new();
    for (name, v) in items {
        // pid_1_luid_0x0_0x1_phys_0_eng_3_engtype_3D
        let key = name.find("_luid_").map_or(name.as_str(), |i| &name[i..]);
        *sums.entry(key).or_default() += v;
    }
    sums.values().copied().reduce(f64::max).map(|v| v.clamp(0.0, 100.0) as f32)
}

struct SysState {
    sys: System,
    nets: Networks,
    last_net: Instant,
}
/// What Windows counts for a process since it started. Times are in units of 100 ns.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Totals {
    created: i64,
    cpu: i64,
    mem: u64,
    read: i64,
    written: i64,
}

/// The totals of every process in one query. Unlike opening each process, this also covers
/// protected ones without administrator rights.
fn process_totals() -> Result<HashMap<u32, Totals>> {
    use windows_sys::{
        Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation},
        Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION,
    };
    const TOO_SMALL: i32 = 0xC000_0004_u32 as i32;
    let mut buf = vec![0u64; 128 * 1024];
    loop {
        let mut needed = 0u32;
        // SAFETY: the buffer is writable and its size is passed in bytes.
        let status = unsafe { NtQuerySystemInformation(SystemProcessInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) };
        if status == 0 {
            break;
        }
        if status != TOO_SMALL || buf.len() > 32 * 1024 * 1024 {
            return Err(Error::Unavailable("The process list", format!("Windows returned status {status:#x}")));
        }
        // Processes may start before the next attempt, so ask for more than was needed.
        buf = vec![0u64; (needed as usize / 8 + 16 * 1024).max(buf.len() * 2)];
    }
    let bytes = buf.len() * 8;
    let mut out = HashMap::new();
    let mut at = 0usize;
    while at + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() <= bytes {
        // SAFETY: the entry lies inside the buffer. read_unaligned makes no assumption about its alignment.
        let p = unsafe { buf.as_ptr().cast::<u8>().add(at).cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned() };
        // Reserved1 holds five fields, then creation, user and kernel time. Reserved7 holds the I/O counters.
        let time = |i: usize| i64::from_le_bytes(std::array::from_fn(|n| p.Reserved1[i + n]));
        out.insert(p.UniqueProcessId as usize as u32, Totals { created: time(24), cpu: time(32) + time(40), mem: p.WorkingSetSize as u64, read: p.Reserved7[3], written: p.Reserved7[4] });
        if p.NextEntryOffset == 0 {
            break;
        }
        at += p.NextEntryOffset as usize;
    }
    Ok(out)
}

/// CPU share and bytes per second between two readings. A process that was not there before counts from zero,
/// because it started in between.
fn rates(before: Option<&Totals>, now: &Totals, secs: f64, cores: f64) -> (f32, f64, f64) {
    let zero = Totals::default();
    let b = before.filter(|b| b.created == now.created).unwrap_or(&zero);
    let per_second = |a: i64, b: i64| (b - a).max(0) as f64 / secs;
    ((per_second(b.cpu, now.cpu) / 1e7 / cores * 100.0).clamp(0.0, 100.0) as f32, per_second(b.read, now.read), per_second(b.written, now.written))
}

/// Seconds since the Unix epoch from a Windows file time.
fn unix_seconds(filetime: i64) -> u64 {
    (filetime / 10_000_000 - 11_644_473_600).max(0) as u64
}

struct ProcState {
    sys: System,
    totals: HashMap<u32, Totals>,
    last: Instant,
}

pub struct Sampler {
    state: Mutex<SysState>,
    procs: Mutex<ProcState>,
    /// Empty until Windows has opened the counters.
    pdh: Arc<Mutex<Option<Pdh>>>,
}

fn sysinfo_err(e: impl std::fmt::Display) -> Error {
    Error::Unavailable("System information", e.to_string())
}

impl Sampler {
    pub fn new() -> Result<Self> {
        let mut sys = System::new().map_err(sysinfo_err)?;
        sys.refresh_cpu_usage();
        // The first use of performance counters can take a long time on some computers, and the window waits for
        // this function. The lock is taken only afterwards, so samples do not wait either.
        let pdh = Arc::new(Mutex::new(None));
        let slot = pdh.clone();
        std::thread::Builder::new().name("sentinel-counters".into()).spawn(move || {
            let opened = Pdh::open();
            *slot.lock() = opened;
        })?;
        Ok(Self {
            state: Mutex::new(SysState { sys, nets: Networks::new_with_refreshed_list().map_err(sysinfo_err)?, last_net: Instant::now() }),
            procs: Mutex::new(ProcState { sys: System::new().map_err(sysinfo_err)?, totals: process_totals()?, last: Instant::now() }),
            pdh,
        })
    }

    pub fn sample(&self) -> Result<SystemSample> {
        let mut st = self.state.lock();
        st.sys.refresh_cpu_usage();
        st.sys.refresh_memory();
        st.nets.refresh(true);
        let secs = st.last_net.elapsed().as_secs_f64().max(0.001);
        st.last_net = Instant::now();
        // Loopback and virtual adapters repeat traffic already counted on the physical one.
        let (rx, tx) = st.nets.iter().filter(|(n, _)| !is_virtual_adapter(&n.to_string_lossy())).fold((0u64, 0u64), |a, (_, d)| (a.0 + d.received(), a.1 + d.transmitted()));

        let mut perf: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
        let perf = (unsafe { K32GetPerformanceInfo(&mut perf, size) } != 0).then_some(perf);
        let total = st.sys.total_memory();
        let available = st.sys.available_memory();

        let (mut active, mut read, mut write, mut gpu) = (None, None, None, None);
        if let Some(p) = self.pdh.lock().as_ref() {
            if unsafe { PdhCollectQueryData(p.query) } == 0 {
                active = Pdh::array(p.disk_active).and_then(|v| busiest_disk(&v));
                read = Pdh::value(p.disk_read);
                write = Pdh::value(p.disk_write);
                gpu = Pdh::array(p.gpu).and_then(|v| busiest_gpu_engine(&v));
            }
        }
        Ok(SystemSample {
            ts: now_ms(),
            cpu: st.sys.global_cpu_usage().clamp(0.0, 100.0),
            cores: st.sys.cpus().iter().map(|c| c.usage().clamp(0.0, 100.0)).collect(),
            mem_total: total,
            mem_used: total.saturating_sub(available),
            mem_available: available,
            commit_used: perf.map(|p| (p.CommitTotal * p.PageSize) as u64),
            commit_limit: perf.map(|p| (p.CommitLimit * p.PageSize) as u64),
            disk_read_bps: read.unwrap_or(0.0).max(0.0),
            disk_write_bps: write.unwrap_or(0.0).max(0.0),
            disk_active: active,
            net_rx_bps: rx as f64 / secs,
            net_tx_bps: tx as f64 / secs,
            gpu,
            process_count: perf.map_or(0, |p| p.ProcessCount),
            uptime_s: System::uptime().unwrap_or(0),
        })
    }

    pub fn processes(&self) -> Result<Vec<ProcessInfo>> {
        let mut st = self.procs.lock();
        st.sys.refresh_processes(ProcessesToUpdate::All, true);
        let totals = process_totals()?;
        let secs = st.last.elapsed().as_secs_f64().max(0.001);
        st.last = Instant::now();
        let before = std::mem::replace(&mut st.totals, totals);
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
        let started = |pid: u32| st.totals.get(&pid).map_or(0, |t| t.created);
        let all = st.sys.processes();
        let mut out: Vec<ProcessInfo> = all
            .values()
            .filter(|p| p.pid().as_u32() != 0)
            // A process that ended between the two queries has no totals and is left out.
            .filter_map(|p| {
                let pid = p.pid().as_u32();
                let t = st.totals.get(&pid)?;
                let parent = p.parent().and_then(|pp| all.get(&pp)).filter(|pp| started(pp.pid().as_u32()) <= t.created);
                let (cpu, disk_read_bps, disk_write_bps) = rates(before.get(&pid), t, secs, cores);
                Some(ProcessInfo {
                    pid,
                    ppid: parent.map(|p| p.pid().as_u32()).filter(|v| *v != 0),
                    name: p.name().to_string_lossy().into_owned(),
                    exe: p.exe().filter(|e| e.is_absolute()).map(|e| e.to_string_lossy().into_owned()),
                    cpu,
                    mem: t.mem,
                    disk_read_bps,
                    disk_write_bps,
                    start_time: unix_seconds(t.created),
                    status: p.status().to_string(),
                    ..Default::default()
                })
            })
            .collect();
        out.sort_by_key(|p| p.pid);
        if out.is_empty() {
            return Err(Error::Unavailable("The process list", "Windows returned no processes".into()));
        }
        Ok(out)
    }
}

pub fn is_virtual_adapter(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["loopback", "vethernet", "virtualbox", "vmware", "-wfp ", "-qos ", "-npcap", "lightweight filter", "pseudo"].iter().any(|v| n.contains(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_usage_is_the_busiest_engine_not_the_sum_of_all() {
        let v = |n: &str, x| (n.to_string(), x);
        let items = [v("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 30.0), v("pid_2_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 25.0), v("pid_2_luid_0x0_0x1_phys_0_eng_1_engtype_Copy", 40.0)];
        assert_eq!(busiest_gpu_engine(&items), Some(55.0));
        assert_eq!(busiest_gpu_engine(&[]), None);
    }

    #[test]
    fn disk_activity_ignores_the_total_and_clamps() {
        let v = [("0 C:".to_string(), 20.0), ("1 D:".to_string(), 90.0), ("_Total".to_string(), 0.0)];
        assert_eq!(busiest_disk(&v), Some(80.0));
        assert_eq!(busiest_disk(&[("0 C:".to_string(), 104.0)]), Some(0.0));
    }

    #[test]
    fn rates_never_show_lifetime_totals() {
        let t = |created, cpu, read| Totals { created, cpu, mem: 1, read, written: 0 };
        // Half a second of CPU time in two seconds on four cores.
        assert_eq!(rates(Some(&t(9, 1_000_000_000, 5_000_000)), &t(9, 1_005_000_000, 5_002_000), 2.0, 4.0), (6.25, 1000.0, 0.0));
        // The PID was reused: the old process's totals do not count.
        assert_eq!(rates(Some(&t(9, 1_000_000_000, 5_000_000)), &t(10, 0, 4000), 2.0, 4.0), (0.0, 2000.0, 0.0));
        assert_eq!(unix_seconds(116_444_736_000_000_000 + 50_000_000), 5);
    }

    #[test]
    fn protected_processes_have_real_values() {
        let s = Sampler::new().unwrap();
        let p = s.processes().unwrap();
        let system = p.iter().find(|p| p.name == "csrss.exe").unwrap();
        assert!(system.mem > 0 && system.start_time > 0, "{system:?}");
        let me = p.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(now_ms() as u64 / 1000 - me.start_time < 600);
    }

    #[test]
    fn counters_arrive_after_the_start() {
        let s = Sampler::new().unwrap();
        let started = Instant::now();
        while s.pdh.lock().is_none() {
            assert!(started.elapsed().as_secs() < 180, "the counters were not opened");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(s.sample().unwrap().disk_active.is_some());
    }

    #[test]
    fn live_sampler_returns_plausible_values() {
        let s = Sampler::new().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(400));
        let x = s.sample().unwrap();
        assert!(x.mem_total > 0 && x.mem_used > 0 && x.mem_used < x.mem_total);
        assert!((0.0..=100.0).contains(&x.cpu) && !x.cores.is_empty());
        assert!(x.process_count > 10 && x.uptime_s > 0);
        assert!(x.commit_used.unwrap() < x.commit_limit.unwrap());
        let p = s.processes().unwrap();
        let me = p.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(me.mem > 0 && me.exe.is_some());
    }
}
