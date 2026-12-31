//! Bottleneck detection from recent samples. Nothing is flagged for being merely busy:
//! system limits must be sustained, and applications are compared with their own history.
use crate::{model::*, settings::Thresholds};
use std::collections::{HashMap, HashSet, VecDeque};

const SYSTEM_WINDOW_MS: i64 = 15 * 60_000;
const POINT_GAP_MS: i64 = 30_000;
const MAX_POINTS: usize = 240;
const LEAK_MIN_MS: i64 = 20 * 60_000;
const LEAK_MIN_GROWTH: f64 = 200.0 * 1024.0 * 1024.0;
const RESTART_WINDOW_MS: i64 = 15 * 60_000;
const RESTART_GAP_MS: i64 = 15_000;
const RESTART_COUNT: usize = 4;
const BASELINE_MIN: u32 = 60;

#[derive(Debug, Clone, Copy)]
struct Point {
    ts: Millis,
    mem: f64,
}

struct ProcHistory {
    name: String,
    app_key: String,
    app_name: String,
    points: VecDeque<Point>,
    seen: Millis,
}

#[derive(Default, Clone, Copy)]
struct Baseline {
    cpu: f32,
    n: u32,
}

#[derive(Debug, Clone, Default)]
pub struct AppUsage {
    pub key: String,
    pub name: String,
    pub cpu: f32,
    pub mem: u64,
    pub disk: f64,
}

#[derive(Default)]
struct Edge {
    active: bool,
    hits: u32,
}

impl Edge {
    /// Fires once after three consecutive readings above the limit, re-arming well below it.
    fn update(&mut self, value: f32, limit: f32) -> bool {
        self.hits = if value >= limit { self.hits + 1 } else { 0 };
        if self.active && value < limit - 10.0 {
            self.active = false;
        }
        if !self.active && self.hits >= 3 {
            self.active = true;
            return true;
        }
        false
    }
}

#[derive(Default)]
pub struct PerformanceEngine {
    samples: VecDeque<SystemSample>,
    apps: VecDeque<(Millis, Vec<AppUsage>)>,
    procs: HashMap<(u32, u64), ProcHistory>,
    baselines: HashMap<String, Baseline>,
    exits: HashMap<String, (Millis, u64)>,
    restarts: HashMap<String, VecDeque<Millis>>,
    cpu: Edge,
    mem: Edge,
    disk: Edge,
}

pub fn usage_by_app(procs: &[ProcessInfo]) -> Vec<AppUsage> {
    let mut m: HashMap<&str, AppUsage> = HashMap::new();
    for p in procs {
        let u = m.entry(&p.app_key).or_insert_with(|| AppUsage { key: p.app_key.clone(), name: p.app_name.clone(), ..Default::default() });
        u.cpu += p.cpu;
        u.mem += p.mem;
        u.disk += p.disk_read_bps + p.disk_write_bps;
    }
    let mut v: Vec<_> = m.into_values().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.mem));
    v
}

/// Least squares over `(x, y)`: returns `(slope, r_squared)`.
pub fn regression(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    let n = points.len() as f64;
    if points.len() < 3 {
        return None;
    }
    let (mx, my) = (points.iter().map(|p| p.0).sum::<f64>() / n, points.iter().map(|p| p.1).sum::<f64>() / n);
    let sxy: f64 = points.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    let sxx: f64 = points.iter().map(|p| (p.0 - mx).powi(2)).sum();
    let syy: f64 = points.iter().map(|p| (p.1 - my).powi(2)).sum();
    if sxx == 0.0 || syy == 0.0 {
        return None;
    }
    Some((sxy / sxx, sxy * sxy / (sxx * syy)))
}

pub fn bytes(n: f64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let (mut v, mut i) = (n.max(0.0), 0);
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", units[i])
    } else {
        format!("{v:.1} {}", units[i])
    }
}

impl PerformanceEngine {
    pub fn latest(&self) -> Option<&SystemSample> {
        self.samples.back()
    }

    pub fn recent(&self) -> Vec<SystemSample> {
        self.samples.iter().cloned().collect()
    }

    /// Adds a sample and reports threshold crossings as events.
    pub fn push_sample(&mut self, s: SystemSample, t: &Thresholds) -> Vec<Event> {
        let ts = s.ts;
        let (cpu, mem, disk) = (s.cpu, s.mem_pct(), s.disk_active);
        self.samples.push_back(s);
        while self.samples.front().is_some_and(|f| ts - f.ts > SYSTEM_WINDOW_MS) {
            self.samples.pop_front();
        }
        let latest = self.apps.back().map(|a| a.1.clone()).unwrap_or_default();
        let mut out = vec![];
        if self.cpu.update(cpu, t.cpu_pct) {
            let top = latest.iter().max_by(|a, b| a.cpu.total_cmp(&b.cpu));
            let who = top.map_or(String::new(), |a| format!(" {} was the largest consumer at {:.0}%.", a.name, a.cpu));
            out.push(with_app(
                Event::new(EventKind::CpuSpike, Severity::Low, format!("CPU utilization reached {cpu:.0}%"), format!("Processor use stayed above {:.0}% for several readings.{who}", t.cpu_pct)).at(ts),
                top,
            ));
        }
        if self.mem.update(mem, t.mem_pct) {
            let top = latest.first();
            let before = self.samples.iter().map(|s| s.mem_pct()).fold(f32::MAX, f32::min);
            let who = top.map_or(String::new(), |a| format!(" {} was using the most memory ({}).", a.name, bytes(a.mem as f64)));
            out.push(with_app(
                Event::new(EventKind::MemoryPressure, Severity::Medium, format!("Memory use reached {mem:.0}%"), format!("Memory use rose from {before:.0}% within the last 15 minutes.{who}")).at(ts),
                top,
            ));
        }
        if let Some(d) = disk {
            if self.disk.update(d, t.disk_pct) {
                let top = latest.iter().max_by(|a, b| a.disk.total_cmp(&b.disk));
                let who = top.filter(|a| a.disk > 1e6).map_or(String::new(), |a| format!(" {} was transferring {}/s.", a.name, bytes(a.disk)));
                out.push(with_app(
                    Event::new(EventKind::DiskSpike, Severity::Low, format!("Disk activity reached {d:.0}%"), format!("The busiest disk was active for {d:.0}% of the time.{who}")).at(ts),
                    top,
                ));
            }
        }
        out
    }

    pub fn push_processes(&mut self, ts: Millis, procs: &[ProcessInfo]) {
        let usage = usage_by_app(procs);
        for u in &usage {
            let b = self.baselines.entry(u.key.clone()).or_default();
            // Slow-moving average: learns quickly at first, then follows gradually.
            let w = 1.0 / (b.n.min(2000) + 1) as f32;
            b.cpu += (u.cpu - b.cpu) * w;
            b.n += 1;
        }
        self.apps.push_back((ts, usage));
        while self.apps.front().is_some_and(|f| ts - f.0 > SYSTEM_WINDOW_MS) {
            self.apps.pop_front();
        }
        for p in procs {
            let h = self.procs.entry((p.pid, p.start_time)).or_insert_with(|| ProcHistory { name: p.name.clone(), app_key: String::new(), app_name: String::new(), points: VecDeque::new(), seen: ts });
            (h.app_key, h.app_name, h.seen) = (p.app_key.clone(), p.app_name.clone(), ts);
            if h.points.back().is_none_or(|l| ts - l.ts >= POINT_GAP_MS) {
                h.points.push_back(Point { ts, mem: p.mem as f64 });
                if h.points.len() > MAX_POINTS {
                    h.points.pop_front();
                }
            }
        }
        self.procs.retain(|_, h| h.seen == ts);
        if self.baselines.len() > 4000 {
            let live: HashSet<&str> = procs.iter().map(|p| p.app_key.as_str()).collect();
            self.baselines.retain(|k, _| live.contains(k.as_str()));
        }
    }

    /// Records exits and starts; returns an event when a program keeps restarting.
    /// Only single-instance programs count, because tools such as compilers start often by design.
    pub fn track_restarts(&mut self, ts: Millis, stopped: &[ProcessInfo], started: &[ProcessInfo], running: &[ProcessInfo]) -> Vec<Event> {
        for p in stopped {
            if let Some(e) = &p.exe {
                self.exits.insert(e.to_lowercase(), (ts, p.start_time));
            }
        }
        let mut out = vec![];
        for p in started {
            let Some(exe) = p.exe.as_ref().map(|e| e.to_lowercase()) else { continue };
            let single = running.iter().filter(|r| r.exe.as_ref().is_some_and(|e| e.eq_ignore_ascii_case(&exe))).count() == 1;
            let Some((stopped_at, was_start)) = self.exits.remove(&exe) else { continue };
            // A program that lived under ten seconds is a command, not a service that failed.
            if !single || ts - stopped_at > RESTART_GAP_MS || stopped_at / 1000 - (was_start as i64) < 10 {
                continue;
            }
            let r = self.restarts.entry(exe).or_default();
            r.push_back(ts);
            while r.front().is_some_and(|f| ts - f > RESTART_WINDOW_MS) {
                r.pop_front();
            }
            if r.len() == RESTART_COUNT {
                out.push(
                    Event::new(
                        EventKind::ProcessRestarted,
                        Severity::Low,
                        format!("{} keeps restarting", p.app_name),
                        format!("{} stopped and started again {RESTART_COUNT} times within 15 minutes.", p.name),
                    )
                    .app(&p.app_key)
                    .pid(p.pid)
                    .at(ts),
                );
            }
        }
        self.exits.retain(|_, (t, _)| ts - *t <= RESTART_GAP_MS);
        self.restarts.retain(|_, r| r.back().is_some_and(|l| ts - l <= RESTART_WINDOW_MS));
        out
    }

    fn averages(&self, since: Millis) -> Vec<AppUsage> {
        let window: Vec<_> = self.apps.iter().filter(|a| a.0 >= since).collect();
        let n = window.len().max(1);
        let mut m: HashMap<&str, AppUsage> = HashMap::new();
        for u in window.iter().flat_map(|w| &w.1) {
            let e = m.entry(&u.key).or_insert_with(|| AppUsage { key: u.key.clone(), name: u.name.clone(), ..Default::default() });
            e.cpu += u.cpu / n as f32;
            e.mem += u.mem / n as u64;
            e.disk += u.disk / n as f64;
        }
        m.into_values().collect()
    }

    /// Problems that are true right now.
    pub fn findings(&self, now: Millis, t: &Thresholds) -> Vec<Finding> {
        let mut out = vec![];
        let since = now - i64::from(t.sustained_seconds) * 1000;
        let w: Vec<_> = self.samples.iter().filter(|s| s.ts >= since).collect();
        let covered = self.samples.front().is_some_and(|f| f.ts <= since + 5000) && w.len() >= 4;
        let apps = self.averages(since);
        // Sustained means at least 80% of readings, so a single dip does not hide a real problem.
        let sustained = |f: &dyn Fn(&SystemSample) -> Option<f32>, limit: f32| -> Option<f32> {
            if !covered {
                return None;
            }
            let v: Vec<f32> = w.iter().filter_map(|s| f(s)).collect();
            (!v.is_empty() && v.iter().filter(|x| **x >= limit).count() * 5 >= v.len() * 4).then(|| v.iter().sum::<f32>() / v.len() as f32)
        };
        let secs = t.sustained_seconds;

        if let Some(avg) = sustained(&|s| Some(s.cpu), t.cpu_pct) {
            let top = apps.iter().max_by(|a, b| a.cpu.total_cmp(&b.cpu));
            let who = top.map_or(String::new(), |a| format!(" {} accounts for {:.0}% of total processor capacity.", a.name, a.cpu));
            out.push(attach(
                Finding::new("perf:cpu", Module::Performance, "sustained_cpu", "The processor is under sustained load")
                    .explain(format!("Processor use has averaged {avg:.0}% for at least {secs} seconds.{who}"), "When the processor has no spare capacity, programs respond slowly and fans and power use increase. This is expected during heavy work such as exporting video, compiling or gaming.")
                    .evidence(top_list(&apps, |a| a.cpu as f64, |a| format!("{}: {:.0}% CPU on average", a.name, a.cpu), 1.0))
                    .rate(Severity::Medium, Confidence::High, Basis::Observed, 0.6)
                    .steps(&["If you started this work yourself, no action is needed.", "Open Processes and sort by CPU to see what is running.", "If the program should be idle, save your work and restart it."]),
                top.filter(|a| a.cpu >= 15.0),
            ));
        }

        let mem = sustained(&|s| Some(s.mem_pct()), t.mem_pct);
        let commit = sustained(&|s| s.commit_pct(), 92.0);
        if mem.is_some() || commit.is_some() {
            let top = apps.iter().max_by_key(|a| a.mem);
            let total = self.samples.back().map_or(1, |s| s.mem_total);
            let who = top.map_or(String::new(), |a| format!(" {} currently accounts for {} ({:.0}% of memory).", a.name, bytes(a.mem as f64), pct(a.mem, total)));
            let lead = match (mem, commit) {
                (Some(m), _) => format!("Memory use has averaged {m:.0}% for at least {secs} seconds."),
                (_, Some(c)) => format!("Committed memory has averaged {c:.0}% of the limit for at least {secs} seconds."),
                _ => unreachable!(),
            };
            let sev = if commit.is_some() { Severity::High } else { Severity::Medium };
            out.push(attach(
                Finding::new("perf:memory", Module::Performance, "memory_pressure", "Your system is running low on memory")
                    .explain(lead + &who, &format!("When memory runs out, {} moves data to disk, which is far slower. Programs may pause, and in the end they can fail.", crate::platform::NAME))
                    .evidence(top_list(&apps, |a| a.mem as f64, |a| format!("{}: {} on average", a.name, bytes(a.mem as f64)), 50e6))
                    .rate(sev, Confidence::High, Basis::Observed, 0.7)
                    .steps(&[
                        "Close programs or browser tabs you are not using.",
                        "Open Processes and sort by memory to see the largest consumers.",
                        "If this happens often during normal work, consider adding memory.",
                    ]),
                top,
            ));
        }

        if let Some(avg) = sustained(&|s| s.disk_active, t.disk_pct) {
            let top = apps.iter().max_by(|a, b| a.disk.total_cmp(&b.disk)).filter(|a| a.disk > 1e6);
            let who = top.map_or(String::new(), |a| format!(" {} is transferring the most data ({}/s).", a.name, bytes(a.disk)));
            out.push(attach(
                Finding::new("perf:disk", Module::Performance, "disk_saturation", "A disk is saturated")
                    .explain(
                        format!("The busiest disk has been active {avg:.0}% of the time for at least {secs} seconds.{who}"),
                        "While a disk is saturated, everything that reads or writes files has to wait. Updates, backups, indexing and antivirus scans commonly cause this for a while.",
                    )
                    .evidence(top_list(&apps, |a| a.disk, |a| format!("{}: {}/s input and output", a.name, bytes(a.disk)), 1e5))
                    .rate(Severity::Medium, Confidence::High, Basis::Observed, 0.6)
                    .steps(&[
                        "Wait a few minutes: updates and scans usually finish on their own.",
                        "Open Processes and sort by disk activity.",
                        "If this is constant, check the drive's health with its manufacturer's tool.",
                    ]),
                top,
            ));
        }

        // An application far above its own normal, for the whole window.
        if covered {
            for a in &apps {
                let Some(b) = self.baselines.get(&a.key).filter(|b| b.n >= BASELINE_MIN) else { continue };
                if a.cpu < 20.0 || a.cpu < b.cpu * 3.0 || a.key.starts_with("process:") {
                    continue;
                }
                out.push(
                    Finding::new(format!("perf:unusual:{}", a.key), Module::Performance, "unusual_activity", format!("{} is busier than usual", a.name))
                        .explain(
                            format!("{} has averaged {:.0}% of processor capacity, compared with its usual {:.1}%.", a.name, a.cpu, b.cpu),
                            "A program working much harder than it normally does may be busy with a task you gave it, or it may be stuck.",
                        )
                        .evidence(vec![format!("Current average: {:.0}% CPU", a.cpu), format!("Usual average on this computer: {:.1}% CPU over {} readings", b.cpu, b.n)])
                        .rate(Severity::Low, Confidence::Medium, Basis::Inferred, 0.4)
                        .steps(&["If you gave it work to do, no action is needed.", "Otherwise, save your work and restart the program."])
                        .app(&a.key, &a.name),
                );
            }
        }

        for ((pid, _), h) in &self.procs {
            let Some(l) = leak(&h.points) else { continue };
            out.push(
                Finding::new(format!("perf:leak:{}", h.app_key), Module::Performance, "memory_growth", format!("{} keeps using more memory", h.app_name))
                    .explain(
                        format!("{} (PID {pid}) grew from {} to {} over {} minutes, at a steady rate.", h.name, bytes(l.from), bytes(l.to), l.minutes),
                        "Steady growth that never levels off can be a memory leak. It can also be normal for programs that are loading data or filling a cache.",
                    )
                    .evidence(vec![
                        format!("Growth: {} ({:.0}%)", bytes(l.to - l.from), (l.to / l.from - 1.0) * 100.0),
                        format!("Rate: about {} per hour", bytes(l.per_hour)),
                        format!("Fit to a straight line: {:.0}%", l.r2 * 100.0),
                    ])
                    .rate(if l.to > 4e9 { Severity::Medium } else { Severity::Low }, Confidence::Medium, Basis::Inferred, 0.5)
                    .steps(&[
                        "Watch whether the growth continues.",
                        "Save your work and restart the program to release the memory.",
                        "If it returns, look for an update or report it to the developer.",
                    ])
                    .app(&h.app_key, &h.app_name),
            );
        }
        // Several processes of one application share one finding.
        let mut seen = HashSet::new();
        out.retain(|f| seen.insert(f.id.clone()));

        for (exe, r) in &self.restarts {
            if r.len() < RESTART_COUNT {
                continue;
            }
            let file = crate::platform::file_name(exe).to_string();
            let owner = self.procs.values().find(|h| h.name.eq_ignore_ascii_case(&file));
            let name = owner.map_or(file.clone(), |o| o.app_name.clone());
            let mut f = Finding::new(format!("perf:restart:{exe}"), Module::Performance, "restarts", format!("{name} keeps restarting"))
                .explain(
                    format!("{file} stopped and started again {} times in the last 15 minutes.", r.len()),
                    "A program that restarts repeatedly may be crashing. Some programs also restart themselves while updating.",
                )
                .evidence(vec![format!("Program: {exe}"), format!("Restarts observed: {}", r.len())])
                .rate(Severity::Low, Confidence::Medium, Basis::Observed, 0.4)
                .steps(&[
                    if cfg!(windows) { "Check Windows Event Viewer, under Application, for crash records." } else { "Look for its crashes under System Health." },
                    "Update or reinstall the program if it continues.",
                ]);
            if let Some(o) = owner {
                f = f.app(&o.app_key, &o.app_name);
            }
            out.push(f);
        }
        out
    }
}

fn with_app(e: Event, a: Option<&AppUsage>) -> Event {
    match a {
        Some(a) => e.app(&a.key),
        None => e,
    }
}

fn attach(f: Finding, a: Option<&AppUsage>) -> Finding {
    match a {
        Some(a) => f.app(&a.key, &a.name),
        None => f,
    }
}

fn top_list(apps: &[AppUsage], by: impl Fn(&AppUsage) -> f64, text: impl Fn(&AppUsage) -> String, min: f64) -> Vec<String> {
    let mut v: Vec<&AppUsage> = apps.iter().filter(|a| by(a) >= min).collect();
    v.sort_by(|a, b| by(b).total_cmp(&by(a)));
    v.into_iter().take(5).map(text).collect()
}

struct Leak {
    from: f64,
    to: f64,
    minutes: i64,
    per_hour: f64,
    r2: f64,
}

/// Growth must be long, large, close to a straight line, and still going on.
fn leak(points: &VecDeque<Point>) -> Option<Leak> {
    let (a, b) = (points.front()?, points.back()?);
    if points.len() < 20 || b.ts - a.ts < LEAK_MIN_MS || b.mem - a.mem < LEAK_MIN_GROWTH || b.mem < a.mem * 1.3 {
        return None;
    }
    let xy: Vec<_> = points.iter().map(|p| ((p.ts - a.ts) as f64 / 3.6e6, p.mem)).collect();
    let (slope, r2) = regression(&xy)?;
    let recent = &xy[xy.len() * 2 / 3..];
    let still_growing = regression(recent).is_some_and(|(s, _)| s > slope * 0.4);
    (r2 >= 0.85 && slope > 0.0 && still_growing).then_some(Leak { from: a.mem, to: b.mem, minutes: (b.ts - a.ts) / 60_000, per_hour: slope, r2 })
}

#[cfg(test)]
mod tests {
    use super::*;
    const MB: u64 = 1024 * 1024;

    fn proc(pid: u32, name: &str, cpu: f32, mem: u64) -> ProcessInfo {
        ProcessInfo { pid, name: name.into(), exe: Some(format!(r"C:\a\{name}")), app_key: name.into(), app_name: name.into(), cpu, mem, ..Default::default() }
    }
    fn sample(ts: Millis, cpu: f32, mem_pct: u64) -> SystemSample {
        SystemSample { ts, cpu, mem_total: 100, mem_used: mem_pct, disk_active: Some(5.0), ..Default::default() }
    }
    fn kinds(e: &PerformanceEngine, now: Millis) -> Vec<String> {
        e.findings(now, &Thresholds::default()).into_iter().map(|f| f.kind).collect()
    }

    #[test]
    fn short_spikes_are_not_findings_but_sustained_load_is() {
        let t = Thresholds::default();
        let mut e = PerformanceEngine::default();
        for i in 0..60 {
            e.push_sample(sample(i * 2000, if i > 55 { 100.0 } else { 10.0 }, 40), &t);
        }
        assert!(kinds(&e, 118_000).is_empty());
        for i in 60..100 {
            e.push_processes(i * 2000, &[proc(1, "render.exe", 90.0, MB), proc(2, "idle.exe", 0.1, MB)]);
            e.push_sample(sample(i * 2000, 96.0, 40), &t);
        }
        let f = e.findings(198_000, &t);
        let f = f.iter().find(|f| f.kind == "sustained_cpu").unwrap();
        assert_eq!(f.app_key.as_deref(), Some("render.exe"));
        assert_eq!(f.evidence.len(), 1, "idle programs are not listed as evidence");
    }

    #[test]
    fn nothing_is_reported_before_the_window_is_covered() {
        let t = Thresholds::default();
        let mut e = PerformanceEngine::default();
        for i in 0..5 {
            e.push_sample(sample(100_000 + i * 2000, 100.0, 99), &t);
        }
        assert!(kinds(&e, 108_000).is_empty());
    }

    #[test]
    fn crossing_events_fire_once_and_name_the_consumer() {
        let t = Thresholds::default();
        let mut e = PerformanceEngine::default();
        e.push_processes(0, &[proc(1, "big.exe", 1.0, 900 * MB)]);
        let mut events = vec![];
        for i in 0..20 {
            events.extend(e.push_sample(sample(i * 2000, 5.0, if i < 5 { 50 } else { 95 }), &t));
        }
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::MemoryPressure);
        assert!(events[0].detail.contains("50%") && events[0].detail.contains("big.exe"));
    }

    #[test]
    fn steady_growth_is_a_leak_but_a_plateau_is_not() {
        let mut e = PerformanceEngine::default();
        for i in 0..60u64 {
            let ts = i as i64 * 30_000;
            let plateau = 300 + (i * 40).min(600);
            e.push_processes(ts, &[proc(1, "leaky.exe", 1.0, (300 + i * 10) * MB), proc(2, "cache.exe", 1.0, plateau * MB), proc(3, "flat.exe", 1.0, 5000 * MB)]);
        }
        let f = e.findings(59 * 30_000, &Thresholds::default());
        let ids: Vec<_> = f.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["perf:leak:leaky.exe"]);
        assert_eq!(f[0].basis, Basis::Inferred);
    }

    #[test]
    fn unusual_activity_needs_a_baseline() {
        let t = Thresholds::default();
        let mut e = PerformanceEngine::default();
        for i in 0..300 {
            let ts = i * 2000;
            let busy = if i > 260 { 40.0 } else { 0.5 };
            let mut p = vec![proc(1, "quiet.exe", busy, MB), proc(2, "always.exe", 40.0, MB)];
            if i > 280 {
                p.push(proc(3, "new.exe", 40.0, MB));
            }
            e.push_processes(ts, &p);
            e.push_sample(sample(ts, 50.0, 40), &t);
        }
        let f = e.findings(299 * 2000, &t);
        assert_eq!(f.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["perf:unusual:quiet.exe"]);
    }

    #[test]
    fn repeated_restarts_are_detected_but_short_commands_are_not() {
        let mut e = PerformanceEngine::default();
        let mut events = 0;
        for i in 1..=5i64 {
            let ts = i * 60_000;
            let old = ProcessInfo { start_time: (ts / 1000 - 50) as u64, ..proc(1, "svc.exe", 0.0, MB) };
            let new = ProcessInfo { start_time: (ts / 1000 + 2) as u64, ..proc(2, "svc.exe", 0.0, MB) };
            let cmd = ProcessInfo { start_time: (ts / 1000 - 1) as u64, ..proc(3, "git.exe", 0.0, MB) };
            e.track_restarts(ts, &[old, cmd.clone()], &[], &[]);
            events += e.track_restarts(ts + 3000, &[], &[new.clone(), cmd.clone()], &[new, cmd]).len();
        }
        assert_eq!(events, 1);
        assert!(e.findings(303_000, &Thresholds::default()).iter().any(|f| f.id.contains("svc.exe")));
        assert!(!e.restarts.keys().any(|k| k.contains("git")));
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(bytes(512.0), "512 B");
        assert_eq!(bytes(1536.0), "1.5 KB");
        assert_eq!(bytes(-5.0), "0 B");
    }
}
