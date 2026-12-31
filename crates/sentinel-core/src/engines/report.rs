//! Diagnostic reports as JSON or self-contained HTML, and PDF through Microsoft Edge.
use super::{correlate::Investigation, performance::bytes};
use crate::{
    error::{Error, Result},
    model::*,
};
use serde::Serialize;
use std::{fmt::Write, path::Path};
#[cfg(windows)]
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct Stat {
    pub average: f32,
    pub peak: f32,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub generated: Millis,
    pub title: String,
    pub app_version: String,
    pub period_from: Millis,
    pub period_to: Millis,
    pub health: u32,
    pub specs: SystemSpecs,
    pub cpu: Stat,
    pub memory: Stat,
    pub disk: Option<Stat>,
    pub sample_count: usize,
    pub volumes: Vec<VolumeInfo>,
    pub top_processes: Vec<ProcessInfo>,
    pub findings: Vec<Finding>,
    pub investigations: Vec<Investigation>,
    pub events: Vec<Event>,
    pub notes: Vec<String>,
}

pub fn stat(values: impl Iterator<Item = f32>) -> Option<Stat> {
    let (mut n, mut sum, mut peak) = (0u32, 0.0f64, f32::MIN);
    for v in values {
        n += 1;
        sum += f64::from(v);
        peak = peak.max(v);
    }
    (n > 0).then(|| Stat { average: (sum / f64::from(n)) as f32, peak })
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn when(ts: Millis) -> String {
    chrono::DateTime::from_timestamp_millis(ts).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}

const STYLE: &str = r#"body{font:14px/1.5 "Segoe UI",sans-serif;color:#17202b;max-width:980px;margin:32px auto;padding:0 24px}h1{font-size:26px;margin:0}h2{font-size:18px;margin:32px 0 8px;border-bottom:1px solid #d5dce4;padding-bottom:4px}h3{font-size:15px;margin:0 0 4px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:5px 10px 5px 0;border-bottom:1px solid #e8edf2;vertical-align:top;overflow-wrap:anywhere}td.n,th.n{text-align:right}.m{color:#5a6878}.f{border:1px solid #d5dce4;border-radius:6px;padding:12px 16px;margin:10px 0;break-inside:avoid}ul{margin:6px 0;padding-left:20px}"#;

fn list(h: &mut String, items: &[String]) {
    h.push_str("<ul>");
    for x in items {
        let _ = write!(h, "<li>{}</li>", escape(x));
    }
    h.push_str("</ul>");
}

pub fn html(r: &Report) -> String {
    let mut h = String::with_capacity(32_768);
    let e = escape;
    let t = e(&r.title);
    let _ = write!(
        h,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>{t}</title><style>{STYLE}</style></head><body><h1>{t}</h1><p class="m">Created {} on {}. Covers {} to {}, {} readings. Project Sentinel {}.</p>"#,
        when(r.generated),
        e(&r.specs.host_name),
        when(r.period_from),
        when(r.period_to),
        r.sample_count,
        e(&r.app_version)
    );
    let _ = write!(
        h,
        "<h2>Summary</h2><p>System health: <strong>{} of 100</strong>. Open findings: <strong>{}</strong>. Investigations: <strong>{}</strong>.</p>",
        r.health,
        r.findings.len(),
        r.investigations.len()
    );
    let s = &r.specs;
    let _ = write!(
        h,
        "<h2>System</h2><table><tr><td>{}</td><td>{} ({} {})</td></tr><tr><td>Processor</td><td>{}, {} cores, {} threads</td></tr><tr><td>Memory</td><td>{}</td></tr></table>",
        crate::platform::NAME,
        e(&s.os),
        if cfg!(windows) { "build" } else { "kernel" },
        e(&s.os_build),
        e(&s.cpu_model),
        s.physical_cores,
        s.logical_cores,
        bytes(s.mem_total as f64)
    );
    h += "<h2>Resource use</h2>";
    if r.sample_count == 0 {
        h += "<p class=\"m\">No readings were recorded in this period.</p>";
    } else {
        h += "<table><tr><th>Resource</th><th class=\"n\">Average</th><th class=\"n\">Peak</th></tr>";
        for (n, s) in [("Processor", Some(&r.cpu)), ("Memory", Some(&r.memory)), ("Busiest disk", r.disk.as_ref())] {
            let _ = match s {
                Some(s) => write!(h, "<tr><td>{n}</td><td class=\"n\">{:.0}%</td><td class=\"n\">{:.0}%</td></tr>", s.average, s.peak),
                None => write!(h, "<tr><td>{n}</td><td class=\"n\" colspan=\"2\">not available</td></tr>"),
            };
        }
        h += "</table>";
    }
    h += "<h2>Drives</h2><table><tr><th>Drive</th><th class=\"n\">Size</th><th class=\"n\">Free</th></tr>";
    for v in &r.volumes {
        let _ =
            write!(h, "<tr><td>{} {}</td><td class=\"n\">{}</td><td class=\"n\">{} ({:.0}%)</td></tr>", e(&v.mount), e(&v.label), bytes(v.total as f64), bytes(v.free as f64), pct(v.free, v.total));
    }
    h += "</table><h2>Findings and recommendations</h2>";
    if r.findings.is_empty() {
        h += "<p>No open findings.</p>";
    }
    for f in &r.findings {
        let _ = write!(
            h,
            "<div class=\"f\"><h3>{}</h3><p class=\"m\">Score {} of 100. Severity {}, confidence {}, {}.</p><p>{}</p><p>{}</p><strong>Evidence</strong>",
            e(&f.title),
            f.score,
            f.severity.as_str(),
            f.confidence.as_str(),
            f.basis.as_str(),
            e(&f.what),
            e(&f.why)
        );
        list(&mut h, &f.evidence);
        h += "<strong>Suggested next steps</strong>";
        list(&mut h, &f.next_steps);
        h += "</div>";
    }
    if !r.investigations.is_empty() {
        h += "<h2>Investigations</h2>";
        for i in &r.investigations {
            let _ = write!(h, "<div class=\"f\"><h3>{}</h3><p>{}</p><p class=\"m\">{}</p></div>", e(&i.title), e(&i.summary), e(&i.uncertainty));
        }
    }
    h += "<h2>Largest processes now</h2><table><tr><th>Process</th><th class=\"n\">PID</th><th class=\"n\">CPU</th><th class=\"n\">Memory</th><th>Location</th></tr>";
    for p in &r.top_processes {
        let _ = write!(
            h,
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{:.1}%</td><td class=\"n\">{}</td><td>{}</td></tr>",
            e(&p.name),
            p.pid,
            p.cpu,
            bytes(p.mem as f64),
            e(p.exe.as_deref().unwrap_or("not available"))
        );
    }
    h += "</table><h2>Events</h2><table><tr><th>Time</th><th>Event</th><th>Details</th></tr>";
    for x in &r.events {
        let _ = write!(h, "<tr><td>{}</td><td>{}</td><td>{}</td></tr>", when(x.ts), e(&x.title), e(&x.detail));
    }
    h += "</table><h2>About this report</h2>";
    list(&mut h, &r.notes);
    h += "</body></html>";
    h
}

#[cfg(windows)]
fn edge() -> Option<PathBuf> {
    ["ProgramFiles(x86)", "ProgramFiles"].iter().filter_map(std::env::var_os).map(|d| PathBuf::from(d).join(r"Microsoft\Edge\Application\msedge.exe")).find(|p| p.is_file())
}

#[cfg(unix)]
pub fn pdf(_: &Path, _: &Path, _: &Path) -> Result<()> {
    Err(Error::Unavailable("PDF export", "it needs Microsoft Edge on Windows. Export HTML, open it and print it to PDF.".into()))
}

/// Prints an HTML file that Sentinel wrote to PDF, using the Edge that comes with Windows.
/// `work_dir` is an existing private folder that Edge may use for its temporary profile.
#[cfg(windows)]
pub fn pdf(html_file: &Path, out: &Path, work_dir: &Path) -> Result<()> {
    let edge = edge().ok_or_else(|| Error::Unavailable("PDF export", "Microsoft Edge was not found. Export HTML and print it instead.".into()))?;
    let url = format!("file:///{}", html_file.to_string_lossy().replace('%', "%25").replace('\\', "/").replace(' ', "%20").replace('#', "%23").replace('?', "%3F"));
    let mut c = Command::new(edge)
        .args(["--headless", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-background-networking", "--no-pdf-header-footer"])
        .arg(format!("--user-data-dir={}", work_dir.display()))
        .arg(format!("--print-to-pdf={}", out.display()))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000)
        .spawn()?;
    let start = Instant::now();
    while c.try_wait()?.is_none() {
        if start.elapsed() > Duration::from_secs(60) {
            let _ = c.kill();
            let _ = c.wait();
            return Err(Error::Unavailable("PDF export", "Microsoft Edge did not finish in time".into()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if std::fs::metadata(out).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(Error::Unavailable("PDF export", "Microsoft Edge did not produce a file".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            generated: 0,
            title: "T <1>".into(),
            app_version: "1".into(),
            period_from: 0,
            period_to: 0,
            health: 90,
            specs: SystemSpecs { host_name: "<script>alert(1)</script>".into(), ..Default::default() },
            cpu: Default::default(),
            memory: Default::default(),
            disk: None,
            sample_count: 1,
            volumes: vec![],
            top_processes: vec![ProcessInfo { name: "\"><img src=x>".into(), ..Default::default() }],
            findings: vec![Finding::new("a", Module::Storage, "k", "Title & more").explain("w", "y").evidence(vec!["<b>".into()])],
            investigations: vec![],
            events: vec![],
            notes: vec![],
        }
    }

    #[test]
    fn html_escapes_everything_from_the_system() {
        let h = html(&report());
        assert!(!h.contains("<script>") && !h.contains("<img") && !h.contains("<b>"));
        assert!(h.contains("Title &amp; more") && h.contains("not available"));
    }

    #[test]
    fn stats() {
        assert!(stat(std::iter::empty()).is_none());
        let s = stat([10.0, 30.0].into_iter()).unwrap();
        assert_eq!((s.average, s.peak), (20.0, 30.0));
    }

    #[cfg(windows)]
    #[test]
    fn pdf_is_produced_by_edge() {
        if edge().is_none() {
            eprintln!("Microsoft Edge not installed: PDF export not exercised");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let (h, p) = (d.path().join("r 1.html"), d.path().join("r.pdf"));
        std::fs::write(&h, html(&report())).unwrap();
        pdf(&h, &p, d.path()).unwrap();
        assert!(std::fs::read(&p).unwrap().starts_with(b"%PDF"));
    }
}
