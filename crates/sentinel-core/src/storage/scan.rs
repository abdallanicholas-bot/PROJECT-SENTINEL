//! Read-only storage analysis. Links and cloud placeholders are never followed or downloaded.
use super::{cleanup::hash, safety::is_link};
use crate::{db::SizePoint, engines::performance::regression, model::*};
use rayon::prelude::*;
use serde::Serialize;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

/// Offline or recall-on-access: reading such a file would download it from the cloud.
fn online_only(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    return m.file_attributes() & (0x1000 | 0x0004_0000 | 0x0040_0000) != 0;
    #[cfg(target_os = "macos")]
    return std::os::macos::fs::MetadataExt::st_flags(m) & 0x4000_0000 != 0;
    #[cfg(all(unix, not(target_os = "macos")))]
    return m.len() == u64::MAX;
}

/// What a file takes up. Disk images of virtual machines are often far larger on paper than on the drive.
fn space(m: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        let used = std::os::unix::fs::MetadataExt::blocks(m) * 512;
        // Zero can also mean that the system has not decided yet where to put a new file.
        if used > 0 && used < m.len() {
            return used;
        }
    }
    m.len()
}

/// Places that show other drives, other file systems or the kernel. Choosing one of them as the start still scans it.
const ELSEWHERE: &[&str] = if cfg!(target_os = "macos") {
    &["/System/Volumes", "/Volumes", "/dev"]
} else if cfg!(unix) {
    &["/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/snapd/snap", "/media", "/mnt"]
} else {
    &[]
};

const KEEP_CHILDREN: usize = 40;
const KEEP_FILES: usize = 200;
const DUP_MIN: u64 = 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirNode {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub files: u64,
    pub children: Vec<DirNode>,
    /// Size of smaller subfolders that are not listed, plus files directly in this folder.
    pub other: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileItem {
    pub path: String,
    pub size: u64,
    pub modified: Millis,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub size: u64,
    pub wasted: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Leftover {
    pub path: String,
    pub size: u64,
    pub last_changed: Millis,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub root: String,
    pub started: Millis,
    pub finished: Millis,
    pub tree: DirNode,
    pub large_files: Vec<FileItem>,
    pub old_logs: Vec<FileItem>,
    pub kinds: Vec<(String, u64, u64)>,
    pub duplicates: Vec<DuplicateGroup>,
    pub leftovers: Vec<Leftover>,
    pub unreadable: u64,
    pub skipped_links: u64,
    pub cancelled: bool,
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub unreadable: AtomicU64,
    pub links: AtomicU64,
    pub cancel: AtomicBool,
}

struct Partial {
    node: DirNode,
    large: Vec<FileItem>,
    logs: Vec<FileItem>,
    kinds: HashMap<&'static str, (u64, u64)>,
    /// Candidates for duplicates, by size.
    sized: Vec<(u64, PathBuf)>,
}

pub fn kind_of(p: &Path) -> &'static str {
    let e = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    match e.as_str() {
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "odt" | "ods" | "txt" | "md" | "rtf" | "csv" | "epub" => "Documents",
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "raw" | "cr2" | "nef" | "arw" | "dng" | "psd" | "svg" => "Pictures",
        "mp4" | "mov" | "avi" | "mkv" | "wmv" | "webm" | "m4v" => "Videos",
        "mp3" | "wav" | "flac" | "m4a" | "ogg" | "aac" | "wma" => "Audio",
        "zip" | "7z" | "rar" | "tar" | "gz" | "xz" | "iso" | "cab" => "Archives and images",
        "exe" | "dll" | "msi" | "sys" | "ocx" | "msix" | "appx" => "Programs",
        "log" | "etl" | "dmp" => "Logs and dumps",
        "tmp" | "temp" => "Temporary",
        "vhd" | "vhdx" | "vmdk" | "vdi" | "qcow2" => "Virtual machines",
        "pak" | "ucas" | "utoc" | "vpk" | "bsa" | "ba2" | "wad" | "forge" | "rpf" | "assets" | "bundle" => "Game data",
        "rs" | "py" | "js" | "ts" | "tsx" | "java" | "c" | "cpp" | "h" | "cs" | "go" | "html" | "css" | "json" | "xml" | "lib" | "obj" | "pdb" | "rlib" | "rmeta" => "Development",
        _ => "Other",
    }
}

fn top(v: &mut Vec<FileItem>, keep: usize) {
    if v.len() > keep {
        v.sort_by_key(|f| std::cmp::Reverse(f.size));
        v.truncate(keep);
    }
}

fn walk(dir: &Path, depth: u32, pr: &Progress, log_before: Millis) -> Partial {
    let path = dir.to_string_lossy().into_owned();
    let mut p = Partial {
        node: DirNode { name: dir.file_name().map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned()), path, ..Default::default() },
        large: vec![],
        logs: vec![],
        kinds: HashMap::new(),
        sized: vec![],
    };
    if pr.cancel.load(Ordering::Relaxed) {
        return p;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        pr.unreadable.fetch_add(1, Ordering::Relaxed);
        return p;
    };
    let mut subs = vec![];
    for e in rd.flatten() {
        // On Windows this uses data from the listing and does not open the file.
        let Ok(m) = e.metadata() else {
            pr.unreadable.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let cloud = online_only(&m);
        if is_link(&m) && !cloud {
            pr.links.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if m.is_dir() {
            let sub = e.path();
            if !ELSEWHERE.iter().any(|s| sub == Path::new(s)) {
                subs.push(sub);
            }
            continue;
        }
        // Online-only files take up no space here.
        let size = if cloud { 0 } else { space(&m) };
        let fp = e.path();
        p.node.files += 1;
        p.node.size += size;
        pr.files.fetch_add(1, Ordering::Relaxed);
        pr.bytes.fetch_add(size, Ordering::Relaxed);
        let kind = kind_of(&fp);
        let k = p.kinds.entry(kind).or_default();
        (k.0, k.1) = (k.0 + size, k.1 + 1);
        if size < DUP_MIN {
            continue;
        }
        let modified = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64);
        let item = FileItem { path: fp.to_string_lossy().into_owned(), size, modified, kind };
        if kind == "Logs and dumps" && modified < log_before {
            p.logs.push(item.clone());
        }
        p.large.push(item);
        p.sized.push((size, fp));
    }
    p.node.other = p.node.size;
    let kids: Vec<Partial> = subs.par_iter().map(|s| walk(s, depth + 1, pr, log_before)).collect();
    let mut nodes = vec![];
    for k in kids {
        p.node.size += k.node.size;
        p.node.files += k.node.files;
        p.large.extend(k.large);
        p.logs.extend(k.logs);
        p.sized.extend(k.sized);
        for (n, v) in k.kinds {
            let e = p.kinds.entry(n).or_default();
            (e.0, e.1) = (e.0 + v.0, e.1 + v.1);
        }
        nodes.push(k.node);
    }
    top(&mut p.large, KEEP_FILES);
    top(&mut p.logs, KEEP_FILES);
    nodes.sort_by_key(|n| std::cmp::Reverse(n.size));
    // Deep or tiny folders are summed up, which keeps the result small enough to display.
    let keep = if depth >= 7 { 0 } else { nodes.iter().take(KEEP_CHILDREN).filter(|n| n.size >= DUP_MIN).count() };
    p.node.other += nodes[keep..].iter().map(|n| n.size).sum::<u64>();
    nodes.truncate(keep);
    p.node.children = nodes;
    p
}

fn first_block(p: &Path) -> Option<blake3::Hash> {
    use std::io::Read;
    let mut buf = vec![0u8; 64 * 1024];
    let n = fs::File::open(p).ok()?.read(&mut buf).ok()?;
    Some(blake3::hash(&buf[..n]))
}

/// Identical files: same size, then same first block, then same full content.
fn duplicates(mut sized: Vec<(u64, PathBuf)>, pr: &Progress) -> Vec<DuplicateGroup> {
    sized.sort();
    let groups: Vec<&[(u64, PathBuf)]> = sized.chunk_by(|a, b| a.0 == b.0).filter(|g| g.len() > 1).collect();
    let mut out: Vec<DuplicateGroup> = groups
        .into_par_iter()
        .flat_map_iter(|g| {
            let mut by: HashMap<blake3::Hash, Vec<&PathBuf>> = HashMap::new();
            for (_, p) in g {
                if pr.cancel.load(Ordering::Relaxed) {
                    return vec![];
                }
                if let Some(h) = first_block(p) {
                    by.entry(h).or_default().push(p);
                }
            }
            let mut full: HashMap<blake3::Hash, Vec<String>> = HashMap::new();
            for p in by.into_values().filter(|v| v.len() > 1).flatten() {
                if pr.cancel.load(Ordering::Relaxed) {
                    return vec![];
                }
                if let Ok(h) = hash(p) {
                    full.entry(h).or_default().push(p.to_string_lossy().into_owned());
                }
            }
            full.into_values()
                .filter(|v| v.len() > 1)
                .map(|mut paths| {
                    paths.sort();
                    DuplicateGroup { size: g[0].0, wasted: g[0].0 * (paths.len() as u64 - 1), paths }
                })
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort_by_key(|d| std::cmp::Reverse(d.wasted));
    out.truncate(100);
    out
}

/// Application data folders that match no installed application and have not changed for half a year.
/// This is a hint for the user. Sentinel never cleans these folders.
pub fn leftovers(data_dirs: &[PathBuf], apps: &[Application], now: Millis) -> Vec<Leftover> {
    let words = |s: &str| -> String { s.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect() };
    let known: Vec<String> = apps
        .iter()
        .flat_map(|a| {
            [Some(crate::collect::inventory::base_name(&a.name)), a.publisher.clone(), a.install_location.as_ref().and_then(|l| Path::new(l).file_name()).map(|n| n.to_string_lossy().into_owned())]
        })
        .flatten()
        .map(|s| words(&s))
        .filter(|s| s.len() > 2)
        .collect();
    const SHARED: &[&str] = &[
        "microsoft",
        "packages",
        "temp",
        "programs",
        "google",
        "nvidia",
        "nvidiacorporation",
        "intel",
        "amd",
        "publishers",
        "comms",
        "connecteddevicesplatform",
        "virtualstore",
        "placeholdertilelogofolder",
        "history",
        "applicationdata",
        "temporaryinternetfiles",
        "crashdumps",
        "d3dscache",
        "identities",
        "adobe",
        "apple",
        "mozilla",
    ];
    let mut out = vec![];
    for d in data_dirs {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let Ok(m) = e.metadata() else { continue };
            let n = words(&e.file_name().to_string_lossy());
            if !m.is_dir() || is_link(&m) || n.len() < 3 || SHARED.contains(&n.as_str()) || known.iter().any(|k| k.contains(&n) || n.contains(k.as_str())) {
                continue;
            }
            let pr = Progress::default();
            let (size, newest) = measure(&e.path(), &pr, 0);
            if size < 10 * DUP_MIN || now - newest < 180 * 86_400_000 {
                continue;
            }
            out.push(Leftover {
                path: e.path().to_string_lossy().into_owned(),
                size,
                last_changed: newest,
                reason: "No installed application has a matching name, and nothing here changed in the last six months.".into(),
            });
        }
    }
    out.sort_by_key(|l| std::cmp::Reverse(l.size));
    out.truncate(50);
    out
}

fn measure(dir: &Path, pr: &Progress, depth: u32) -> (u64, Millis) {
    let (mut size, mut newest) = (0, 0);
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if pr.cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(m) = e.metadata() else { continue };
        if is_link(&m) {
            continue;
        }
        if m.is_dir() {
            if depth < 32 {
                let (s, n) = measure(&e.path(), pr, depth + 1);
                (size, newest) = (size + s, newest.max(n));
            }
        } else {
            size += m.len();
            newest = newest.max(m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64));
        }
    }
    (size, newest)
}

pub fn scan(root: &Path, apps: &[Application], data_dirs: &[PathBuf], log_age_days: u32, find_duplicates: bool, pr: &Progress) -> ScanResult {
    let started = now_ms();
    let mut p = walk(root, 0, pr, started - i64::from(log_age_days) * 86_400_000);
    p.large.sort_by_key(|f| std::cmp::Reverse(f.size));
    p.logs.sort_by_key(|f| std::cmp::Reverse(f.size));
    let mut kinds: Vec<_> = p.kinds.into_iter().map(|(k, v)| (k.to_string(), v.0, v.1)).collect();
    kinds.sort_by_key(|k| std::cmp::Reverse(k.1));
    let duplicates = if find_duplicates { duplicates(p.sized, pr) } else { vec![] };
    let leftovers = if pr.cancel.load(Ordering::Relaxed) { vec![] } else { leftovers(data_dirs, apps, started) };
    ScanResult {
        root: root.to_string_lossy().into_owned(),
        started,
        finished: now_ms(),
        tree: p.node,
        large_files: p.large,
        old_logs: p.logs,
        kinds,
        duplicates,
        leftovers,
        unreadable: pr.unreadable.load(Ordering::Relaxed),
        skipped_links: pr.links.load(Ordering::Relaxed),
        cancelled: pr.cancel.load(Ordering::Relaxed),
    }
}

/// Folder sizes to remember for growth tracking: the first two levels.
pub fn history_dirs(t: &DirNode) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = t.children.iter().flat_map(|c| std::iter::once((c.path.clone(), c.size)).chain(c.children.iter().map(|g| (g.path.clone(), g.size)))).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1));
    v.truncate(150);
    v
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Forecast {
    pub bytes_per_day: f64,
    pub days_until_full: Option<f64>,
    pub reliable: bool,
    pub basis: String,
}

/// Straight-line forecast. It needs a few days of history before it says anything.
pub fn forecast(points: &[SizePoint]) -> Option<Forecast> {
    let (a, b) = (points.first()?, points.last()?);
    let days = (b.ts - a.ts) as f64 / 86_400_000.0;
    if days < 3.0 || points.len() < 5 {
        return None;
    }
    let xy: Vec<_> = points.iter().map(|p| ((p.ts - a.ts) as f64 / 86_400_000.0, p.used as f64)).collect();
    let (slope, r2) = regression(&xy).unwrap_or((0.0, 0.0));
    let free = b.total.saturating_sub(b.used) as f64;
    Some(Forecast {
        bytes_per_day: slope,
        days_until_full: (slope > 1e6).then_some(free / slope).filter(|d| *d < 3650.0),
        reliable: r2 > 0.6 && days >= 7.0,
        basis: format!("{} measurements over {days:.0} days", points.len()),
    })
}

pub fn low_space(v: &VolumeInfo, limit_pct: f32) -> Option<Finding> {
    let free = pct(v.free, v.total);
    if v.total == 0 || free >= limit_pct {
        return None;
    }
    let sev = if free < 3.0 { Severity::High } else { Severity::Medium };
    use crate::engines::performance::bytes;
    Some(
        Finding::new(format!("storage:low:{}", v.mount), Module::Storage, "low_space", format!("Drive {} is almost full", v.mount.trim_end_matches('\\')))
            .explain(
                format!("{} of {} is free ({free:.0}%).", bytes(v.free as f64), bytes(v.total as f64)),
                &format!("{} needs free space for updates, virtual memory and temporary files. A full drive can cause errors and slow the computer down.", crate::platform::NAME),
            )
            .evidence(vec![format!("Free: {}", bytes(v.free as f64)), format!("Your warning limit: {limit_pct:.0}% free")])
            .rate(sev, Confidence::High, Basis::Observed, 0.8)
            .steps(&["Open Storage & Cleanup to see what uses the most space.", "Review the cleanup suggestions.", "Move large personal files to another drive."]),
    )
}

#[cfg(test)]
mod tests {
    use super::{super::safety::tests::*, *};
    const M: usize = 1024 * 1024;

    #[test]
    fn sizes_add_up_and_links_are_not_followed() {
        let (_t, d) = sandbox();
        let root = d.profile.join("data");
        file(&root.join(rel(r"a\big.bin")), 3 * M);
        file(&root.join(rel(r"a\deep\x.log")), 2 * M);
        file(&root.join("small.txt"), 10);
        junction(&root.join("loop"), &root);
        let pr = Progress::default();
        let r = scan(&root, &[], &[], 0, true, &pr);
        assert_eq!((r.tree.size, r.tree.files), ((5 * M + 10) as u64, 3));
        assert_eq!(r.skipped_links, 1);
        assert_eq!(r.tree.children[0].name, "a");
        for n in [&r.tree, &r.tree.children[0]] {
            assert_eq!(n.size, n.other + n.children.iter().map(|c| c.size).sum::<u64>(), "parts add up to the whole");
        }
        assert!(r.large_files[0].path.ends_with("big.bin"));
        assert_eq!(r.kinds.iter().map(|k| k.1).sum::<u64>(), r.tree.size);
    }

    #[test]
    fn duplicates_need_identical_content() {
        let (_t, d) = sandbox();
        let root = d.profile.join("data");
        let a = file(&root.join("a.bin"), 2 * M);
        fs::copy(&a, root.join("b.bin")).unwrap();
        let mut other = vec![7u8; 2 * M];
        other[2 * M - 1] = 0;
        fs::write(root.join("c.bin"), other).unwrap();
        let r = scan(&root, &[], &[], 30, true, &Progress::default());
        assert_eq!(r.duplicates.len(), 1);
        assert_eq!((r.duplicates[0].paths.len(), r.duplicates[0].wasted), (2, 2 * M as u64));
    }

    #[test]
    fn cancelling_stops_the_scan() {
        let (_t, d) = sandbox();
        file(&d.profile.join(rel(r"data\a.bin")), 10);
        let pr = Progress::default();
        pr.cancel.store(true, Ordering::Relaxed);
        let r = scan(&d.profile, &[], &[], 30, true, &pr);
        assert!(r.cancelled && r.tree.files == 0);
    }

    #[test]
    fn leftovers_ignore_installed_and_recent_applications() {
        let (_t, d) = sandbox();
        for n in ["OldGame", "Foo Editor", "Microsoft"] {
            file(&d.local.join(n).join("x"), 11 * M);
        }
        let apps = [Application { name: "Foo Editor 2.1 (x64)".into(), ..Default::default() }];
        assert!(leftovers(std::slice::from_ref(&d.local), &apps, now_ms()).is_empty(), "recently changed");
        let l = leftovers(std::slice::from_ref(&d.local), &apps, now_ms() + 200 * 86_400_000);
        assert_eq!(l.len(), 1);
        assert!(l[0].path.ends_with("OldGame"));
    }

    #[test]
    fn forecasts_need_history_and_growth() {
        let p = |day: i64, used: u64| SizePoint { ts: day * 86_400_000, path: "C:".into(), total: 100_000_000_000, used };
        assert!(forecast(&[p(0, 1), p(1, 2)]).is_none());
        let grow: Vec<_> = (0..10).map(|i| p(i, 50_000_000_000 + i as u64 * 1_000_000_000)).collect();
        let f = forecast(&grow).unwrap();
        assert!(f.reliable && (f.days_until_full.unwrap() - 41.0).abs() < 0.1);
        let flat: Vec<_> = (0..10).map(|i| p(i, 50_000_000_000)).collect();
        assert_eq!(forecast(&flat).unwrap().days_until_full, None);
    }

    #[test]
    fn low_space_uses_the_configured_limit() {
        let v = VolumeInfo { mount: r"C:\".into(), label: String::new(), fs: "NTFS".into(), total: 1000, free: 80 };
        assert_eq!(low_space(&v, 10.0).unwrap().severity, Severity::Medium);
        assert!(low_space(&v, 5.0).is_none());
        assert_eq!(low_space(&VolumeInfo { free: 10, ..v }, 10.0).unwrap().severity, Severity::High);
    }
}
