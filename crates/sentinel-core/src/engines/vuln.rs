//! Vulnerability intelligence from the NIST National Vulnerability Database (NVD).
//!
//! A CVE is never tied to an application by name alone. A curated table maps a product to its
//! official CPE identifier and checks the publisher; the CVE's own version ranges are then
//! evaluated locally against the installed version. Everything else is labelled uncertain.
use super::version;
use crate::{
    db::Db,
    error::{Error, Result},
    model::*,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{cmp::Ordering, time::Duration};

pub struct Product {
    /// Lower-case start of the installed application's name.
    names: &'static [&'static str],
    /// Lower-case text expected in the publisher. `|` separates alternatives.
    publisher: &'static str,
    pub vendor: &'static str,
    pub product: &'static str,
    /// The vendor's own download or update page.
    pub url: &'static str,
    /// Names containing any of these are different products.
    not: &'static [&'static str],
}

macro_rules! p {
    ($names:expr, $publ:expr, $v:expr, $p:expr, $url:expr) => {
        p!($names, $publ, $v, $p, $url, &[])
    };
    ($names:expr, $publ:expr, $v:expr, $p:expr, $url:expr, $not:expr) => {
        Product { names: &$names, publisher: $publ, vendor: $v, product: $p, url: $url, not: $not }
    };
}

/// Only products with records of their own belong here. For the others, "nothing found" would say more than is known:
/// NVD has no records for OBS Studio, HandBrake, Slack for Windows and Vivaldi, and those named CMake are about other
/// software. Steam registers the version 2.10.91.91 no matter how new it is, so its version cannot be judged.
pub const PRODUCTS: &[Product] = &[
    p!(["google chrome"], "google", "google", "chrome", "https://www.google.com/chrome/"),
    p!(["microsoft edge"], "microsoft", "microsoft", "edge_chromium", "https://www.microsoft.com/edge/download", &["webview", "update", "game assist"]),
    p!(["mozilla firefox"], "mozilla", "mozilla", "firefox", "https://www.mozilla.org/firefox/new/", &["esr"]),
    p!(["mozilla thunderbird"], "mozilla", "mozilla", "thunderbird", "https://www.thunderbird.net/", &["esr"]),
    p!(["brave"], "brave", "brave", "browser", "https://brave.com/download/"),
    p!(["opera stable", "opera gx"], "opera", "opera", "opera_browser", "https://www.opera.com/download"),
    p!(["7-zip"], "igor pavlov", "7-zip", "7-zip", "https://www.7-zip.org/download.html"),
    p!(["winrar"], "win.rar", "rarlab", "winrar", "https://www.win-rar.com/download.html"),
    p!(["peazip"], "giorgio tani", "peazip", "peazip", "https://peazip.github.io/"),
    p!(["vlc media player"], "videolan", "videolan", "vlc_media_player", "https://www.videolan.org/vlc/"),
    p!(["notepad++"], "notepad++ team", "notepad-plus-plus", "notepad\\+\\+", "https://notepad-plus-plus.org/downloads/"),
    p!(["git"], "git", "git", "git", "https://git-scm.com/download/win", &["github", "gitkraken", "lfs", "extensions", "credential", "hub", "lab"]),
    p!(["git lfs"], "github", "git_large_file_storage_project", "git_large_file_storage", "https://git-lfs.com/"),
    p!(["tortoisegit"], "tortoisegit", "tortoisegit", "tortoisegit", "https://tortoisegit.org/download/"),
    p!(["node.js"], "node.js", "nodejs", "node.js", "https://nodejs.org/en/download"),
    p!(
        ["python 3", "python 2", "python"],
        "python",
        "python",
        "python",
        "https://www.python.org/downloads/windows/",
        &["launcher", "pip", "documentation", "tcl", "test suite", "utility", "standard library", "development libraries", "add to path", "core interpreter", "executables"]
    ),
    p!(["putty"], "simon tatham", "putty", "putty", "https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html"),
    p!(["winscp"], "martin prikryl", "winscp", "winscp", "https://winscp.net/eng/download.php"),
    p!(["filezilla"], "tim kosse", "filezilla-project", "filezilla_client", "https://filezilla-project.org/", &["server"]),
    p!(["wireshark"], "wireshark", "wireshark", "wireshark", "https://www.wireshark.org/download.html"),
    p!(["npcap"], "nmap", "nmap", "npcap", "https://npcap.com/"),
    p!(["nmap"], "nmap", "nmap", "nmap", "https://nmap.org/download.html"),
    p!(["oracle virtualbox", "oracle vm virtualbox"], "oracle", "oracle", "vm_virtualbox", "https://www.virtualbox.org/wiki/Downloads", &["guest additions"]),
    p!(["vmware workstation"], "vmware", "vmware", "workstation", "https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion"),
    p!(["docker desktop"], "docker", "docker", "docker_desktop", "https://www.docker.com/products/docker-desktop/"),
    p!(["zoom"], "zoom", "zoom", "zoom", "https://zoom.us/download", &["outlook", "plugin", "rooms"]),
    p!(["teamviewer"], "teamviewer", "teamviewer", "teamviewer", "https://www.teamviewer.com/download/windows/"),
    p!(["anydesk"], "anydesk", "anydesk", "anydesk", "https://anydesk.com/download"),
    p!(["discord"], "discord", "discord", "discord", "https://discord.com/download"),
    p!(["telegram desktop"], "telegram", "telegram", "telegram_desktop", "https://desktop.telegram.org/"),
    p!(["signal"], "signal", "signal", "signal-desktop", "https://signal.org/download/windows/", &["rgb"]),
    p!(["audacity"], "audacity", "audacityteam", "audacity", "https://www.audacityteam.org/download/windows/"),
    p!(["gimp"], "gimp", "gimp", "gimp", "https://www.gimp.org/downloads/"),
    p!(["inkscape"], "inkscape", "inkscape", "inkscape", "https://inkscape.org/release/"),
    p!(["blender"], "blender", "blender", "blender", "https://www.blender.org/download/"),
    p!(["libreoffice"], "document foundation", "libreoffice", "libreoffice", "https://www.libreoffice.org/download/download-libreoffice/", &["help pack"]),
    p!(["irfanview"], "irfan skiljan", "irfanview", "irfanview", "https://www.irfanview.com/"),
    p!(["sumatrapdf"], "krzysztof kowalczyk", "sumatrapdfreader", "sumatrapdf", "https://www.sumatrapdfreader.org/download-free-pdf-viewer"),
    p!(["foxit pdf reader", "foxit reader"], "foxit", "foxit", "pdf_reader", "https://www.foxit.com/pdf-reader/"),
    p!(["keepass password safe"], "dominik reichl", "keepass", "keepass", "https://keepass.info/download.html"),
    p!(["keepassxc"], "keepassxc", "keepassxc", "keepassxc", "https://keepassxc.org/download/"),
    p!(["openvpn"], "openvpn", "openvpn", "openvpn", "https://openvpn.net/community-downloads/", &["connect"]),
    p!(["wireguard"], "wireguard", "wireguard", "wireguard", "https://www.wireguard.com/install/"),
    p!(["qbittorrent"], "qbittorrent", "qbittorrent", "qbittorrent", "https://www.qbittorrent.org/download"),
    p!(["powershell 7"], "microsoft", "microsoft", "powershell", "https://github.com/PowerShell/PowerShell/releases"),
    p!(["microsoft visual studio code"], "microsoft", "microsoft", "visual_studio_code", "https://code.visualstudio.com/Download"),
    p!(["ffmpeg"], "ffmpeg", "ffmpeg", "ffmpeg", "https://ffmpeg.org/download.html"),
    p!(["go programming language"], "go.dev|golang.org", "golang", "go", "https://go.dev/dl/"),
    p!(["sabnzbd"], "sabnzbd", "sabnzbd", "sabnzbd", "https://sabnzbd.org/downloads"),
    p!(["plex media server"], "plex", "plex", "media_server", "https://www.plex.tv/media-server-downloads/"),
    p!(["nvidia geforce experience"], "nvidia", "nvidia", "geforce_experience", "https://www.nvidia.com/geforce/geforce-experience/"),
    p!(["itunes"], "apple", "apple", "itunes", "https://www.apple.com/itunes/"),
    p!(["cyberduck"], "iterate", "cyberduck", "cyberduck", "https://cyberduck.io/download/"),
    p!(["postman"], "postman", "postman", "postman", "https://www.postman.com/downloads/"),
];

/// Further identifiers under which NVD files the same program: product, then the other vendor and product.
const ALSO: &[(&str, &str, &str)] = &[
    ("git", "git-scm", "git"),
    ("browser", "brave", "brave"),
    ("zoom", "zoom", "workplace_desktop"),
    ("zoom", "zoom", "workplace"),
    ("zoom", "zoom", "meetings"),
    ("docker_desktop", "docker", "desktop"),
    ("pdf_reader", "foxitsoftware", "foxit_reader"),
    ("opera_browser", "opera", "opera"),
];

/// Products that maintain several release lines at once, and how many parts of the version name the line.
const RELEASE_LINES: &[(&str, usize)] = &[("python", 2), ("go", 2), ("node.js", 1)];

/// Products past the end of vendor support: name prefix, version prefix, explanation.
/// Reviewed December 2026. An application that is not listed has an unknown support status.
const UNSUPPORTED: &[(&str, &str, &str)] = &[
    ("adobe flash player", "", "Adobe ended support for Flash Player on 31 December 2020."),
    ("microsoft silverlight", "", "Microsoft ended support for Silverlight on 12 October 2021."),
    ("quicktime", "", "Apple stopped supporting QuickTime for Windows in 2016."),
    ("adobe shockwave", "", "Adobe ended support for Shockwave Player in 2019."),
    ("skype", "", "Microsoft retired Skype in May 2025."),
    ("java 6", "", "Public updates for Java 6 ended in 2013."),
    ("java 7", "", "Public updates for Java 7 ended in 2015."),
    ("python 2", "", "Python 2 reached its end of life on 1 January 2020."),
    ("python 3", "3.6.", "Python 3.6 reached its end of life in December 2021."),
    ("python 3", "3.7.", "Python 3.7 reached its end of life in June 2023."),
    ("python 3", "3.8.", "Python 3.8 reached its end of life in October 2024."),
    ("python 3", "3.9.", "Python 3.9 reached its end of life in October 2025."),
    ("node.js", "14.", "Node.js 14 reached its end of life in April 2023."),
    ("node.js", "16.", "Node.js 16 reached its end of life in September 2023."),
    ("node.js", "18.", "Node.js 18 reached its end of life in April 2025."),
    ("node.js", "20.", "Node.js 20 reached its end of life in April 2026."),
    ("microsoft office professional plus 2010", "", "Microsoft ended support for Office 2010 in October 2020."),
    ("microsoft office professional plus 2013", "", "Microsoft ended support for Office 2013 in April 2023."),
    ("microsoft office professional plus 2016", "", "Microsoft ended support for Office 2016 in October 2025."),
    ("microsoft office professional plus 2019", "", "Microsoft ended support for Office 2019 in October 2025."),
];

pub fn unsupported(app: &Application) -> Option<&'static str> {
    // A distribution can support a version for longer than its vendor, and QuickTime Player is part of macOS.
    if app.source == "package" || cfg!(unix) && app.system_component {
        return None;
    }
    let n = app.name.to_lowercase();
    let v = app.version.as_deref().unwrap_or("");
    UNSUPPORTED.iter().find(|(name, ver, _)| starts_with_word(&n, name) && v.starts_with(ver)).map(|u| u.2)
}

/// `7-zip 24` starts with the words `7-zip`; `gitkraken` does not start with the word `git`.
fn starts_with_word(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|r| r.is_empty() || !r.starts_with(|c: char| c.is_alphabetic()))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductMatch {
    pub vendor: String,
    pub product: String,
    pub confidence: Confidence,
    pub reason: String,
    pub url: Option<String>,
    /// Further vendor and product names of the same program.
    pub also: Vec<(String, String)>,
}

impl ProductMatch {
    fn ids(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once((self.vendor.as_str(), self.product.as_str())).chain(self.also.iter().map(|(v, p)| (v.as_str(), p.as_str())))
    }
    fn covers(&self, r: &AffectedRange) -> bool {
        self.ids().any(|(v, p)| r.vendor == v && r.product == p)
    }
    pub fn id(&self) -> String {
        format!("{}:{}", self.vendor, self.product)
    }
}

/// The download page for this system.
fn page(url: &'static str) -> &'static str {
    match url {
        _ if cfg!(windows) => url,
        "https://git-scm.com/download/win" => "https://git-scm.com/downloads",
        u => u.trim_end_matches("windows/"),
    }
}

pub fn identify(app: &Application) -> Option<ProductMatch> {
    // Parts of Sentinel itself are known exactly, so nothing has to be matched by name.
    let part = |v: &str, p: &str, confidence, reason: &str, url: &str| ProductMatch { vendor: v.into(), product: p.into(), confidence, reason: reason.into(), url: Some(url.into()), also: vec![] };
    match app.key.as_str() {
        "own:sqlite" => {
            return Some(part(
                "sqlite",
                "sqlite",
                Confidence::High,
                "This library is built into Sentinel, which states its exact version.",
                "https://github.com/abdallanicholas-bot/PROJECT-SENTINEL/releases",
            ))
        }
        "own:webview2" => {
            return Some(part(
                "microsoft",
                "edge_chromium",
                Confidence::Medium,
                "WebView2 has the same version numbers as Microsoft Edge, and its problems are published under Edge.",
                "https://developer.microsoft.com/microsoft-edge/webview2/",
            ))
        }
        _ => {}
    }
    // Distributions repair their packages without raising the version, so the version says nothing about what is fixed.
    if app.source == "package" {
        return None;
    }
    let name = app.name.to_lowercase();
    let publisher = app.publisher.as_deref().unwrap_or("").to_lowercase();
    for p in PRODUCTS {
        if !p.names.iter().any(|n| starts_with_word(&name, n)) || p.not.iter().any(|n| name.contains(n)) {
            continue;
        }
        let (confidence, reason) = if publisher.is_empty() {
            (Confidence::Medium, "The product name matches, but the application does not state its publisher.")
        } else if p.publisher.split('|').any(|x| publisher.contains(x)) {
            (Confidence::High, "Both the product name and the publisher match the official product identifier.")
        } else {
            // Same name from someone else: probably a different product or a repackaged build.
            (Confidence::Low, "The product name matches, but the publisher is different.")
        };
        let also = ALSO.iter().filter(|(of, ..)| *of == p.product).map(|(_, v, p)| (v.to_string(), p.to_string())).collect();
        return Some(ProductMatch { vendor: p.vendor.into(), product: p.product.into(), confidence, reason: reason.into(), url: Some(page(p.url).into()), also });
    }
    None
}

/// The installed version in the form that the records of this product use.
pub fn comparable_version(pm: &ProductMatch, app: &Application) -> Option<String> {
    let v = app.version.as_deref()?;
    let parts: Vec<&str> = v.trim().split('.').collect();
    let number = |i: usize| parts.get(i).and_then(|p| p.parse::<u32>().ok());
    if pm.product == "anydesk" {
        // AnyDesk registers "ad 9.0.4".
        return Some(v.trim().trim_start_matches("ad ").to_string());
    }
    // Zoom for Mac adds its build in brackets: 6.4.5 (12345).
    let v = if cfg!(unix) { v.split(" (").next().unwrap_or(v) } else { v };
    Some(match (pm.product.as_str(), number(0), number(1), number(2)) {
        // 159.1.101.68 is Brave 1.101.68 on Chromium 159.
        ("browser", Some(chromium), Some(_), Some(_)) if parts.len() == 4 && chromium >= 50 => parts[1..].join("."),
        // The Python installer registers 3.13.5 as 3.13.5150.0.
        ("python", Some(a), Some(b), Some(c)) if c >= 150 => format!("{a}.{b}.{}", c / 1000),
        // The OpenVPN installer registers 2.6.10-I001 as 2.6.1001.
        ("openvpn", Some(a), Some(b), Some(c)) if c >= 100 => format!("{a}.{b}.{}", c / 100),
        _ => v.to_string(),
    })
}

/// Compares an installed version with one from a record. Zoom registers 6.4.5 with its build number, as 6.4.64943:
/// within one 6.4 the order is not known.
fn compare(product: &ProductMatch, installed: &str, bound: &str) -> Option<Ordering> {
    if product.product == "zoom" {
        let (a, b): (Vec<&str>, Vec<&str>) = (installed.split('.').collect(), bound.split('.').collect());
        if a.len() > 2 && a[2].len() > 3 && b.len() > 2 && b[2].len() < 4 && a[..2] == b[..2] {
            return None;
        }
    }
    version::compare(installed, bound)
}

/// True for a record that names only the end of a newer release line. Older lines often got the fix separately.
fn other_release_line(product: &ProductMatch, installed: &str, r: &AffectedRange) -> bool {
    let Some((_, n)) = RELEASE_LINES.iter().find(|(p, _)| *p == product.product) else { return false };
    let line = |v: &str| v.split('.').take(*n).collect::<Vec<_>>().join(".");
    r.start_inc.is_none() && r.start_exc.is_none() && r.end_exc.as_ref().or(r.end_inc.as_ref()).is_some_and(|e| version::compare(&line(installed), &line(e)) == Some(Ordering::Less))
}

/// A guess at the identifier for software outside the curated table. Always low confidence.
pub fn guess(app: &Application) -> Option<ProductMatch> {
    if app.system_component || app.source == "store" {
        return None;
    }
    let slug = |s: &str| -> String {
        s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect::<String>().split('_').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("_")
    };
    let product = slug(&crate::collect::inventory::base_name(&app.name));
    let vendor = app.publisher.as_deref().map(|p| slug(p.split(|c: char| c.is_whitespace() || c == ',').next().unwrap_or("")))?;
    (product.len() > 2 && vendor.len() > 2).then(|| ProductMatch {
        vendor,
        product,
        confidence: Confidence::Low,
        reason: "The identifier was guessed from the application's name and publisher.".into(),
        url: None,
        also: vec![],
    })
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AffectedRange {
    pub vendor: String,
    pub product: String,
    /// An exact version, when the record names one instead of a range.
    pub exact: Option<String>,
    pub update: Option<String>,
    pub start_inc: Option<String>,
    pub start_exc: Option<String>,
    pub end_inc: Option<String>,
    pub end_exc: Option<String>,
    /// Software the product runs in, e.g. `android` or `windows`.
    pub target: Option<String>,
    /// Operating systems that must also be present, from an AND configuration.
    pub platforms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cve {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub cvss: Option<f32>,
    pub cvss_version: Option<String>,
    pub vector: Option<String>,
    pub published: String,
    pub modified: String,
    pub references: Vec<String>,
    pub known_exploited: bool,
    pub required_action: Option<String>,
    pub ranges: Vec<AffectedRange>,
}

/// Splits a CPE 2.3 name on unescaped colons.
fn cpe_fields(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in s.chars() {
        if c == ':' && !esc {
            out.push(String::new());
        } else if let Some(last) = out.last_mut() {
            last.push(c);
        }
        esc = c == '\\' && !esc;
    }
    out
}

fn field(f: &[String], i: usize) -> Option<String> {
    f.get(i).filter(|s| !["*", "-", ""].contains(&s.as_str())).map(|s| s.replace('\\', ""))
}

fn severity_from(score: f32) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Parses one page of the NVD CVE API 2.0. Malformed or rejected records are skipped.
pub fn parse_nvd(v: &Value) -> Vec<Cve> {
    let text = |v: &Value| v.as_str().map(str::to_string);
    v["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            let c = &x["cve"];
            if c["vulnStatus"].as_str() == Some("Rejected") {
                return None;
            }
            // Newest CVSS version first; NIST's own (Primary) rating before others.
            let metric = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"].iter().find_map(|k| {
                let a = c["metrics"][k].as_array()?;
                a.iter().find(|m| m["type"] == "Primary").or(a.first())
            });
            let cvss = metric.and_then(|m| m["cvssData"]["baseScore"].as_f64()).map(|s| s as f32);
            let mut ranges = vec![];
            for conf in c["configurations"].as_array().into_iter().flatten() {
                let nodes: Vec<&Value> = conf["nodes"].as_array().into_iter().flatten().collect();
                let platforms: Vec<String> = if conf["operator"] == "AND" {
                    nodes
                        .iter()
                        .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
                        .filter(|m| m["vulnerable"] == false)
                        .filter_map(|m| {
                            let f = cpe_fields(m["criteria"].as_str()?);
                            (f.get(2)? == "o").then(|| f.get(4).cloned())?
                        })
                        .collect()
                } else {
                    vec![]
                };
                for m in nodes.iter().flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten()).filter(|m| m["vulnerable"] == true) {
                    let f = cpe_fields(m["criteria"].as_str().unwrap_or(""));
                    if f.len() < 6 || f[2] != "a" {
                        continue;
                    }
                    ranges.push(AffectedRange {
                        vendor: f[3].clone(),
                        product: f[4].clone(),
                        exact: field(&f, 5),
                        update: field(&f, 6),
                        target: field(&f, 10),
                        start_inc: text(&m["versionStartIncluding"]),
                        start_exc: text(&m["versionStartExcluding"]),
                        end_inc: text(&m["versionEndIncluding"]),
                        end_exc: text(&m["versionEndExcluding"]),
                        platforms: platforms.clone(),
                    });
                }
            }
            let refs: Vec<&Value> = c["references"].as_array().into_iter().flatten().collect();
            let advisory = |r: &&Value| r["tags"].as_array().is_some_and(|t| t.iter().any(|t| t == "Vendor Advisory" || t == "Patch"));
            let mut references: Vec<String> =
                refs.iter().copied().filter(|r| advisory(r)).chain(refs.iter().copied().filter(|r| !advisory(r))).filter_map(|r| text(&r["url"])).filter(|u| u.starts_with("https://")).collect();
            let mut seen = std::collections::HashSet::new();
            references.retain(|r| seen.insert(r.clone()));
            references.truncate(6);
            Some(Cve {
                id: text(&c["id"]).filter(|i| i.starts_with("CVE-"))?,
                description: c["descriptions"].as_array()?.iter().find(|d| d["lang"] == "en").and_then(|d| text(&d["value"])).unwrap_or_default(),
                severity: cvss.map_or(Severity::Info, severity_from),
                cvss,
                cvss_version: metric.and_then(|m| text(&m["cvssData"]["version"])),
                vector: metric.and_then(|m| text(&m["cvssData"]["vectorString"])),
                published: text(&c["published"]).unwrap_or_default(),
                modified: text(&c["lastModified"]).unwrap_or_default(),
                references,
                known_exploited: c["cisaExploitAdd"].is_string(),
                required_action: text(&c["cisaRequiredAction"]),
                ranges,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Affected {
    pub confidence: Confidence,
    pub reason: String,
    pub fixed_in: Option<String>,
    pub range: String,
}

/// How records name the system that this program runs on, and the other ones.
const THIS_PLATFORM: &[&str] = if cfg!(windows) {
    &["windows"]
} else if cfg!(target_os = "macos") {
    &["macos", "mac_os", "mac_os_x"]
} else {
    &["linux", "linux_kernel"]
};
const PLATFORMS: &[&str] = &["android", "iphone_os", "ipados", "macos", "mac_os", "mac_os_x", "linux", "linux_kernel", "windows", "wordpress", "chrome", "node.js"];

/// Records for the edition of another system do not apply here.
fn relevant<'a>(cve: &'a Cve, product: &'a ProductMatch) -> impl Iterator<Item = &'a AffectedRange> {
    cve.ranges.iter().filter(|r| {
        product.covers(r)
            && !r.target.as_deref().is_some_and(|t| PLATFORMS.contains(&t) && !THIS_PLATFORM.contains(&t))
            && (r.platforms.is_empty() || r.platforms.iter().any(|p| THIS_PLATFORM.iter().any(|t| p.starts_with(t))))
    })
}

/// True when a record states its versions in a form that cannot be compared with the installed one, e.g. as dates.
fn incomparable(cve: &Cve, product: &ProductMatch, installed: Option<&str>) -> bool {
    let Some(v) = installed.filter(|v| version::is_known(Some(v))) else { return false };
    relevant(cve, product).any(|r| [&r.exact, &r.start_inc, &r.start_exc, &r.end_inc, &r.end_exc].into_iter().flatten().any(|b| compare(product, v, b).is_none()))
}

/// Decides whether a CVE applies to an installed version, and how sure that is.
pub fn affects(cve: &Cve, product: &ProductMatch, installed: Option<&str>) -> Option<Affected> {
    let mut best: Option<Affected> = None;
    for r in relevant(cve, product) {
        let bounded = r.start_inc.is_some() || r.start_exc.is_some() || r.end_inc.is_some() || r.end_exc.is_some();
        let Some(v) = installed.filter(|v| version::is_known(Some(v))) else {
            let a = Affected {
                confidence: Confidence::Low,
                reason: "The installed version is unknown, so Sentinel cannot tell whether this applies.".into(),
                fixed_in: r.end_exc.clone(),
                range: describe(r),
            };
            best.get_or_insert(a);
            continue;
        };
        let cmp = |b: &Option<String>| b.as_deref().map(|b| compare(product, v, b));
        let hit = if let Some(x) = &r.exact {
            // An exact version with an update qualifier ("2.0 beta") means that build only.
            let full = r.update.as_ref().map_or(x.clone(), |u| format!("{x}-{u}"));
            version::compare(v, &full) == Some(Ordering::Equal)
        } else if bounded {
            // An unreadable bound means the record cannot be evaluated: treat it as no match.
            cmp(&r.start_inc).is_none_or(|o| o.is_some_and(|o| o != Ordering::Less))
                && cmp(&r.start_exc).is_none_or(|o| o == Some(Ordering::Greater))
                && cmp(&r.end_inc).is_none_or(|o| o.is_some_and(|o| o != Ordering::Greater))
                && cmp(&r.end_exc).is_none_or(|o| o == Some(Ordering::Less))
        } else {
            true
        };
        if !hit {
            continue;
        }
        let (confidence, reason) = if r.exact.is_none() && !bounded {
            (Confidence::Low, "The record lists every version without saying which are fixed.".to_string())
        } else if other_release_line(product, v, r) {
            (Confidence::Low, "The record names only the fix in a newer release line. The installed line may have been fixed separately.".to_string())
        } else {
            (product.confidence, format!("Version {v} is within the affected range. {}", product.reason))
        };
        let a = Affected { confidence, reason, fixed_in: r.end_exc.clone(), range: describe(r) };
        if best.as_ref().is_none_or(|b| a.confidence > b.confidence) {
            best = Some(a);
        }
    }
    best
}

fn describe(r: &AffectedRange) -> String {
    if let Some(x) = &r.exact {
        return format!("version {x}{}", r.update.as_ref().map_or(String::new(), |u| format!(" {u}")));
    }
    let from = r.start_inc.as_ref().map(|v| format!("from {v}")).or(r.start_exc.as_ref().map(|v| format!("after {v}")));
    let to = r.end_exc.as_ref().map(|v| format!("before {v}")).or(r.end_inc.as_ref().map(|v| format!("up to and including {v}")));
    match (from, to) {
        (None, None) => "all versions".into(),
        (a, b) => [a, b].into_iter().flatten().collect::<Vec<_>>().join(", "),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VulnMatch {
    pub cve: Cve,
    pub app_key: String,
    pub app_name: String,
    pub installed: Option<String>,
    pub confidence: Confidence,
    pub reason: String,
    pub fixed_in: Option<String>,
    pub affected: String,
    pub checked: Millis,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub checked: bool,
    /// Checked earlier, but for another version than the one installed now.
    pub outdated: bool,
    pub last_checked: Option<Millis>,
    pub identified: bool,
    pub confidence: Option<Confidence>,
    /// Records that could not be compared with the installed version, so they are neither a match nor ruled out.
    pub incomparable: usize,
}

impl Coverage {
    /// What an empty list of matches means. Only `covered` says that no known vulnerability applies.
    pub fn state(&self, version_known: bool) -> &'static str {
        match self {
            c if !c.identified => "not_covered",
            c if !version_known || !c.checked || c.outdated || c.incomparable > 0 => "unknown",
            _ => "covered",
        }
    }
}

/// Evaluates cached records only, so it works offline.
pub fn evaluate(db: &Db, app: &Application, include_guesses: bool) -> Result<(Vec<VulnMatch>, Coverage)> {
    let Some(pm) = identify(app).or_else(|| include_guesses.then(|| guess(app)).flatten()) else {
        return Ok((vec![], Coverage::default()));
    };
    let mut cov = Coverage { identified: true, confidence: Some(pm.confidence), ..Default::default() };
    let Some((fetched, from, cves)) = db.cves::<Vec<Cve>>(&cache_key(&pm, app))? else {
        return Ok((vec![], cov));
    };
    cov.checked = true;
    cov.last_checked = Some(fetched);
    cov.outdated = from != app.version.clone().unwrap_or_default();
    let installed = comparable_version(&pm, app);
    let mut out: Vec<VulnMatch> = cves
        .into_iter()
        .filter_map(|cve| {
            let Some(a) = affects(&cve, &pm, installed.as_deref()) else {
                cov.incomparable += usize::from(incomparable(&cve, &pm, installed.as_deref()));
                return None;
            };
            Some(VulnMatch {
                cve,
                app_key: app.key.clone(),
                app_name: app.name.clone(),
                installed: app.version.clone(),
                confidence: a.confidence,
                reason: a.reason,
                fixed_in: a.fixed_in,
                affected: a.range,
                checked: fetched,
            })
        })
        .collect();
    out.sort_by(|a, b| (b.confidence, b.cve.known_exploited).cmp(&(a.confidence, a.cve.known_exploited)).then(b.cve.cvss.unwrap_or(0.0).total_cmp(&a.cve.cvss.unwrap_or(0.0))));
    Ok((out, cov))
}

/// Side-by-side versions of one product need separate records.
pub fn cache_key(pm: &ProductMatch, app: &Application) -> String {
    // The number changes with the way records are looked up, so that earlier answers count as not checked.
    format!("2|{}|{}", pm.id(), app.key)
}

/// The version as NVD writes it: digits and dots, plus a letter release if there is one.
fn query_version(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let q: String = v.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.').collect();
    (q.starts_with(|c: char| c.is_ascii_digit())).then(|| q.trim_end_matches('.').to_string())
}

pub trait NvdSource: Send + Sync {
    /// Fetches one page starting at `start` for an already validated query.
    fn page(&self, query: &str, start: usize) -> Result<Value>;
    /// The newest published release of Sentinel, as GitHub describes it.
    fn sentinel_release(&self) -> Result<Value> {
        Err(Error::Network("not available here.".into()))
    }
    /// CISA's catalog of vulnerabilities that are known to be used in attacks.
    fn known_exploited(&self) -> Result<Value> {
        Err(Error::Network("not available here.".into()))
    }
    /// Pause between requests that respects the public rate limit.
    fn pause(&self) {}
}

pub struct NvdClient {
    agent: ureq::Agent,
}

impl Default for NvdClient {
    fn default() -> Self {
        Self { agent: http_agent() }
    }
}

pub fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(45)))
        .max_redirects(3)
        // Generic on purpose: nothing about the user or computer is sent.
        .user_agent("ProjectSentinel/1.0")
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(if cfg!(windows) { ureq::tls::TlsProvider::NativeTls } else { ureq::tls::TlsProvider::Rustls })
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent()
}

pub fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value> {
    let mut r = agent.get(url).call().map_err(|e| {
        Error::Network(match e {
            ureq::Error::StatusCode(403 | 429) => "the service is limiting requests. Try again in a few minutes.".into(),
            ureq::Error::StatusCode(c) => format!("the service answered with status {c}."),
            e => format!("{e}"),
        })
    })?;
    r.body_mut().with_config().limit(64 * 1024 * 1024).read_json().map_err(|e| Error::Network(e.to_string()))
}

impl NvdSource for NvdClient {
    fn page(&self, query: &str, start: usize) -> Result<Value> {
        get_json(&self.agent, &format!("https://services.nvd.nist.gov/rest/json/cves/2.0?{query}&startIndex={start}"))
    }
    fn sentinel_release(&self) -> Result<Value> {
        get_json(&self.agent, super::selfupdate::LATEST_API)
    }
    fn known_exploited(&self) -> Result<Value> {
        get_json(&self.agent, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    }
    fn pause(&self) {
        // The public limit is five requests in 30 seconds.
        std::thread::sleep(Duration::from_millis(6500));
    }
}

/// Only characters that are valid in CPE names may reach the URL.
fn cpe_token(s: &str) -> Option<String> {
    let ok = !s.is_empty() && s.len() < 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-\\+".contains(c));
    ok.then(|| s.replace('\\', "%5C").replace('+', "%2B"))
}

fn download(src: &dyn NvdSource, query: &str) -> Result<Vec<Cve>> {
    let mut cves = vec![];
    let mut start = 0;
    loop {
        let page = src.page(query, start)?;
        let total = page["totalResults"].as_u64().ok_or_else(|| Error::Network("the service sent an unexpected answer.".into()))? as usize;
        let n = page["vulnerabilities"].as_array().map_or(0, Vec::len);
        cves.extend(parse_nvd(&page));
        start += n;
        if n == 0 || start >= total || start >= 10_000 {
            return Ok(cves);
        }
        src.pause();
    }
}

/// Downloads the records that NVD lists for this product and version, under each of the product's names.
pub fn fetch(src: &dyn NvdSource, db: &Db, app: &Application, include_guesses: bool) -> Result<Option<usize>> {
    let Some(pm) = identify(app).or_else(|| include_guesses.then(|| guess(app)).flatten()) else { return Ok(None) };
    let Some(installed) = comparable_version(&pm, app) else { return Ok(None) };
    let Some(ver) = query_version(&installed).as_deref().and_then(cpe_token) else { return Ok(None) };
    let mut cves: Vec<Cve> = vec![];
    for (i, (v, p)) in pm.ids().enumerate() {
        let (Some(v), Some(p)) = (cpe_token(v), cpe_token(p)) else { return Ok(None) };
        if i > 0 {
            src.pause();
        }
        let ranges = download(src, &format!("virtualMatchString=cpe:2.3:a:{v}:{p}&versionStart={ver}&versionStartType=including&versionEnd={ver}&versionEndType=including"))?;
        src.pause();
        // The first query leaves out records that name single versions. The second one also returns many that do not apply.
        let single = download(src, &format!("virtualMatchString=cpe:2.3:a:{v}:{p}:{ver}"))?;
        let names_it = |c: &Cve| relevant(c, &pm).any(|r| r.exact.as_deref().is_some_and(|x| compare(&pm, &installed, x) == Some(Ordering::Equal)));
        for c in ranges.into_iter().chain(single.into_iter().filter(names_it)) {
            if !cves.iter().any(|x| x.id == c.id) {
                cves.push(c);
            }
        }
    }
    db.put_cves(&cache_key(&pm, app), app.version.as_deref().unwrap_or(""), &cves)?;
    Ok(Some(cves.len()))
}

/// One finding per application: fifty CVEs have one fix, which is a single update.
pub fn finding(app: &Application, matches: &[VulnMatch], available: Option<&str>) -> Option<Finding> {
    let best = matches.iter().map(|m| m.confidence).max()?;
    let sure: Vec<_> = matches.iter().filter(|m| m.confidence == best).collect();
    let sev = sure.iter().map(|m| m.cve.severity).max()?;
    let exploited = sure.iter().filter(|m| m.cve.known_exploited).count();
    let n = sure.len();
    let plural = if n == 1 { "vulnerability" } else { "vulnerabilities" };
    let ver = app.version.as_deref().unwrap_or("of unknown version");
    let mut evidence: Vec<String> = sure
        .iter()
        .take(6)
        .map(|m| {
            format!("{}: CVSS {}, affects {}{}", m.cve.id, m.cve.cvss.map_or("not rated".into(), |c| format!("{c:.1}")), m.affected, if m.cve.known_exploited { ", known to be exploited" } else { "" })
        })
        .collect();
    if n > 6 {
        evidence.push(format!("and {} more", n - 6));
    }
    evidence.push(format!("How this was matched: {}", sure[0].reason));
    let title = if best == Confidence::Low { format!("{} may have known vulnerabilities", app.name) } else { format!("{} has {n} known {plural}", app.name) };
    let fixed = sure.iter().filter_map(|m| m.fixed_in.as_deref()).reduce(|a, b| if version::is_older(a, b) { b } else { a });
    let first = match (available, fixed) {
        (Some(a), _) => format!("Update to version {a}."),
        (_, Some(f)) => format!("Update to version {f} or later from the vendor's website."),
        _ => "Check the vendor's website for a newer version.".to_string(),
    };
    Some(
        Finding::new(format!("vuln:{}", app.key), Module::Software, "vulnerability", title)
            .explain(
                format!("{} {ver} matches {n} published {plural}.{}", app.name, if exploited == 0 { String::new() } else { format!(" {exploited} of them are known to be used in real attacks.") }),
                "Attackers can use published vulnerabilities against computers that have not been updated. This does not mean your computer has been compromised.",
            )
            .evidence(evidence)
            .rate(sev, best, Basis::Inferred, 0.9)
            .steps(&[&first, "Open Software & Vulnerabilities to read the details and the official references.", "If you no longer use this application, consider uninstalling it."])
            .app(&app.key, &app.name),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn app(name: &str, publisher: &str, version: &str) -> Application {
        Application {
            key: format!("desktop:{}", name.to_lowercase()),
            name: name.into(),
            publisher: (!publisher.is_empty()).then(|| publisher.into()),
            version: (!version.is_empty()).then(|| version.into()),
            source: "desktop".into(),
            ..Default::default()
        }
    }

    const OTHER_SYSTEM: &str = if cfg!(target_os = "linux") { "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*" } else { "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" };

    fn page() -> Value {
        json!({"totalResults": 5, "vulnerabilities": [
            {"cve": {"id": "CVE-2024-1", "vulnStatus": "Analyzed", "published": "2024-01-01", "lastModified": "2024-02-01",
              "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "Overflow"}], "cisaExploitAdd": "2024-01-05", "cisaRequiredAction": "Update",
              "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 5.0}}, {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8}}]},
              "references": [{"url": "https://b.example/x"}, {"url": "https://a.example/adv", "tags": ["Vendor Advisory"]}, {"url": "javascript:alert(1)"}],
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionStartIncluding": "20.00", "versionEndExcluding": "24.07"}]}]}]}},
            {"cve": {"id": "CVE-2024-2", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Exact"}], "metrics": {}, "references": [],
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*"}]}]}]}},
            {"cve": {"id": "CVE-2024-3", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Another system only"}], "metrics": {}, "references": [],
              "configurations": [{"operator": "AND", "nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionEndExcluding": "99"}]}, {"cpeMatch": [{"vulnerable": false, "criteria": OTHER_SYSTEM}]}]}]}},
            {"cve": {"id": "CVE-2024-4", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Android"}], "metrics": {}, "references": [],
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:android:*:*", "versionEndExcluding": "99"}]}]}]}},
            {"cve": {"id": "CVE-2024-5", "vulnStatus": "Rejected", "descriptions": []}}
        ]})
    }

    struct Fake(Value);
    impl NvdSource for Fake {
        fn page(&self, q: &str, _: usize) -> Result<Value> {
            assert!(!q.contains(' ') && !q.contains('"'));
            Ok(self.0.clone())
        }
    }

    #[test]
    fn names_alone_never_give_a_confident_match() {
        let c = |n, p| identify(&app(n, p, "1")).map(|m| (m.product, m.confidence));
        assert_eq!(c("7-Zip 23.01 (x64)", "Igor Pavlov"), Some(("7-zip".into(), Confidence::High)));
        assert_eq!(c("7-Zip 23.01", ""), Some(("7-zip".into(), Confidence::Medium)));
        assert_eq!(c("7-Zip 23.01", "Someone Else"), Some(("7-zip".into(), Confidence::Low)));
        for (n, p) in [
            ("GitKraken", "Axosoft"),
            ("GitHub Desktop", "GitHub, Inc."),
            ("Steamworks Common", "Valve"),
            ("Python Launcher", "Python Software Foundation"),
            ("Microsoft Edge WebView2 Runtime", "Microsoft"),
            ("Zoominfo", "Zoom"),
            ("Google Drive", "Google"),
        ] {
            assert_eq!(c(n, p), None, "{n}");
        }
    }

    #[test]
    fn records_parse_and_keep_only_safe_references() {
        let v = parse_nvd(&page());
        assert_eq!(v.len(), 4, "rejected records are dropped");
        assert_eq!((v[0].severity, v[0].cvss, v[0].known_exploited), (Severity::Critical, Some(9.8), true));
        assert_eq!(v[0].references, ["https://a.example/adv", "https://b.example/x"]);
        assert_eq!(v[0].description, "Overflow");
        assert_eq!(v[1].severity, Severity::Info, "unrated is not presented as severe");
    }

    #[test]
    fn version_ranges_and_platforms_decide_what_applies() {
        let cves = parse_nvd(&page());
        let hits = |ver: &str| -> Vec<String> {
            let a = app("7-Zip", "Igor Pavlov", ver);
            let pm = identify(&a).unwrap();
            cves.iter().filter(|c| affects(c, &pm, a.version.as_deref()).is_some()).map(|c| c.id.clone()).collect()
        };
        assert_eq!(hits("23.01"), ["CVE-2024-1", "CVE-2024-2"]);
        assert_eq!(hits("24.07"), Vec::<String>::new(), "the end of the range is exclusive");
        assert_eq!(hits("20.00"), ["CVE-2024-1"], "the start of the range is inclusive");
        assert_eq!(hits("19.00"), Vec::<String>::new());
    }

    #[test]
    fn records_with_dates_are_neither_a_match_nor_ruled_out() {
        let record = |id: &str, end: &str| {
            json!({"cve": {"id": id, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {}, "references": [],
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:winscp:winscp:*:*:*:*:*:*:*:*", "versionEndIncluding": end}]}]}]}})
        };
        let db = Db::memory().unwrap();
        let a = app("WinSCP", "Martin Prikryl", "6.5");
        fetch(&Fake(json!({"totalResults": 3, "vulnerabilities": [record("CVE-2021-30481", "2021-04-10"), record("CVE-2019-15315", "2019-08-16"), record("CVE-2010-1", "1.0")]})), &db, &a, false)
            .unwrap();
        let (m, cov) = evaluate(&db, &a, false).unwrap();
        assert!(m.is_empty() && finding(&a, &m, None).is_none());
        assert_eq!((cov.checked, cov.incomparable), (true, 2));
    }

    #[test]
    fn registered_versions_are_read_the_way_the_records_write_them() {
        let v = |n, p, v| {
            let a = app(n, p, v);
            comparable_version(&identify(&a).unwrap(), &a).unwrap()
        };
        assert_eq!(v("Brave", "Brave Software Inc", "159.1.101.68"), "1.101.68");
        assert_eq!(v("Python 3.13.5 (64-bit)", "Python Software Foundation", "3.13.5150.0"), "3.13.5");
        assert_eq!(v("Python 3.13.0 (64-bit)", "Python Software Foundation", "3.13.150.0"), "3.13.0");
        assert_eq!(v("Python 3.13", "Python Software Foundation", "3.13.17"), "3.13.17");
        assert_eq!(v("OpenVPN 2.6.10-I001 amd64", "OpenVPN, Inc.", "2.6.1001"), "2.6.10");
        assert_eq!(v("AnyDesk", "AnyDesk Software GmbH", "ad 9.0.4"), "9.0.4");
        assert_eq!(v("7-Zip", "Igor Pavlov", "23.01"), "23.01");
    }

    fn one_record(vendor: &str, product: &str, from: Option<&str>, before: &str) -> Vec<Cve> {
        parse_nvd(&json!({"vulnerabilities": [{"cve": {"id": "CVE-1", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {}, "references": [],
          "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": format!("cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"), "versionStartIncluding": from, "versionEndExcluding": before}]}]}]}}]}))
    }

    #[test]
    fn other_names_of_a_product_and_its_release_lines_are_known() {
        let check = |n: &str, p: &str, v: &str, c: &[Cve]| {
            let a = app(n, p, v);
            let pm = identify(&a).unwrap();
            affects(&c[0], &pm, comparable_version(&pm, &a).as_deref()).map(|a| a.confidence)
        };
        assert_eq!(check("Git", "The Git Development Community", "2.45.0", &one_record("git-scm", "git", None, "2.45.1")), Some(Confidence::High));
        assert_eq!(check("Go Programming Language amd64 go1.27.5", "https://go.dev", "1.27.5", &one_record("golang", "go", Some("1.27.0"), "1.27.6")), Some(Confidence::High));
        // A fix in Python 3.14 says little about 3.13, which gets its own.
        let python = |v, c: &[Cve]| check("Python 3 (64-bit)", "Python Software Foundation", v, c);
        assert_eq!(python("3.13.17", &one_record("python", "python", None, "3.14.5")), Some(Confidence::Low));
        assert_eq!(python("3.14.4", &one_record("python", "python", None, "3.14.5")), Some(Confidence::High));
        assert_eq!(python("3.13.4", &one_record("python", "python", Some("3.13.0"), "3.13.5")), Some(Confidence::High));
        // Zoom: the build number does not tell whether it is 6.4.4 or 6.4.5.
        let zoom = one_record("zoom", "workplace_desktop", None, "6.4.5");
        assert_eq!(check("Zoom Workplace", "Zoom", "6.4.64943", &zoom), None);
        assert_eq!(check("Zoom Workplace", "Zoom", "6.3.60501", &zoom), Some(Confidence::High));
        assert!(incomparable(&zoom[0], &identify(&app("Zoom Workplace", "Zoom", "6.4.64943")).unwrap(), Some("6.4.64943")));
    }

    #[test]
    fn records_that_name_a_single_version_are_fetched_too() {
        struct Two;
        impl NvdSource for Two {
            fn page(&self, q: &str, _: usize) -> Result<Value> {
                let single = !q.contains("versionStart");
                assert_eq!(single, q.ends_with(":23.01"));
                let r = |id: &str, v: &str| {
                    json!({"cve": {"id": id, "vulnStatus": "Analyzed", "descriptions": [], "metrics": {}, "references": [],
                  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": format!("cpe:2.3:a:7-zip:7-zip:{v}:*:*:*:*:*:*:*")}]}]}]}})
                };
                Ok(if single { json!({"totalResults": 3, "vulnerabilities": [r("CVE-1", "23.01"), r("CVE-2", "9.20"), r("CVE-3", "*")]}) } else { json!({"totalResults": 0, "vulnerabilities": []}) })
            }
        }
        let db = Db::memory().unwrap();
        assert_eq!(fetch(&Two, &db, &app("7-Zip", "Igor Pavlov", "23.01"), false).unwrap(), Some(1));
    }

    #[test]
    fn unknown_versions_and_open_records_stay_uncertain() {
        let cves = parse_nvd(&page());
        let pm = identify(&app("7-Zip", "Igor Pavlov", "")).unwrap();
        assert_eq!(affects(&cves[0], &pm, None).unwrap().confidence, Confidence::Low);
        let mut open = cves[1].clone();
        open.ranges[0].exact = None;
        assert_eq!(affects(&open, &pm, Some("23.01")).unwrap().confidence, Confidence::Low);
    }

    #[test]
    fn fetch_caches_and_evaluates_offline() {
        let db = Db::memory().unwrap();
        let a = app("7-Zip 23.01", "Igor Pavlov", "23.01");
        assert!(!evaluate(&db, &a, false).unwrap().1.checked);
        assert_eq!(fetch(&Fake(page()), &db, &a, false).unwrap(), Some(4));
        let (m, cov) = evaluate(&db, &a, false).unwrap();
        assert!(cov.checked && !cov.outdated && cov.last_checked.is_some());
        assert_eq!(m.iter().map(|m| m.cve.id.as_str()).collect::<Vec<_>>(), ["CVE-2024-1", "CVE-2024-2"]);
        assert_eq!(m[0].fixed_in.as_deref(), Some("24.07"));
        let f = finding(&a, &m, None).unwrap();
        assert_eq!((f.severity, f.confidence), (Severity::Critical, Confidence::High));
        assert!(f.next_steps[0].contains("24.07") && f.what.contains("real attacks"));
        let newer = Application { version: Some("24.09".into()), ..a };
        let (m, cov) = evaluate(&db, &newer, false).unwrap();
        assert!(m.is_empty() && cov.outdated, "a version change is flagged for a new check");
    }

    #[test]
    fn bad_answers_do_not_replace_the_cache() {
        let db = Db::memory().unwrap();
        let a = app("7-Zip", "Igor Pavlov", "23.01");
        fetch(&Fake(page()), &db, &a, false).unwrap();
        assert!(fetch(&Fake(json!({"error": 1})), &db, &a, false).is_err());
        assert_eq!(evaluate(&db, &a, false).unwrap().0.len(), 2);
    }

    #[test]
    fn hostile_names_cannot_reach_the_url() {
        assert_eq!(cpe_token("a&b=c"), None);
        assert_eq!(cpe_token("a/../b"), None);
        assert_eq!(cpe_token(r"notepad\+\+").as_deref(), Some("notepad%5C%2B%5C%2B"));
        assert_eq!(query_version("2.45.1 & x"), Some("2.45.1".into()));
        assert_eq!(query_version("Unknown"), None);
    }

    #[test]
    fn unsupported_products() {
        assert!(unsupported(&app("Python 3.8.10 (64-bit)", "", "3.8.10150.0")).is_some());
        assert!(unsupported(&app("Python 3.13.1", "", "3.13.1")).is_none());
        assert!(unsupported(&app("Node.js", "", "22.1.0")).is_none());
        assert!(unsupported(&app("Skype", "", "8")).is_some());
    }
}
