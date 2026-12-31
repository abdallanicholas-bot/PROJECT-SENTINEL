//! Whether a newer version of Sentinel itself was published. It only tells: nothing is downloaded or installed.
use super::version;
use crate::{
    error::{Error, Result},
    model::Millis,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const LATEST_API: &str = "https://api.github.com/repos/abdallanicholas-bot/PROJECT-SENTINEL/releases/latest";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// The last answer, kept so that the prompt appears again after a restart without another request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Latest {
    pub version: String,
    pub checked: Millis,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub checked: Option<Millis>,
}

/// The version number of a published release. Anything but plain numbers is refused, because it ends up in texts.
pub fn parse(v: &Value) -> Result<String> {
    let bad = || Error::Network("the answer does not name a version.".into());
    if v["draft"] == true || v["prerelease"] == true {
        return Err(bad());
    }
    let tag = v["tag_name"].as_str().ok_or_else(bad)?;
    let n = tag.strip_prefix('v').unwrap_or(tag);
    let parts: Vec<&str> = n.split('.').collect();
    let ok = parts.len() == 3 && parts.iter().all(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then(|| n.to_string()).ok_or_else(bad)
}

pub fn status(current: &str, latest: Option<Latest>) -> Status {
    Status {
        current: current.into(),
        available: latest.as_ref().is_some_and(|l| version::is_older(current, &l.version)),
        checked: latest.as_ref().map(|l| l.checked),
        latest: latest.map(|l| l.version),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_plain_published_versions_are_accepted() {
        assert_eq!(parse(&json!({"tag_name": "v1.10.2", "draft": false, "prerelease": false})).unwrap(), "1.10.2");
        for bad in [
            json!({}),
            json!({"message": "API rate limit exceeded"}),
            json!({"tag_name": "v2.0.0", "prerelease": true}),
            json!({"tag_name": "v2.0.0", "draft": true}),
            json!({"tag_name": "nightly"}),
            json!({"tag_name": "v2.0"}),
            json!({"tag_name": "v2.0.0-<b>"}),
            json!({"tag_name": "v1..2"}),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_newer_version_is_offered() {
        let s = |current: &str, latest: &str| status(current, Some(Latest { version: latest.into(), checked: 1 })).available;
        assert!(s("1.0.1", "1.0.2") && s("1.9.0", "1.10.0"));
        assert!(!s("1.0.1", "1.0.1") && !s("1.1.0", "1.0.9"));
        assert!(!status("1.0.1", None).available);
    }

    /// Asks the real service: cargo test -p sentinel-core -- --ignored published_release
    #[test]
    #[ignore = "needs the internet"]
    fn published_release_can_be_read() {
        let v = parse(&crate::engines::vuln::get_json(&crate::engines::vuln::http_agent(), LATEST_API).unwrap()).unwrap();
        println!("latest release: {v}");
        assert!(status("0.0.1", Some(Latest { version: v, checked: 1 })).available);
    }
}
