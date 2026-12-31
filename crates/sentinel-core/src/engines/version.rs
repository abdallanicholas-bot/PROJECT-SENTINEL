//! Version comparison for the many formats vendors use.
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// alpha < beta < pre/rc, all below a final release.
    Pre(u8),
    /// The implicit "nothing" after the last part of a version.
    End,
    /// OpenSSL-style letter releases: `1.1.1k` is newer than `1.1.1`.
    Letter(String),
    Num(u64),
}

fn parse(v: &str) -> Option<Vec<Part>> {
    let v = v.trim().to_lowercase();
    let v = v.strip_prefix("version ").unwrap_or(&v);
    let v = v.strip_prefix('v').unwrap_or(v);
    // Build metadata does not affect precedence.
    let v = v.split('+').next()?;
    if !v.starts_with(|c: char| c.is_ascii_digit()) || v.len() > 100 {
        return None;
    }
    let mut out = vec![];
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Part>| -> Option<()> {
        if cur.is_empty() {
            return Some(());
        }
        out.push(if cur.starts_with(|c: char| c.is_ascii_digit()) {
            Part::Num(cur.parse().ok()?)
        } else {
            match cur.as_str() {
                "dev" | "nightly" | "canary" | "snapshot" => Part::Pre(0),
                "a" | "alpha" if out.len() > 2 || cur == "alpha" => {
                    if cur == "a" {
                        Part::Letter("a".into())
                    } else {
                        Part::Pre(1)
                    }
                }
                "beta" => Part::Pre(2),
                "pre" | "preview" => Part::Pre(3),
                "rc" => Part::Pre(4),
                s => Part::Letter(s.into()),
            }
        });
        cur.clear();
        Some(())
    };
    for c in v.chars() {
        if !c.is_ascii_alphanumeric() {
            flush(&mut cur, &mut out)?;
            // "1.2.3 (x64)" and similar: ignore whatever follows the version itself.
            if c.is_whitespace() || c == '(' {
                break;
            }
            continue;
        }
        if cur.chars().last().is_some_and(|l| l.is_ascii_digit() != c.is_ascii_digit()) {
            flush(&mut cur, &mut out)?;
        }
        cur.push(c);
    }
    flush(&mut cur, &mut out)?;
    // Trailing zeros carry no meaning: 1.2 equals 1.2.0.0.
    while out.len() > 1 && out.last() == Some(&Part::Num(0)) {
        out.pop();
    }
    Some(out)
}

/// `None` when either side is not a recognisable version.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (parse(a)?, parse(b)?);
    for i in 0..a.len().max(b.len()) {
        let o = match (a.get(i), b.get(i)) {
            // A missing number counts as zero, so 1.2 and 1.2.0.1 compare correctly.
            (None, Some(Part::Num(n))) => 0.cmp(n),
            (Some(Part::Num(n)), None) => n.cmp(&0),
            (x, y) => x.unwrap_or(&Part::End).cmp(y.unwrap_or(&Part::End)),
        };
        if o != Ordering::Equal {
            return Some(o);
        }
    }
    Some(Ordering::Equal)
}

pub fn is_older(installed: &str, available: &str) -> bool {
    compare(installed, available) == Some(Ordering::Less)
}

pub fn is_known(v: Option<&str>) -> bool {
    v.is_some_and(|v| parse(v).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn ordering() {
        for (a, b, want) in [
            ("1.10", "1.9", Greater),
            ("1.2", "1.2.0.0", Equal),
            ("1.2", "1.2.0.1", Less),
            ("v2.0", "2.0", Equal),
            ("2.0-rc1", "2.0", Less),
            ("2.0-beta2", "2.0-rc1", Less),
            ("2.0-beta.2", "2.0-beta.10", Less),
            ("1.1.1k", "1.1.1", Greater),
            ("1.1.1k", "1.1.1l", Less),
            ("1.1.1w", "1.1.2", Less),
            ("138.0.7204.97", "138.0.7204.101", Less),
            ("24.09", "24.9", Equal),
            ("2.45.1.windows.1", "2.45.2", Less),
            ("3.0+build9", "3.0", Equal),
            ("7.1 (x64)", "7.1", Equal),
            ("20240101", "20231231", Greater),
        ] {
            assert_eq!(compare(a, b), Some(want), "{a} vs {b}");
            assert_eq!(compare(b, a), Some(want.reverse()), "{b} vs {a}");
        }
    }

    #[test]
    fn unrecognisable_versions_are_not_guessed() {
        for v in ["", "Unknown", "latest", "99999999999999999999999.1"] {
            assert_eq!(compare(v, "1.0"), None, "{v}");
            assert!(!is_older(v, "1.0"));
        }
        assert!(!is_known(None));
    }
}
