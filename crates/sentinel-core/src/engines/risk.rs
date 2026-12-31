//! Transparent risk scoring. Every score is the sum of its listed parts, and the same
//! rules are shown to users in the interface through [`methodology`].
use crate::model::*;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Default)]
pub struct Context {
    pub known_exploited: bool,
    pub running_now: bool,
    pub internet_connected: bool,
    pub unsigned: bool,
}

const UNCERTAIN_CAP: f32 = 39.0;

pub fn base(s: Severity) -> f32 {
    match s {
        Severity::Info => 5.0,
        Severity::Low => 25.0,
        Severity::Medium => 50.0,
        Severity::High => 75.0,
        Severity::Critical => 92.0,
    }
}

pub fn confidence_factor(c: Confidence) -> f32 {
    match c {
        Confidence::Low => 0.4,
        Confidence::Medium => 0.75,
        Confidence::High => 1.0,
    }
}

/// Fills in the score, its breakdown and the recommendation class.
pub fn score(f: &mut Finding, ctx: Context) {
    let b = base(f.severity);
    let mut parts = vec![ScorePart { label: format!("Severity: {}", f.severity.as_str()), value: b }];
    fn add(parts: &mut Vec<ScorePart>, label: String, v: f32) {
        let value = (v * 10.0).round() / 10.0;
        if value != 0.0 {
            parts.push(ScorePart { label, value });
        }
    }
    let sum = |parts: &[ScorePart]| parts.iter().map(|p| p.value).sum::<f32>();
    let conf = b * (confidence_factor(f.confidence) - 1.0);
    add(&mut parts, format!("Confidence: {}", f.confidence.as_str()), conf);
    let impact = f.impact.clamp(0.0, 1.0);
    add(&mut parts, format!("Potential impact: {:.0}%", impact * 100.0), (b + conf) * (impact - 1.0) * 0.3);
    // Context only matters for security findings, never for ordinary load.
    if matches!(f.module, Module::Software | Module::Behavior) && f.severity > Severity::Info {
        for (on, label, v) in [
            (ctx.known_exploited, "Known to be exploited in attacks", 12.0),
            (ctx.internet_connected, "Application uses the internet", 4.0),
            (ctx.running_now, "Application is running now", 3.0),
            (ctx.unsigned, "Program is not digitally signed", 5.0),
        ] {
            if on {
                add(&mut parts, label.into(), v);
            }
        }
    }
    let mut total = sum(&parts);
    if f.confidence == Confidence::Low && total > UNCERTAIN_CAP {
        add(&mut parts, "Limit for uncertain findings".into(), UNCERTAIN_CAP - total);
        total = sum(&parts);
    }
    if total > 100.0 {
        add(&mut parts, "Maximum score".into(), 100.0 - total);
        total = 100.0;
    }
    f.score = total.clamp(0.0, 100.0).round() as u32;
    f.score_parts = parts;
    f.class = match f.score {
        0..=19 => RecommendationClass::Informational,
        20..=54 => RecommendationClass::Recommended,
        _ => RecommendationClass::RequiresAttention,
    };
}

/// 0-100 health: the worst open problem dominates, others add a little.
pub fn health(findings: &[Finding], pressure: f32) -> u32 {
    let mut scores: Vec<f32> = findings.iter().filter(|f| f.status == FindingStatus::Open && f.score >= 20).map(|f| f.score as f32).collect();
    scores.sort_by(|a, b| b.total_cmp(a));
    let worst = scores.first().copied().unwrap_or(0.0) * 0.45;
    let rest = (scores.iter().skip(1).sum::<f32>() * 0.04).min(20.0);
    (100.0 - worst - rest - pressure * 0.15).clamp(0.0, 100.0).round() as u32
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub title: &'static str,
    pub detail: String,
}

pub fn methodology() -> Vec<Rule> {
    let r = |title, detail: &str| Rule { title, detail: detail.into() };
    vec![
        Rule {
            title: "Severity sets the starting point",
            detail: format!("Info {}, low {}, medium {}, high {}, critical {}.", base(Severity::Info), base(Severity::Low), base(Severity::Medium), base(Severity::High), base(Severity::Critical)),
        },
        r("Confidence reduces it", "High confidence keeps the full value, medium keeps 75% and low keeps 40%."),
        r("Impact adjusts it", "A finding that could affect only a small part of the system loses up to 30% of its value."),
        r("Context adds a little for security findings", "Known exploitation adds 12, an unsigned program 5, internet use 4 and running right now 3."),
        r("Uncertain findings are limited", "A low-confidence finding can never score above 39, so a guess cannot look like an emergency."),
        r("Scores map to three recommendation classes", "0-19 is informational, 20-54 is recommended and 55 or more requires attention."),
        r(
            "System health",
            "Health starts at 100. The most serious open finding removes 45% of its score, each further finding removes 4% of its score (20 at most), and current resource pressure removes up to 15.",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(s: Severity, c: Confidence, m: Module) -> Finding {
        Finding::new("x", m, "k", "t").rate(s, c, Basis::Observed, 1.0)
    }
    fn scored(mut x: Finding, ctx: Context) -> Finding {
        score(&mut x, ctx);
        x
    }

    #[test]
    fn parts_always_add_up_to_the_score() {
        let all = Context { known_exploited: true, running_now: true, internet_connected: true, unsigned: true };
        for s in [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
            for c in [Confidence::Low, Confidence::Medium, Confidence::High] {
                for ctx in [Context::default(), all] {
                    let mut x = f(s, c, Module::Software);
                    x.impact = 0.37;
                    score(&mut x, ctx);
                    let sum: f32 = x.score_parts.iter().map(|p| p.value).sum();
                    assert!((sum - x.score as f32).abs() <= 0.6, "{s:?} {c:?}: {sum} vs {}", x.score);
                }
            }
        }
    }

    #[test]
    fn uncertain_or_harmless_findings_cannot_look_critical() {
        let all = Context { known_exploited: true, running_now: true, internet_connected: true, unsigned: true };
        assert!(scored(f(Severity::Critical, Confidence::Low, Module::Software), all).score <= 39);
        let info = scored(f(Severity::Info, Confidence::High, Module::Behavior), all);
        assert_eq!(info.class, RecommendationClass::Informational);
        assert_eq!(scored(f(Severity::Medium, Confidence::High, Module::Performance), all).score, 50, "context does not inflate performance findings");
    }

    #[test]
    fn exploited_critical_vulnerabilities_require_attention() {
        let x = scored(f(Severity::Critical, Confidence::High, Module::Software), Context { known_exploited: true, ..Default::default() });
        assert_eq!((x.score, x.class), (100, RecommendationClass::RequiresAttention));
    }

    #[test]
    fn health_reflects_open_findings_only() {
        assert_eq!(health(&[], 0.0), 100);
        let bad = scored(f(Severity::Critical, Confidence::High, Module::Software), Context::default());
        let mut done = bad.clone();
        done.status = FindingStatus::Resolved;
        assert!(health(std::slice::from_ref(&bad), 0.0) < 65);
        assert_eq!(health(&[done], 0.0), 100);
        assert!(health(&vec![bad; 50], 100.0) < 40);
    }
}
