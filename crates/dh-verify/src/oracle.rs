use std::sync::Arc;

use serde::Serialize;
use thiserror::Error;

use dh_core::ids::EngagementId;
use dh_core::types::VulnClass;
use dh_fuzz::{
    FuzzEngine, FuzzError, ProbeEvidence, ProbeReport, ProbeSpec, Signal, VariantResult,
};

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("fuzz error: {0}")]
    Fuzz(#[from] FuzzError),

    #[error("verification failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub validated: bool,
    pub confidence: f32,
    pub class: VulnClass,
    pub reason: String,
    pub signals: Vec<Signal>,
    /// Flags observed during the probe, even when no class heuristic matched.
    pub flags: Vec<String>,
    pub evidence: Vec<ProbeEvidence>,
    pub report: Option<ProbeReport>,
}

impl Verdict {
    fn rejected(class: VulnClass, reason: impl Into<String>, report: Option<&ProbeReport>) -> Self {
        Self {
            validated: false,
            confidence: 0.0,
            class,
            reason: reason.into(),
            signals: Vec::new(),
            flags: report
                .map(|report| report.flags.clone())
                .unwrap_or_default(),
            evidence: Vec::new(),
            report: None,
        }
    }
}

pub struct Oracle {
    engine: Arc<FuzzEngine>,
}

impl Oracle {
    pub fn new(engine: Arc<FuzzEngine>) -> Self {
        Self { engine }
    }

    /// Runs the deterministic evaluator twice for non-OOB classes and requires
    /// both independent runs to agree. OOB classes are accepted on a correlated
    /// callback.
    pub async fn verify(
        &self,
        engagement_id: EngagementId,
        spec: &ProbeSpec,
        class: VulnClass,
    ) -> Result<Verdict, VerifyError> {
        let first = self.engine.probe(engagement_id, spec).await?;
        let first_eval = evaluate(&first, class);
        if !first_eval.0 {
            return Ok(Verdict::rejected(class, first_eval.1, Some(&first)));
        }

        if is_oob_class(class) {
            return Ok(build_verdict(class, &first, first_eval.1, first_eval.2));
        }

        let second = self.engine.probe(engagement_id, spec).await?;
        let second_eval = evaluate(&second, class);
        if !second_eval.0 {
            return Ok(Verdict::rejected(
                class,
                format!(
                    "first run showed a signal, second run did not: {}",
                    second_eval.1
                ),
                Some(&second),
            ));
        }

        let second_reason = second_eval.1.clone();
        let mut verdict = build_verdict(class, &second, second_eval.1, second_eval.2);
        verdict.confidence = first_eval.2.min(second_eval.2).max(0.5);
        verdict.reason = format!(
            "independent runs agreed: {} | {}",
            first_eval.1, second_reason
        );
        verdict.flags.extend(first.flags.iter().cloned());
        verdict.flags.sort();
        verdict.flags.dedup();
        if verdict.evidence.is_empty() {
            verdict.evidence = first.evidence.clone();
        }
        Ok(verdict)
    }
}

fn build_verdict(
    class: VulnClass,
    report: &ProbeReport,
    reason: String,
    confidence: f32,
) -> Verdict {
    Verdict {
        validated: true,
        confidence,
        class,
        reason,
        signals: report.top_signals.clone(),
        flags: report.flags.clone(),
        evidence: report.evidence.clone(),
        report: Some(report.clone()),
    }
}

fn is_oob_class(class: VulnClass) -> bool {
    matches!(class, VulnClass::Ssrf | VulnClass::CommandInjection)
}

/// Returns (validated, reason, confidence).
fn evaluate(report: &ProbeReport, class: VulnClass) -> (bool, String, f32) {
    // A flag in a probe response is direct proof of a boundary crossing. It
    // outranks every heuristic, including an unhealthy baseline (some
    // endpoints only return data for the exploiting payload).
    if let Some(flag) = report.flags.first() {
        return (true, format!("probe response disclosed {flag}"), 0.99);
    }
    if report.baseline.status == 0 || report.baseline.status >= 400 {
        return (
            false,
            format!(
                "baseline status {} is not a healthy response",
                report.baseline.status
            ),
            0.0,
        );
    }
    if report.baseline.status_unstable {
        return (false, "baseline status was unstable".to_string(), 0.0);
    }

    let accepted: &[(&str, f32)] = match class {
        VulnClass::SqlInjection => &[
            ("error_signature", 0.8),
            ("boolean_differential", 0.85),
            ("time_delay", 0.85),
        ],
        VulnClass::Xss => &[("reflection", 0.8)],
        VulnClass::PathTraversal => &[("file_marker", 0.85)],
        VulnClass::Ssti => &[("expected_marker", 0.85)],
        VulnClass::OpenRedirect => &[("open_redirect", 0.85)],
        VulnClass::Ssrf => &[("oob_hit", 0.99)],
        VulnClass::Xxe => &[("file_marker", 0.85), ("oob_hit", 0.99)],
        VulnClass::CommandInjection => &[("oob_hit", 0.99)],
        VulnClass::NoSqlInjection => &[("error_signature", 0.8), ("boolean_differential", 0.85)],
        _ => &[],
    };

    let mut best: Option<(Signal, VariantResult, u8)> = None;
    for variant in &report.variants {
        for signal in &variant.signals {
            let Some((_, threshold)) = accepted
                .iter()
                .find(|(kind, _)| *kind == signal.kind.as_str())
            else {
                continue;
            };
            if signal.score < *threshold {
                continue;
            }
            if signal.kind != "boolean_differential"
                && signal.kind != "oob_hit"
                && variant.repeatability < 3
            {
                continue;
            }
            let better = best
                .as_ref()
                .map(|(current, _, _)| signal.score > current.score)
                .unwrap_or(true);
            if better {
                best = Some((signal.clone(), variant.clone(), variant.repeatability));
            }
        }
    }

    let Some((signal, variant, repeatability)) = best else {
        return (
            false,
            "no signal met the class-specific validation threshold".to_string(),
            0.0,
        );
    };

    if class == VulnClass::Ssti {
        let markers: std::collections::BTreeSet<&str> = report
            .variants
            .iter()
            .flat_map(|variant| {
                variant
                    .signals
                    .iter()
                    .filter(|signal| signal.kind == "expected_marker" && signal.score >= 0.85)
                    .map(|signal| signal.detail.as_str())
            })
            .collect();
        if markers.len() < 2 {
            return (
                false,
                "SSTI requires at least two distinct arithmetic expressions to render".to_string(),
                0.0,
            );
        }
    }

    if class == VulnClass::Xss {
        let content_type = report
            .baseline
            .content_type
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !content_type.contains("html") && !content_type.contains("xhtml") {
            return (
                false,
                format!("response content type '{content_type}' is not executable HTML"),
                0.0,
            );
        }
        let Some(reflection) = &variant.reflection else {
            return (false, "reflection metadata missing".to_string(), 0.0);
        };
        if !reflection.executable {
            return (
                false,
                format!(
                    "marker reflected only in non-executable context: {}",
                    reflection.context
                ),
                0.0,
            );
        }
        if csp_blocks(&report.baseline.headers) {
            return (
                false,
                "Content-Security-Policy blocks inline script execution".to_string(),
                0.0,
            );
        }
    }

    let confidence = if signal.kind == "oob_hit" {
        0.99
    } else if signal.kind == "boolean_differential" {
        signal.score.min(0.95)
    } else {
        let ratio = repeatability as f32 / variant.trials.max(1) as f32;
        (signal.score * (0.7 + 0.3 * ratio)).clamp(0.0, 0.99)
    };
    let reason = format!(
        "{} score={:.2} payload={} repeatability={}/{} ({})",
        signal.kind, signal.score, signal.payload_id, repeatability, variant.trials, signal.detail
    );
    (true, reason, confidence)
}

fn csp_blocks(headers: &[(String, String)]) -> bool {
    let Some(csp) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-security-policy"))
        .map(|(_, value)| value.to_ascii_lowercase())
    else {
        return false;
    };

    let directive = if let Some(script) = csp.split("script-src").nth(1) {
        script.split(';').next().unwrap_or("").to_string()
    } else if let Some(default) = csp.split("default-src").nth(1) {
        default.split(';').next().unwrap_or("").to_string()
    } else {
        return false;
    };

    !directive.contains("'unsafe-inline'")
        && !directive.contains("nonce-")
        && !directive.contains("'strict-dynamic'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_without_unsafe_inline_blocks_inline_scripts() {
        let headers = vec![(
            "content-security-policy".to_string(),
            "default-src 'self'; script-src 'self'".to_string(),
        )];
        assert!(csp_blocks(&headers));
    }

    #[test]
    fn permissive_csp_does_not_block() {
        let headers = vec![(
            "content-security-policy".to_string(),
            "script-src 'self' 'unsafe-inline'".to_string(),
        )];
        assert!(!csp_blocks(&headers));
    }

    #[test]
    fn absent_csp_does_not_block() {
        assert!(!csp_blocks(&[]));
    }
}
