use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::Severity;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CvssError {
    #[error("unsupported CVSS version: {0}")]
    UnsupportedVersion(String),

    #[error("missing CVSS metric: {0}")]
    MissingMetric(String),

    #[error("invalid CVSS metric: {0}")]
    InvalidMetric(String),

    #[error("malformed CVSS vector: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Av {
    Network,
    Adjacent,
    Local,
    Physical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ac {
    Low,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pr {
    None,
    Low,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ui {
    None,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeChange {
    Unchanged,
    Changed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cia {
    High,
    Low,
    None,
}

#[derive(Debug, Clone, Copy)]
struct Metrics {
    av: Av,
    ac: Ac,
    pr: Pr,
    ui: Ui,
    scope: ScopeChange,
    confidentiality: Cia,
    integrity: Cia,
    availability: Cia,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cvss31 {
    pub vector: String,
    pub base_score: f32,
    pub severity: Severity,
}

impl Cvss31 {
    pub fn parse(vector: &str) -> Result<Self, CvssError> {
        let metrics = parse_metrics(vector)?;
        let base_score = base_score(&metrics);
        Ok(Self {
            vector: normalize_vector(vector),
            base_score,
            severity: Severity::from_score(base_score),
        })
    }
}

pub fn score_vector(vector: &str) -> Result<(f32, Severity), CvssError> {
    let parsed = Cvss31::parse(vector)?;
    Ok((parsed.base_score, parsed.severity))
}

fn normalize_vector(vector: &str) -> String {
    let mut parts: Vec<&str> = vector.trim().split('/').collect();
    if let Some(first) = parts.first_mut() {
        if first.eq_ignore_ascii_case("cvss:3.1") {
            *first = "CVSS:3.1";
        } else if first.eq_ignore_ascii_case("cvss:3.0") {
            *first = "CVSS:3.0";
        }
    }
    parts.join("/")
}

fn parse_metrics(vector: &str) -> Result<Metrics, CvssError> {
    let mut parts = vector.trim().split('/');
    let version = parts
        .next()
        .ok_or_else(|| CvssError::Malformed("empty vector".to_string()))?;
    if !version.eq_ignore_ascii_case("CVSS:3.1") && !version.eq_ignore_ascii_case("CVSS:3.0") {
        return Err(CvssError::UnsupportedVersion(version.to_string()));
    }

    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut scope = None;
    let mut confidentiality = None;
    let mut integrity = None;
    let mut availability = None;

    for part in parts {
        let (key, value) = part
            .split_once(':')
            .ok_or_else(|| CvssError::Malformed(part.to_string()))?;
        let key = key.trim().to_ascii_uppercase();
        let value = value.trim().to_ascii_uppercase();
        match key.as_str() {
            "AV" => {
                av = Some(match value.as_str() {
                    "N" => Av::Network,
                    "A" => Av::Adjacent,
                    "L" => Av::Local,
                    "P" => Av::Physical,
                    _ => return Err(CvssError::InvalidMetric(format!("AV:{value}"))),
                })
            }
            "AC" => {
                ac = Some(match value.as_str() {
                    "L" => Ac::Low,
                    "H" => Ac::High,
                    _ => return Err(CvssError::InvalidMetric(format!("AC:{value}"))),
                })
            }
            "PR" => {
                pr = Some(match value.as_str() {
                    "N" => Pr::None,
                    "L" => Pr::Low,
                    "H" => Pr::High,
                    _ => return Err(CvssError::InvalidMetric(format!("PR:{value}"))),
                })
            }
            "UI" => {
                ui = Some(match value.as_str() {
                    "N" => Ui::None,
                    "R" => Ui::Required,
                    _ => return Err(CvssError::InvalidMetric(format!("UI:{value}"))),
                })
            }
            "S" => {
                scope = Some(match value.as_str() {
                    "U" => ScopeChange::Unchanged,
                    "C" => ScopeChange::Changed,
                    _ => return Err(CvssError::InvalidMetric(format!("S:{value}"))),
                })
            }
            "C" => {
                confidentiality = Some(match value.as_str() {
                    "H" => Cia::High,
                    "L" => Cia::Low,
                    "N" => Cia::None,
                    _ => return Err(CvssError::InvalidMetric(format!("C:{value}"))),
                })
            }
            "I" => {
                integrity = Some(match value.as_str() {
                    "H" => Cia::High,
                    "L" => Cia::Low,
                    "N" => Cia::None,
                    _ => return Err(CvssError::InvalidMetric(format!("I:{value}"))),
                })
            }
            "A" => {
                availability = Some(match value.as_str() {
                    "H" => Cia::High,
                    "L" => Cia::Low,
                    "N" => Cia::None,
                    _ => return Err(CvssError::InvalidMetric(format!("A:{value}"))),
                })
            }
            // Temporal and environmental metrics do not affect the base score.
            _ => {}
        }
    }

    Ok(Metrics {
        av: av.ok_or_else(|| CvssError::MissingMetric("AV".to_string()))?,
        ac: ac.ok_or_else(|| CvssError::MissingMetric("AC".to_string()))?,
        pr: pr.ok_or_else(|| CvssError::MissingMetric("PR".to_string()))?,
        ui: ui.ok_or_else(|| CvssError::MissingMetric("UI".to_string()))?,
        scope: scope.ok_or_else(|| CvssError::MissingMetric("S".to_string()))?,
        confidentiality: confidentiality
            .ok_or_else(|| CvssError::MissingMetric("C".to_string()))?,
        integrity: integrity.ok_or_else(|| CvssError::MissingMetric("I".to_string()))?,
        availability: availability.ok_or_else(|| CvssError::MissingMetric("A".to_string()))?,
    })
}

fn base_score(metrics: &Metrics) -> f32 {
    let iss = 1.0
        - ((1.0 - cia_weight(metrics.confidentiality))
            * (1.0 - cia_weight(metrics.integrity))
            * (1.0 - cia_weight(metrics.availability)));

    let impact = match metrics.scope {
        ScopeChange::Unchanged => 6.42 * iss,
        ScopeChange::Changed => 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15),
    };

    let exploitability = 8.22
        * av_weight(metrics.av)
        * ac_weight(metrics.ac)
        * pr_weight(metrics.pr, metrics.scope)
        * ui_weight(metrics.ui);

    if impact <= 0.0 {
        return 0.0;
    }

    let raw = match metrics.scope {
        ScopeChange::Unchanged => (impact + exploitability).min(10.0),
        ScopeChange::Changed => (1.08 * (impact + exploitability)).min(10.0),
    };

    roundup(raw)
}

fn roundup(value: f32) -> f32 {
    (value * 10.0).ceil() / 10.0
}

fn av_weight(av: Av) -> f32 {
    match av {
        Av::Network => 0.85,
        Av::Adjacent => 0.62,
        Av::Local => 0.55,
        Av::Physical => 0.2,
    }
}

fn ac_weight(ac: Ac) -> f32 {
    match ac {
        Ac::Low => 0.77,
        Ac::High => 0.44,
    }
}

fn pr_weight(pr: Pr, scope: ScopeChange) -> f32 {
    match (pr, scope) {
        (Pr::None, _) => 0.85,
        (Pr::Low, ScopeChange::Unchanged) => 0.62,
        (Pr::Low, ScopeChange::Changed) => 0.68,
        (Pr::High, ScopeChange::Unchanged) => 0.27,
        (Pr::High, ScopeChange::Changed) => 0.5,
    }
}

fn ui_weight(ui: Ui) -> f32 {
    match ui {
        Ui::None => 0.85,
        Ui::Required => 0.62,
    }
}

fn cia_weight(cia: Cia) -> f32 {
    match cia {
        Cia::High => 0.56,
        Cia::Low => 0.22,
        Cia::None => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_rce_vector_scores_9_8() {
        let parsed = Cvss31::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").expect("valid");
        assert!(
            (parsed.base_score - 9.8).abs() < 0.05,
            "{}",
            parsed.base_score
        );
        assert_eq!(parsed.severity, Severity::Critical);
    }

    #[test]
    fn scoped_xss_vector_scores_6_1() {
        let parsed = Cvss31::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").expect("valid");
        assert!(
            (parsed.base_score - 6.1).abs() < 0.05,
            "{}",
            parsed.base_score
        );
        assert_eq!(parsed.severity, Severity::Medium);
    }

    #[test]
    fn local_high_impact_scores_7_8() {
        let parsed = Cvss31::parse("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H").expect("valid");
        assert!(
            (parsed.base_score - 7.8).abs() < 0.05,
            "{}",
            parsed.base_score
        );
        assert_eq!(parsed.severity, Severity::High);
    }

    #[test]
    fn zero_impact_scores_zero() {
        let parsed = Cvss31::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").expect("valid");
        assert_eq!(parsed.base_score, 0.0);
        assert_eq!(parsed.severity, Severity::Info);
    }

    #[test]
    fn invalid_vectors_are_rejected() {
        assert!(Cvss31::parse("CVSS:2.0/AV:N").is_err());
        assert!(Cvss31::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N").is_err());
        assert!(Cvss31::parse("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_err());
    }
}
