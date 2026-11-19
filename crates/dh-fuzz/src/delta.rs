use serde::{Deserialize, Serialize};

use dh_distill::simhash::simhash64;

use crate::request::RequestRecord;

#[derive(Debug, Clone)]
pub struct RawExchange {
    pub request: RequestRecord,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub time_ms: f64,
    pub truncated: bool,
}

impl RawExchange {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn simhash(&self) -> u64 {
        simhash64(&self.text())
    }

    pub fn length(&self) -> usize {
        self.body.len()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineStats {
    pub status: u16,
    pub length_median: f64,
    pub length_mad: f64,
    pub time_median_ms: f64,
    pub time_mad_ms: f64,
    pub simhash: u64,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub status_unstable: bool,
    pub sample: String,
}

impl BaselineStats {
    pub fn from_exchanges(exchanges: &[RawExchange]) -> Self {
        if exchanges.is_empty() {
            return Self {
                status: 0,
                length_median: 0.0,
                length_mad: 0.0,
                time_median_ms: 0.0,
                time_mad_ms: 0.0,
                simhash: 0,
                content_type: None,
                headers: Vec::new(),
                status_unstable: true,
                sample: String::new(),
            };
        }
        let lengths: Vec<f64> = exchanges
            .iter()
            .map(|exchange| exchange.length() as f64)
            .collect();
        let times: Vec<f64> = exchanges.iter().map(|exchange| exchange.time_ms).collect();
        let length_median = median(&lengths);
        let time_median = median(&times);
        let statuses: std::collections::BTreeSet<u16> =
            exchanges.iter().map(|exchange| exchange.status).collect();
        Self {
            status: exchanges[0].status,
            length_median,
            length_mad: mad(&lengths, length_median),
            time_median_ms: time_median,
            time_mad_ms: mad(&times, time_median),
            simhash: exchanges[0].simhash(),
            content_type: exchanges[0].header("content-type").map(str::to_string),
            headers: exchanges[0].headers.clone(),
            status_unstable: statuses.len() > 1,
            sample: exchanges[0].text().chars().take(4_096).collect(),
        }
    }

    pub fn length_z(&self, length: usize) -> f64 {
        let scale = (self.length_mad * 1.4826).max(8.0);
        (length as f64 - self.length_median) / scale
    }

    pub fn time_z(&self, time_ms: f64) -> f64 {
        let scale = (self.time_mad_ms * 1.4826).max(15.0);
        (time_ms - self.time_median_ms) / scale
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reflection {
    pub marker: String,
    pub count: usize,
    pub context: String,
    pub first_offset: usize,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderDelta {
    pub name: String,
    pub baseline: Option<String>,
    pub response: Option<String>,
}

pub fn detect_reflection(body: &str, marker: &str) -> Option<Reflection> {
    if marker.is_empty() {
        return None;
    }
    let mut offsets = Vec::new();
    let mut start = 0;
    while let Some(relative) = body[start..].find(marker) {
        let offset = start + relative;
        offsets.push(offset);
        start = offset + marker.len();
        if offsets.len() >= 20 {
            break;
        }
    }
    if offsets.is_empty() {
        return None;
    }
    let first = offsets[0];
    let context = context_at(body, first);
    let executable = matches!(context.as_str(), "js" | "attribute" | "url");
    Some(Reflection {
        marker: marker.to_string(),
        count: offsets.len(),
        context,
        first_offset: first,
        executable,
    })
}

fn context_at(body: &str, offset: usize) -> String {
    let offset = offset.min(body.len());
    let prefix = &body[..offset];
    let lower = prefix.to_ascii_lowercase();

    let script_open = lower.rfind("<script");
    let script_close = lower.rfind("</script");
    if let Some(open) = script_open {
        if script_close.map(|close| close < open).unwrap_or(true) {
            return "js".to_string();
        }
    }

    let tag_start = prefix.rfind('<');
    let tag_end = body[offset..].find('>').map(|relative| offset + relative);
    if let (Some(tag_start), Some(_)) = (tag_start, tag_end) {
        let tag = &body[tag_start..offset];
        let lower_tag = tag.to_ascii_lowercase();
        if let Some(equals) = lower_tag.rfind('=') {
            let attribute = lower_tag[..equals].split_whitespace().last().unwrap_or("");
            if matches!(attribute, "href" | "src" | "action" | "formaction") {
                return "url".to_string();
            }
            return "attribute".to_string();
        }
        return "html_text".to_string();
    }
    "html_text".to_string()
}

pub fn header_delta(
    baseline: &[(String, String)],
    response: &[(String, String)],
) -> Vec<HeaderDelta> {
    const INTERESTING: &[&str] = &[
        "content-type",
        "location",
        "server",
        "x-powered-by",
        "allow",
        "access-control-allow-origin",
        "set-cookie",
    ];
    let mut deltas = Vec::new();
    for name in INTERESTING {
        let base = baseline
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone());
        let current = response
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone());
        if base != current && (base.is_some() || current.is_some()) {
            deltas.push(HeaderDelta {
                name: (*name).to_string(),
                baseline: base,
                response: current,
            });
        }
    }
    deltas
}

pub fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

pub fn mad(values: &[f64], center: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let deviations: Vec<f64> = values.iter().map(|value| (value - center).abs()).collect();
    median(&deviations)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(text: &str) -> RawExchange {
        RawExchange {
            request: RequestRecord {
                method: "GET".to_string(),
                url: "http://x/".to_string(),
                headers: Vec::new(),
                body: String::new(),
            },
            status: 200,
            headers: vec![("content-type".to_string(), "text/html".to_string())],
            body: text.as_bytes().to_vec(),
            time_ms: 10.0,
            truncated: false,
        }
    }

    #[test]
    fn reflection_context_is_classified() {
        let body = r#"<html><div id="q">"><img src=x onerror=alert("dhabcd")></div></html>"#;
        let reflection = detect_reflection(body, "dhabcd").expect("reflection");
        assert!(reflection.count >= 1);
        assert_eq!(reflection.context, "attribute");
        assert!(reflection.executable);
    }

    #[test]
    fn reflection_in_text_is_not_executable() {
        let body = "<html><p>hello dhabcd world</p></html>";
        let reflection = detect_reflection(body, "dhabcd").expect("reflection");
        assert_eq!(reflection.context, "html_text");
        assert!(!reflection.executable);
    }

    #[test]
    fn baseline_stats_are_robust() {
        let exchanges = vec![exchange("aa"), exchange("aa"), exchange("aaa")];
        let baseline = BaselineStats::from_exchanges(&exchanges);
        assert_eq!(baseline.status, 200);
        assert!(baseline.length_median > 0.0);
        assert!(!baseline.status_unstable);
    }
}
