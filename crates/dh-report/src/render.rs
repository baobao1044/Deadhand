use std::collections::BTreeMap;

use serde_json::{json, Value};

use dh_core::types::Severity;

use crate::model::{FindingView, ReportModel};

pub fn render_markdown(model: &ReportModel) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Deadhand Engagement Report — {}\n\n",
        model.engagement.name
    ));
    out.push_str(&format!(
        "- Generated: {}\n- Target: `{}`\n- Mode: {}\n- Phase: {}\n- Status: {}\n\n",
        model.generated_at.to_rfc3339(),
        model.engagement.target,
        model.engagement.mode,
        model.engagement.phase,
        model.engagement.status
    ));

    out.push_str("## Executive Summary\n\n");
    out.push_str(&format!(
        "- Validated findings: **{}** of {} recorded\n",
        model.summary.validated_findings, model.summary.total_findings
    ));
    out.push_str(&format!(
        "- Severity: critical {}, high {}, medium {}, low {}, info {}\n",
        model.summary.severity("critical"),
        model.summary.severity("high"),
        model.summary.severity("medium"),
        model.summary.severity("low"),
        model.summary.severity("info")
    ));
    out.push_str(&format!(
        "- Surface: {} assets, {} endpoints\n- Attack chains: {}\n\n",
        model.summary.assets, model.summary.endpoints, model.summary.chains
    ));

    if !model.chains.is_empty() {
        out.push_str("## Attack Chains\n\n");
        for chain in &model.chains {
            out.push_str(&format!(
                "### {} ({}, confidence {:.2})\n\n",
                chain.title, chain.impact, chain.confidence
            ));
            for (index, step) in chain.steps.iter().enumerate() {
                out.push_str(&format!(
                    "{}. {} — gain: {}\n",
                    index + 1,
                    step.action,
                    if step.gain.is_empty() {
                        "none".to_string()
                    } else {
                        step.gain.join(", ")
                    }
                ));
            }
            out.push('\n');
        }
    }

    out.push_str("## Findings\n\n");
    for view in sorted_findings(model) {
        out.push_str(&render_finding_markdown(view));
        out.push_str("\n---\n\n");
    }

    out.push_str("## Surface Inventory\n\n");
    out.push_str("| Method | Path | Parameters | Auth | Status |\n|---|---|---|---|---|\n");
    for endpoint in &model.endpoints {
        let params = endpoint
            .params
            .iter()
            .map(|param| format!("{}:{:?}", param.name, param.location))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "| {} | `{}` | {} | {} | {} |\n",
            md(&endpoint.method),
            md(&endpoint.path),
            md(&params),
            endpoint
                .auth_required
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            endpoint
                .status_code
                .map(|value| value.to_string())
                .unwrap_or_default()
        ));
    }

    out.push_str("\n## Assets\n\n");
    for asset in &model.assets {
        out.push_str(&format!("- `{:?}` {}\n", asset.kind, asset.value));
    }

    out.push_str("\n## Appendix: Recent Events\n\n");
    for event in model.events.iter().rev().take(80).rev() {
        out.push_str(&format!(
            "- `{}` **{}** {}: {}\n",
            event.ts.to_rfc3339(),
            event.agent,
            event.kind,
            truncate(&event.payload.to_string(), 240)
        ));
    }

    out
}

pub fn render_finding_markdown(view: &FindingView) -> String {
    let finding = &view.finding;
    let mut out = String::new();
    out.push_str(&format!(
        "### [{}] {}\n\n",
        finding.severity.as_str().to_ascii_uppercase(),
        finding.title
    ));
    out.push_str("| Field | Value |\n|---|---|\n");
    out.push_str(&format!("| Class | `{}` |\n", finding.class));
    out.push_str(&format!(
        "| Severity | {} ({}) |\n",
        finding.severity,
        finding
            .cvss_score
            .map(|score| format!("CVSS {score:.1}"))
            .unwrap_or_else(|| "no score".to_string())
    ));
    if let Some(vector) = &finding.cvss_vector {
        out.push_str(&format!("| CVSS vector | `{vector}` |\n"));
    }
    if let Some(cwe) = &finding.cwe {
        out.push_str(&format!("| CWE | {cwe} |\n"));
    }
    if let Some(endpoint) = &view.endpoint_label {
        out.push_str(&format!("| Endpoint | `{endpoint}` |\n"));
    }
    if let Some(url) = &view.url {
        out.push_str(&format!("| URL | `{url}` |\n"));
    }
    if let Some(param) = &finding.param {
        out.push_str(&format!("| Parameter | `{param}` |\n"));
    }
    out.push_str(&format!("| Confidence | {:.2} |\n", finding.confidence));
    out.push_str(&format!("| Status | {} |\n\n", finding.status_as_str()));

    if let Some(reproduction) = &view.reproduction {
        out.push_str("#### Reproduction\n\n```bash\n");
        out.push_str(reproduction);
        out.push_str("\n```\n\n");
    }
    if let Some(impact) = &finding.impact {
        out.push_str("#### Impact\n\n");
        out.push_str(impact);
        out.push_str("\n\n");
    }
    if let Some(remediation) = &finding.remediation {
        out.push_str("#### Remediation\n\n");
        out.push_str(remediation);
        out.push_str("\n\n");
    }
    if !view.chain_titles.is_empty() {
        out.push_str("#### Attack Chain Context\n\n");
        for title in &view.chain_titles {
            out.push_str(&format!("- {title}\n"));
        }
        out.push('\n');
    }

    out.push_str("#### Evidence\n\n");
    for evidence in &view.evidence {
        out.push_str(&format!(
            "- `{}` `{}` (sha256 `{}`)\n",
            evidence.kind, evidence.path, evidence.sha256
        ));
        if !evidence.preview.is_empty() {
            out.push_str("\n```text\n");
            out.push_str(&truncate(&evidence.preview, 3_000));
            out.push_str("\n```\n\n");
        }
    }
    out
}

pub fn render_html(model: &ReportModel) -> String {
    let mut html = String::new();
    html.push_str(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Deadhand Report</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--crit:#f85149;--high:#ff7b72;--med:#d29922;--low:#58a6ff;--ok:#3fb950;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{padding:28px 36px;border-bottom:1px solid var(--border);background:linear-gradient(180deg,#161b22,#0d1117)}
h1{margin:0 0 6px;font-size:26px}h2{margin:34px 0 12px;font-size:20px;border-bottom:1px solid var(--border);padding-bottom:8px}
h3{margin:0 0 8px;font-size:17px}h4{margin:18px 0 6px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
main{padding:8px 36px 60px;max-width:1200px;margin:0 auto}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px}
.card .n{font-size:26px;font-weight:700}.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;margin:12px 0}th,td{border:1px solid var(--border);padding:7px 9px;text-align:left;vertical-align:top}
th{background:#1c2128;color:var(--muted);font-weight:600}code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
code{background:#1c2128;border:1px solid var(--border);border-radius:4px;padding:1px 5px}
pre{background:#0b0f14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.finding{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--low);border-radius:8px;padding:18px;margin:16px 0}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.badge{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em}
.badge.critical{background:rgba(248,81,73,.16);color:var(--crit)}.badge.high{background:rgba(255,123,114,.14);color:var(--high)}.badge.medium{background:rgba(210,153,34,.16);color:var(--med)}.badge.low{background:rgba(88,166,255,.14);color:var(--low)}
details{margin:8px 0}summary{cursor:pointer;color:var(--muted)}ol.chain{padding-left:22px}footer{color:var(--muted);border-top:1px solid var(--border);padding:18px 36px}
</style></head><body>"#,
    );
    html.push_str("<header><h1>Deadhand Engagement Report</h1>");
    html.push_str(&format!(
        "<div class=\"muted\">{}</div><div class=\"muted\">Target <code>{}</code> · mode {} · phase {} · status {}</div></header><main>",
        esc(&model.engagement.name),
        esc(&model.engagement.target),
        esc(&model.engagement.mode.to_string()),
        esc(&model.engagement.phase.to_string()),
        esc(&model.engagement.status.to_string())
    ));

    html.push_str("<h2>Executive Summary</h2><div class=\"cards\">");
    card(
        &mut html,
        &model.summary.validated_findings.to_string(),
        "Validated findings",
    );
    card(
        &mut html,
        &model.summary.total_findings.to_string(),
        "Recorded findings",
    );
    card(
        &mut html,
        &model.summary.severity("critical").to_string(),
        "Critical",
    );
    card(
        &mut html,
        &model.summary.severity("high").to_string(),
        "High",
    );
    card(
        &mut html,
        &model.summary.severity("medium").to_string(),
        "Medium",
    );
    card(&mut html, &model.summary.endpoints.to_string(), "Endpoints");
    card(
        &mut html,
        &model.summary.chains.to_string(),
        "Attack chains",
    );
    html.push_str("</div>");

    if !model.chains.is_empty() {
        html.push_str("<h2>Attack Chains</h2>");
        for chain in &model.chains {
            html.push_str(&format!(
                "<div class=\"finding\"><h3>{} <span class=\"muted\">({}, confidence {:.2})</span></h3><ol class=\"chain\">",
                esc(&chain.title),
                esc(&chain.impact),
                chain.confidence
            ));
            for step in &chain.steps {
                html.push_str(&format!(
                    "<li>{} <span class=\"muted\">→ {}</span></li>",
                    esc(&step.action),
                    esc(&step.gain.join(", "))
                ));
            }
            html.push_str("</ol></div>");
        }
    }

    html.push_str("<h2>Findings</h2>");
    for view in sorted_findings(model) {
        let finding = &view.finding;
        let severity = finding.severity.as_str();
        html.push_str(&format!(
            "<article class=\"finding {}\"><div><span class=\"badge {}\">{}</span> <strong>{}</strong></div>",
            severity,
            severity,
            severity,
            esc(&finding.title)
        ));
        html.push_str("<table><tbody>");
        row(&mut html, "Class", finding.class.as_str());
        row(
            &mut html,
            "Severity",
            &format!(
                "{} / {}",
                finding.severity,
                finding
                    .cvss_score
                    .map(|score| format!("CVSS {score:.1}"))
                    .unwrap_or_else(|| "no score".to_string())
            ),
        );
        if let Some(vector) = &finding.cvss_vector {
            row(&mut html, "CVSS vector", vector);
        }
        if let Some(cwe) = &finding.cwe {
            row(&mut html, "CWE", cwe);
        }
        if let Some(endpoint) = &view.endpoint_label {
            row(&mut html, "Endpoint", endpoint);
        }
        if let Some(url) = &view.url {
            row(&mut html, "URL", url);
        }
        if let Some(param) = &finding.param {
            row(&mut html, "Parameter", param);
        }
        row(
            &mut html,
            "Confidence",
            &format!("{:.2}", finding.confidence),
        );
        html.push_str("</tbody></table>");

        if let Some(impact) = &finding.impact {
            html.push_str(&format!("<h4>Impact</h4><p>{}</p>", esc(impact)));
        }
        if let Some(remediation) = &finding.remediation {
            html.push_str(&format!("<h4>Remediation</h4><p>{}</p>", esc(remediation)));
        }
        if let Some(reproduction) = &view.reproduction {
            html.push_str("<h4>Reproduction</h4><pre>");
            html.push_str(&esc(reproduction));
            html.push_str("</pre>");
        }
        html.push_str("<h4>Evidence</h4>");
        for evidence in &view.evidence {
            html.push_str(&format!(
                "<details><summary>{} · {}</summary><div class=\"muted\">sha256 {}</div><pre>{}</pre></details>",
                esc(&evidence.kind),
                esc(&evidence.path),
                esc(&evidence.sha256),
                esc(&truncate(&evidence.preview, 6_000))
            ));
        }
        if !view.chain_titles.is_empty() {
            html.push_str("<h4>Chains</h4><ul>");
            for title in &view.chain_titles {
                html.push_str(&format!("<li>{}</li>", esc(title)));
            }
            html.push_str("</ul>");
        }
        html.push_str("</article>");
    }

    html.push_str("<h2>Surface Inventory</h2><table><thead><tr><th>Method</th><th>Path</th><th>Parameters</th><th>Auth</th><th>Status</th></tr></thead><tbody>");
    for endpoint in &model.endpoints {
        let params = endpoint
            .params
            .iter()
            .map(|param| format!("{} ({:?})", param.name, param.location))
            .collect::<Vec<_>>()
            .join(", ");
        html.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&endpoint.method),
            esc(&endpoint.path),
            esc(&params),
            endpoint
                .auth_required
                .map(|value| value.to_string())
                .unwrap_or_else(|| "?".to_string()),
            endpoint
                .status_code
                .map(|value| value.to_string())
                .unwrap_or_default()
        ));
    }
    html.push_str("</tbody></table>");

    html.push_str("<h2>Assets</h2><ul>");
    for asset in &model.assets {
        html.push_str(&format!(
            "<li><code>{:?}</code> {}</li>",
            asset.kind,
            esc(&asset.value)
        ));
    }
    html.push_str("</ul>");

    html.push_str(&format!(
        "</main><footer>Generated {} by Deadhand {}</footer></body></html>",
        esc(&model.generated_at.to_rfc3339()),
        env!("CARGO_PKG_VERSION")
    ));
    html
}

pub fn render_sarif(model: &ReportModel) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    for view in &model.findings {
        let finding = &view.finding;
        let rule_id = finding.class.as_str().to_string();
        rules.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": finding.class.as_str(),
                "shortDescription": {"text": format!("{:?}", finding.class)},
                "helpUri": format!("https://cwe.mitre.org/data/definitions/{}.html",
                    finding.cwe.as_deref().unwrap_or("").trim_start_matches("CWE-")),
                "properties": {"cwe": finding.cwe, "tags": ["security"]}
            })
        });
        let level = match finding.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
            Severity::Info => "none",
        };
        let uri = view
            .url
            .clone()
            .or_else(|| view.endpoint_label.clone())
            .unwrap_or_else(|| model.engagement.target.clone());
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": format!("{} — {}", finding.title, finding.impact.clone().unwrap_or_default())},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "properties": {
                "severity": finding.severity.as_str(),
                "cvss_score": finding.cvss_score,
                "confidence": finding.confidence,
                "status": finding.status_as_str(),
                "param": finding.param,
                "evidence": view.evidence.iter().map(|e| e.path.clone()).collect::<Vec<_>>(),
            }
        }));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Deadhand",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://example.invalid/deadhand",
                    "rules": rules.into_values().collect::<Vec<_>>()
                }
            },
            "results": results,
            "properties": {
                "engagement": model.engagement.name,
                "target": model.engagement.target,
                "generated_at": model.generated_at.to_rfc3339(),
            }
        }]
    })
}

fn sorted_findings(model: &ReportModel) -> Vec<&FindingView> {
    let mut findings: Vec<&FindingView> = model.findings.iter().collect();
    findings.sort_by(|left, right| {
        severity_rank(right.finding.severity)
            .cmp(&severity_rank(left.finding.severity))
            .then_with(|| {
                right
                    .finding
                    .cvss_score
                    .unwrap_or(0.0)
                    .partial_cmp(&left.finding.cvss_score.unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    findings
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn md(text: &str) -> String {
    text.replace('|', "\\|")
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn row(html: &mut String, label: &str, value: &str) {
    html.push_str(&format!(
        "<tr><th>{}</th><td><code>{}</code></td></tr>",
        esc(label),
        esc(value)
    ));
}

fn card(html: &mut String, value: &str, label: &str) {
    html.push_str(&format!(
        "<div class=\"card\"><div class=\"n\">{}</div><div class=\"l\">{}</div></div>",
        esc(value),
        esc(label)
    ));
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
