use scraper::{Html, Selector};
use serde_json::json;

use dh_core::ids::EngagementId;
use dh_core::types::{Lead, LeadKind};

use crate::js;
use crate::{build_lead, LeadSpec};

pub(crate) fn analyze(
    engagement_id: EngagementId,
    html: &str,
    url: &str,
) -> (Vec<Lead>, Option<String>) {
    let document = Html::parse_document(html);
    let mut specs: Vec<LeadSpec> = Vec::new();
    let mut inline_scripts: Vec<(String, String)> = Vec::new();

    if let Some(form_selector) = selector("form") {
        for form in document.select(&form_selector).take(50) {
            let action = form.value().attr("action").unwrap_or(url);
            let action = if action.trim().is_empty() {
                url
            } else {
                action
            };
            let method = form
                .value()
                .attr("method")
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let offset = offset_for(html, action);
            let mut inputs = Vec::new();
            let mut input_values = serde_json::Map::new();
            if let Some(input_selector) = selector("input,select,textarea") {
                for input in form.select(&input_selector).take(40) {
                    if let Some(name) = input.value().attr("name").filter(|name| !name.is_empty()) {
                        inputs.push(name.to_string());
                        if let Some(value) = input.value().attr("value") {
                            input_values.insert(name.to_string(), json!(value));
                        }
                        let location = if method == "GET" { "query" } else { "body" };
                        specs.push(
                            LeadSpec::new(LeadKind::Param, name, offset, 0.55).with_attrs(json!({
                                "location": location,
                                "form": action,
                                "method": method,
                            })),
                        );
                        if input
                            .value()
                            .attr("type")
                            .map(|kind| kind.eq_ignore_ascii_case("file"))
                            .unwrap_or(false)
                        {
                            specs.push(
                                LeadSpec::new(
                                    LeadKind::Other,
                                    format!("file_upload:{name}"),
                                    offset,
                                    0.5,
                                )
                                .with_attrs(json!({"form": action, "input": name})),
                            );
                        }
                    }
                }
            }
            specs.push(
                LeadSpec::new(LeadKind::Route, action, offset, 0.75).with_attrs(json!({
                    "via": "form",
                    "method": method,
                    "inputs": inputs,
                    "input_values": input_values,
                })),
            );
        }
    }

    if let Some(link_selector) = selector("a[href]") {
        for link in document.select(&link_selector).take(200) {
            let Some(href) = link.value().attr("href") else {
                continue;
            };
            let href = href.trim();
            if href.is_empty() || href.starts_with('#') {
                continue;
            }
            let lower = href.to_ascii_lowercase();
            if lower.starts_with("javascript:") {
                specs.push(
                    LeadSpec::new(
                        LeadKind::Sink,
                        "javascript: URL",
                        offset_for(html, href),
                        0.7,
                    )
                    .with_attrs(json!({"href": href})),
                );
                continue;
            }
            if lower.starts_with("mailto:")
                || lower.starts_with("tel:")
                || lower.starts_with("data:")
            {
                continue;
            }
            specs.push(
                LeadSpec::new(LeadKind::Route, href, offset_for(html, href), 0.6)
                    .with_attrs(json!({"via": "link", "base": url})),
            );
        }
    }

    if let Some(script_selector) = selector("script[src]") {
        for script in document.select(&script_selector).take(100) {
            if let Some(src) = script.value().attr("src").filter(|src| !src.is_empty()) {
                specs.push(
                    LeadSpec::new(LeadKind::Route, src, offset_for(html, src), 0.7)
                        .with_attrs(json!({"via": "script_src", "base": url})),
                );
            }
        }
    }

    if let Some(script_selector) = selector("script:not([src])") {
        for (index, script) in document.select(&script_selector).enumerate() {
            let kind = script
                .value()
                .attr("type")
                .unwrap_or("text/javascript")
                .to_ascii_lowercase();
            if !kind.is_empty()
                && !kind.contains("javascript")
                && !kind.contains("ecmascript")
                && !kind.contains("module")
            {
                continue;
            }
            let code = script.text().collect::<String>();
            if code.trim().len() >= 8 {
                inline_scripts.push((format!("{url}#inline-{index}"), code));
            }
        }
    }

    if let Some(element_selector) = selector("*") {
        for element in document.select(&element_selector) {
            for (name, value) in element.value().attrs() {
                let lower = name.to_ascii_lowercase();
                if lower.starts_with("on") && value.len() >= 4 {
                    specs.push(
                        LeadSpec::new(LeadKind::Sink, lower.clone(), offset_for(html, value), 0.65)
                            .with_attrs(json!({"via": "inline_handler", "handler": lower})),
                    );
                }
                if lower == "srcdoc" {
                    specs.push(
                        LeadSpec::new(LeadKind::Sink, "srcdoc", offset_for(html, value), 0.6)
                            .with_attrs(json!({"via": "attribute"})),
                    );
                }
            }
        }
    }

    if let Some(meta_selector) = selector("meta[name='generator']") {
        for meta in document.select(&meta_selector).take(5) {
            if let Some(content) = meta
                .value()
                .attr("content")
                .filter(|value| !value.is_empty())
            {
                specs.push(
                    LeadSpec::new(LeadKind::Tech, content, offset_for(html, content), 0.5)
                        .with_attrs(json!({"via": "meta_generator"})),
                );
            }
        }
    }

    let mut leads: Vec<Lead> = specs
        .into_iter()
        .map(|spec| build_lead(engagement_id, spec, html, url))
        .collect();

    for (file, code) in inline_scripts {
        let (mut script_leads, _error) = js::analyze(engagement_id, &code, &file);
        leads.append(&mut script_leads);
    }

    (leads, None)
}

fn selector(value: &str) -> Option<Selector> {
    Selector::parse(value).ok()
}

fn offset_for(html: &str, needle: &str) -> u32 {
    if needle.is_empty() {
        return 0;
    }
    html.find(needle).map(|offset| offset as u32).unwrap_or(0)
}
