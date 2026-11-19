use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use dh_core::types::ParamLocation;

use crate::{FuzzError, FuzzResult};

#[derive(Debug, Clone)]
pub struct RequestTemplate {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl RequestTemplate {
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into().to_ascii_uppercase(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(body.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct ParamTarget {
    pub name: String,
    pub location: ParamLocation,
}

impl ParamTarget {
    pub fn new(name: impl Into<String>, location: ParamLocation) -> Self {
        Self {
            name: name.into(),
            location,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl PreparedRequest {
    pub fn record(&self) -> RequestRecord {
        RequestRecord {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body: self
                .body
                .as_deref()
                .map(|body| String::from_utf8_lossy(body).to_string())
                .unwrap_or_default(),
        }
    }
}

pub fn prepare(
    template: &RequestTemplate,
    target: &ParamTarget,
    value: &str,
) -> FuzzResult<PreparedRequest> {
    let mut raw_url = template.url.clone();
    if target.location == ParamLocation::Path {
        raw_url = replace_path_placeholder(&raw_url, &target.name, &encode_path(value))?;
    }
    let mut url = Url::parse(&raw_url)
        .map_err(|error| FuzzError::InvalidSpec(format!("invalid template URL: {error}")))?;
    let mut headers = template.headers.clone();
    let mut body = template.body.clone();
    let mut content_type = header_value(&headers, "content-type")
        .map(str::to_string)
        .unwrap_or_default();

    match target.location {
        ParamLocation::Query => {
            let mut pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            inject_pair(&mut pairs, &target.name, value);
            url.query_pairs_mut().clear().extend_pairs(pairs);
        }
        ParamLocation::Body => {
            if let Some(existing) = &body {
                if existing.contains("{{PAYLOAD}}") {
                    body = Some(existing.replace("{{PAYLOAD}}", value));
                } else if content_type.contains("json")
                    || existing.trim_start().starts_with('{')
                    || existing.trim_start().starts_with('[')
                {
                    body = Some(inject_json(Some(existing), &target.name, value)?);
                    content_type = "application/json".to_string();
                } else {
                    let mut pairs = form_decode(existing);
                    inject_pair(&mut pairs, &target.name, value);
                    body = Some(form_encode(&pairs));
                }
            } else {
                body = Some(form_encode(&[(target.name.clone(), value.to_string())]));
                content_type = "application/x-www-form-urlencoded".to_string();
            }
        }
        ParamLocation::Json => {
            body = Some(inject_json(body.as_deref(), &target.name, value)?);
            content_type = "application/json".to_string();
        }
        ParamLocation::Header => {
            header_set(&mut headers, &target.name, value);
        }
        ParamLocation::Cookie => {
            let existing = header_value(&headers, "cookie").unwrap_or("").to_string();
            let mut pairs = form_decode(&existing.replace("; ", "&"));
            inject_pair(&mut pairs, &target.name, value);
            let cookie = pairs
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            header_set(&mut headers, "cookie", &cookie);
        }
        // Path placeholders are substituted before URL parsing so that encoded
        // traversal sequences are preserved instead of being normalized away.
        ParamLocation::Path => {}
    }

    if let Some(_body) = &body {
        if content_type.is_empty() {
            content_type = "application/x-www-form-urlencoded".to_string();
        }
        if header_value(&headers, "content-type").is_none() {
            header_set(&mut headers, "content-type", &content_type);
        }
    }

    Ok(PreparedRequest {
        method: template.method.clone(),
        url: url.to_string(),
        headers,
        body: body.map(String::into_bytes),
    })
}

fn replace_path_placeholder(raw_url: &str, name: &str, encoded: &str) -> FuzzResult<String> {
    for placeholder in [
        format!("{{{name}}}"),
        "{param}".to_string(),
        "{{PAYLOAD}}".to_string(),
        format!(":{name}"),
    ] {
        if raw_url.contains(&placeholder) {
            return Ok(raw_url.replace(&placeholder, encoded));
        }
    }
    Err(FuzzError::InvalidSpec(format!(
        "path parameter '{name}' has no placeholder in {raw_url}"
    )))
}

fn inject_pair(pairs: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(existing) = pairs.iter_mut().find(|(key, _)| key == name) {
        existing.1 = value.to_string();
    } else {
        pairs.push((name.to_string(), value.to_string()));
    }
}

fn inject_json(body: Option<&str>, name: &str, value: &str) -> FuzzResult<String> {
    let mut root: Value = body
        .and_then(|body| serde_json::from_str(body).ok())
        .unwrap_or_else(|| json!({}));
    if root.is_object() {
        set_json_path(&mut root, name, value);
    } else {
        root = json!({ name: value });
    }
    serde_json::to_string(&root)
        .map_err(|error| FuzzError::InvalidSpec(format!("json body encoding failed: {error}")))
}

fn set_json_path(root: &mut Value, path: &str, value: &str) {
    let parts: Vec<&str> = path.split('.').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut current = root;
    for part in &parts[..parts.len() - 1] {
        if !current.is_object() {
            *current = json!({});
        }
        let object = current.as_object_mut().expect("object just ensured");
        current = object
            .entry((*part).to_string())
            .or_insert_with(|| json!({}));
    }
    if !current.is_object() {
        *current = json!({});
    }
    current
        .as_object_mut()
        .expect("object just ensured")
        .insert(parts[parts.len() - 1].to_string(), json!(value));
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_set(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value.to_string()));
}

fn form_encode(pairs: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn form_decode(value: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(value.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn encode_path(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_query_parameter() {
        let template = RequestTemplate::new("GET", "http://127.0.0.1:8088/search?q=hello&x=1");
        let target = ParamTarget::new("q", ParamLocation::Query);
        let prepared = prepare(&template, &target, "' OR 1=1--").unwrap();
        let url = Url::parse(&prepared.url).unwrap();
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        assert!(pairs
            .iter()
            .any(|(key, value)| key == "q" && value == "' OR 1=1--"));
        assert!(pairs.iter().any(|(key, value)| key == "x" && value == "1"));
    }

    #[test]
    fn injects_json_body() {
        let template = RequestTemplate::new("POST", "http://127.0.0.1:8088/api")
            .header("content-type", "application/json")
            .body(r#"{"user":{"name":"alice"},"active":true}"#);
        let target = ParamTarget::new("user.name", ParamLocation::Json);
        let prepared = prepare(&template, &target, "x\"y").unwrap();
        let body: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["user"]["name"], "x\"y");
        assert_eq!(body["active"], true);
    }

    #[test]
    fn injects_form_body() {
        let template = RequestTemplate::new("POST", "http://127.0.0.1:8088/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body("username=alice&password=secret");
        let target = ParamTarget::new("password", ParamLocation::Body);
        let prepared = prepare(&template, &target, "p'w").unwrap();
        let body = String::from_utf8(prepared.body.unwrap()).unwrap();
        assert!(body.contains("password=p%27w"));
        assert!(body.contains("username=alice"));
    }

    #[test]
    fn injects_header() {
        let template = RequestTemplate::new("GET", "http://127.0.0.1:8088/");
        let target = ParamTarget::new("X-Test", ParamLocation::Header);
        let prepared = prepare(&template, &target, "value").unwrap();
        assert!(prepared
            .headers
            .iter()
            .any(|(key, value)| key == "X-Test" && value == "value"));
    }

    #[test]
    fn injects_path_placeholder() {
        let template = RequestTemplate::new("GET", "http://127.0.0.1:8088/api/users/{id}");
        let target = ParamTarget::new("id", ParamLocation::Path);
        let prepared = prepare(&template, &target, "../admin").unwrap();
        assert!(!prepared.url.contains("{id}"));
        assert!(prepared.url.contains("%2F") || prepared.url.contains("%2f"));
    }
}
