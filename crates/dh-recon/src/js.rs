use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::json;
use swc_common::{sync::Lrc, FileName, SourceMap};
use swc_ecma_ast::*;
use swc_ecma_parser::{lexer::Lexer, EsSyntax, Parser, StringInput, Syntax, TsSyntax};
use swc_ecma_visit::{Visit, VisitWith};

use dh_core::ids::EngagementId;
use dh_core::types::{Lead, LeadKind};

use crate::{build_lead, truncate, LeadSpec};

const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn analyze(
    engagement_id: EngagementId,
    source: &str,
    file: &str,
) -> (Vec<Lead>, Option<String>) {
    if source.len() > MAX_SOURCE_BYTES {
        return (
            regex_fallback(engagement_id, source, file),
            Some(format!(
                "source exceeds the {} byte AST limit",
                MAX_SOURCE_BYTES
            )),
        );
    }

    let cm: Lrc<SourceMap> = Default::default();
    let fm = cm.new_source_file(FileName::Anon.into(), source.to_string());
    let lexer = Lexer::new(
        syntax_for(file),
        EsVersion::Es2022,
        StringInput::from(&*fm),
        None,
    );
    let mut parser = Parser::new_from(lexer);
    match parser.parse_module() {
        Ok(module) => {
            let mut analyzer = JsAnalyzer::new(engagement_id, source, file);
            module.visit_with(&mut analyzer);
            (analyzer.finish(), None)
        }
        Err(error) => (
            regex_fallback(engagement_id, source, file),
            Some(format!("{error:?}")),
        ),
    }
}

fn syntax_for(file: &str) -> Syntax {
    if file.ends_with(".tsx") {
        Syntax::Typescript(TsSyntax {
            tsx: true,
            ..Default::default()
        })
    } else if file.ends_with(".ts") {
        Syntax::Typescript(TsSyntax::default())
    } else {
        Syntax::Es(EsSyntax {
            jsx: true,
            ..Default::default()
        })
    }
}

struct JsAnalyzer<'a> {
    engagement_id: EngagementId,
    source: &'a str,
    file: &'a str,
    leads: Vec<LeadSpec>,
    taint: BTreeMap<String, String>,
    seen: BTreeSet<String>,
}

impl<'a> JsAnalyzer<'a> {
    fn new(engagement_id: EngagementId, source: &'a str, file: &'a str) -> Self {
        Self {
            engagement_id,
            source,
            file,
            leads: Vec::new(),
            taint: BTreeMap::new(),
            seen: BTreeSet::new(),
        }
    }

    fn add(&mut self, spec: LeadSpec) {
        let key = format!("{:?}|{}", spec.kind, spec.value);
        if self.seen.insert(key) {
            self.leads.push(spec);
        }
    }

    fn add_route(&mut self, url: &str, offset: u32, attrs: serde_json::Value, confidence: f32) {
        if !route_candidate(url) {
            return;
        }
        self.add(
            LeadSpec::new(LeadKind::Route, truncate(url, 300), offset, confidence)
                .with_attrs(attrs),
        );
    }

    fn add_param(&mut self, name: &str, offset: u32, route: Option<&str>, location: &str) {
        if name.is_empty() || name.len() > 80 {
            return;
        }
        self.add(
            LeadSpec::new(LeadKind::Param, name, offset, 0.5).with_attrs(json!({
                "location": location,
                "route": route,
            })),
        );
    }

    fn add_secret(&mut self, value: &str, offset: u32, pattern: &str, confidence: f32) {
        if value.is_empty() || value.len() > 300 {
            return;
        }
        self.add(
            LeadSpec::new(LeadKind::Secret, truncate(value, 240), offset, confidence).with_attrs(
                json!({
                    "pattern": pattern,
                    "sensitive": true,
                }),
            ),
        );
    }

    fn add_sink(&mut self, sink: &str, offset: u32, attrs: serde_json::Value) {
        self.add(LeadSpec::new(LeadKind::Sink, sink, offset, 0.6).with_attrs(attrs));
    }

    fn add_taint_flow(&mut self, sink: &str, exprs: &[&Expr], offset: u32) {
        let mut source: Option<String> = None;
        let mut ident: Option<String> = None;
        for expr in exprs {
            let scan = scan_expr(expr);
            if let Some(found) = scan.source {
                source = Some(found);
            }
            if source.is_none() {
                for candidate in scan.idents {
                    if let Some(found) = self.taint.get(&candidate) {
                        source = Some(found.clone());
                        ident = Some(candidate);
                        break;
                    }
                }
            }
        }
        if let Some(source) = source {
            self.add(
                LeadSpec::new(
                    LeadKind::TaintFlow,
                    format!("{source} -> {sink}"),
                    offset,
                    0.8,
                )
                .with_attrs(json!({
                    "source": source,
                    "sink": sink,
                    "ident": ident,
                })),
            );
        }
    }

    fn handle_string(&mut self, value: &str, offset: u32) {
        if route_candidate(value) {
            self.add_route(value, offset, json!({"via": "string"}), 0.6);
        }
        if let Some((pattern, confidence)) = detect_secret(value) {
            self.add_secret(value, offset, pattern, confidence);
        }
        if let Some(tech) = detect_tech(value) {
            self.add(
                LeadSpec::new(LeadKind::Tech, tech, offset, 0.35)
                    .with_attrs(json!({"via": "bundle"})),
            );
        }
    }

    fn handle_call(&mut self, call: &CallExpr) {
        let Some(name) = callee_name(&call.callee) else {
            return;
        };
        let lower = name.to_ascii_lowercase();
        let offset = call.span.lo.0;

        if is_fetch_like(&lower) {
            let (url, method, body_arg) = if lower == "xmlhttprequest.open" {
                (
                    call.args.get(1).and_then(|arg| expr_string(&arg.expr)),
                    call.args
                        .first()
                        .and_then(|arg| expr_string(&arg.expr))
                        .unwrap_or_else(|| "GET".to_string())
                        .to_ascii_uppercase(),
                    None,
                )
            } else if lower == "$.ajax" || lower == "jquery.ajax" {
                let first = call.args.first().map(|arg| arg.expr.as_ref());
                (
                    first.and_then(|expr| object_prop_string(expr, "url")),
                    first
                        .and_then(|expr| object_prop_string(expr, "method"))
                        .unwrap_or_else(|| "GET".to_string())
                        .to_ascii_uppercase(),
                    call.args.first().map(|arg| arg.expr.as_ref()),
                )
            } else {
                (
                    call.args.first().and_then(|arg| expr_string(&arg.expr)),
                    method_from_name(&lower),
                    call.args.get(1).map(|arg| arg.expr.as_ref()),
                )
            };

            if let Some(url) = &url {
                if route_candidate(url) {
                    let method = body_arg
                        .and_then(|body| object_prop_string(body, "method"))
                        .unwrap_or(method)
                        .to_ascii_uppercase();
                    self.add_route(url, offset, json!({"via": name, "method": method}), 0.75);
                    if let Some(body) = body_arg {
                        for key in body_param_keys(&lower, body) {
                            self.add_param(&key, offset, Some(url), "body");
                        }
                        if let Some(headers) = object_prop_value(body, "headers") {
                            self.collect_header_secrets(headers, offset);
                        }
                    }
                }
            }
        }

        if is_storage_write(&lower) {
            if let Some(key) = call.args.first().and_then(|arg| expr_string(&arg.expr)) {
                self.add(
                    LeadSpec::new(LeadKind::Other, format!("storage:{key}"), offset, 0.4)
                        .with_attrs(json!({"via": name, "storage": "browser"})),
                );
            }
        }

        if is_param_writer(&lower, &name) {
            if let Some(key) = call.args.first().and_then(|arg| expr_string(&arg.expr)) {
                self.add_param(&key, offset, None, "query");
            }
        }

        if let Some(sink) = sink_call(&lower) {
            self.add_sink(&sink, offset, json!({"via": name}));
            let args: Vec<&Expr> = call.args.iter().map(|arg| arg.expr.as_ref()).collect();
            self.add_taint_flow(&sink, &args, offset);
        }
    }

    fn collect_header_secrets(&mut self, headers: &Expr, offset: u32) {
        let Expr::Object(object) = strip_expr(headers) else {
            return;
        };
        for prop in &object.props {
            let PropOrSpread::Prop(prop) = prop else {
                continue;
            };
            let Prop::KeyValue(pair) = &**prop else {
                continue;
            };
            let Some(key) = prop_name(&pair.key) else {
                continue;
            };
            if is_sensitive_header(&key) {
                if let Some(value) = expr_string(&pair.value) {
                    self.add_secret(&value, offset, &format!("header:{key}"), 0.8);
                }
            }
        }
    }

    fn finish(self) -> Vec<Lead> {
        self.leads
            .into_iter()
            .map(|spec| build_lead(self.engagement_id, spec, self.source, self.file))
            .collect()
    }
}

impl Visit for JsAnalyzer<'_> {
    fn visit_str(&mut self, node: &Str) {
        let value = node.value.to_string_lossy().into_owned();
        self.handle_string(&value, node.span.lo.0);
    }

    fn visit_tpl(&mut self, node: &Tpl) {
        let value = template_pattern(node);
        self.handle_string(&value, node.span.lo.0);
        node.visit_children_with(self);
    }

    fn visit_call_expr(&mut self, node: &CallExpr) {
        self.handle_call(node);
        node.visit_children_with(self);
    }

    fn visit_var_declarator(&mut self, node: &VarDeclarator) {
        if let Some(init) = &node.init {
            let scan = scan_expr(init);
            let names = pattern_names(&node.name);
            if let Some(source) = scan.source {
                for name in names {
                    self.taint.insert(name, source.clone());
                }
            } else {
                for ident in scan.idents {
                    if let Some(source) = self.taint.get(&ident).cloned() {
                        for name in &names {
                            self.taint.insert(name.clone(), source.clone());
                        }
                    }
                }
            }
        }
        node.visit_children_with(self);
    }

    fn visit_assign_expr(&mut self, node: &AssignExpr) {
        if let Some(name) = assign_ident(&node.left) {
            let scan = scan_expr(&node.right);
            if let Some(source) = scan.source {
                self.taint.insert(name, source);
            } else {
                for ident in scan.idents {
                    if let Some(source) = self.taint.get(&ident).cloned() {
                        self.taint.insert(name.clone(), source);
                        break;
                    }
                }
            }
        }

        if let Some(property) = assign_member_property(&node.left) {
            let offset = node.span.lo.0;
            let lower = property.to_ascii_lowercase();
            if matches!(lower.as_str(), "innerhtml" | "outerhtml" | "srcdoc") {
                self.add_sink(&property, offset, json!({"via": "assignment"}));
                self.add_taint_flow(&property, &[&node.right], offset);
            } else if let Some(path) = assign_member_path(&node.left) {
                let path_lower = path.to_ascii_lowercase();
                if path_lower.contains("location.href")
                    || path_lower == "location"
                    || path_lower.contains("window.location")
                {
                    self.add_sink(
                        "open_redirect",
                        offset,
                        json!({"via": "assignment", "target": path}),
                    );
                    self.add_taint_flow("open_redirect", &[&node.right], offset);
                }
            }
            if lower == "cookie" {
                self.add(
                    LeadSpec::new(LeadKind::Other, "document.cookie write", offset, 0.3)
                        .with_attrs(json!({"via": "assignment"})),
                );
            }
        }

        node.visit_children_with(self);
    }
}

// ---------------------------------------------------------------------------
// Expression scanning and source/sink helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ExprScan {
    idents: BTreeSet<String>,
    source: Option<String>,
}

impl Visit for ExprScan {
    fn visit_ident(&mut self, node: &Ident) {
        self.idents.insert(node.sym.to_string());
    }

    fn visit_member_expr(&mut self, node: &MemberExpr) {
        if let Some(source) = member_source(node) {
            self.source = Some(source);
        }
        node.visit_children_with(self);
    }
}

fn scan_expr(expr: &Expr) -> ExprScan {
    let mut scan = ExprScan::default();
    expr.visit_with(&mut scan);
    scan
}

fn member_source(node: &MemberExpr) -> Option<String> {
    let object = expr_ident_name(&node.obj)?;
    let property = member_prop_name(&node.prop)?;
    let lower_object = object.to_ascii_lowercase();
    let lower_property = property.to_ascii_lowercase();
    match (lower_object.as_str(), lower_property.as_str()) {
        ("location", "search") => Some("location.search".to_string()),
        ("location", "hash") => Some("location.hash".to_string()),
        ("document", "cookie") => Some("document.cookie".to_string()),
        ("document", "referrer") => Some("document.referrer".to_string()),
        ("window", "name") => Some("window.name".to_string()),
        ("localstorage", _) => Some(format!("localStorage.{property}")),
        ("sessionstorage", _) => Some(format!("sessionStorage.{property}")),
        ("event", "data") | ("e", "data") => Some("postMessage.data".to_string()),
        _ => None,
    }
}

fn callee_name(callee: &Callee) -> Option<String> {
    match callee {
        Callee::Expr(expr) => expr_name(expr),
        _ => None,
    }
}

fn expr_name(expr: &Expr) -> Option<String> {
    match strip_expr(expr) {
        Expr::Ident(ident) => Some(ident.sym.to_string()),
        Expr::Member(member) => {
            let object = expr_name(&member.obj)?;
            let property = member_prop_name(&member.prop)?;
            Some(format!("{object}.{property}"))
        }
        Expr::Paren(paren) => expr_name(&paren.expr),
        _ => None,
    }
}

fn expr_ident_name(expr: &Expr) -> Option<String> {
    match strip_expr(expr) {
        Expr::Ident(ident) => Some(ident.sym.to_string()),
        Expr::Paren(paren) => expr_ident_name(&paren.expr),
        _ => None,
    }
}

fn member_prop_name(prop: &MemberProp) -> Option<String> {
    match prop {
        MemberProp::Ident(ident) => Some(ident.sym.to_string()),
        MemberProp::Computed(computed) => expr_string(&computed.expr),
        _ => None,
    }
}

fn expr_string(expr: &Expr) -> Option<String> {
    match strip_expr(expr) {
        Expr::Lit(Lit::Str(text)) => Some(text.value.to_string_lossy().into_owned()),
        Expr::Tpl(template) => Some(template_pattern(template)),
        Expr::Bin(binary) if binary.op == BinaryOp::Add => {
            let left = expr_string(&binary.left);
            let right = expr_string(&binary.right);
            match (left, right) {
                (Some(left), Some(right)) => Some(format!("{left}{right}")),
                (Some(left), None) => Some(format!("{left}{{param}}")),
                (None, Some(right)) => Some(format!("{{param}}{right}")),
                (None, None) => None,
            }
        }
        _ => None,
    }
}

fn strip_expr(mut expr: &Expr) -> &Expr {
    loop {
        expr = match expr {
            Expr::Paren(paren) => &paren.expr,
            Expr::TsAs(cast) => &cast.expr,
            Expr::TsNonNull(cast) => &cast.expr,
            Expr::TsConstAssertion(cast) => &cast.expr,
            Expr::TsTypeAssertion(cast) => &cast.expr,
            Expr::TsInstantiation(cast) => &cast.expr,
            other => return other,
        };
    }
}

fn template_pattern(template: &Tpl) -> String {
    let mut out = String::new();
    for (index, quasi) in template.quasis.iter().enumerate() {
        out.push_str(quasi.raw.as_ref());
        if index < template.exprs.len() {
            out.push_str("{param}");
        }
    }
    out
}

fn pattern_names(pattern: &Pat) -> Vec<String> {
    match pattern {
        Pat::Ident(binding) => vec![binding.id.sym.to_string()],
        Pat::Array(array) => array
            .elems
            .iter()
            .flatten()
            .flat_map(pattern_names)
            .collect(),
        Pat::Object(object) => object
            .props
            .iter()
            .flat_map(|prop| match prop {
                ObjectPatProp::KeyValue(pair) => pattern_names(&pair.value),
                ObjectPatProp::Assign(assign) => vec![assign.key.sym.to_string()],
                ObjectPatProp::Rest(rest) => pattern_names(&rest.arg),
            })
            .collect(),
        Pat::Assign(assign) => pattern_names(&assign.left),
        Pat::Rest(rest) => pattern_names(&rest.arg),
        _ => Vec::new(),
    }
}

fn assign_ident(target: &AssignTarget) -> Option<String> {
    match target {
        AssignTarget::Simple(SimpleAssignTarget::Ident(binding)) => {
            Some(binding.id.sym.to_string())
        }
        _ => None,
    }
}

fn assign_member_property(target: &AssignTarget) -> Option<String> {
    match target {
        AssignTarget::Simple(SimpleAssignTarget::Member(member)) => member_prop_name(&member.prop),
        _ => None,
    }
}

fn assign_member_path(target: &AssignTarget) -> Option<String> {
    match target {
        AssignTarget::Simple(SimpleAssignTarget::Member(member)) => {
            let object = expr_name(&member.obj).unwrap_or_else(|| "{expr}".to_string());
            let property = member_prop_name(&member.prop).unwrap_or_else(|| "{prop}".to_string());
            Some(format!("{object}.{property}"))
        }
        _ => None,
    }
}

fn object_prop_value<'a>(expr: &'a Expr, key: &str) -> Option<&'a Expr> {
    let Expr::Object(object) = strip_expr(expr) else {
        return None;
    };
    for prop in &object.props {
        let PropOrSpread::Prop(prop) = prop else {
            continue;
        };
        let Prop::KeyValue(pair) = &**prop else {
            continue;
        };
        if prop_name(&pair.key).as_deref() == Some(key) {
            return Some(&pair.value);
        }
    }
    None
}

fn object_prop_string(expr: &Expr, key: &str) -> Option<String> {
    object_prop_value(expr, key).and_then(expr_string)
}

fn body_param_keys(call_name: &str, body: &Expr) -> Vec<String> {
    if call_name.starts_with("axios.post")
        || call_name.starts_with("axios.put")
        || call_name.starts_with("axios.patch")
    {
        return object_keys(body);
    }
    let property = if call_name == "fetch" {
        "body"
    } else if call_name == "axios" || call_name == "$.ajax" || call_name == "jquery.ajax" {
        "data"
    } else {
        return Vec::new();
    };
    let Some(value) = object_prop_value(body, property) else {
        return Vec::new();
    };
    match strip_expr(value) {
        Expr::Object(_) => object_keys(value),
        Expr::Call(call) => {
            if callee_name(&call.callee).as_deref() == Some("JSON.stringify") {
                call.args
                    .first()
                    .map(|arg| object_keys(&arg.expr))
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        Expr::Lit(Lit::Str(text)) => {
            let raw = text.value.to_string_lossy();
            serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|value| {
                    value
                        .as_object()
                        .map(|object| object.keys().cloned().collect())
                })
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

fn object_keys(expr: &Expr) -> Vec<String> {
    let Expr::Object(object) = strip_expr(expr) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for prop in &object.props {
        let PropOrSpread::Prop(prop) = prop else {
            continue;
        };
        match &**prop {
            Prop::KeyValue(pair) => {
                if let Some(key) = prop_name(&pair.key) {
                    keys.push(key);
                }
            }
            Prop::Shorthand(ident) => keys.push(ident.sym.to_string()),
            _ => {}
        }
    }
    keys
}

fn prop_name(name: &PropName) -> Option<String> {
    match name {
        PropName::Ident(ident) => Some(ident.sym.to_string()),
        PropName::Str(text) => Some(text.value.to_string_lossy().into_owned()),
        PropName::Num(number) => Some(number.value.to_string()),
        PropName::Computed(computed) => expr_string(&computed.expr),
        _ => None,
    }
}

fn is_fetch_like(name: &str) -> bool {
    name == "fetch"
        || name == "axios"
        || name.starts_with("axios.")
        || name == "$.ajax"
        || name == "jquery.ajax"
        || name == "xmlhttprequest.open"
        || name == "navigator.sendbeacon"
}

fn method_from_name(name: &str) -> String {
    if name.contains(".post") {
        "POST".to_string()
    } else if name.contains(".put") {
        "PUT".to_string()
    } else if name.contains(".patch") {
        "PATCH".to_string()
    } else if name.contains(".delete") {
        "DELETE".to_string()
    } else {
        "GET".to_string()
    }
}

fn is_storage_write(name: &str) -> bool {
    name.ends_with(".setitem")
        && (name.starts_with("localstorage.") || name.starts_with("sessionstorage."))
}

fn is_param_writer(name: &str, raw: &str) -> bool {
    (name.ends_with(".set") || name.ends_with(".append"))
        && (raw.to_ascii_lowercase().contains("params")
            || raw.to_ascii_lowercase().contains("form"))
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "cookie" | "x-api-key" | "api-key" | "x-auth-token" | "token"
    )
}

fn sink_call(name: &str) -> Option<String> {
    match name {
        "eval" | "function" | "execscript" => Some("eval".to_string()),
        "document.write" | "document.writeln" => Some("document.write".to_string()),
        "settimeout" | "setinterval" => Some(name.to_string()),
        "location.assign" | "location.replace" | "window.open" => Some("open_redirect".to_string()),
        _ if name.ends_with(".insertadjacenthtml") => Some("insertAdjacentHTML".to_string()),
        _ if name.ends_with(".setattribute") => Some("setAttribute".to_string()),
        _ if name.ends_with(".html") && (name.starts_with('$') || name.starts_with("jquery")) => {
            Some("jquery.html".to_string())
        }
        _ => None,
    }
}

fn route_candidate(value: &str) -> bool {
    let value = value.trim();
    if value.len() < 2 || value.len() > 300 {
        return false;
    }
    if value.chars().any(|ch| ch.is_whitespace()) {
        return false;
    }
    (value.starts_with('/')
        || value.starts_with("http://")
        || value.starts_with("https://")
        || value.starts_with("./")
        || value.starts_with("../")
        || value.contains("/api/"))
        && !value.contains('\n')
}

fn detect_tech(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    for tech in [
        "react", "vue", "angular", "jquery", "axios", "next.js", "nuxt", "svelte", "express",
    ] {
        if lower == tech || lower.contains(&format!("{tech}@")) {
            return Some(tech.to_string());
        }
    }
    None
}

fn detect_secret(value: &str) -> Option<(&'static str, f32)> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            ),
            ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
            ("google_api_key", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            (
                "generic_secret",
                r#"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*["'][A-Za-z0-9_\-]{12,}["']"#,
            ),
        ]
        .into_iter()
        .map(|(name, pattern)| (name, Regex::new(pattern).expect("static secret regex")))
        .collect()
    });

    for (name, regex) in patterns {
        if regex.is_match(value) {
            let confidence = match *name {
                "jwt" | "aws_access_key" | "github_token" | "private_key" => 0.9,
                "generic_secret" => 0.75,
                _ => 0.8,
            };
            return Some((name, confidence));
        }
    }

    if value.len() >= 24
        && value.len() <= 200
        && value.chars().any(|ch| ch.is_ascii_digit())
        && value.chars().any(|ch| ch.is_ascii_alphabetic())
        && shannon_entropy(value) > 4.2
    {
        return Some(("high_entropy", 0.45));
    }
    None
}

fn shannon_entropy(value: &str) -> f32 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = BTreeMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0_u32) += 1;
    }
    let total = value.chars().count() as f32;
    counts
        .values()
        .map(|count| {
            let probability = *count as f32 / total;
            -probability * probability.log2()
        })
        .sum()
}

fn regex_fallback(engagement_id: EngagementId, source: &str, file: &str) -> Vec<Lead> {
    static STRING_RE: OnceLock<Regex> = OnceLock::new();
    let string_regex = STRING_RE.get_or_init(|| {
        Regex::new(r#"(?s)["']([^"'\r\n]{2,300})["']"#).expect("static string regex")
    });
    let mut specs: Vec<LeadSpec> = Vec::new();
    let mut seen = BTreeSet::new();
    for found in string_regex.find_iter(source) {
        let Some(capture) = string_regex.captures(found.as_str()) else {
            continue;
        };
        let Some(value) = capture.get(1) else {
            continue;
        };
        let value = value.as_str();
        let offset = found.start() as u32;
        if route_candidate(value) && seen.insert(format!("route:{value}")) {
            specs.push(
                LeadSpec::new(LeadKind::Route, value.to_string(), offset, 0.45)
                    .with_attrs(json!({"via": "regex_fallback"})),
            );
        }
        if let Some((pattern, confidence)) = detect_secret(value) {
            if seen.insert(format!("secret:{value}")) {
                specs.push(
                    LeadSpec::new(LeadKind::Secret, truncate(value, 240), offset, confidence)
                        .with_attrs(json!({"pattern": pattern, "sensitive": true})),
                );
            }
        }
    }
    specs
        .into_iter()
        .map(|spec| build_lead(engagement_id, spec, source, file))
        .collect()
}
