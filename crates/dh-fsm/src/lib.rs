//! Finite-state-machine exploration with deterministic invariant checks.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::scope::{Scope, ScopeError};
use dh_core::CoreError;

#[derive(Debug, Error)]
pub enum FsmError {
    #[error("http error: {0}")]
    Http(String),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("invalid model: {0}")]
    Invalid(String),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsmModel {
    pub name: String,
    pub base_url: String,
    pub state_url: String,
    #[serde(default)]
    pub reset_url: Option<String>,
    pub initial_state: String,
    #[serde(default = "default_depth")]
    pub max_depth: usize,
    #[serde(default = "default_sequences")]
    pub max_sequences: usize,
    #[serde(default = "default_requests")]
    pub max_requests: usize,
    pub actions: BTreeMap<String, FsmAction>,
    #[serde(default)]
    pub transitions: Vec<Transition>,
    #[serde(default)]
    pub invariants: Vec<Invariant>,
}

fn default_depth() -> usize {
    3
}
fn default_sequences() -> usize {
    60
}
fn default_requests() -> usize {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsmAction {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transition {
    pub from: String,
    pub action: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invariant {
    pub name: String,
    pub path: String,
    pub op: InvariantOp,
    pub value: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InvariantOp {
    Eq,
    Ne,
    Ge,
    Le,
    Gt,
    Lt,
}

impl InvariantOp {
    fn holds(self, actual: i64, expected: i64) -> bool {
        match self {
            InvariantOp::Eq => actual == expected,
            InvariantOp::Ne => actual != expected,
            InvariantOp::Ge => actual >= expected,
            InvariantOp::Le => actual <= expected,
            InvariantOp::Gt => actual > expected,
            InvariantOp::Lt => actual < expected,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FsmViolation {
    pub invariant: String,
    pub witness: Vec<String>,
    pub state: Value,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FsmReport {
    pub model: String,
    pub sequences_explored: usize,
    pub requests: usize,
    pub violations: Vec<FsmViolation>,
    pub violated: bool,
    pub elapsed_ms: u64,
    pub notes: Vec<String>,
}

impl FsmReport {
    pub fn summary(&self) -> String {
        let mut text = format!(
            "fsm {}: {} sequences, {} requests, {}ms\n",
            self.model, self.sequences_explored, self.requests, self.elapsed_ms
        );
        for violation in &self.violations {
            text.push_str(&format!(
                "- VIOLATION {} via [{}]: {}\n",
                violation.invariant,
                violation.witness.join(" -> "),
                violation.detail
            ));
        }
        if self.violations.is_empty() {
            text.push_str("no invariant violation observed\n");
        }
        text
    }
}

pub struct FsmEngine {
    scope: Arc<Scope>,
    budget: Arc<BudgetTracker>,
    client: reqwest::Client,
}

impl FsmEngine {
    pub fn new(scope: Arc<Scope>, budget: Arc<BudgetTracker>) -> Result<Self, FsmError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| FsmError::Http(error.to_string()))?;
        Ok(Self {
            scope,
            budget,
            client,
        })
    }

    pub async fn run(&self, model: &FsmModel) -> Result<FsmReport, FsmError> {
        let started = Instant::now();
        Url::parse(&model.base_url)
            .map_err(|error| FsmError::Invalid(format!("base_url: {error}")))?;
        if model.actions.is_empty() {
            return Err(FsmError::Invalid("model has no actions".to_string()));
        }

        let actions: Vec<String> = model.actions.keys().cloned().collect();
        let sequences = enumerate_sequences(&actions, model.max_depth, model.max_sequences);
        let mut violations = Vec::new();
        let mut seen_violations = std::collections::BTreeSet::new();
        let mut notes = Vec::new();
        let mut requests = 0_usize;
        let mut explored = 0_usize;

        for sequence in &sequences {
            if requests >= model.max_requests {
                notes.push("request limit reached".to_string());
                break;
            }
            if let Some(reset_url) = &model.reset_url {
                self.simple_request(&model.base_url, "POST", reset_url, &[], None)
                    .await?;
                requests += 1;
            }
            let mut state = self.fetch_state(model).await?;
            requests += 1;
            if let Some((invariant, detail)) = check_invariants(&model.invariants, &state) {
                if seen_violations.insert(invariant.name.clone()) {
                    violations.push(FsmViolation {
                        invariant: invariant.name.clone(),
                        witness: Vec::new(),
                        state,
                        detail,
                    });
                }
                break;
            }

            let mut model_state = model.initial_state.clone();
            let mut witness = Vec::new();
            explored += 1;
            for action_name in sequence {
                if requests >= model.max_requests {
                    break;
                }
                let Some(action) = model.actions.get(action_name) else {
                    continue;
                };
                witness.push(action_name.clone());
                self.execute_action(&model.base_url, action).await?;
                requests += 1;
                if let Some(transition) = model.transitions.iter().find(|transition| {
                    transition.from == model_state && transition.action == *action_name
                }) {
                    model_state = transition.to.clone();
                }
                state = self.fetch_state(model).await?;
                requests += 1;
                if let Some((invariant, detail)) = check_invariants(&model.invariants, &state) {
                    if seen_violations.insert(invariant.name.clone()) {
                        violations.push(FsmViolation {
                            invariant: invariant.name.clone(),
                            witness: witness.clone(),
                            state: state.clone(),
                            detail,
                        });
                    }
                    break;
                }
            }
        }

        Ok(FsmReport {
            model: model.name.clone(),
            sequences_explored: explored,
            requests,
            violated: !violations.is_empty(),
            violations,
            elapsed_ms: started.elapsed().as_millis() as u64,
            notes,
        })
    }

    async fn execute_action(&self, base: &str, action: &FsmAction) -> Result<u16, FsmError> {
        let method = reqwest::Method::from_bytes(action.method.as_bytes())
            .map_err(|error| FsmError::Invalid(format!("method: {error}")))?;
        let (status, _body) = self
            .request(
                base,
                method,
                &action.url,
                &action.headers,
                action.body.as_deref(),
            )
            .await?;
        Ok(status)
    }

    async fn fetch_state(&self, model: &FsmModel) -> Result<Value, FsmError> {
        let (status, body) = self
            .request(
                &model.base_url,
                reqwest::Method::GET,
                &model.state_url,
                &[],
                None,
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(FsmError::Http(format!("state endpoint returned {status}")));
        }
        Ok(serde_json::from_str(&body)?)
    }

    async fn simple_request(
        &self,
        base: &str,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<u16, FsmError> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|error| FsmError::Invalid(format!("method: {error}")))?;
        let (status, _body) = self.request(base, method, path, headers, body).await?;
        Ok(status)
    }

    async fn request(
        &self,
        base: &str,
        method: reqwest::Method,
        path: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<(u16, String), FsmError> {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            Url::parse(path).map_err(|error| FsmError::Invalid(error.to_string()))?
        } else {
            Url::parse(base)
                .map_err(|error| FsmError::Invalid(error.to_string()))?
                .join(path)
                .map_err(|error| FsmError::Invalid(error.to_string()))?
        };
        self.scope.check_url(&url)?;
        let host = url
            .host_str()
            .ok_or_else(|| FsmError::Invalid("URL has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let ips: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| FsmError::Http(format!("DNS: {error}")))?
            .map(|socket| socket.ip())
            .collect();
        self.scope.check_resolved(&host, &ips)?;
        self.budget.try_consume_requests(1)?;

        let mut builder = self.client.request(method, url);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = body {
            builder = builder.body(body.to_string());
        }
        let response = builder
            .send()
            .await
            .map_err(|error| FsmError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        Ok((status, text))
    }
}

fn enumerate_sequences(actions: &[String], max_depth: usize, max: usize) -> Vec<Vec<String>> {
    let mut output = Vec::new();
    let mut frontier = vec![Vec::new()];
    for _ in 0..max_depth.max(1) {
        let mut next = Vec::new();
        for prefix in &frontier {
            for action in actions {
                let mut sequence = prefix.clone();
                sequence.push(action.clone());
                output.push(sequence.clone());
                next.push(sequence);
                if output.len() >= max {
                    return output;
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    output
}

fn check_invariants<'a>(
    invariants: &'a [Invariant],
    state: &Value,
) -> Option<(&'a Invariant, String)> {
    for invariant in invariants {
        let Some(value) = resolve_path(state, &invariant.path) else {
            continue;
        };
        let Some(actual) = value.as_i64() else {
            continue;
        };
        if !invariant.op.holds(actual, invariant.value) {
            return Some((
                invariant,
                format!(
                    "{} expected {:?} {} (actual {})",
                    invariant.path, invariant.op, invariant.value, actual
                ),
            ));
        }
    }
    None
}

fn resolve_path<'a>(state: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = state;
    for part in path.split('.').filter(|part| !part.is_empty()) {
        current = current.get(part)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invariant_check_detects_negative_total() {
        let invariants = vec![Invariant {
            name: "total_non_negative".to_string(),
            path: "total".to_string(),
            op: InvariantOp::Ge,
            value: 0,
        }];
        assert!(check_invariants(&invariants, &json!({"total": 10})).is_none());
        let (invariant, detail) =
            check_invariants(&invariants, &json!({"total": -10})).expect("violation");
        assert_eq!(invariant.name, "total_non_negative");
        assert!(detail.contains("-10"));
    }

    #[test]
    fn sequence_enumeration_is_bounded() {
        let actions = vec!["a".to_string(), "b".to_string()];
        let sequences = enumerate_sequences(&actions, 2, 10);
        assert_eq!(sequences.len(), 6);
        assert!(!sequences.is_empty());
    }
}
