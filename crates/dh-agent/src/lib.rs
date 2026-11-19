//! Thin LLM agent loop with strict tool and budget enforcement.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::warn;

use dh_core::ids::{AgentSessionId, FindingId};
use dh_core::CoreError;
use dh_distill::redact::redact;
use dh_llm::{estimate_tokens, ChatRequest, ContextWindow, Llm, LlmError, Message, Usage};
use dh_store::{Store, StoreError};
use dh_tools::{ToolContext, ToolError, ToolOutput, ToolRegistry};

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("llm error: {0}")]
    Llm(#[from] LlmError),

    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("tool error: {0}")]
    Tool(#[from] ToolError),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("agent cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSpec {
    pub name: String,
    pub role: String,
    pub system_prompt: String,
    pub tool_names: Vec<String>,
    pub max_steps: u32,
    pub max_context_tokens: u64,
}

impl AgentSpec {
    pub fn new(
        name: impl Into<String>,
        role: impl Into<String>,
        system_prompt: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            role: role.into(),
            system_prompt: system_prompt.into(),
            tool_names: Vec::new(),
            max_steps: 20,
            max_context_tokens: 128_000,
        }
    }

    pub fn with_tools(mut self, tool_names: &[&str]) -> Self {
        self.tool_names = tool_names.iter().map(|name| (*name).to_string()).collect();
        self
    }

    pub fn with_max_steps(mut self, max_steps: u32) -> Self {
        self.max_steps = max_steps;
        self
    }

    pub fn with_context_tokens(mut self, tokens: u64) -> Self {
        self.max_context_tokens = tokens;
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentOutcome {
    pub session_id: AgentSessionId,
    pub summary: String,
    pub steps: u32,
    pub usage: Usage,
    pub finished: bool,
    pub finding_ids: Vec<FindingId>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    Started {
        agent: String,
        role: String,
        mission: String,
    },
    Thinking {
        agent: String,
        step: u32,
    },
    ToolCall {
        agent: String,
        tool: String,
        arguments: String,
    },
    ToolResult {
        agent: String,
        tool: String,
        ok: bool,
        summary: String,
    },
    ApprovalRequired {
        agent: String,
        tool: String,
        reason: String,
    },
    Finished {
        agent: String,
        summary: String,
        steps: u32,
    },
    Error {
        agent: String,
        message: String,
    },
}

pub struct AgentRuntime {
    llm: Arc<dyn Llm>,
    tools: Arc<ToolRegistry>,
    store: Arc<Store>,
    events: Option<broadcast::Sender<AgentEvent>>,
}

impl AgentRuntime {
    pub fn new(llm: Arc<dyn Llm>, tools: Arc<ToolRegistry>, store: Arc<Store>) -> Self {
        Self {
            llm,
            tools,
            store,
            events: None,
        }
    }

    pub fn with_events(mut self, events: broadcast::Sender<AgentEvent>) -> Self {
        self.events = Some(events);
        self
    }

    fn emit(&self, event: AgentEvent) {
        if let Some(sender) = &self.events {
            let _ = sender.send(event);
        }
    }

    pub async fn run(
        &self,
        spec: &AgentSpec,
        ctx: &ToolContext,
        mission: &str,
    ) -> Result<AgentOutcome, AgentError> {
        let session_id =
            self.store
                .create_agent_session(ctx.engagement_id, &spec.name, &spec.role, mission)?;
        self.emit(AgentEvent::Started {
            agent: spec.name.clone(),
            role: spec.role.clone(),
            mission: mission.to_string(),
        });
        self.store.append_event(
            ctx.engagement_id,
            &spec.name,
            "agent_started",
            &json!({"role": spec.role, "mission": mission}),
        )?;

        let registry = self.tools.subset(&spec.tool_names);
        let tool_specs: Vec<dh_llm::ToolSpec> = registry
            .specs()
            .into_iter()
            .map(|schema| dh_llm::ToolSpec {
                name: schema.name,
                description: schema.description,
                parameters: schema.parameters,
            })
            .collect();

        let mut window = ContextWindow::new(spec.max_context_tokens.max(2_048));
        window.push(Message::system(spec.system_prompt.clone()));
        window.push(Message::user(mission.to_string()));

        match self
            .run_loop(spec, ctx, session_id, &registry, tool_specs, window)
            .await
        {
            Ok((summary, steps, finished, usage, finding_ids)) => {
                self.store.finish_agent_session(
                    session_id,
                    "completed",
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    0.0,
                )?;
                self.store.append_event(
                    ctx.engagement_id,
                    &spec.name,
                    "agent_finished",
                    &json!({"summary": summary, "steps": steps, "finished": finished}),
                )?;
                self.emit(AgentEvent::Finished {
                    agent: spec.name.clone(),
                    summary: truncate(&summary, 500),
                    steps,
                });
                Ok(AgentOutcome {
                    session_id,
                    summary,
                    steps,
                    usage,
                    finished,
                    finding_ids,
                })
            }
            Err(error) => {
                self.store
                    .finish_agent_session(session_id, "failed", 0, 0, 0.0)
                    .ok();
                self.store
                    .append_event(
                        ctx.engagement_id,
                        &spec.name,
                        "agent_error",
                        &json!({"message": error.to_string()}),
                    )
                    .ok();
                self.emit(AgentEvent::Error {
                    agent: spec.name.clone(),
                    message: error.to_string(),
                });
                Err(error)
            }
        }
    }

    async fn run_loop(
        &self,
        spec: &AgentSpec,
        ctx: &ToolContext,
        session_id: AgentSessionId,
        registry: &ToolRegistry,
        tool_specs: Vec<dh_llm::ToolSpec>,
        mut window: ContextWindow,
    ) -> Result<(String, u32, bool, Usage, Vec<FindingId>), AgentError> {
        let mut usage = Usage::default();
        let mut finding_ids: Vec<FindingId> = Vec::new();
        let mut last_step = 0;
        let mut nudges = 0;

        for step in 1..=spec.max_steps {
            ctx.ensure_active()?;
            ctx.budget.try_step()?;
            window.compact_to_fit();
            last_step = step;
            // Periodic checkpoint keeps the goal and session state visible
            // even after the context window compacts earlier observations.
            if step > 1 && step % 6 == 0 {
                let endpoints = ctx
                    .store
                    .list_endpoints(ctx.engagement_id)
                    .map(|items| items.len())
                    .unwrap_or(0);
                let findings = ctx
                    .store
                    .list_findings(ctx.engagement_id)
                    .map(|items| items.len())
                    .unwrap_or(0);
                let cookies = ctx
                    .cookies
                    .lock()
                    .ok()
                    .map(|jar| {
                        jar.iter()
                            .map(|(key, value)| format!("{key}={value}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default();
                window.push(Message::user(format!(
                    "[state] step {step}/{max}: {endpoints} endpoints, {findings} findings, cookies=[{}]. \
                     Continue exploiting; only the finish tool completes the task.",
                    truncate(&cookies, 600),
                    max = spec.max_steps
                )));
            }
            self.emit(AgentEvent::Thinking {
                agent: spec.name.clone(),
                step,
            });

            let request = ChatRequest {
                model: String::new(),
                messages: window.messages().to_vec(),
                tools: tool_specs.clone(),
                temperature: 0.3,
                max_tokens: 8192,
                stream: false,
            };
            let response = self.llm.chat(request).await?;
            let turn_tokens = if response.usage.total_tokens > 0 {
                response.usage.total_tokens
            } else {
                estimate_tokens(&response.content)
                    + response
                        .tool_calls
                        .iter()
                        .map(|call| estimate_tokens(&call.arguments) + estimate_tokens(&call.name))
                        .sum::<u64>()
            };
            ctx.budget.try_consume_tokens(turn_tokens)?;
            usage.add(response.usage);

            let tool_calls = response.tool_calls.clone();
            let content = response.content.clone();
            window.push(Message::assistant_tool_calls(
                content.clone(),
                tool_calls.clone(),
            ));
            let tool_calls_json = if tool_calls.is_empty() {
                None
            } else {
                Some(serde_json::to_value(&tool_calls)?)
            };
            self.store.append_message(
                session_id,
                "assistant",
                &content,
                tool_calls_json.as_ref(),
                estimate_tokens(&content) as u32,
            )?;

            if tool_calls.is_empty() {
                if nudges < 3 {
                    nudges += 1;
                    window.push(Message::user(
                        "You stopped without calling `finish`. Do not end the task: call a tool now \
                         (http_request, http_batch, list_endpoints, or shell) to test the next \
                         concrete hypothesis. Only `finish` completes the task."
                            .to_string(),
                    ));
                    continue;
                }
                // The model returned empty turns repeatedly. Re-seed it with a
                // fresh endpoint/cookie snapshot instead of ending the run.
                let call = dh_llm::ToolCall::new(
                    format!("auto-list-{step}"),
                    "list_endpoints",
                    "{}",
                );
                window.push(Message::assistant_tool_calls(
                    String::new(),
                    vec![call.clone()],
                ));
                if let Some(tool) = registry.get("list_endpoints") {
                    match tool.call(ctx, json!({})).await {
                        Ok(output) => {
                            let payload = json!({
                                "ok": true,
                                "summary": truncate(&output.summary, 2000),
                                "data": compact_value(&output.data, 0),
                            });
                            window.push(Message::tool(
                                &call.id,
                                truncate(&serde_json::to_string(&payload)?, 10_000),
                            ));
                        }
                        Err(error) => {
                            window.push(Message::tool(
                                &call.id,
                                format!("list_endpoints failed: {error}"),
                            ));
                        }
                    }
                }
                nudges = 0;
                continue;
            }

            for call in tool_calls {
                self.emit(AgentEvent::ToolCall {
                    agent: spec.name.clone(),
                    tool: call.name.clone(),
                    arguments: truncate(&redact(&call.arguments), 1200),
                });
                self.store.append_event(
                    ctx.engagement_id,
                    &spec.name,
                    "tool_call",
                    &json!({
                        "tool": call.name,
                        "arguments": truncate(&redact(&call.arguments), 2000),
                    }),
                )?;

                let parsed_args = call.parsed_arguments();
                let (output, ok, error_message) = match parsed_args {
                    Ok(args) => match registry.get(&call.name) {
                        Some(tool) => match tool.call(ctx, args).await {
                            Ok(output) => (output, true, None),
                            Err(error) => {
                                if let ToolError::ApprovalRequired(reason) = &error {
                                    self.emit(AgentEvent::ApprovalRequired {
                                        agent: spec.name.clone(),
                                        tool: call.name.clone(),
                                        reason: reason.clone(),
                                    });
                                }
                                (
                                    ToolOutput::ok(
                                        format!("tool error: {error}"),
                                        json!({"error": error.to_string()}),
                                    ),
                                    false,
                                    Some(error.to_string()),
                                )
                            }
                        },
                        None => (
                            ToolOutput::ok(
                                format!("unknown tool: {}", call.name),
                                json!({"error": "unknown_tool"}),
                            ),
                            false,
                            Some(format!("unknown tool: {}", call.name)),
                        ),
                    },
                    Err(error) => (
                        ToolOutput::ok(
                            format!("invalid tool arguments: {error}"),
                            json!({"error": "invalid_arguments"}),
                        ),
                        false,
                        Some(format!("invalid tool arguments: {error}")),
                    ),
                };

                let payload = json!({
                    "ok": ok,
                    "summary": truncate(&output.summary, 3000),
                    "data": compact_value(&output.data, 0),
                    "evidence": output.evidence.as_ref().map(|evidence| json!({
                        "path": evidence.path,
                        "sha256": evidence.sha256,
                    })),
                    "error": error_message,
                });
                let tool_content = truncate(&serde_json::to_string(&payload)?, 12_000);
                window.push(Message::tool(&call.id, tool_content.clone()));
                self.store.append_message(
                    session_id,
                    "tool",
                    &tool_content,
                    None,
                    estimate_tokens(&tool_content) as u32,
                )?;
                self.store.append_event(
                    ctx.engagement_id,
                    &spec.name,
                    "tool_result",
                    &json!({
                        "tool": call.name,
                        "ok": ok,
                        "summary": truncate(&output.summary, 600),
                    }),
                )?;
                self.emit(AgentEvent::ToolResult {
                    agent: spec.name.clone(),
                    tool: call.name.clone(),
                    ok,
                    summary: truncate(&output.summary, 500),
                });

                if let Some(raw) = output.data.get("finding_id").and_then(Value::as_str) {
                    if let Ok(id) = raw.parse::<FindingId>() {
                        if !finding_ids.contains(&id) {
                            finding_ids.push(id);
                        }
                    }
                }

                if output.finish {
                    return Ok((output.summary, step, true, usage, finding_ids));
                }
            }
        }

        warn!(agent = %spec.name, steps = last_step, "agent reached max steps");
        Ok((
            format!("max steps reached ({last_step}) without a finish call"),
            last_step,
            false,
            usage,
            finding_ids,
        ))
    }
}

fn compact_value(value: &Value, depth: usize) -> Value {
    if depth > 6 {
        return Value::String("...".to_string());
    }
    match value {
        Value::String(text) => Value::String(truncate(text, 1_200)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(30)
                .map(|item| compact_value(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .take(40)
                .map(|(key, value)| (key.clone(), compact_value(value, depth + 1)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::path::PathBuf;

    use dh_core::budget::{BudgetLimits, BudgetTracker};
    use dh_core::ids::EngagementId;
    use dh_core::scope::Scope;
    use dh_core::types::{Engagement, Phase, RunMode, RunStatus};
    use dh_distill::Distiller;
    use dh_exec::{LocalExecutor, RateLimiter};
    use dh_llm::{ChatResponse, MockLlm, ToolCall};
    use dh_tools::{HttpClient, ToolRegistry};
    use tokio_util::sync::CancellationToken;

    fn temp_db() -> (Arc<Store>, PathBuf) {
        let path = std::env::temp_dir().join(format!("deadhand-agent-{}.db", uuid::Uuid::new_v4()));
        let store = Store::open(&path).expect("open store");
        (Arc::new(store), path)
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    fn test_context(store: Arc<Store>, engagement_id: EngagementId) -> ToolContext {
        let evidence_dir =
            std::env::temp_dir().join(format!("deadhand-agent-evidence-{}", uuid::Uuid::new_v4()));
        ToolContext {
            engagement_id,
            agent: "test-agent".to_string(),
            scope: Arc::new(Scope::from_strings(&["http://127.0.0.1:8088"]).expect("scope")),
            store,
            executor: Arc::new(LocalExecutor::new(64 * 1024)),
            limiter: Arc::new(RateLimiter::new(0)),
            http: HttpClient::new().expect("http client"),
            distiller: Arc::new(Distiller::new()),
            evidence_dir,
            budget: Arc::new(BudgetTracker::new(BudgetLimits::default())),
            cancel: CancellationToken::new(),
            mode: RunMode::Auto,
            max_body_bytes: 1_000_000,
            fuzz: dh_core::config::FuzzConfig::default(),
            oob: None,
            cookies: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    fn seed_engagement(store: &Store) -> EngagementId {
        let id = EngagementId::new();
        let now = Utc::now();
        store
            .insert_engagement(&Engagement {
                id,
                name: "agent-test".to_string(),
                target: "http://127.0.0.1:8088".to_string(),
                scope: Scope::from_strings(&["http://127.0.0.1:8088"]).unwrap(),
                mode: RunMode::Auto,
                phase: Phase::Recon,
                status: RunStatus::Running,
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        id
    }

    #[tokio::test]
    async fn agent_executes_tool_calls_and_finishes() {
        let (store, path) = temp_db();
        let engagement_id = seed_engagement(&store);
        let ctx = test_context(store.clone(), engagement_id);
        let mock = Arc::new(MockLlm::new(vec![
            ChatResponse {
                tool_calls: vec![ToolCall::new(
                    "call_1",
                    "graph_note",
                    r#"{"text":"login page observed","kind":"recon"}"#,
                )],
                ..ChatResponse::default()
            },
            ChatResponse {
                tool_calls: vec![ToolCall::new(
                    "call_2",
                    "finish",
                    r#"{"summary":"noted the login page"}"#,
                )],
                ..ChatResponse::default()
            },
        ]));
        let runtime = AgentRuntime::new(mock.clone(), Arc::new(ToolRegistry::new()), store.clone());
        let spec = AgentSpec::new("surface", "recon", "You map the target.")
            .with_tools(&["graph_note", "finish"])
            .with_max_steps(5);
        let outcome = runtime
            .run(&spec, &ctx, "map the target")
            .await
            .expect("agent run");
        assert!(outcome.finished);
        assert_eq!(outcome.steps, 2);
        assert_eq!(outcome.summary, "noted the login page");
        assert_eq!(mock.requests().len(), 2);
        let session_messages = store.list_messages(outcome.session_id).unwrap();
        assert!(session_messages
            .iter()
            .any(|message| message.role == "tool"));
        cleanup(&path);
    }

    #[tokio::test]
    async fn invalid_tool_arguments_are_fed_back_to_the_model() {
        let (store, path) = temp_db();
        let engagement_id = seed_engagement(&store);
        let ctx = test_context(store.clone(), engagement_id);
        let mock = Arc::new(MockLlm::new(vec![
            ChatResponse {
                tool_calls: vec![ToolCall::new("call_1", "graph_note", "{not json")],
                ..ChatResponse::default()
            },
            ChatResponse {
                tool_calls: vec![ToolCall::new(
                    "call_2",
                    "finish",
                    r#"{"summary":"recovered"}"#,
                )],
                ..ChatResponse::default()
            },
        ]));
        let runtime = AgentRuntime::new(mock, Arc::new(ToolRegistry::new()), store);
        let spec = AgentSpec::new("surface", "recon", "You map the target.")
            .with_tools(&["graph_note", "finish"])
            .with_max_steps(5);
        let outcome = runtime.run(&spec, &ctx, "map").await.unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.summary, "recovered");
        cleanup(&path);
    }

    #[tokio::test]
    async fn agent_stops_at_max_steps() {
        let (store, path) = temp_db();
        let engagement_id = seed_engagement(&store);
        let ctx = test_context(store.clone(), engagement_id);
        let mock = Arc::new(MockLlm::new(vec![ChatResponse {
            tool_calls: vec![ToolCall::new(
                "call_1",
                "graph_note",
                r#"{"text":"still working"}"#,
            )],
            ..ChatResponse::default()
        }]));
        let runtime = AgentRuntime::new(mock, Arc::new(ToolRegistry::new()), store);
        let spec = AgentSpec::new("surface", "recon", "You map the target.")
            .with_tools(&["graph_note"])
            .with_max_steps(1);
        let outcome = runtime.run(&spec, &ctx, "map").await.unwrap();
        assert!(!outcome.finished);
        assert_eq!(outcome.steps, 1);
        cleanup(&path);
    }
}
