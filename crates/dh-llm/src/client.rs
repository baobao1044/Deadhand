use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use dh_core::config::LlmConfig;

use crate::sse::SseDecoder;
use crate::types::{
    parse_tool_call_from_text, ChatRequest, ChatResponse, Message, StreamEvent, ToolCall, Usage,
};

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("provider error ({status}): {message}")]
    Provider { status: u16, message: String },

    #[error("decode error: {0}")]
    Decode(String),
}

#[async_trait]
pub trait Llm: Send + Sync {
    async fn chat(&self, request: ChatRequest) -> Result<ChatResponse, LlmError>;

    fn name(&self) -> &str {
        "llm"
    }
}

pub struct OpenAiClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
    default_model: String,
    temperature: f32,
    max_tokens: u32,
    max_retries: u32,
}

impl OpenAiClient {
    pub fn new(config: &LlmConfig) -> Result<Self, LlmError> {
        let base_url = config.base_url.trim().trim_end_matches('/').to_string();
        if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
            return Err(LlmError::Config(format!(
                "llm.base_url must start with http:// or https://: {base_url}"
            )));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs.max(5)))
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            base_url,
            api_key: config.api_key().unwrap_or_default(),
            default_model: config.model.clone(),
            temperature: config.temperature,
            max_tokens: config.max_tokens,
            max_retries: config.max_retries,
        })
    }

    pub fn default_model(&self) -> &str {
        &self.default_model
    }

    pub fn endpoint(&self) -> String {
        if self.base_url.ends_with("/chat/completions") {
            self.base_url.clone()
        } else {
            format!("{}/chat/completions", self.base_url)
        }
    }

    fn build_body(&self, request: &ChatRequest, stream: bool) -> Value {
        let model = if request.model.is_empty() {
            self.default_model.as_str()
        } else {
            request.model.as_str()
        };
        let messages: Vec<Value> = request
            .messages
            .iter()
            .map(Message::to_openai_value)
            .collect();
        let mut body = json!({
            "model": model,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stream": stream,
        });
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|tool| tool.to_openai_value())
                    .collect(),
            );
            body["tool_choice"] = json!("auto");
        }
        body
    }

    async fn send(&self, body: &Value) -> Result<reqwest::Response, LlmError> {
        let url = self.endpoint();
        let mut attempt: u32 = 0;
        loop {
            let mut builder = self.http.post(&url).json(body);
            if !self.api_key.is_empty() {
                builder = builder.bearer_auth(&self.api_key);
            }
            match builder.send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if response.status().is_success()
                        || !is_retryable(status)
                        || attempt >= self.max_retries
                    {
                        return Ok(response);
                    }
                    warn!(status, attempt, "retryable LLM provider response");
                }
                Err(error) => {
                    if attempt >= self.max_retries || !(error.is_timeout() || error.is_connect()) {
                        return Err(LlmError::Http(error));
                    }
                    warn!(error = %error, attempt, "retryable LLM transport error");
                }
            }
            attempt += 1;
            tokio::time::sleep(backoff(attempt)).await;
        }
    }

    pub async fn chat_stream(
        &self,
        mut request: ChatRequest,
        events: mpsc::UnboundedSender<StreamEvent>,
    ) -> Result<ChatResponse, LlmError> {
        if request.model.is_empty() {
            request.model = self.default_model.clone();
        }
        if request.temperature == 0.0 && self.temperature != 0.0 {
            request.temperature = self.temperature;
        }
        if request.max_tokens == 0 {
            request.max_tokens = self.max_tokens;
        }

        let body = self.build_body(&request, true);
        let response = self.send(&body).await?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(provider_error(status.as_u16(), &text));
        }

        let mut stream = response.bytes_stream();
        let mut decoder = SseDecoder::new();
        let mut accumulator = StreamAccumulator::default();

        'outer: while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(LlmError::Http)?;
            for data in decoder.feed(&chunk) {
                if data == "[DONE]" {
                    break 'outer;
                }
                match serde_json::from_str::<Value>(&data) {
                    Ok(value) => accumulator.apply(&value, &events),
                    Err(error) => debug!(%error, "ignoring non-JSON SSE payload"),
                }
            }
        }

        events.send(StreamEvent::Done).ok();
        Ok(accumulator.finish())
    }
}

#[async_trait]
impl Llm for OpenAiClient {
    async fn chat(&self, mut request: ChatRequest) -> Result<ChatResponse, LlmError> {
        if request.model.is_empty() {
            request.model = self.default_model.clone();
        }
        if request.temperature == 0.0 && self.temperature != 0.0 {
            request.temperature = self.temperature;
        }
        if request.max_tokens == 0 {
            request.max_tokens = self.max_tokens;
        }

        let body = self.build_body(&request, false);
        let response = self.send(&body).await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(provider_error(status.as_u16(), &text));
        }
        parse_chat_response(status.as_u16(), &text)
    }

    fn name(&self) -> &str {
        "openai-compatible"
    }
}

fn parse_first_json(text: &str) -> Result<Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    Value::deserialize(&mut deserializer)
}

fn parse_chat_response(status: u16, text: &str) -> Result<ChatResponse, LlmError> {
    let value: Value = parse_first_json(text)
        .map_err(|error| LlmError::Decode(format!("{error}: {}", truncate(text, 400))))?;
    if let Some(error) = value.get("error") {
        return Err(provider_error_value(status, error));
    }
    let choice = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .ok_or_else(|| LlmError::Decode(format!("missing choices: {}", truncate(text, 400))))?;
    let message = choice.get("message").cloned().unwrap_or(Value::Null);
    let mut content = content_text(message.get("content"));
    let mut tool_calls = parse_tool_calls(message.get("tool_calls"));
    if tool_calls.is_empty() {
        if let Some(call) = parse_tool_call_from_text(&content) {
            tool_calls.push(call);
            content.clear();
        }
    }
    Ok(ChatResponse {
        content,
        tool_calls,
        usage: parse_usage(value.get("usage")),
        finish_reason: choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(str::to_string),
        model: value
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn content_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| {
                part.get("text")
                    .and_then(Value::as_str)
                    .or_else(|| part.as_str())
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn parse_tool_calls(value: Option<&Value>) -> Vec<ToolCall> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            let name = item
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())?;
            let raw_arguments = item
                .get("function")
                .and_then(|f| f.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let arguments = match raw_arguments {
                Value::String(text) => text,
                other => serde_json::to_string(&other).unwrap_or_else(|_| "{}".to_string()),
            };
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("call_{index}"));
            Some(ToolCall {
                id,
                name: name.to_string(),
                arguments,
            })
        })
        .collect()
}

fn parse_usage(value: Option<&Value>) -> Usage {
    let Some(value) = value else {
        return Usage::default();
    };
    let prompt_tokens = value
        .get("prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = value
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_tokens = value
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(prompt_tokens + completion_tokens);
    Usage {
        prompt_tokens,
        completion_tokens,
        total_tokens,
    }
}

fn is_retryable(status: u16) -> bool {
    matches!(status, 408 | 409 | 425 | 429 | 500 | 502 | 503 | 504 | 529)
}

fn backoff(attempt: u32) -> Duration {
    let millis = 250_u64 * 2_u64.pow(attempt.min(5));
    Duration::from_millis(millis.min(8_000))
}

fn provider_error(status: u16, body: &str) -> LlmError {
    let message = parse_first_json(body)
        .ok()
        .and_then(|value| value.get("error").cloned())
        .map(|error| error_message(&error))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| truncate(body, 2000));
    LlmError::Provider { status, message }
}

fn provider_error_value(status: u16, error: &Value) -> LlmError {
    LlmError::Provider {
        status,
        message: error_message(error),
    }
}

fn error_message(error: &Value) -> String {
    match error {
        Value::String(text) => text.clone(),
        Value::Object(_) => error
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| truncate(&error.to_string(), 2000)),
        other => truncate(&other.to_string(), 2000),
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

#[derive(Default)]
struct StreamAccumulator {
    content: String,
    tool_calls: BTreeMap<usize, ToolCall>,
    usage: Usage,
    finish_reason: Option<String>,
    model: Option<String>,
}

impl StreamAccumulator {
    fn apply(&mut self, value: &Value, events: &mpsc::UnboundedSender<StreamEvent>) {
        if let Some(model) = value.get("model").and_then(Value::as_str) {
            self.model = Some(model.to_string());
        }
        if value.get("usage").is_some_and(|value| !value.is_null()) {
            self.usage = parse_usage(value.get("usage"));
            events.send(StreamEvent::Usage(self.usage)).ok();
        }

        let Some(choice) = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        else {
            return;
        };

        if let Some(delta) = choice.get("delta").or_else(|| choice.get("message")) {
            let content = content_text(delta.get("content"));
            if !content.is_empty() {
                self.content.push_str(&content);
                events
                    .send(StreamEvent::Content {
                        delta: content.clone(),
                    })
                    .ok();
            }
            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (position, tool_call) in tool_calls.iter().enumerate() {
                    let index = tool_call
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(position as u64) as usize;
                    let entry = self
                        .tool_calls
                        .entry(index)
                        .or_insert_with(|| ToolCall::new(format!("call_{index}"), "", ""));
                    if let Some(id) = tool_call
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.is_empty())
                    {
                        entry.id = id.to_string();
                    }
                    if let Some(name) = tool_call
                        .get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(Value::as_str)
                    {
                        entry.name.push_str(name);
                    }
                    if let Some(arguments) =
                        tool_call.get("function").and_then(|f| f.get("arguments"))
                    {
                        match arguments {
                            Value::String(fragment) => entry.arguments.push_str(fragment),
                            other if entry.arguments.is_empty() => {
                                entry.arguments = serde_json::to_string(other)
                                    .unwrap_or_else(|_| "{}".to_string());
                            }
                            _ => {}
                        }
                    }
                    events
                        .send(StreamEvent::ToolCall {
                            index,
                            id: Some(entry.id.clone()),
                            name: Some(entry.name.clone()),
                            arguments: if entry.arguments.is_empty() {
                                None
                            } else {
                                Some(entry.arguments.clone())
                            },
                        })
                        .ok();
                }
            }
        }

        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish_reason = Some(reason.to_string());
        }
    }

    fn finish(self) -> ChatResponse {
        let tool_calls: Vec<ToolCall> = self
            .tool_calls
            .into_values()
            .filter(|call| !call.name.is_empty())
            .collect();
        let mut content = self.content;
        let mut tool_calls = tool_calls;
        if tool_calls.is_empty() {
            if let Some(call) = parse_tool_call_from_text(&content) {
                tool_calls.push(call);
                content.clear();
            }
        }
        ChatResponse {
            content,
            tool_calls,
            usage: self.usage,
            finish_reason: self.finish_reason,
            model: self.model,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolSpec;

    #[test]
    fn parses_non_streaming_tool_calls() {
        let body = json!({
            "model": "test",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_9",
                        "type": "function",
                        "function": {"name": "http_request", "arguments": "{\"url\":\"http://x\"}"}
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        })
        .to_string();
        let response = parse_chat_response(200, &body).unwrap();
        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].name, "http_request");
        assert_eq!(response.usage.total_tokens, 15);
    }

    #[test]
    fn tolerates_trailing_sse_done_marker() {
        let body = r#"{"choices":[{"message":{"role":"assistant","content":"OK"}}]}data: [DONE]"#;
        let response = parse_chat_response(200, body).expect("parse");
        assert_eq!(response.content, "OK");
    }

    #[test]
    fn parses_text_tool_call_fallback() {
        let body = json!({
            "choices": [{
                "message": {
                    "content": "<tool_call>{\"name\":\"dns_lookup\",\"arguments\":{\"host\":\"example.com\"}}</tool_call>"
                }
            }]
        })
        .to_string();
        let response = parse_chat_response(200, &body).unwrap();
        assert_eq!(response.tool_calls[0].name, "dns_lookup");
        assert!(response.content.is_empty());
    }

    #[test]
    fn streamed_tool_call_fragments_are_joined() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut accumulator = StreamAccumulator::default();
        let chunks = [
            json!({"model":"m","choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"http_","arguments":"{\"ur"}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"request","arguments":"l\":\"http://x\"}"}}]}}]}),
            json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}),
        ];
        for chunk in chunks {
            accumulator.apply(&chunk, &tx);
        }
        let response = accumulator.finish();
        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].name, "http_request");
        assert_eq!(response.tool_calls[0].arguments, "{\"url\":\"http://x\"}");
    }

    #[test]
    fn body_includes_tool_schema() {
        let config = LlmConfig {
            base_url: "http://127.0.0.1:11434/v1".to_string(),
            model: "local".to_string(),
            ..LlmConfig::default()
        };
        let client = OpenAiClient::new(&config).unwrap();
        let request = ChatRequest::new("", vec![Message::user("hi")]).with_tools(vec![ToolSpec {
            name: "ping".to_string(),
            description: "ping".to_string(),
            parameters: json!({"type":"object"}),
        }]);
        let body = client.build_body(&request, false);
        assert_eq!(body["model"], "local");
        assert_eq!(body["tools"][0]["function"]["name"], "ping");
        assert_eq!(body["stream"], false);
    }
}
