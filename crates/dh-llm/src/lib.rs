//! OpenAI-compatible cloud LLM client and context management.

pub mod client;
pub mod context;
pub mod mock;
pub mod sse;
pub mod types;

pub use client::{Llm, LlmError, OpenAiClient};
pub use context::ContextWindow;
pub use mock::MockLlm;
pub use types::{
    estimate_message_tokens, estimate_tokens, parse_tool_call_from_text, ChatRequest, ChatResponse,
    Message, Role, StreamEvent, ToolCall, ToolSpec, Usage,
};
