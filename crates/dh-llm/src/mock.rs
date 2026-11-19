use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::client::{Llm, LlmError};
use crate::types::{ChatRequest, ChatResponse};

/// Deterministic model used by tests and by `--llm mock` runs.
pub struct MockLlm {
    responses: Mutex<VecDeque<ChatResponse>>,
    requests: Mutex<Vec<ChatRequest>>,
}

impl MockLlm {
    pub fn new(responses: Vec<ChatResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    pub fn push(&self, response: ChatResponse) {
        self.responses
            .lock()
            .expect("mock response mutex poisoned")
            .push_back(response);
    }

    pub fn requests(&self) -> Vec<ChatRequest> {
        self.requests
            .lock()
            .expect("mock request mutex poisoned")
            .clone()
    }

    pub fn last_request(&self) -> Option<ChatRequest> {
        self.requests
            .lock()
            .expect("mock request mutex poisoned")
            .last()
            .cloned()
    }
}

#[async_trait]
impl Llm for MockLlm {
    async fn chat(&self, request: ChatRequest) -> Result<ChatResponse, LlmError> {
        self.requests
            .lock()
            .expect("mock request mutex poisoned")
            .push(request);
        self.responses
            .lock()
            .expect("mock response mutex poisoned")
            .pop_front()
            .ok_or_else(|| LlmError::Decode("mock LLM response queue is empty".to_string()))
    }

    fn name(&self) -> &str {
        "mock"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Message;

    #[tokio::test]
    async fn mock_records_requests_and_returns_scripted_responses() {
        let mock = MockLlm::new(vec![ChatResponse {
            content: "done".to_string(),
            ..ChatResponse::default()
        }]);
        let response = mock
            .chat(ChatRequest::new("m", vec![Message::user("hello")]))
            .await
            .unwrap();
        assert_eq!(response.content, "done");
        assert_eq!(mock.requests().len(), 1);
        assert!(mock.chat(ChatRequest::new("m", vec![])).await.is_err());
    }
}
