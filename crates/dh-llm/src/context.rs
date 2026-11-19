use crate::types::{estimate_message_tokens, Message, Role};

const COMPACTION_PREFIX: &str = "[context compacted:";

/// Bounded conversation window with deterministic compaction.
pub struct ContextWindow {
    max_tokens: u64,
    messages: Vec<Message>,
}

impl ContextWindow {
    pub fn new(max_tokens: u64) -> Self {
        Self {
            max_tokens,
            messages: Vec::new(),
        }
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    pub fn push(&mut self, message: Message) {
        self.messages.push(message);
    }

    pub fn clear(&mut self) {
        self.messages.clear();
    }

    pub fn estimated_tokens(&self) -> u64 {
        self.messages.iter().map(estimate_message_tokens).sum()
    }

    /// Drops old observations and inserts a deterministic compaction note.
    /// System prompts are never dropped, and tool messages are never left
    /// without their preceding assistant turn.
    pub fn compact_to_fit(&mut self) -> usize {
        let target = (self.max_tokens as f64 * 0.8) as u64;
        let mut total_dropped = 0;

        for keep_tail in [14usize, 8, 4, 2] {
            self.messages.retain(|message| {
                !(message.role == Role::System && message.content.starts_with(COMPACTION_PREFIX))
            });

            if self.estimated_tokens() <= target {
                break;
            }

            let system_count = self
                .messages
                .iter()
                .take_while(|message| message.role == Role::System)
                .count();

            let mut keep_from = self.messages.len().saturating_sub(keep_tail);
            keep_from = keep_from.max(system_count);
            while keep_from < self.messages.len() && self.messages[keep_from].role == Role::Tool {
                keep_from += 1;
            }

            if keep_from <= system_count {
                break;
            }

            let dropped = keep_from - system_count;
            let mut compacted =
                Vec::with_capacity(system_count + 1 + self.messages.len() - keep_from);
            compacted.extend(self.messages[..system_count].iter().cloned());
            compacted.push(Message::system(format!(
                "{COMPACTION_PREFIX} {dropped} earlier messages omitted]"
            )));
            compacted.extend(self.messages[keep_from..].iter().cloned());
            self.messages = compacted;
            total_dropped += dropped;
        }

        total_dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_keeps_system_prompt_and_recent_turns() {
        let mut window = ContextWindow::new(400);
        window.push(Message::system("You are a security test agent."));
        for index in 0..40 {
            window.push(Message::user(format!(
                "observation {index}: a fairly long response body with many tokens to force compaction"
            )));
            window.push(Message::assistant("noted"));
        }
        assert!(window.estimated_tokens() > 400);
        let dropped = window.compact_to_fit();
        assert!(dropped > 0);
        assert_eq!(window.messages()[0].role, Role::System);
        assert!(window.messages()[0].content.contains("security test agent"));
        assert!(window.estimated_tokens() <= 400);
    }

    #[test]
    fn compaction_does_not_leave_orphan_tool_messages() {
        let mut window = ContextWindow::new(200);
        window.push(Message::system("system"));
        for index in 0..10 {
            window.push(Message::assistant_tool_calls(
                "",
                vec![crate::types::ToolCall::new(
                    format!("call_{index}"),
                    "http_request",
                    "{}",
                )],
            ));
            window.push(Message::tool(
                format!("call_{index}"),
                format!("response {index} with enough text to consume budget"),
            ));
        }
        window.compact_to_fit();
        let first_non_system = window
            .messages()
            .iter()
            .find(|message| message.role != Role::System);
        if let Some(message) = first_non_system {
            assert_ne!(message.role, Role::Tool);
        }
    }
}
