/// Incremental parser for Server-Sent Events used by OpenAI-compatible
/// streaming chat completions.
#[derive(Default)]
pub struct SseDecoder {
    buffer: Vec<u8>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw bytes and return every complete `data:` payload.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let mut line: Vec<u8> = self.buffer.drain(..=position).collect();
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text = String::from_utf8_lossy(&line);
            if let Some(data) = text.strip_prefix("data:") {
                let data = data.trim();
                if !data.is_empty() {
                    events.push(data.to_string());
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_events_split_across_chunks() {
        let mut decoder = SseDecoder::new();
        assert!(decoder.feed(b"data: {\"a\":1").is_empty());
        let events = decoder.feed(b"}\n\ndata: [DONE]\n\n");
        assert_eq!(events, vec!["{\"a\":1}", "[DONE]"]);
    }

    #[test]
    fn handles_crlf_and_comments() {
        let mut decoder = SseDecoder::new();
        let events = decoder.feed(b": keepalive\r\ndata: {\"b\":2}\r\n\r\n");
        assert_eq!(events, vec!["{\"b\":2}"]);
    }

    #[test]
    fn does_not_split_multibyte_utf8() {
        let payload = "data: {\"text\":\"caf\u{e9}\"}\n\n";
        let bytes = payload.as_bytes();
        let mut decoder = SseDecoder::new();
        let mut events = Vec::new();
        for byte in bytes {
            events.extend(decoder.feed(&[*byte]));
        }
        assert_eq!(events.len(), 1);
        assert!(events[0].contains("caf\u{e9}"));
    }
}
