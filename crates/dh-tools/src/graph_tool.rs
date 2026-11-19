use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use dh_graph::StateGraph;

use crate::context::{ToolContext, ToolError, ToolOutput, ToolResult};
use crate::registry::Tool;

pub fn graph_tools() -> Vec<Arc<dyn Tool>> {
    vec![Arc::new(GraphQueryTool) as Arc<dyn Tool>]
}

struct GraphQueryTool;

#[async_trait]
impl Tool for GraphQueryTool {
    fn name(&self) -> &'static str {
        "graph_query"
    }

    fn description(&self) -> &'static str {
        "Build the attack-surface state graph from stored assets, endpoints, leads and findings, and return capability summaries plus candidate attack chains. The graph itself is deterministic; no model is involved."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "chains": {"type": "boolean", "default": true},
                "limit": {"type": "integer", "default": 5}
            }
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let include_chains = args.get("chains").and_then(Value::as_bool).unwrap_or(true);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(5)
            .clamp(1, 20) as usize;

        let graph = StateGraph::from_store(&ctx.store, ctx.engagement_id)
            .map_err(|error| ToolError::Internal(format!("graph build failed: {error}")))?;
        let summary = graph.summary();
        let chains = if include_chains {
            graph.candidate_chains()
        } else {
            Vec::new()
        };

        let chain_json: Vec<Value> = chains
            .iter()
            .take(limit)
            .map(|chain| {
                json!({
                    "title": chain.title,
                    "impact": chain.impact,
                    "confidence": chain.confidence,
                    "steps": chain.steps.iter().map(|step| {
                        json!({
                            "action": step.action,
                            "gain": step.gain,
                            "endpoint_id": step.endpoint_id,
                        })
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();

        let text = format!(
            "graph: {} nodes, {} edges, {} assets, {} endpoints, {} secrets, {} capabilities\ncapabilities: {}\nchains ({}):\n{}",
            summary.nodes,
            summary.edges,
            summary.assets,
            summary.endpoints,
            summary.secrets,
            summary.capabilities,
            if summary.available_capabilities.is_empty() {
                "(none)".to_string()
            } else {
                summary.available_capabilities.join(", ")
            },
            chains.len(),
            chain_json
                .iter()
                .map(|chain| format!(
                    "- [{}] {} (conf {:.2}, {} steps)",
                    chain["impact"].as_str().unwrap_or("?"),
                    chain["title"].as_str().unwrap_or(""),
                    chain["confidence"].as_f64().unwrap_or(0.0),
                    chain["steps"].as_array().map(|steps| steps.len()).unwrap_or(0)
                ))
                .collect::<Vec<_>>()
                .join("\n")
        );

        Ok(ToolOutput::ok(
            truncate(&text, 4200),
            json!({
                "summary": summary,
                "chains": chain_json,
            }),
        ))
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
