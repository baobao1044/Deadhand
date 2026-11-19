//! State-transition attack graph and capability-based chain search.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use chrono::Utc;
use petgraph::graph::{EdgeIndex, NodeIndex};
use petgraph::stable_graph::StableGraph;
use petgraph::visit::EdgeRef;
use petgraph::Directed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use dh_core::ids::{AssetId, ChainId, EndpointId, EngagementId};
use dh_core::types::{
    ChainCandidate, ChainStatus, ChainStep, FindingStatus, Lead, LeadKind, VulnClass,
};
use dh_store::{Store, StoreError};

#[derive(Debug, Error)]
pub enum GraphError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("graph invariant failed: {0}")]
    Invariant(String),
}

pub type GraphResult<T> = Result<T, GraphError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Asset,
    Endpoint,
    Principal,
    DataObject,
    Secret,
    Capability,
    NativeTarget,
    State,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum NodeKey {
    Asset(AssetId),
    Endpoint(EndpointId),
    Principal(String),
    DataObject(String),
    Secret(String),
    Capability(String),
    NativeTarget(String),
    State(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeData {
    pub key: NodeKey,
    pub label: String,
    pub kind: NodeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapSet(pub u64);

impl CapSet {
    pub const NONE: CapSet = CapSet(0);
    pub const UNAUTH: CapSet = CapSet(1 << 0);
    pub const USER: CapSet = CapSet(1 << 1);
    pub const ADMIN: CapSet = CapSet(1 << 2);
    pub const DATA_READ: CapSet = CapSet(1 << 3);
    pub const DATA_WRITE: CapSet = CapSet(1 << 4);
    pub const RCE: CapSet = CapSet(1 << 5);
    pub const XSS: CapSet = CapSet(1 << 6);
    pub const SSRF: CapSet = CapSet(1 << 7);
    pub const FILE_READ: CapSet = CapSet(1 << 8);
    pub const FILE_WRITE: CapSet = CapSet(1 << 9);
    pub const SECRET: CapSet = CapSet(1 << 10);
    pub const AUTH_BYPASS: CapSet = CapSet(1 << 11);

    pub fn union(self, other: CapSet) -> CapSet {
        CapSet(self.0 | other.0)
    }

    pub fn contains(self, other: CapSet) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn names(self) -> Vec<&'static str> {
        const NAMES: &[(u64, &str)] = &[
            (CapSet::UNAUTH.0, "unauth"),
            (CapSet::USER.0, "user"),
            (CapSet::ADMIN.0, "admin"),
            (CapSet::DATA_READ.0, "data_read"),
            (CapSet::DATA_WRITE.0, "data_write"),
            (CapSet::RCE.0, "rce"),
            (CapSet::XSS.0, "xss"),
            (CapSet::SSRF.0, "ssrf"),
            (CapSet::FILE_READ.0, "file_read"),
            (CapSet::FILE_WRITE.0, "file_write"),
            (CapSet::SECRET.0, "secret"),
            (CapSet::AUTH_BYPASS.0, "auth_bypass"),
        ];
        NAMES
            .iter()
            .filter(|(bit, _)| self.0 & bit != 0)
            .map(|(_, name)| *name)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Hosts,
    RequiresAuth,
    ExposesObject,
    AllowsMutation,
    LeaksSecret,
    GrantsPrincipal,
    UploadsTo,
    Executes,
    SameOrigin,
    WeakAuth,
    Reaches,
    TransitionsTo,
    Crashes,
    Grants,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeMeta {
    pub kind: EdgeKind,
    pub confidence: f32,
    pub requires: CapSet,
    pub grants: CapSet,
    pub cost: u16,
    pub label: String,
}

impl EdgeMeta {
    pub fn new(kind: EdgeKind, confidence: f32, requires: CapSet, grants: CapSet) -> Self {
        Self {
            kind,
            confidence: confidence.clamp(0.0, 1.0),
            requires,
            grants,
            cost: 1,
            label: format!("{kind:?}"),
        }
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    pub fn with_cost(mut self, cost: u16) -> Self {
        self.cost = cost;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSummary {
    pub nodes: usize,
    pub edges: usize,
    pub assets: usize,
    pub endpoints: usize,
    pub secrets: usize,
    pub capabilities: usize,
    pub principals: usize,
    pub available_capabilities: Vec<String>,
}

pub struct StateGraph {
    engagement_id: EngagementId,
    graph: StableGraph<NodeData, EdgeMeta, Directed>,
    lookup: HashMap<NodeKey, NodeIndex>,
}

impl StateGraph {
    pub fn new(engagement_id: EngagementId) -> Self {
        Self {
            engagement_id,
            graph: StableGraph::new(),
            lookup: HashMap::new(),
        }
    }

    pub fn add_node(
        &mut self,
        key: NodeKey,
        label: impl Into<String>,
        kind: NodeKind,
    ) -> NodeIndex {
        if let Some(index) = self.lookup.get(&key) {
            return *index;
        }
        let index = self.graph.add_node(NodeData {
            key: key.clone(),
            label: label.into(),
            kind,
        });
        self.lookup.insert(key, index);
        index
    }

    pub fn add_edge(&mut self, from: NodeIndex, to: NodeIndex, meta: EdgeMeta) -> EdgeIndex {
        self.graph.add_edge(from, to, meta)
    }

    pub fn node_index(&self, key: &NodeKey) -> Option<NodeIndex> {
        self.lookup.get(key).copied()
    }

    pub fn node(&self, index: NodeIndex) -> Option<&NodeData> {
        self.graph.node_weight(index)
    }

    pub fn edge(&self, index: EdgeIndex) -> Option<&EdgeMeta> {
        self.graph.edge_weight(index)
    }

    pub fn graph(&self) -> &StableGraph<NodeData, EdgeMeta, Directed> {
        &self.graph
    }

    pub fn summary(&self) -> GraphSummary {
        let mut assets = 0;
        let mut endpoints = 0;
        let mut secrets = 0;
        let mut capabilities = 0;
        let mut principals = 0;
        let mut capability_names = Vec::new();
        for node in self.graph.node_weights() {
            match node.kind {
                NodeKind::Asset => assets += 1,
                NodeKind::Endpoint => endpoints += 1,
                NodeKind::Secret => secrets += 1,
                NodeKind::Principal => principals += 1,
                NodeKind::Capability => {
                    capabilities += 1;
                    capability_names.push(node.label.clone());
                }
                _ => {}
            }
        }
        capability_names.sort();
        capability_names.dedup();
        GraphSummary {
            nodes: self.graph.node_count(),
            edges: self.graph.edge_count(),
            assets,
            endpoints,
            secrets,
            capabilities,
            principals,
            available_capabilities: capability_names,
        }
    }

    pub fn from_store(store: &Store, engagement_id: EngagementId) -> GraphResult<Self> {
        let mut graph = Self::new(engagement_id);
        let anonymous = graph.add_node(
            NodeKey::Principal("anonymous".to_string()),
            "anonymous",
            NodeKind::Principal,
        );

        let assets = store.list_assets(engagement_id)?;
        let mut asset_nodes = HashMap::new();
        for asset in &assets {
            let index = graph.add_node(
                NodeKey::Asset(asset.id),
                format!("{:?} {}", asset.kind, asset.value),
                NodeKind::Asset,
            );
            asset_nodes.insert(asset.id, index);
        }

        let endpoints = store.list_endpoints(engagement_id)?;
        let mut endpoint_by_path: HashMap<String, NodeIndex> = HashMap::new();
        let mut endpoint_nodes: HashMap<EndpointId, NodeIndex> = HashMap::new();
        for endpoint in &endpoints {
            let index = graph.add_node(
                NodeKey::Endpoint(endpoint.id),
                format!("{} {}", endpoint.method, endpoint.path),
                NodeKind::Endpoint,
            );
            endpoint_nodes.insert(endpoint.id, index);
            endpoint_by_path
                .entry(endpoint.path.clone())
                .or_insert(index);
            if let Some(asset_node) = asset_nodes.get(&endpoint.asset_id) {
                graph.add_edge(
                    *asset_node,
                    index,
                    EdgeMeta::new(EdgeKind::Hosts, 1.0, CapSet::NONE, CapSet::NONE)
                        .with_label("hosts")
                        .with_cost(0),
                );
            }
            graph.add_edge(
                anonymous,
                index,
                EdgeMeta::new(EdgeKind::Reaches, 0.95, CapSet::UNAUTH, CapSet::UNAUTH)
                    .with_label("unauthenticated reach"),
            );
        }

        let leads = store.list_leads(engagement_id, 2_000)?;
        for lead in &leads {
            let endpoint = lead_endpoint(lead, &endpoints, &endpoint_by_path);
            match lead.kind {
                LeadKind::Secret => {
                    let secret_key = format!("secret:{}", lead.dedupe_hash);
                    let secret = graph.add_node(
                        NodeKey::Secret(secret_key),
                        format!(
                            "secret {}",
                            lead.attrs
                                .get("pattern")
                                .and_then(|v| v.as_str())
                                .unwrap_or("value")
                        ),
                        NodeKind::Secret,
                    );
                    if let Some(endpoint_node) = endpoint {
                        graph.add_edge(
                            endpoint_node,
                            secret,
                            EdgeMeta::new(
                                EdgeKind::LeaksSecret,
                                lead.confidence,
                                CapSet::UNAUTH,
                                CapSet::SECRET,
                            )
                            .with_label("leaks secret")
                            .with_cost(2),
                        );
                    }
                    if secret_looks_privileged(lead) {
                        let admin = graph.add_node(
                            NodeKey::Capability("admin".to_string()),
                            "admin",
                            NodeKind::Capability,
                        );
                        graph.add_edge(
                            secret,
                            admin,
                            EdgeMeta::new(
                                EdgeKind::GrantsPrincipal,
                                0.6,
                                CapSet::SECRET,
                                CapSet::ADMIN,
                            )
                            .with_label("use privileged secret")
                            .with_cost(4),
                        );
                    }
                }
                LeadKind::TaintFlow | LeadKind::Sink => {
                    if let Some(endpoint_node) = endpoint {
                        let capability = graph.add_node(
                            NodeKey::Capability("dom_xss".to_string()),
                            "dom_xss",
                            NodeKind::Capability,
                        );
                        graph.add_edge(
                            endpoint_node,
                            capability,
                            EdgeMeta::new(
                                EdgeKind::AllowsMutation,
                                lead.confidence,
                                CapSet::UNAUTH,
                                CapSet::XSS,
                            )
                            .with_label(truncate(&lead.value, 100))
                            .with_cost(3),
                        );
                    }
                }
                _ => {}
            }
        }

        let findings = store.list_findings(engagement_id)?;
        for finding in &findings {
            if finding.status != FindingStatus::Validated {
                continue;
            }
            let Some(endpoint_id) = finding.endpoint_id else {
                continue;
            };
            let Some(endpoint_node) = endpoint_nodes.get(&endpoint_id).copied() else {
                continue;
            };

            if finding.class == VulnClass::SecretExposure {
                let secret = graph.add_node(
                    NodeKey::Secret(format!("finding:{}", finding.id)),
                    format!("secret {}", truncate(&finding.title, 80)),
                    NodeKind::Secret,
                );
                graph.add_edge(
                    endpoint_node,
                    secret,
                    EdgeMeta::new(
                        EdgeKind::LeaksSecret,
                        finding.confidence,
                        CapSet::UNAUTH,
                        CapSet::SECRET,
                    )
                    .with_label(truncate(&finding.title, 100))
                    .with_cost(2),
                );
                let title = finding.title.to_ascii_lowercase();
                if title.contains("admin") || title.contains("token") || title.contains("key") {
                    let admin = graph.add_node(
                        NodeKey::Capability("admin".to_string()),
                        "admin",
                        NodeKind::Capability,
                    );
                    graph.add_edge(
                        secret,
                        admin,
                        EdgeMeta::new(
                            EdgeKind::GrantsPrincipal,
                            0.75,
                            CapSet::SECRET,
                            CapSet::ADMIN,
                        )
                        .with_label("replay exposed credential")
                        .with_cost(3),
                    );
                }
                continue;
            }

            let (name, cap) = capability_for_class(finding.class);
            let capability = graph.add_node(
                NodeKey::Capability(name.to_string()),
                name,
                NodeKind::Capability,
            );
            let admin_required = endpoints
                .iter()
                .find(|endpoint| endpoint.id == endpoint_id)
                .map(|endpoint| endpoint.path.to_ascii_lowercase().contains("admin"))
                .unwrap_or(false);
            if admin_required {
                let admin = graph.add_node(
                    NodeKey::Capability("admin".to_string()),
                    "admin",
                    NodeKind::Capability,
                );
                graph.add_edge(
                    admin,
                    endpoint_node,
                    EdgeMeta::new(EdgeKind::Reaches, 0.8, CapSet::ADMIN, CapSet::ADMIN)
                        .with_label("authenticated admin access")
                        .with_cost(2),
                );
            }
            graph.add_edge(
                endpoint_node,
                capability,
                EdgeMeta::new(
                    EdgeKind::Grants,
                    finding.confidence,
                    if admin_required {
                        CapSet::ADMIN
                    } else {
                        CapSet::UNAUTH
                    },
                    cap,
                )
                .with_label(truncate(&finding.title, 100))
                .with_cost(2),
            );
        }

        Ok(graph)
    }

    /// Finds the cheapest precondition-satisfying path from anonymous access to
    /// each requested goal capability.
    pub fn candidate_chains(&self) -> Vec<ChainCandidate> {
        let goals = [
            ("rce", CapSet::RCE),
            ("admin", CapSet::ADMIN),
            ("data_read", CapSet::DATA_READ),
            ("file_read", CapSet::FILE_READ),
            ("xss", CapSet::XSS),
            ("ssrf", CapSet::SSRF),
        ];
        let mut chains = Vec::new();
        let mut seen_titles = std::collections::BTreeSet::new();
        for (name, cap) in goals {
            if let Some(chain) = self.find_chain(name, cap) {
                if seen_titles.insert(chain.title.clone()) {
                    chains.push(chain);
                }
            }
        }
        chains
    }

    fn find_chain(&self, goal_name: &str, goal: CapSet) -> Option<ChainCandidate> {
        let start = self
            .lookup
            .get(&NodeKey::Principal("anonymous".to_string()))
            .copied()?;
        let start_caps = CapSet::UNAUTH.0;
        let mut dist: HashMap<(usize, u64), u64> = HashMap::new();
        let mut prev: HashMap<(usize, u64), (usize, u64, EdgeIndex)> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(u64, usize, u64)>> = BinaryHeap::new();
        dist.insert((start.index(), start_caps), 0);
        heap.push(Reverse((0, start.index(), start_caps)));

        let mut visited = 0usize;
        let mut goal_state: Option<(usize, u64)> = None;
        while let Some(Reverse((cost, node_index, caps))) = heap.pop() {
            if dist
                .get(&(node_index, caps))
                .map(|known| cost > *known)
                .unwrap_or(true)
            {
                continue;
            }
            visited += 1;
            if visited > 50_000 {
                break;
            }
            if CapSet(caps).contains(goal) {
                goal_state = Some((node_index, caps));
                break;
            }
            let node = NodeIndex::new(node_index);
            let edges = self.graph.edges(node);
            for edge in edges {
                if !CapSet(caps).contains(edge.weight().requires) {
                    continue;
                }
                let next_caps = caps | edge.weight().grants.0;
                let edge_cost = ((1.0 - edge.weight().confidence) * 100.0).max(1.0) as u64
                    + edge.weight().cost as u64;
                let next_cost = cost + edge_cost;
                let target = edge.target().index();
                let key = (target, next_caps);
                if dist
                    .get(&key)
                    .map(|known| next_cost < *known)
                    .unwrap_or(true)
                {
                    dist.insert(key, next_cost);
                    prev.insert(key, (node_index, caps, edge.id()));
                    heap.push(Reverse((next_cost, target, next_caps)));
                }
            }
        }

        let (mut node_index, mut caps) = goal_state?;
        let mut path: Vec<EdgeIndex> = Vec::new();
        while let Some((previous_node, previous_caps, edge)) =
            prev.get(&(node_index, caps)).copied()
        {
            path.push(edge);
            node_index = previous_node;
            caps = previous_caps;
        }
        path.reverse();
        if path.is_empty() {
            return None;
        }

        let mut steps = Vec::new();
        let mut confidence = 1.0_f32;
        let mut labels = Vec::new();
        for edge_index in &path {
            let edge = self.graph.edge_weight(*edge_index)?;
            let (source, target) = self.graph.edge_endpoints(*edge_index)?;
            let source_label = self.graph.node_weight(source)?.label.clone();
            let target_label = self.graph.node_weight(target)?.label.clone();
            confidence = confidence.min(edge.confidence);
            labels.push(target_label.clone());
            let endpoint_id = match &self.graph.node_weight(target)?.key {
                NodeKey::Endpoint(id) => Some(*id),
                _ => match &self.graph.node_weight(source)?.key {
                    NodeKey::Endpoint(id) => Some(*id),
                    _ => None,
                },
            };
            steps.push(ChainStep {
                action: format!("{source_label} -> {target_label} ({})", edge.label),
                endpoint_id,
                finding_id: None,
                gain: edge
                    .grants
                    .names()
                    .iter()
                    .map(|name| (*name).to_string())
                    .collect(),
                note: Some(format!("{:?}", edge.kind)),
            });
        }

        Some(ChainCandidate {
            id: ChainId::new(),
            engagement_id: self.engagement_id,
            title: format!("{}: {}", goal_name, truncate(&labels.join(" -> "), 220)),
            steps,
            confidence,
            impact: goal_name.to_string(),
            status: ChainStatus::Candidate,
            created_at: Utc::now(),
        })
    }

    pub fn to_json(&self) -> serde_json::Value {
        let nodes: Vec<serde_json::Value> = self
            .graph
            .node_indices()
            .filter_map(|index| {
                let node = self.graph.node_weight(index)?;
                Some(json!({
                    "id": index.index(),
                    "key": node.key,
                    "label": node.label,
                    "kind": node.kind,
                }))
            })
            .collect();
        let edges: Vec<serde_json::Value> = self
            .graph
            .edge_indices()
            .filter_map(|index| {
                let edge = self.graph.edge_weight(index)?;
                let (source, target) = self.graph.edge_endpoints(index)?;
                Some(json!({
                    "source": source.index(),
                    "target": target.index(),
                    "kind": edge.kind,
                    "confidence": edge.confidence,
                    "requires": edge.requires.names(),
                    "grants": edge.grants.names(),
                    "label": edge.label,
                }))
            })
            .collect();
        json!({"nodes": nodes, "edges": edges})
    }
}

fn lead_endpoint(
    lead: &Lead,
    endpoints: &[dh_core::types::Endpoint],
    endpoint_by_path: &HashMap<String, NodeIndex>,
) -> Option<NodeIndex> {
    if let Some(raw) = lead
        .attrs
        .get("endpoint_id")
        .and_then(|value| value.as_str())
    {
        if let Ok(id) = raw.parse::<EndpointId>() {
            if let Some(endpoint) = endpoints.iter().find(|endpoint| endpoint.id == id) {
                return endpoint_by_path.get(&endpoint.path).copied();
            }
        }
    }
    if let Some(route) = lead.attrs.get("route").and_then(|value| value.as_str()) {
        if let Some(index) = endpoint_by_path.get(route) {
            return Some(*index);
        }
    }
    if let Some(location) = &lead.location {
        if let Ok(url) = url::Url::parse(&location.file) {
            if let Some(index) = endpoint_by_path.get(url.path()) {
                return Some(*index);
            }
            if url.path().ends_with(".js") {
                if let Some(index) = endpoint_by_path.get("/") {
                    return Some(*index);
                }
            }
        }
        if let Some(index) = endpoint_by_path.get(&location.file) {
            return Some(*index);
        }
    }
    None
}

fn secret_looks_privileged(lead: &Lead) -> bool {
    let value = lead.value.to_ascii_lowercase();
    let pattern = lead
        .attrs
        .get("pattern")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    value.contains("admin") || value.contains("root") || pattern.contains("admin")
}

fn capability_for_class(class: VulnClass) -> (&'static str, CapSet) {
    match class {
        VulnClass::SqlInjection | VulnClass::NoSqlInjection => ("data_read", CapSet::DATA_READ),
        VulnClass::Xss => ("dom_xss", CapSet::XSS),
        VulnClass::Idor => ("data_read", CapSet::DATA_READ),
        VulnClass::Ssrf => ("ssrf", CapSet::SSRF),
        VulnClass::CommandInjection | VulnClass::MemoryCorruption => ("rce", CapSet::RCE),
        VulnClass::PathTraversal => ("file_read", CapSet::FILE_READ),
        VulnClass::FileUpload => ("file_write", CapSet::FILE_WRITE),
        VulnClass::AuthBypass | VulnClass::DefaultCredentials => ("admin", CapSet::ADMIN),
        VulnClass::SecretExposure | VulnClass::InformationDisclosure => ("secret", CapSet::SECRET),
        VulnClass::RaceCondition | VulnClass::BusinessLogic => ("data_write", CapSet::DATA_WRITE),
        _ => ("finding", CapSet::NONE),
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

    #[test]
    fn finds_anonymous_to_rce_chain() {
        let engagement = EngagementId::new();
        let mut graph = StateGraph::new(engagement);
        let anonymous = graph.add_node(
            NodeKey::Principal("anonymous".to_string()),
            "anonymous",
            NodeKind::Principal,
        );
        let endpoint = graph.add_node(
            NodeKey::Endpoint(EndpointId::new()),
            "GET /debug",
            NodeKind::Endpoint,
        );
        let secret = graph.add_node(
            NodeKey::Secret("secret-1".to_string()),
            "admin token",
            NodeKind::Secret,
        );
        let admin = graph.add_node(
            NodeKey::Capability("admin".to_string()),
            "admin",
            NodeKind::Capability,
        );
        let rce = graph.add_node(
            NodeKey::Capability("rce".to_string()),
            "rce",
            NodeKind::Capability,
        );
        graph.add_edge(
            anonymous,
            endpoint,
            EdgeMeta::new(EdgeKind::Reaches, 0.95, CapSet::UNAUTH, CapSet::UNAUTH),
        );
        graph.add_edge(
            endpoint,
            secret,
            EdgeMeta::new(EdgeKind::LeaksSecret, 0.9, CapSet::UNAUTH, CapSet::SECRET),
        );
        graph.add_edge(
            secret,
            admin,
            EdgeMeta::new(
                EdgeKind::GrantsPrincipal,
                0.8,
                CapSet::SECRET,
                CapSet::ADMIN,
            ),
        );
        graph.add_edge(
            admin,
            rce,
            EdgeMeta::new(EdgeKind::Executes, 0.8, CapSet::ADMIN, CapSet::RCE),
        );

        let chains = graph.candidate_chains();
        let rce_chain = chains
            .iter()
            .find(|chain| chain.impact == "rce")
            .expect("rce chain");
        assert_eq!(rce_chain.steps.len(), 4);
        assert!(rce_chain.confidence > 0.7);
        assert_eq!(graph.summary().capabilities, 2);
    }

    #[test]
    fn unsatisfied_preconditions_do_not_produce_a_chain() {
        let mut graph = StateGraph::new(EngagementId::new());
        let anonymous = graph.add_node(
            NodeKey::Principal("anonymous".to_string()),
            "anonymous",
            NodeKind::Principal,
        );
        let rce = graph.add_node(
            NodeKey::Capability("rce".to_string()),
            "rce",
            NodeKind::Capability,
        );
        graph.add_edge(
            anonymous,
            rce,
            EdgeMeta::new(EdgeKind::Executes, 0.9, CapSet::ADMIN, CapSet::RCE),
        );
        assert!(graph.candidate_chains().is_empty());
    }
}
