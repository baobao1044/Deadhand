use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::types::RunMode;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub llm: LlmConfig,
    pub engagement: EngagementConfig,
    pub executor: ExecutorConfig,
    pub fuzz: FuzzConfig,
    pub oob: OobConfig,
    pub race: RaceConfig,
    pub native_fuzz: NativeFuzzConfig,
    pub smt: SmtConfig,
    pub ui: UiConfig,
    pub storage: StorageConfig,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).map_err(|e| CoreError::io(path, e))?;
        toml::from_str(&text).map_err(|e| CoreError::Config(format!("{}: {e}", path.display())))
    }

    pub fn load_default() -> CoreResult<Self> {
        Self::load("deadhand.toml")
    }

    pub fn data_dir(&self) -> PathBuf {
        PathBuf::from(&self.storage.data_dir)
    }

    pub fn validate(&self) -> CoreResult<()> {
        let url = url::Url::parse(&self.llm.base_url)
            .map_err(|e| CoreError::Config(format!("llm.base_url: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(CoreError::Config(
                "llm.base_url must be http or https".to_string(),
            ));
        }
        if self.llm.model.trim().is_empty() {
            return Err(CoreError::Config("llm.model must not be empty".to_string()));
        }
        if self.engagement.max_parallel_agents == 0 {
            return Err(CoreError::Config(
                "engagement.max_parallel_agents must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    pub api_key_env: String,
    pub temperature: f32,
    pub max_tokens: u32,
    pub context_tokens: u64,
    pub native_tools: bool,
    pub timeout_secs: u64,
    pub max_retries: u32,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.deepseek.com/v1".to_string(),
            model: "deepseek-chat".to_string(),
            api_key_env: "DEADHAND_API_KEY".to_string(),
            temperature: 0.2,
            max_tokens: 4096,
            context_tokens: 128_000,
            native_tools: true,
            timeout_secs: 120,
            max_retries: 3,
        }
    }
}

impl LlmConfig {
    pub fn api_key(&self) -> Option<String> {
        std::env::var(&self.api_key_env)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EngagementConfig {
    pub mode: RunMode,
    pub max_parallel_agents: usize,
    pub max_requests_per_second: u32,
    pub budget_tokens: u64,
    pub budget_usd: f64,
    pub budget_wall_secs: u64,
    pub max_agent_steps: u32,
    pub testing_window: Option<String>,
}

impl Default for EngagementConfig {
    fn default() -> Self {
        Self {
            mode: RunMode::Supervised,
            max_parallel_agents: 4,
            max_requests_per_second: 5,
            budget_tokens: 2_000_000,
            budget_usd: 20.0,
            budget_wall_secs: 7200,
            max_agent_steps: 200,
            testing_window: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    #[default]
    Auto,
    Bash,
    PowerShell,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecutorConfig {
    pub shell: ShellKind,
    pub tool_paths: HashMap<String, String>,
    pub command_timeout_secs: u64,
    pub max_output_bytes: usize,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            shell: ShellKind::Auto,
            tool_paths: HashMap::new(),
            command_timeout_secs: 120,
            max_output_bytes: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzConfig {
    pub concurrency: usize,
    pub requests_per_second: u32,
    pub trials: u8,
    pub baseline_samples: u8,
    pub max_requests_per_tool: u32,
    pub budget_ms: u64,
    pub max_body_bytes: usize,
    pub anomaly_threshold: f32,
    pub max_probes_per_run: usize,
    pub oob_wait_ms: u64,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            concurrency: 16,
            requests_per_second: 100,
            trials: 5,
            baseline_samples: 3,
            max_requests_per_tool: 300,
            budget_ms: 30_000,
            max_body_bytes: 1_048_576,
            anomaly_threshold: 0.55,
            max_probes_per_run: 40,
            oob_wait_ms: 3_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OobConfig {
    pub http_bind: String,
    pub dns_bind: String,
    pub canary_domain: String,
    pub advertised_host: String,
    pub dns_port_53: bool,
    pub hit_timeout_ms: u64,
}

impl Default for OobConfig {
    fn default() -> Self {
        Self {
            http_bind: "0.0.0.0:8880".to_string(),
            dns_bind: "0.0.0.0:5353".to_string(),
            canary_domain: "oob.deadhand.local".to_string(),
            advertised_host: "127.0.0.1".to_string(),
            dns_port_53: false,
            hit_timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RaceConfig {
    pub mode: String,
    pub connections: usize,
    pub trials: u8,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
}

impl Default for RaceConfig {
    fn default() -> Self {
        Self {
            mode: "h2".to_string(),
            connections: 20,
            trials: 10,
            timeout_ms: 5_000,
            max_body_bytes: 65_536,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NativeFuzzConfig {
    pub enabled: bool,
    pub clang: String,
    pub asan: bool,
    pub exec_timeout_ms: u64,
    pub max_cpu_cores: usize,
    pub max_memory_mb: u64,
    pub max_campaign_secs: u64,
}

impl Default for NativeFuzzConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            clang: "clang".to_string(),
            asan: true,
            exec_timeout_ms: 1_000,
            max_cpu_cores: 4,
            max_memory_mb: 2_048,
            max_campaign_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtConfig {
    pub enabled: bool,
    pub timeout_ms: u64,
}

impl Default for SmtConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub theme: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub data_dir: String,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: "deadhand-data".to_string(),
        }
    }
}
