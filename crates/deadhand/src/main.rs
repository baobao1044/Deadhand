use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use tokio::sync::broadcast;
use url::Url;

use dh_agent::AgentEvent;
use dh_core::config::Config;
use dh_core::types::RunMode;
use dh_exec::detect_capabilities;
use dh_llm::{ChatResponse, Llm, MockLlm, OpenAiClient, ToolCall};
use dh_orchestrator::{Orchestrator, RunOptions};

#[derive(Debug, Parser)]
#[command(
    name = "deadhand",
    version,
    about = "Deadhand — native deterministic security audit engine"
)]
struct Cli {
    #[arg(long, global = true, default_value = "deadhand.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check configuration, LLM credentials and native tool availability.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Run a recon engagement against a target.
    Run(RunArgs),
    /// Generate reports from an existing engagement database.
    Report(ReportArgs),
    /// Open the native control panel for an engagement.
    Panel(PanelArgs),
    /// Run a last-byte synchronized race and check a state invariant.
    Race(RaceArgs),
    /// Explore a finite-state model and check business invariants.
    Fsm(FsmArgs),
}

#[derive(Debug, clap::Args)]
struct FsmArgs {
    /// Path to the FSM model JSON.
    #[arg(long)]
    model: PathBuf,

    /// Override the model base URL.
    #[arg(long)]
    base: Option<String>,
}

#[derive(Debug, clap::Args)]
struct RaceArgs {
    /// Request URL for the racing operation.
    #[arg(long)]
    url: String,

    #[arg(long, default_value = "POST")]
    method: String,

    #[arg(long, default_value = "")]
    body: String,

    #[arg(long = "header")]
    headers: Vec<String>,

    #[arg(long)]
    state_url: Option<String>,

    #[arg(long)]
    reset_url: Option<String>,

    #[arg(long, default_value = "coupon_uses<=1")]
    invariant: String,

    #[arg(long, default_value_t = 20)]
    connections: usize,

    #[arg(long, default_value_t = 5)]
    trials: u8,

    #[arg(long, default_value = "h1")]
    mode: String,
}

#[derive(Debug, clap::Args)]
struct PanelArgs {
    /// Path to the engagement deadhand.db (defaults to the latest engagement).
    #[arg(long)]
    db: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct ReportArgs {
    /// Path to the engagement deadhand.db.
    #[arg(long)]
    db: PathBuf,

    /// Output directory (defaults to <db-parent>/reports).
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    #[arg(long)]
    target: String,

    #[arg(long = "scope", value_name = "ENTRY")]
    scope: Vec<String>,

    #[arg(long = "extra-target", value_name = "URL")]
    extra_targets: Vec<String>,

    #[arg(long, default_value = "auto")]
    mode: String,

    #[arg(long, default_value = "openai")]
    llm: String,

    #[arg(long)]
    max_steps: Option<u32>,

    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[arg(long)]
    name: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    let config =
        Config::load(&cli.config).with_context(|| format!("loading {}", cli.config.display()))?;

    match cli.command {
        Commands::Doctor { json } => doctor(&cli, &config, json).await,
        Commands::Run(args) => run(&config, args).await,
        Commands::Report(args) => report(args).await,
        Commands::Panel(args) => panel(args),
        Commands::Race(args) => race(args).await,
        Commands::Fsm(args) => fsm(args).await,
    }
}

async fn fsm(args: FsmArgs) -> Result<()> {
    let raw = std::fs::read_to_string(&args.model)
        .with_context(|| format!("reading {}", args.model.display()))?;
    let mut model: dh_fsm::FsmModel = serde_json::from_str(&raw).context("parsing FSM model")?;
    if let Some(base) = args.base {
        model.base_url = base;
    }
    let scope = std::sync::Arc::new(dh_core::scope::Scope::from_strings(&[model
        .base_url
        .clone()])?);
    let budget = std::sync::Arc::new(dh_core::budget::BudgetTracker::new(
        dh_core::budget::BudgetLimits::default(),
    ));
    let engine = dh_fsm::FsmEngine::new(scope, budget)?;
    let report = engine.run(&model).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.violated {
        println!("FSM INVARIANT VIOLATION CONFIRMED");
    }
    Ok(())
}

async fn race(args: RaceArgs) -> Result<()> {
    let mut headers = Vec::new();
    for header in &args.headers {
        if let Some((name, value)) = header.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut spec = dh_race::RaceSpec::new(args.url.clone());
    spec.method = args.method;
    spec.body = args.body.into_bytes();
    spec.headers = headers;
    spec.connections = args.connections;
    spec.trials = args.trials;
    spec.mode = args
        .mode
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    spec.state_url = args.state_url;
    spec.reset_url = args.reset_url;
    spec.invariant = args
        .invariant
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut scope_entries = vec![args.url];
    if let Some(url) = &spec.state_url {
        scope_entries.push(url.clone());
    }
    if let Some(url) = &spec.reset_url {
        scope_entries.push(url.clone());
    }
    let scope = std::sync::Arc::new(dh_core::scope::Scope::from_strings(&scope_entries)?);
    let budget = std::sync::Arc::new(dh_core::budget::BudgetTracker::new(
        dh_core::budget::BudgetLimits::default(),
    ));
    let engine = dh_race::RaceEngine::new(scope, budget)?;
    let report = engine.run(&spec).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.violated {
        println!("RACE INVARIANT VIOLATION CONFIRMED");
    }
    Ok(())
}

fn panel(args: PanelArgs) -> Result<()> {
    let db = match args.db {
        Some(path) => path,
        None => latest_engagement_db()?,
    };
    #[cfg(feature = "ui")]
    {
        dh_ui::run(db).map_err(|error| anyhow::anyhow!("panel error: {error}"))
    }
    #[cfg(not(feature = "ui"))]
    {
        let _ = db;
        anyhow::bail!("panel support is not compiled in (rebuild with --features ui)")
    }
}

fn latest_engagement_db() -> Result<PathBuf> {
    let root = std::path::Path::new("deadhand-data/engagements");
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let db = entry.path().join("deadhand.db");
            if db.exists() {
                if let Ok(metadata) = std::fs::metadata(&db) {
                    let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
                    candidates.push((modified, db));
                }
            }
        }
    }
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.0));
    candidates
        .into_iter()
        .next()
        .map(|(_, path)| path)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no engagement database found under {}; run an engagement first",
                root.display()
            )
        })
}

async fn report(args: ReportArgs) -> Result<()> {
    let store = dh_store::Store::open(&args.db)
        .with_context(|| format!("opening {}", args.db.display()))?;
    let engagements = store.list_engagements()?;
    let engagement = engagements
        .first()
        .ok_or_else(|| anyhow::anyhow!("no engagement found in {}", args.db.display()))?;
    let out_dir = args.out.unwrap_or_else(|| {
        args.db
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("reports")
    });
    let bundle = dh_report::generate(&store, engagement.id, &out_dir)?;
    println!("{}", serde_json::to_string_pretty(&bundle)?);
    Ok(())
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

async fn doctor(cli: &Cli, config: &Config, as_json: bool) -> Result<()> {
    let capabilities = detect_capabilities(&config.executor).await;
    let api_key_present = config.llm.api_key().is_some();
    let report = json!({
        "config_path": cli.config.display().to_string(),
        "llm": {
            "base_url": config.llm.base_url,
            "model": config.llm.model,
            "native_tools": config.llm.native_tools,
            "context_tokens": config.llm.context_tokens,
        },
        "api_key_env": config.llm.api_key_env,
        "api_key_present": api_key_present,
        "data_dir": config.data_dir().display().to_string(),
        "capabilities": capabilities,
    });

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Deadhand doctor");
    println!("  config        : {}", cli.config.display());
    println!(
        "  llm           : {} ({})",
        config.llm.model, config.llm.base_url
    );
    println!(
        "  api key       : {} ({})",
        if api_key_present {
            "present"
        } else {
            "missing"
        },
        config.llm.api_key_env
    );
    println!("  data dir      : {}", config.data_dir().display());
    println!("  platform      : {}", capabilities.platform);
    println!("  shell         : {}", capabilities.shell);
    println!("  tools:");
    for tool in &capabilities.tools {
        let status = match (&tool.path, &tool.version) {
            (Some(path), Some(version)) => format!("{path}  [{version}]"),
            (Some(path), None) => path.clone(),
            (None, _) => "not found".to_string(),
        };
        println!("    {:<12} {}", tool.name, status);
    }
    Ok(())
}

async fn run(config: &Config, args: RunArgs) -> Result<()> {
    let mode = parse_mode(&args.mode)?;
    let agent_exploit = matches!(
        args.llm.to_ascii_lowercase().as_str(),
        "openai" | "openai-compatible" | "cloud"
    );
    let llm: Arc<dyn Llm> = match args.llm.to_ascii_lowercase().as_str() {
        "mock" => Arc::new(mock_recon_llm(&args.target)?),
        "openai" | "openai-compatible" | "cloud" => {
            if config.llm.api_key().is_none() {
                eprintln!(
                    "warning: {} is not set; the endpoint will be called without a bearer token",
                    config.llm.api_key_env
                );
            }
            Arc::new(OpenAiClient::new(&config.llm)?)
        }
        other => bail!("unknown --llm value: {other} (expected openai or mock)"),
    };

    let mut options = RunOptions::new(args.target)
        .with_mode(mode)
        .with_scope(args.scope)
        .with_extra_targets(args.extra_targets)
        .with_agent_exploit(agent_exploit);
    if let Some(max_steps) = args.max_steps {
        options = options.with_max_steps(max_steps);
    }
    if let Some(data_dir) = args.data_dir {
        options = options.with_data_dir(data_dir);
    }
    options.name = args.name;

    let (events_tx, mut events_rx) = broadcast::channel::<AgentEvent>(512);
    let printer = tokio::spawn(async move {
        while let Ok(event) = events_rx.recv().await {
            print_event(&event);
        }
    });

    let orchestrator = Orchestrator::new(config.clone(), llm).with_events(events_tx);
    let outcome = orchestrator.run(options).await?;
    printer.abort();

    println!("{}", serde_json::to_string_pretty(&outcome)?);
    if let Some(error) = &outcome.error {
        bail!("engagement finished with error: {error}");
    }
    Ok(())
}

fn parse_mode(raw: &str) -> Result<RunMode> {
    Ok(match raw.to_ascii_lowercase().as_str() {
        "auto" => RunMode::Auto,
        "supervised" | "manual" => RunMode::Supervised,
        "readonly" | "read-only" => RunMode::ReadOnly,
        other => bail!("unknown --mode value: {other} (auto, supervised, readonly)"),
    })
}

fn mock_recon_llm(target: &str) -> Result<MockLlm> {
    Url::parse(target).context("mock target must be a URL")?;
    let target_json = json!({"url": target, "method": "GET"}).to_string();
    let record_json = json!({
        "url": target,
        "method": "GET",
        "status_code": 200,
        "tech": ["axum"],
    })
    .to_string();
    let finish_json =
        json!({"summary": "mock recon: requested the target root and recorded it"}).to_string();
    let html_json = json!({"url": target}).to_string();
    let js_url = format!("{}/static/app.js", target.trim_end_matches('/'));
    let js_json = json!({"url": js_url}).to_string();
    Ok(MockLlm::new(vec![
        ChatResponse {
            tool_calls: vec![ToolCall::new("mock_http", "http_request", target_json)],
            ..ChatResponse::default()
        },
        ChatResponse {
            tool_calls: vec![ToolCall::new("mock_html", "html_extract", html_json)],
            ..ChatResponse::default()
        },
        ChatResponse {
            tool_calls: vec![ToolCall::new("mock_js", "ast_js_analyze", js_json)],
            ..ChatResponse::default()
        },
        ChatResponse {
            tool_calls: vec![ToolCall::new("mock_record", "record_endpoint", record_json)],
            ..ChatResponse::default()
        },
        ChatResponse {
            tool_calls: vec![ToolCall::new("mock_finish", "finish", finish_json)],
            ..ChatResponse::default()
        },
    ]))
}

fn print_event(event: &AgentEvent) {
    match event {
        AgentEvent::Started { agent, role, .. } => {
            println!("[agent] {agent} ({role}) started");
        }
        AgentEvent::Thinking { agent, step } => {
            println!("[agent] {agent} thinking (step {step})");
        }
        AgentEvent::ToolCall {
            agent,
            tool,
            arguments,
        } => {
            println!("[tool ] {agent} -> {tool} {arguments}");
        }
        AgentEvent::ToolResult {
            agent,
            tool,
            ok,
            summary,
        } => {
            println!("[tool ] {agent} <- {tool} ok={ok} {}", first_line(summary));
        }
        AgentEvent::ApprovalRequired {
            agent,
            tool,
            reason,
        } => {
            println!("[gate ] {agent} {tool} needs approval: {reason}");
        }
        AgentEvent::Finished {
            agent,
            summary,
            steps,
        } => {
            println!("[agent] {agent} finished in {steps} steps: {summary}");
        }
        AgentEvent::Error { agent, message } => {
            println!("[error] {agent}: {message}");
        }
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(220)
        .collect()
}
