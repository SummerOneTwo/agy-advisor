pub mod backend;
pub mod config;
pub mod context;
pub mod ctl;
pub mod delivery;
pub mod doctor;
pub mod guard;
pub mod hook;
pub mod install;
pub mod model;
pub mod obs;
pub mod outbox;
pub mod probe;
pub mod prompt;
pub mod render;
pub mod replay;
pub mod reviewer;
pub mod safety;
pub mod state;
pub mod transcript;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "agy-advisor",
    version,
    about = "Background read-only trajectory advisor for Antigravity"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Antigravity lifecycle hook entrypoint (stdin JSON -> stdout JSON)
    Hook {
        #[command(subcommand)]
        stage: HookStage,
    },
    /// Detached single-instance background reviewer daemon
    Review {
        #[arg(long)]
        conv_id: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Control plane and diagnostics CLI (/advisor)
    Ctl {
        #[command(flatten)]
        target: ConvTarget,
        #[command(subcommand)]
        action: Option<CtlCommand>,
    },
    /// Install plugin bundle into Antigravity plugins directory
    Install {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        disabled: bool,
    },
    /// Uninstall plugin bundle and generated Codex profile
    Uninstall {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        purge_data: bool,
    },
    /// Run health, isolation, and read-only canary checks
    Doctor {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        skip_live_canary: bool,
    },
    /// Run empirical host and backend capability probes
    Probe {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Replay a transcript through the reviewer backend or render it locally
    Replay {
        #[arg(long)]
        transcript: Option<PathBuf>,
        /// Render local transcripts without calling the reviewer backend
        #[arg(long)]
        scan_all_local: bool,
        /// Show the rendered transcript without calling the reviewer backend
        #[arg(long)]
        dry_render: bool,
        #[arg(long)]
        step_range: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        backend: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        effort: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub enum HookStage {
    PreInvocation,
    PostInvocation,
    Stop,
}

#[derive(Debug, Clone, Default, Args)]
pub struct ConvTarget {
    /// Conversation ID or unique prefix (defaults to ANTIGRAVITY_CONVERSATION_ID)
    #[arg(long, global = true)]
    pub conv: Option<String>,
    /// Select the most recently active conversation
    #[arg(long, global = true)]
    pub latest: bool,
    /// Override plugin data directory
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommand {
    /// Enable advisor for this conversation
    On,
    /// Disable advisor for this conversation and preempt in-flight reviews
    Off,
    /// Control whether delivered advice shows a collapsible System Message row in the chat UI
    Ui {
        /// Mode: `on`, `off`, or `inherit`
        mode: String,
        #[arg(long)]
        workspace: bool,
        #[arg(long)]
        global: bool,
    },
    /// Show advisor status, health, active model/effort, and recent findings
    Status,
    /// List recent advisor conversations
    List {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// View merged chronological timeline or inspect a specific backend run
    Logs {
        #[arg(default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        follow: bool,
    },
    /// List available models for the active backend
    Models,
    /// Set or inherit reviewer model for the active backend
    Model {
        slug: String,
        #[arg(long)]
        allow_unlisted: bool,
        #[arg(long)]
        workspace: bool,
        #[arg(long)]
        global: bool,
    },
    /// Set or inherit reasoning effort for the active backend
    Effort {
        level: String,
        #[arg(long)]
        workspace: bool,
        #[arg(long)]
        global: bool,
    },
    /// Switch active reviewer backend
    Backend {
        id: String,
        #[arg(long)]
        workspace: bool,
        #[arg(long)]
        global: bool,
    },
    /// Dump structured advisor audit entries (optionally with raw backend events)
    Dump {
        /// Optional positional mode: pass `raw` to include recent raw backend event streams
        mode: Option<String>,
        #[arg(long)]
        raw: bool,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Export a fully scrubbed diagnostic bundle
    Diag {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Trigger an on-demand synchronous review
    Ask { focus: Option<String> },
    /// Reset backend session, emission guard, and health circuit breaker
    Reset,
    /// Garbage-collect conversations and diag bundles inactive for >14 days
    Gc {
        #[arg(long, default_value_t = 14)]
        days: u64,
    },
}

pub fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Hook { stage } => hook::run_hook(stage),
        Commands::Review { conv_id, data_dir } => {
            let dir = config::resolve_data_dir(data_dir.as_deref());
            reviewer::run_reviewer_daemon(&dir, &conv_id)
        }
        Commands::Ctl { target, action } => ctl::run_ctl(target, action),
        Commands::Install {
            plugin_dir,
            data_dir,
            disabled,
        } => install::run_install(plugin_dir.as_deref(), data_dir.as_deref(), disabled),
        Commands::Uninstall {
            plugin_dir,
            data_dir,
            purge_data,
        } => install::run_uninstall(plugin_dir.as_deref(), data_dir.as_deref(), purge_data),
        Commands::Doctor {
            plugin_dir,
            data_dir,
            skip_live_canary,
        } => doctor::run_doctor(plugin_dir.as_deref(), data_dir.as_deref(), skip_live_canary),
        Commands::Probe { data_dir } => probe::run_probe(data_dir.as_deref()),
        Commands::Replay {
            transcript,
            scan_all_local,
            dry_render,
            step_range,
            workspace,
            backend,
            model,
            effort,
        } => replay::run_replay(
            transcript.as_deref(),
            scan_all_local,
            dry_render,
            step_range.as_deref(),
            workspace.as_deref(),
            backend.as_deref(),
            model.as_deref(),
            effort.as_deref(),
        ),
    }
}
