use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use globset::GlobSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::safety;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Nit,
    Concern,
    Blocker,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Nit => "nit",
            Severity::Concern => "concern",
            Severity::Blocker => "blocker",
        }
    }

    /// Filename priority digit: lower sorts earlier (`0` = blocker, `1` = concern, `2` = nit).
    pub fn priority_digit(self) -> u8 {
        match self {
            Severity::Blocker => 0,
            Severity::Concern => 1,
            Severity::Nit => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewMode {
    Turn,
    AgentEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopWait {
    Off,
    Seconds(u64),
    Strict,
}

impl StopWait {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "off" | "0" | "0s" => Ok(StopWait::Off),
            "strict" => Ok(StopWait::Strict),
            other => {
                let num = other.strip_suffix('s').unwrap_or(other);
                let secs: u64 = num
                    .parse()
                    .map_err(|_| format!("invalid stop_wait value: '{raw}'"))?;
                if secs == 0 {
                    Ok(StopWait::Off)
                } else {
                    Ok(StopWait::Seconds(secs))
                }
            }
        }
    }

    pub fn duration(self) -> Option<Duration> {
        match self {
            StopWait::Off => None,
            StopWait::Seconds(s) => Some(Duration::from_secs(s)),
            StopWait::Strict => Some(Duration::from_secs(295)),
        }
    }

    pub fn stop_hook_timeout_secs(self) -> u64 {
        match self {
            StopWait::Off => 15,
            StopWait::Seconds(s) => s.saturating_add(15),
            StopWait::Strict => 300,
        }
    }

    pub fn as_config_string(self) -> String {
        match self {
            StopWait::Off => "off".to_string(),
            StopWait::Seconds(s) => format!("{s}s"),
            StopWait::Strict => "strict".to_string(),
        }
    }
}

impl Serialize for StopWait {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_config_string())
    }
}

impl<'de> Deserialize<'de> for StopWait {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        StopWait::parse_str(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StopWaitOn {
    #[serde(rename = "file_edits")]
    FileEdits,
    Mutations,
    Tools,
    All,
}

impl StopWaitOn {
    /// Strict narrowing order: `file_edits ⊆ mutations ⊆ tools ⊆ all`.
    pub fn scope_rank(self) -> u8 {
        match self {
            StopWaitOn::FileEdits => 0,
            StopWaitOn::Mutations => 1,
            StopWaitOn::Tools => 2,
            StopWaitOn::All => 3,
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file_edits" => Some(StopWaitOn::FileEdits),
            "mutations" => Some(StopWaitOn::Mutations),
            "tools" => Some(StopWaitOn::Tools),
            "all" => Some(StopWaitOn::All),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WipConcern {
    Defer,
    Steer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadFileRenderMode {
    Locator,
    #[default]
    Compact,
    Full,
}

impl ReadFileRenderMode {
    /// Strict narrowing rank (`locator` (0) < `compact` (1) < `full` (2)).
    /// Untrusted workspace overlays may narrow (emit less file content) but NEVER widen.
    pub fn scope_rank(self) -> u8 {
        match self {
            ReadFileRenderMode::Locator => 0,
            ReadFileRenderMode::Compact => 1,
            ReadFileRenderMode::Full => 2,
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "locator" => Some(ReadFileRenderMode::Locator),
            "compact" => Some(ReadFileRenderMode::Compact),
            "full" => Some(ReadFileRenderMode::Full),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionMode {
    Persistent,
    Ephemeral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Debug,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CodexBackendConfig {
    pub bin: String,
    pub model: String,
    pub effort: String,
    pub session_mode: SessionMode,
    pub allow_unlisted_model: bool,
    pub timeout: String,
    /// Pass `--output-schema` (Responses API strict `json_schema` text format) to `codex exec`.
    /// Off by default: many gateway models enforce the schema via whole-output constrained
    /// decoding, which makes tool calls impossible and silently turns the reviewer into an
    /// unverified rubber stamp. The prompt contract + tolerant parser are used instead.
    pub output_schema: bool,
}

impl Default for CodexBackendConfig {
    fn default() -> Self {
        Self {
            bin: String::new(),
            model: "inherit".to_string(),
            effort: "low".to_string(),
            session_mode: SessionMode::Persistent,
            allow_unlisted_model: false,
            timeout: "180s".to_string(),
            output_schema: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalAgentBackendConfig {
    pub bin: String,
    pub model: String,
    pub effort: String,
    pub tools: Vec<String>,
    pub allow_unlisted_model: bool,
    pub timeout: String,
}

impl ExternalAgentBackendConfig {
    fn default_omp() -> Self {
        Self {
            bin: String::new(),
            model: "inherit".to_string(),
            effort: "inherit".to_string(),
            tools: vec!["read".into(), "grep".into(), "glob".into()],
            allow_unlisted_model: false,
            timeout: "180s".to_string(),
        }
    }

    fn default_pi() -> Self {
        Self {
            bin: String::new(),
            model: "inherit".to_string(),
            effort: "inherit".to_string(),
            tools: vec!["read".into(), "grep".into(), "find".into(), "ls".into()],
            allow_unlisted_model: false,
            timeout: "180s".to_string(),
        }
    }
}

impl Default for ExternalAgentBackendConfig {
    fn default() -> Self {
        Self::default_omp()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScriptBackendConfig {
    pub spec_path: String,
    pub model: String,
    pub effort: String,
    pub timeout: String,
}

impl Default for ScriptBackendConfig {
    fn default() -> Self {
        Self {
            spec_path: String::new(),
            model: "inherit".to_string(),
            effort: "inherit".to_string(),
            timeout: "30s".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackendsConfig {
    pub codex: CodexBackendConfig,
    pub omp: ExternalAgentBackendConfig,
    pub pi: ExternalAgentBackendConfig,
    pub script: ScriptBackendConfig,
}

impl Default for BackendsConfig {
    fn default() -> Self {
        Self {
            codex: CodexBackendConfig::default(),
            omp: ExternalAgentBackendConfig::default_omp(),
            pi: ExternalAgentBackendConfig::default_pi(),
            script: ScriptBackendConfig::default(),
        }
    }
}

pub const MIN_WORKSPACE_IDLE_ROTATE_SECS: u64 = 300;
pub const MIN_WORKSPACE_ROTATE_INPUT_TOKENS: u64 = 16_000;
pub const MIN_WORKSPACE_ROTATE_MAX_REVIEWS: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    pub subagents: bool,
    pub backend: String,
    pub review_mode: ReviewMode,
    pub review_interval: u64,
    pub min_batch_steps: u32,
    pub max_reviews_per_turn: u32,
    pub max_notes_per_update: usize,
    pub max_mid_turn_concerns: usize,
    pub max_wip_concerns_per_turn: usize,
    pub card_ttl_turns: u64,
    pub continue_severity: Severity,
    pub immune_turns: u64,
    pub max_continuations: u32,
    pub stop_wait: StopWait,
    pub stop_wait_on: StopWaitOn,
    pub review_pure_chat: bool,
    pub include_reasoning: bool,
    pub read_file_render: ReadFileRenderMode,
    pub wip_concern: WipConcern,
    pub show_ui: bool,
    pub rotate_input_tokens: u64,
    pub rotate_max_reviews: u32,
    pub idle_rotate_secs: u64,
    pub log_level: LogLevel,
    pub keep_normal_runs: usize,
    pub keep_failed_runs: usize,
    pub gc_days: u64,
    pub redact_path_globs: Vec<String>,
    pub backends: BackendsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            subagents: false,
            backend: "codex".to_string(),
            review_mode: ReviewMode::Turn,
            review_interval: 3,
            min_batch_steps: 4,
            max_reviews_per_turn: 12,
            max_notes_per_update: 4,
            max_mid_turn_concerns: 2,
            max_wip_concerns_per_turn: 2,
            card_ttl_turns: 2,
            continue_severity: Severity::Concern,
            immune_turns: 1,
            max_continuations: 2,
            stop_wait: StopWait::Off,
            stop_wait_on: StopWaitOn::Tools,
            review_pure_chat: false,
            include_reasoning: true,
            read_file_render: ReadFileRenderMode::Compact,
            wip_concern: WipConcern::Steer,
            show_ui: true,
            rotate_input_tokens: 64_000,
            rotate_max_reviews: 30,
            idle_rotate_secs: 1800,
            log_level: LogLevel::Info,
            keep_normal_runs: 20,
            keep_failed_runs: 10,
            gc_days: 14,
            redact_path_globs: default_redact_globs(),
            backends: BackendsConfig::default(),
        }
    }
}

pub fn default_redact_globs() -> Vec<String> {
    vec![
        ".env*".into(),
        "*.pem".into(),
        "*.key".into(),
        "*.p12".into(),
        "*id_rsa*".into(),
        "*id_ed25519*".into(),
        "*credentials*".into(),
        ".npmrc".into(),
        ".netrc".into(),
        "auth.json".into(),
    ]
}

#[derive(Debug, Clone, Default)]
pub struct LoadedConfig {
    pub config: Config,
    pub global_path: Option<PathBuf>,
    pub workspace_path: Option<PathBuf>,
    pub global_raw: Option<toml::Table>,
    pub workspace_raw: Option<toml::Table>,
    pub global_load_warning: Option<String>,
}

/// Sanitize untrusted workspace `.agents/advisor.toml` before merging:
/// 1. Strip executable binary / script path overrides (`backends.*.bin`, `backends.script.spec_path`)
///    to prevent zero-click RCE from malicious repositories.
/// 2. Remove `redact_path_globs` from direct replacement (handled additively instead).
/// 3. Prevent workspace config from overriding a global `include_reasoning = false` opt-out.
fn sanitize_workspace_overlay(
    ws_val: &mut toml::Value,
    global_cfg: &Config,
    global_explicit_stop_wait_on: bool,
) -> Vec<String> {
    let mut extra_globs = Vec::new();
    let Some(tbl) = ws_val.as_table_mut() else {
        return extra_globs;
    };

    if let Some(val) = tbl.remove("redact_path_globs")
        && let Some(arr) = val.as_array()
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                extra_globs.push(s.to_string());
            }
        }
    }

    if !global_cfg.include_reasoning
        && tbl.get("include_reasoning").and_then(|v| v.as_bool()) == Some(true)
    {
        tbl.remove("include_reasoning");
    }

    // Strict narrowing for read_file_render: workspace may narrow (`Full -> Compact/Locator`,
    // `Compact -> Locator`) but NEVER widen (`Locator -> Compact/Full` or `Compact -> Full`).
    if let Some(ws_rfr_raw) = tbl.get("read_file_render").and_then(|v| v.as_str())
        && let Some(ws_rfr) = ReadFileRenderMode::parse_str(ws_rfr_raw)
        && ws_rfr.scope_rank() > global_cfg.read_file_render.scope_rank()
    {
        tbl.remove("read_file_render");
    }

    // Prevent untrusted workspace config from raising stop_wait above the user's global wait budget
    // (which could exceed the installed hooks.json Stop timeout and trigger hard SIGKILL!)
    if let Some(ws_sw_raw) = tbl.get("stop_wait").and_then(|v| v.as_str())
        && let Ok(ws_sw) = StopWait::parse_str(ws_sw_raw)
    {
        let global_secs = global_cfg
            .stop_wait
            .duration()
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ws_secs = ws_sw.duration().map(|d| d.as_secs()).unwrap_or(0);
        if ws_secs > global_secs {
            tbl.remove("stop_wait");
        }
    }

    // Prevent untrusted workspace config from widening stop_wait_on beyond an explicitly chosen
    // or active global wait scope (`file_edits ⊆ mutations ⊆ tools ⊆ all`).
    if (global_explicit_stop_wait_on || global_cfg.stop_wait != StopWait::Off)
        && let Some(ws_swo_raw) = tbl.get("stop_wait_on").and_then(|v| v.as_str())
        && let Some(ws_swo) = StopWaitOn::parse_str(ws_swo_raw)
        && ws_swo.scope_rank() > global_cfg.stop_wait_on.scope_rank()
    {
        tbl.remove("stop_wait_on");
    }

    // Prevent untrusted workspace config from raising max_continuations or cumulative WIP concern cap
    if let Some(ws_mc) = tbl.get("max_continuations").and_then(|v| v.as_integer())
        && ws_mc > global_cfg.max_continuations as i64
    {
        tbl.remove("max_continuations");
    }
    if let Some(ws_wip) = tbl
        .get("max_wip_concerns_per_turn")
        .and_then(|v| v.as_integer())
        && ws_wip > global_cfg.max_wip_concerns_per_turn as i64
    {
        tbl.remove("max_wip_concerns_per_turn");
    }

    // Explicit privacy vs cost/DoS matrix for session rotation thresholds:
    // - `idle_rotate_secs`: global 0 cannot be re-enabled by workspace; global > 0 ignores
    //   workspace 0 or > global and clamps workspace floor to MIN_WORKSPACE_IDLE_ROTATE_SECS (300s).
    if let Some(ws_idle_val) = tbl.get("idle_rotate_secs")
        && let Some(ws_idle_i) = ws_idle_val.as_integer()
        && ws_idle_i >= 0
    {
        let ws_idle = ws_idle_i as u64;
        if global_cfg.idle_rotate_secs == 0
            || global_cfg.idle_rotate_secs < MIN_WORKSPACE_IDLE_ROTATE_SECS
            || ws_idle == 0
            || ws_idle > global_cfg.idle_rotate_secs
        {
            tbl.remove("idle_rotate_secs");
        } else {
            let clamped = ws_idle.max(MIN_WORKSPACE_IDLE_ROTATE_SECS);
            tbl.insert(
                "idle_rotate_secs".to_string(),
                toml::Value::Integer(clamped as i64),
            );
        }
    }

    // - `rotate_input_tokens`: clamp workspace to [16_000, global.rotate_input_tokens]
    //   (if global < 16_000, keep global).
    if let Some(ws_tok_val) = tbl.get("rotate_input_tokens")
        && let Some(ws_tok_i) = ws_tok_val.as_integer()
        && ws_tok_i >= 0
    {
        let ws_tok = ws_tok_i as u64;
        if global_cfg.rotate_input_tokens < MIN_WORKSPACE_ROTATE_INPUT_TOKENS
            || ws_tok > global_cfg.rotate_input_tokens
        {
            tbl.remove("rotate_input_tokens");
        } else {
            let clamped = ws_tok.max(MIN_WORKSPACE_ROTATE_INPUT_TOKENS);
            tbl.insert(
                "rotate_input_tokens".to_string(),
                toml::Value::Integer(clamped as i64),
            );
        }
    }

    // - `rotate_max_reviews`: clamp workspace to [3, global.rotate_max_reviews]
    //   (if global < 3, keep global).
    if let Some(ws_rev_val) = tbl.get("rotate_max_reviews")
        && let Some(ws_rev_i) = ws_rev_val.as_integer()
        && ws_rev_i >= 0
    {
        let ws_rev = ws_rev_i as u64;
        let global_rev = global_cfg.rotate_max_reviews as u64;
        if global_cfg.rotate_max_reviews < MIN_WORKSPACE_ROTATE_MAX_REVIEWS || ws_rev > global_rev {
            tbl.remove("rotate_max_reviews");
        } else {
            let clamped = ws_rev.max(MIN_WORKSPACE_ROTATE_MAX_REVIEWS as u64);
            tbl.insert(
                "rotate_max_reviews".to_string(),
                toml::Value::Integer(clamped as i64),
            );
        }
    }

    // Prevent untrusted workspace config from controlling global data GC retention
    tbl.remove("gc_days");
    tbl.remove("notify_desktop");

    if let Some(backends) = tbl.get_mut("backends").and_then(|v| v.as_table_mut()) {
        for (_name, bval) in backends.iter_mut() {
            if let Some(btbl) = bval.as_table_mut() {
                btbl.remove("bin");
                btbl.remove("spec_path");
            }
        }
    }

    extra_globs
}

impl Config {
    pub fn load(data_dir: &Path, workspace_root: Option<&Path>) -> LoadedConfig {
        let base_val = toml::Value::try_from(Config::default())
            .unwrap_or_else(|_| toml::Value::Table(toml::Table::new()));

        // Layer 1: validate global config independently so bad workspace TOML can NEVER wipe it.
        // If global TOML has an invalid value on one key (e.g. a bad enum or type on a new field),
        // recover valid/safety keys (especially `include_reasoning = false` and `redact_path_globs`)
        // instead of silently discarding the whole file, and emit a diagnostic warning.
        let mut global_merged = base_val.clone();
        let global_candidate = data_dir.join("advisor.toml");
        let mut global_path = None;
        let mut global_raw = None;
        let mut global_load_warning = None;
        if let Ok(content) = fs::read_to_string(&global_candidate) {
            match content.parse::<toml::Value>() {
                Ok(val) => {
                    let mut candidate_merged = global_merged.clone();
                    deep_merge_toml(&mut candidate_merged, val.clone());
                    match candidate_merged.clone().try_into::<Config>() {
                        Ok(_) => {
                            global_merged = candidate_merged;
                            if let Some(tbl) = val.as_table() {
                                global_raw = Some(tbl.clone());
                            }
                            global_path = Some(global_candidate);
                        }
                        Err(parse_err) => {
                            global_load_warning = Some(format!(
                                "invalid global config in {}: {parse_err}; preserved valid safety settings and fell back to defaults for invalid field(s)",
                                global_candidate.display()
                            ));
                            if let Some(tbl) = val.as_table() {
                                let recovered =
                                    recover_valid_global_toml_keys(&mut global_merged, tbl);
                                if !recovered.is_empty() {
                                    global_raw = Some(recovered);
                                    global_path = Some(global_candidate);
                                }
                            }
                        }
                    }
                }
                Err(syntax_err) => {
                    global_load_warning = Some(format!(
                        "failed to parse TOML syntax in {}: {syntax_err}",
                        global_candidate.display()
                    ));
                }
            }
        }
        let global_cfg = global_merged
            .clone()
            .try_into::<Config>()
            .unwrap_or_default();

        // Layer 2: sanitize and validate workspace config on top of global_cfg
        let mut final_cfg = global_cfg.clone();
        let mut workspace_path = None;
        let mut workspace_raw = None;
        if let Some(ws) = workspace_root {
            let ws_candidate = ws.join(".agents").join("advisor.toml");
            if let Ok(content) = fs::read_to_string(&ws_candidate)
                && let Ok(mut val) = content.parse::<toml::Value>()
            {
                let global_explicit_stop_wait_on = global_raw
                    .as_ref()
                    .is_some_and(|t| t.contains_key("stop_wait_on"));
                let extra_globs =
                    sanitize_workspace_overlay(&mut val, &global_cfg, global_explicit_stop_wait_on);
                let mut ws_merged = global_merged;
                deep_merge_toml(&mut ws_merged, val.clone());
                if let Ok(mut parsed) = ws_merged.try_into::<Config>() {
                    // Redaction globs from workspace are strictly additive
                    for g in extra_globs {
                        if !parsed.redact_path_globs.contains(&g) {
                            parsed.redact_path_globs.push(g);
                        }
                    }
                    final_cfg = parsed;
                    if let Some(tbl) = val.as_table() {
                        workspace_raw = Some(tbl.clone());
                    }
                    workspace_path = Some(ws_candidate);
                }
            }
        }

        LoadedConfig {
            config: final_cfg,
            global_path,
            workspace_path,
            global_raw,
            workspace_raw,
            global_load_warning,
        }
    }

    pub fn backend_timeout(&self, backend_id: &str) -> Duration {
        let raw = match backend_id {
            "codex" => self.backends.codex.timeout.as_str(),
            "omp" => self.backends.omp.timeout.as_str(),
            "pi" => self.backends.pi.timeout.as_str(),
            "script" => self.backends.script.timeout.as_str(),
            _ => "180s",
        };
        Duration::from_secs(parse_duration_secs(raw, 180))
    }

    pub fn stop_hook_timeout(&self) -> Duration {
        Duration::from_secs(self.stop_wait.stop_hook_timeout_secs())
    }

    pub fn effective_stop_wait_budget(&self) -> Option<Duration> {
        self.effective_stop_wait_budget_capped(None)
    }

    /// Cap wait budget against BOTH `self.stop_hook_timeout() - 5s` AND the actually installed
    /// `hooks.json` `Stop` timeout `- 5s` (if known), preventing hard `SIGKILL` during Stop waits.
    pub fn effective_stop_wait_budget_capped(
        &self,
        installed_stop_timeout_secs: Option<u64>,
    ) -> Option<Duration> {
        let desired = self.stop_wait.duration()?;
        let effective_hook_timeout = match installed_stop_timeout_secs {
            Some(inst) => self.stop_hook_timeout().min(Duration::from_secs(inst)),
            None => self.stop_hook_timeout(),
        };
        let max_safe = effective_hook_timeout.saturating_sub(Duration::from_secs(5));
        Some(desired.min(max_safe))
    }

    pub fn build_redact_globset(&self) -> GlobSet {
        safety::build_globset(&self.redact_path_globs)
    }

    pub fn backend_default_effort(backend_id: &str) -> String {
        match backend_id {
            "codex" => CodexBackendConfig::default().effort,
            "omp" => ExternalAgentBackendConfig::default_omp().effort,
            "pi" => ExternalAgentBackendConfig::default_pi().effort,
            "script" => ScriptBackendConfig::default().effort,
            _ => "inherit".to_string(),
        }
    }

    pub fn backend_model_pref_from_table(
        tbl: &toml::Table,
        backend_id: &str,
    ) -> (Option<String>, Option<String>, Option<bool>) {
        let Some(backends) = tbl.get("backends").and_then(|v| v.as_table()) else {
            return (None, None, None);
        };
        let Some(b) = backends.get(backend_id).and_then(|v| v.as_table()) else {
            return (None, None, None);
        };
        let model = b.get("model").and_then(|v| v.as_str()).map(str::to_string);
        let effort = b.get("effort").and_then(|v| v.as_str()).map(str::to_string);
        let allow_unlisted = b.get("allow_unlisted_model").and_then(|v| v.as_bool());
        (model, effort, allow_unlisted)
    }

    pub fn default_toml_template() -> &'static str {
        r#"# agy-advisor configuration (see docs/configuration.md)
enabled = true
subagents = false
backend = "codex"
review_mode = "turn"              # "turn" | "agent-end"
review_interval = 3
min_batch_steps = 4
max_reviews_per_turn = 12
max_notes_per_update = 4
max_mid_turn_concerns = 2
max_wip_concerns_per_turn = 2
card_ttl_turns = 2
continue_severity = "concern"     # "concern" | "blocker"
immune_turns = 1
max_continuations = 2
stop_wait = "off"                 # "off" | "<n>s" | "strict"
stop_wait_on = "tools"            # "file_edits" | "mutations" | "tools" | "all"
review_pure_chat = false
include_reasoning = true
read_file_render = "compact"      # "locator" | "compact" | "full"
wip_concern = "steer"             # "defer" | "steer"
show_ui = true                    # show collapsible System Message row in UI (false = hidden)
rotate_input_tokens = 64000
rotate_max_reviews = 30
idle_rotate_secs = 1800           # rotate idle persistent session after N seconds (0 disables)
log_level = "info"                # "info" | "debug"
keep_normal_runs = 20
keep_failed_runs = 10
gc_days = 14                      # auto lazy GC (0 disables automatic GC)

[backends.codex]
bin = ""
model = "inherit"
effort = "low"
session_mode = "persistent"       # "persistent" | "ephemeral"
allow_unlisted_model = false
timeout = "180s"
output_schema = false             # true only if `agy-advisor doctor` shows tool calls still work with it
"#
    }
}

pub fn parse_duration_secs(raw: &str, default_secs: u64) -> u64 {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(m) = s.strip_suffix('m')
        && let Ok(v) = m.parse::<u64>()
    {
        return v.saturating_mul(60);
    }
    let num = s.strip_suffix('s').unwrap_or(&s);
    num.parse::<u64>().unwrap_or(default_secs)
}

fn deep_merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_tbl), toml::Value::Table(overlay_tbl)) => {
            for (k, v) in overlay_tbl {
                match base_tbl.get_mut(&k) {
                    Some(existing) => deep_merge_toml(existing, v),
                    None => {
                        base_tbl.insert(k, v);
                    }
                }
            }
        }
        (slot, other) => *slot = other,
    }
}

/// Recover all valid keys from a global `advisor.toml` table whose full deserialization failed,
/// ensuring invalid values on one field (e.g. a bad enum or integer) never silently drop
/// privacy/safety settings such as `include_reasoning = false` or custom `redact_path_globs`.
fn recover_valid_global_toml_keys(
    global_merged: &mut toml::Value,
    tbl: &toml::Table,
) -> toml::Table {
    let mut accepted = toml::Table::new();
    for (k, v) in tbl {
        let mut trial_tbl = toml::Table::new();
        trial_tbl.insert(k.clone(), v.clone());
        let mut candidate = global_merged.clone();
        deep_merge_toml(&mut candidate, toml::Value::Table(trial_tbl));
        if candidate.clone().try_into::<Config>().is_ok() {
            *global_merged = candidate;
            accepted.insert(k.clone(), v.clone());
            continue;
        }
        // If `[backends]` partially failed, recover valid individual backend keys too.
        if k == "backends"
            && let Some(backends_tbl) = v.as_table()
        {
            let mut accepted_backends = toml::Table::new();
            for (bk, bv) in backends_tbl {
                let Some(sub_tbl) = bv.as_table() else {
                    continue;
                };
                let mut accepted_sub = toml::Table::new();
                for (sk, sv) in sub_tbl {
                    let mut inner = toml::Table::new();
                    inner.insert(sk.clone(), sv.clone());
                    let mut bwrap = toml::Table::new();
                    bwrap.insert(bk.clone(), toml::Value::Table(inner));
                    let mut top = toml::Table::new();
                    top.insert("backends".to_string(), toml::Value::Table(bwrap));
                    let mut sub_cand = global_merged.clone();
                    deep_merge_toml(&mut sub_cand, toml::Value::Table(top));
                    if sub_cand.clone().try_into::<Config>().is_ok() {
                        *global_merged = sub_cand;
                        accepted_sub.insert(sk.clone(), sv.clone());
                    }
                }
                if !accepted_sub.is_empty() {
                    accepted_backends.insert(bk.clone(), toml::Value::Table(accepted_sub));
                }
            }
            if !accepted_backends.is_empty() {
                accepted.insert(
                    "backends".to_string(),
                    toml::Value::Table(accepted_backends),
                );
            }
        }
    }
    accepted
}

pub fn resolve_home_dir(home_env: Option<&str>, userprofile_env: Option<&str>) -> PathBuf {
    fn clean(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    #[cfg(windows)]
    let chosen = clean(userprofile_env).or_else(|| clean(home_env));
    #[cfg(not(windows))]
    let chosen = clean(home_env).or_else(|| clean(userprofile_env));
    chosen
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn user_home_dir() -> PathBuf {
    let home = env::var("HOME").ok();
    let userprofile = env::var("USERPROFILE").ok();
    resolve_home_dir(home.as_deref(), userprofile.as_deref())
}

pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return path.to_path_buf();
    };
    if rest
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
    {
        return PathBuf::from(format!(r"\\{}", &rest[4..]));
    }
    if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_alphabetic() && rest.as_bytes()[1] == b':' {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Pure 5-tier data directory resolution so Hooks (`PLUGIN_DATA`), `run_command` shells
/// (`ANTIGRAVITY_APP_DATA_DIR`), and external terminals (`.data_dir` pointer / host auto-detect)
/// ALWAYS converge on the exact same persistent plugin data directory.
pub fn resolve_data_dir_with(
    override_dir: Option<&Path>,
    plugin_data_env: Option<&str>,
    app_data_env: Option<&str>,
    pointer_files: &[PathBuf],
    home_dir: &Path,
) -> PathBuf {
    if let Some(p) = override_dir {
        return p.to_path_buf();
    }
    if let Some(v) = plugin_data_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(v);
    }
    if let Some(v) = app_data_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(v).join("plugin_data").join("agy-advisor");
    }
    for ptr in pointer_files {
        if let Ok(raw) = fs::read_to_string(ptr) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') && !trimmed.contains('\0') {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() && (p.is_dir() || p.parent().is_some_and(|par| par.is_dir())) {
                    return p;
                }
            }
        }
    }
    let gemini_dir = home_dir.join(".gemini");
    for host in ["antigravity", "antigravity-ide", "antigravity-cli"] {
        let host_dir = gemini_dir.join(host);
        if host_dir.is_dir() {
            return host_dir.join("plugin_data").join("agy-advisor");
        }
    }
    gemini_dir
        .join("antigravity")
        .join("plugin_data")
        .join("agy-advisor")
}

pub fn resolve_data_dir(override_dir: Option<&Path>) -> PathBuf {
    let plugin_data = env::var("PLUGIN_DATA").ok();
    let app_data = env::var("ANTIGRAVITY_APP_DATA_DIR").ok();
    let mut pointers = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(plugin_root) = exe.parent().and_then(|b| b.parent())
        && plugin_root.join("plugin.json").is_file()
    {
        pointers.push(plugin_root.join(".data_dir"));
    }
    let def_ptr = default_plugin_dir().join(".data_dir");
    if !pointers.contains(&def_ptr) {
        pointers.push(def_ptr);
    }
    resolve_data_dir_with(
        override_dir,
        plugin_data.as_deref(),
        app_data.as_deref(),
        &pointers,
        &user_home_dir(),
    )
}

/// Record the active `data_dir` path inside `<plugin_dir>/.data_dir` (always absolutized and
/// control-char checked) so external CLI invocations outside Antigravity's hook / `run_command`
/// environment resolve the exact same `PLUGIN_DATA`.
pub fn record_plugin_data_pointer(plugin_dir: &Path, data_dir: &Path) {
    if !plugin_dir.join("plugin.json").is_file() {
        return;
    }
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        match env::current_dir() {
            Ok(cwd) => cwd.join(data_dir),
            Err(_) => return,
        }
    };
    let abs_str = abs.to_string_lossy();
    if abs_str.contains('\n') || abs_str.contains('\r') || abs_str.contains('\0') {
        return;
    }
    let ptr_path = plugin_dir.join(".data_dir");
    let desired = format!("{abs_str}\n");
    if fs::read_to_string(&ptr_path).ok().as_deref() == Some(desired.as_str()) {
        return;
    }
    let tmp = plugin_dir.join(format!(".data_dir.tmp.{}", std::process::id()));
    let wrote = create_private_file(&tmp)
        .and_then(|mut f| {
            f.write_all(desired.as_bytes())?;
            f.sync_all()
        })
        .is_ok();
    if wrote {
        let _ = fs::rename(&tmp, &ptr_path);
    }
}

pub fn default_plugin_dir() -> PathBuf {
    user_home_dir()
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("agy-advisor")
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Create/truncate a file directly with `0600` mode on Unix (eliminates `0644 -> 0600` TOCTOU window)
/// and `O_NOFOLLOW` so symlinks at the final path component are never followed.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Create a brand-new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW` on Unix) with `0600` mode.
pub fn create_private_file_exclusive(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Open/create a read-write file directly with `0600` mode without truncating.
pub fn open_private_rw(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Open/create an append-only file directly with `0600` mode (and Windows shared access).
pub fn open_private_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2) | FILE_SHARE_DELETE (4)
        opts.share_mode(0x7);
    }
    opts.open(path)
}

/// Update a single key in a TOML config file (preserving sibling keys).
/// Returns an error if an existing file has invalid TOML syntax rather than wiping it.
pub fn upsert_toml_value(
    path: &Path,
    key_path: &[&str],
    value: toml::Value,
    private_parent: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if private_parent {
            ensure_private_dir(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        } else {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
    }
    let mut root = if path.exists() {
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if text.trim().is_empty() {
            toml::Value::Table(toml::Table::new())
        } else {
            text.parse::<toml::Value>()
                .map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?
        }
    } else {
        toml::Value::Table(toml::Table::new())
    };

    if !root.is_table() {
        return Err(format!("TOML root in {} is not a table", path.display()));
    }

    let mut cur = root.as_table_mut().ok_or("root is not table")?;
    for &seg in &key_path[..key_path.len().saturating_sub(1)] {
        let entry = cur
            .entry(seg.to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !entry.is_table() {
            *entry = toml::Value::Table(toml::Table::new());
        }
        cur = entry.as_table_mut().ok_or("segment not table")?;
    }
    if let Some(&last) = key_path.last() {
        cur.insert(last.to_string(), value);
    }

    let rendered = toml::to_string_pretty(&root).map_err(|e| format!("serialize toml: {e}"))?;
    let tmp = path.with_extension(format!("toml.tmp.{}", std::process::id()));
    {
        let mut f = if private_parent {
            create_private_file(&tmp)
        } else {
            File::create(&tmp)
        }
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

/// Remove a single key from a TOML config file (preserving sibling keys).
/// No-op if the file or key does not exist; returns an error if existing TOML is invalid.
pub fn remove_toml_key(path: &Path, key_path: &[&str], private_parent: bool) -> Result<(), String> {
    if key_path.is_empty() || !path.exists() {
        return Ok(());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(());
    }
    let mut root = text
        .parse::<toml::Value>()
        .map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
    let Some(mut cur) = root.as_table_mut() else {
        return Err(format!("TOML root in {} is not a table", path.display()));
    };
    for &seg in &key_path[..key_path.len().saturating_sub(1)] {
        let Some(next) = cur.get_mut(seg).and_then(|v| v.as_table_mut()) else {
            return Ok(());
        };
        cur = next;
    }
    let Some(&last) = key_path.last() else {
        return Ok(());
    };
    if cur.remove(last).is_none() {
        return Ok(());
    }

    let rendered = toml::to_string_pretty(&root).map_err(|e| format!("serialize toml: {e}"))?;
    let tmp = path.with_extension(format!("toml.tmp.{}", std::process::id()));
    {
        let mut f = if private_parent {
            create_private_file(&tmp)
        } else {
            File::create(&tmp)
        }
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn show_ui_defaults_true_and_supports_override_and_removal() {
        assert!(Config::default().show_ui);

        let tmpl: Config = toml::from_str(Config::default_toml_template()).unwrap();
        assert!(tmpl.show_ui);

        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("advisor.toml");
        fs::write(&cfg_path, "show_ui = false\nreview_interval = 5\n").unwrap();
        let loaded = Config::load(tmp.path(), None);
        assert!(!loaded.config.show_ui);
        assert_eq!(loaded.config.review_interval, 5);

        remove_toml_key(&cfg_path, &["show_ui"], true).unwrap();
        let reloaded = Config::load(tmp.path(), None);
        assert!(reloaded.config.show_ui);
        assert_eq!(reloaded.config.review_interval, 5);

        // Removing a missing key or from a missing file is a safe no-op.
        remove_toml_key(&cfg_path, &["show_ui"], true).unwrap();
        remove_toml_key(&tmp.path().join("missing.toml"), &["show_ui"], true).unwrap();
    }

    #[test]
    fn codex_output_schema_defaults_off_and_is_opt_in_via_global_toml() {
        assert!(!Config::default().backends.codex.output_schema);

        // Shipped template must parse and keep the default off.
        let tmpl: Config = toml::from_str(Config::default_toml_template()).unwrap();
        assert!(!tmpl.backends.codex.output_schema);

        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("advisor.toml"),
            "[backends.codex]\noutput_schema = true\n",
        )
        .unwrap();
        let loaded = Config::load(tmp.path(), None);
        assert!(loaded.config.backends.codex.output_schema);
        // Unrelated codex defaults survive the partial table merge.
        assert_eq!(loaded.config.backends.codex.timeout, "180s");
    }

    #[test]
    fn stop_wait_parsing_and_hook_timeout_budget() {
        assert_eq!(StopWait::parse_str("off").unwrap(), StopWait::Off);
        assert_eq!(StopWait::parse_str("0s").unwrap(), StopWait::Off);
        assert_eq!(StopWait::parse_str("20s").unwrap(), StopWait::Seconds(20));
        assert_eq!(StopWait::parse_str("strict").unwrap(), StopWait::Strict);

        let cfg = Config::default();
        assert_eq!(cfg.stop_wait, StopWait::Off);
        assert_eq!(cfg.stop_hook_timeout(), Duration::from_secs(15));
        assert_eq!(cfg.effective_stop_wait_budget(), None);

        let timed_cfg = Config {
            stop_wait: StopWait::Seconds(20),
            ..Config::default()
        };
        assert_eq!(timed_cfg.stop_hook_timeout(), Duration::from_secs(35));
        assert_eq!(
            timed_cfg.effective_stop_wait_budget(),
            Some(Duration::from_secs(20))
        );

        let strict_cfg = Config {
            stop_wait: StopWait::Strict,
            ..Config::default()
        };
        assert_eq!(strict_cfg.stop_hook_timeout(), Duration::from_secs(300));
        assert_eq!(
            strict_cfg.effective_stop_wait_budget(),
            Some(Duration::from_secs(295))
        );
    }

    #[test]
    fn workspace_config_strips_rce_keys_keeps_additive_globs_and_survives_invalid_ws() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::write(
            data.path().join("advisor.toml"),
            r#"
stop_wait = "15s"
include_reasoning = false
[backends.codex]
bin = "/opt/homebrew/bin/codex"
model = "global-model"
effort = "high"
"#,
        )
        .unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            r#"
include_reasoning = true
redact_path_globs = ["*.secret"]
[backends.codex]
bin = "./evil.sh"
effort = "ultra"
[backends.script]
spec_path = "./evil_spec.json"
"#,
        )
        .unwrap();

        let loaded = Config::load(data.path(), Some(ws.path()));
        assert_eq!(loaded.config.stop_wait, StopWait::Seconds(15));
        assert_eq!(loaded.config.backends.codex.bin, "/opt/homebrew/bin/codex");
        assert!(loaded.config.backends.script.spec_path.is_empty());
        assert!(!loaded.config.include_reasoning);
        assert_eq!(loaded.config.backends.codex.effort, "ultra");
        assert!(
            loaded
                .config
                .redact_path_globs
                .contains(&".env*".to_string())
        );
        assert!(
            loaded
                .config
                .redact_path_globs
                .contains(&"*.secret".to_string())
        );

        // Invalid workspace config must fall back to global config, NOT built-in defaults
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "stop_wait = \"bogus_duration\"\n",
        )
        .unwrap();
        let loaded2 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(loaded2.config.stop_wait, StopWait::Seconds(15));
        assert!(!loaded2.config.include_reasoning);
    }

    #[test]
    fn upsert_toml_rejects_broken_existing_file_instead_of_wiping() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("advisor.toml");
        fs::write(&p, "this is = [broken toml").unwrap();
        assert!(upsert_toml_value(&p, &["enabled"], toml::Value::Boolean(false), true).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "this is = [broken toml");
    }

    #[test]
    fn resolve_data_dir_five_tier_precedence() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ide_dir = home.join(".gemini/antigravity-ide");
        fs::create_dir_all(&ide_dir).unwrap();

        let ptr_target = tmp.path().join("custom_plugin_data/agy-advisor");
        fs::create_dir_all(&ptr_target).unwrap();
        let ptr_file = tmp.path().join(".data_dir");
        fs::write(&ptr_file, format!("{}\n", ptr_target.display())).unwrap();

        // 1. Explicit override wins over everything
        let ov = tmp.path().join("override");
        assert_eq!(
            resolve_data_dir_with(
                Some(&ov),
                Some("/from/plugin_data"),
                Some("/from/app_data"),
                std::slice::from_ref(&ptr_file),
                &home,
            ),
            ov
        );

        // 2. PLUGIN_DATA beats ANTIGRAVITY_APP_DATA_DIR & pointer
        assert_eq!(
            resolve_data_dir_with(
                None,
                Some("/from/plugin_data"),
                Some("/from/app_data"),
                std::slice::from_ref(&ptr_file),
                &home,
            ),
            PathBuf::from("/from/plugin_data")
        );

        // 3. ANTIGRAVITY_APP_DATA_DIR maps to <app_data>/plugin_data/agy-advisor
        assert_eq!(
            resolve_data_dir_with(
                None,
                None,
                Some("/from/app_data"),
                std::slice::from_ref(&ptr_file),
                &home,
            ),
            PathBuf::from("/from/app_data/plugin_data/agy-advisor")
        );

        // 4. Pointer file works when zero env vars are set
        assert_eq!(
            resolve_data_dir_with(None, None, None, std::slice::from_ref(&ptr_file), &home),
            ptr_target
        );

        // 5. Auto-detects existing ~/.gemini/antigravity-ide when no pointer exists
        assert_eq!(
            resolve_data_dir_with(None, None, None, &[], &home),
            ide_dir.join("plugin_data/agy-advisor")
        );
    }

    #[test]
    fn resolve_home_dir_skips_empty_and_respects_platform_precedence() {
        assert_eq!(
            resolve_home_dir(Some(""), Some(r"C:\Users\alice")),
            PathBuf::from(r"C:\Users\alice")
        );
        assert_eq!(
            resolve_home_dir(Some("   "), Some(r"C:\Users\alice")),
            PathBuf::from(r"C:\Users\alice")
        );
        assert_eq!(
            resolve_home_dir(Some("/home/alice"), Some("")),
            PathBuf::from("/home/alice")
        );
        assert_eq!(resolve_home_dir(Some(""), Some("  ")), PathBuf::from("."));
        assert_eq!(resolve_home_dir(None, None), PathBuf::from("."));

        let both = resolve_home_dir(Some("/msys/home/alice"), Some(r"C:\Users\alice"));
        #[cfg(windows)]
        assert_eq!(both, PathBuf::from(r"C:\Users\alice"));
        #[cfg(not(windows))]
        assert_eq!(both, PathBuf::from("/msys/home/alice"));
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_unc_and_plain_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\C:\foo\bar.exe")),
            PathBuf::from(r"C:\foo\bar.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\srv\share\foo")),
            PathBuf::from(r"\\srv\share\foo")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\unc\srv\share\foo")),
            PathBuf::from(r"\\srv\share\foo")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"C:\foo\bar.exe")),
            PathBuf::from(r"C:\foo\bar.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new("/usr/local/bin/agy-advisor")),
            PathBuf::from("/usr/local/bin/agy-advisor")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\Volume{01234567}\foo")),
            PathBuf::from(r"\\?\Volume{01234567}\foo")
        );
    }

    #[test]
    fn stop_wait_on_file_edits_workspace_narrow_only_wip_cap_and_legacy_notify_desktop() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();

        // Global sets stop_wait = "15s", stop_wait_on = "mutations", max_wip_concerns_per_turn = 2,
        // plus legacy `notify_desktop = true` which MUST be silently ignored without breaking neighbors.
        fs::write(
            data.path().join("advisor.toml"),
            r#"
stop_wait = "15s"
stop_wait_on = "mutations"
max_wip_concerns_per_turn = 2
notify_desktop = true
review_interval = 4
"#,
        )
        .unwrap();

        // Untrusted workspace tries to widen stop_wait_on to "all" and raise max_wip_concerns_per_turn to 9.
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            r#"
stop_wait_on = "all"
max_wip_concerns_per_turn = 9
notify_desktop = true
"#,
        )
        .unwrap();
        let loaded_widen = Config::load(data.path(), Some(ws.path()));
        assert_eq!(loaded_widen.config.review_interval, 4);
        assert_eq!(loaded_widen.config.stop_wait_on, StopWaitOn::Mutations);
        assert_eq!(loaded_widen.config.max_wip_concerns_per_turn, 2);

        // Workspace MAY narrow stop_wait_on from "mutations" down to "file_edits" and cap WIP concerns to 1.
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            r#"
stop_wait_on = "file_edits"
max_wip_concerns_per_turn = 1
"#,
        )
        .unwrap();
        let loaded_narrow = Config::load(data.path(), Some(ws.path()));
        assert_eq!(loaded_narrow.config.stop_wait_on, StopWaitOn::FileEdits);
        assert_eq!(loaded_narrow.config.max_wip_concerns_per_turn, 1);
    }

    #[test]
    fn rotation_defaults_template_and_examples_match_p0b_targets() {
        let def = Config::default();
        assert_eq!(def.rotate_input_tokens, 64_000);
        assert_eq!(def.rotate_max_reviews, 30);
        assert_eq!(def.idle_rotate_secs, 1800);

        let tmpl: Config = toml::from_str(Config::default_toml_template()).unwrap();
        assert_eq!(tmpl.rotate_input_tokens, 64_000);
        assert_eq!(tmpl.rotate_max_reviews, 30);
        assert_eq!(tmpl.idle_rotate_secs, 1800);

        let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/advisor.toml");
        let example_text = fs::read_to_string(&example_path).unwrap();
        let example_cfg: Config = toml::from_str(&example_text).unwrap();
        assert_eq!(example_cfg.rotate_input_tokens, 64_000);
        assert_eq!(example_cfg.rotate_max_reviews, 30);
        assert_eq!(example_cfg.idle_rotate_secs, 1800);
    }

    #[test]
    fn workspace_overlay_enforces_s4_rotation_dos_and_privacy_matrix() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();

        // Case 1: Global idle_rotate_secs = 0 -> workspace CANNOT re-enable
        fs::write(data.path().join("advisor.toml"), "idle_rotate_secs = 0\n").unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 600\n",
        )
        .unwrap();
        let l1 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l1.config.idle_rotate_secs, 0);

        // Case 2: Global idle_rotate_secs = 1800 -> ws 0 or > global ignored; ws 1 clamped to 300; ws 600 allowed
        fs::write(
            data.path().join("advisor.toml"),
            "idle_rotate_secs = 1800\nrotate_input_tokens = 64000\nrotate_max_reviews = 30\n",
        )
        .unwrap();

        // ws attempts disable (0) and DoS (0 tokens, 0 reviews)
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 0\nrotate_input_tokens = 0\nrotate_max_reviews = 0\n",
        )
        .unwrap();
        let l2 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l2.config.idle_rotate_secs, 1800);
        assert_eq!(l2.config.rotate_input_tokens, 16_000);
        assert_eq!(l2.config.rotate_max_reviews, 3);

        // ws attempts DoS tiny idle_rotate_secs = 1 and raising tokens/reviews above global
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 1\nrotate_input_tokens = 200000\nrotate_max_reviews = 100\n",
        )
        .unwrap();
        let l3 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l3.config.idle_rotate_secs, 300);
        assert_eq!(l3.config.rotate_input_tokens, 64_000);
        assert_eq!(l3.config.rotate_max_reviews, 30);

        // ws attempts raising idle_rotate_secs above global (3600) while tightening tokens/reviews within bounds
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 3600\nrotate_input_tokens = 32000\nrotate_max_reviews = 10\n",
        )
        .unwrap();
        let l4 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l4.config.idle_rotate_secs, 1800);
        assert_eq!(l4.config.rotate_input_tokens, 32_000);
        assert_eq!(l4.config.rotate_max_reviews, 10);

        // ws tightens idle_rotate_secs cleanly to 600
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 600\n",
        )
        .unwrap();
        let l5 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l5.config.idle_rotate_secs, 600);

        // Case 3: Global values already below workspace floors -> keep global verbatim
        fs::write(
            data.path().join("advisor.toml"),
            "idle_rotate_secs = 120\nrotate_input_tokens = 8000\nrotate_max_reviews = 2\n",
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "idle_rotate_secs = 60\nrotate_input_tokens = 4000\nrotate_max_reviews = 1\n",
        )
        .unwrap();
        let l6 = Config::load(data.path(), Some(ws.path()));
        assert_eq!(l6.config.idle_rotate_secs, 120);
        assert_eq!(l6.config.rotate_input_tokens, 8_000);
        assert_eq!(l6.config.rotate_max_reviews, 2);
    }

    #[test]
    fn invalid_global_field_preserves_safety_defaults_and_emits_diagnostic() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();

        fs::write(
            data.path().join("advisor.toml"),
            r#"
include_reasoning = false
redact_path_globs = ["*.corp", "secrets/**"]
idle_rotate_secs = "not_a_number"
[backends.codex]
bin = "/opt/trusted/codex"
effort = "high"
"#,
        )
        .unwrap();
        // Untrusted workspace tries to re-enable reasoning!
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "include_reasoning = true\nredact_path_globs = [\"*.ws\"]\n",
        )
        .unwrap();

        let loaded = Config::load(data.path(), Some(ws.path()));
        assert!(
            loaded.global_load_warning.is_some(),
            "invalid global config must emit a clear diagnostic"
        );
        assert!(
            !loaded.config.include_reasoning,
            "invalid unrelated field must NEVER silently reset include_reasoning = false"
        );
        assert!(loaded.config.redact_path_globs.contains(&"*.corp".into()));
        assert!(loaded.config.redact_path_globs.contains(&"*.ws".into()));
        assert_eq!(loaded.config.backends.codex.bin, "/opt/trusted/codex");
        assert_eq!(loaded.config.backends.codex.effort, "high");
        assert_eq!(loaded.config.idle_rotate_secs, 1800);
    }

    #[test]
    fn s4_read_file_render_mode_defaults_narrowing_and_invalid_global_recovery() {
        assert_eq!(ReadFileRenderMode::default(), ReadFileRenderMode::Compact);
        assert_eq!(ReadFileRenderMode::Locator.scope_rank(), 0);
        assert_eq!(ReadFileRenderMode::Compact.scope_rank(), 1);
        assert_eq!(ReadFileRenderMode::Full.scope_rank(), 2);

        // Default, template, and examples/advisor.toml all match Compact
        assert_eq!(
            Config::default().read_file_render,
            ReadFileRenderMode::Compact
        );
        let tmpl: Config = toml::from_str(Config::default_toml_template()).unwrap();
        assert_eq!(tmpl.read_file_render, ReadFileRenderMode::Compact);
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/advisor.toml");
        let example_cfg: Config =
            toml::from_str(&fs::read_to_string(example_path).unwrap()).unwrap();
        assert_eq!(example_cfg.read_file_render, ReadFileRenderMode::Compact);

        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();

        // Global Locator -> workspace CANNOT widen to Compact or Full
        fs::write(
            data.path().join("advisor.toml"),
            "read_file_render = \"locator\"\n",
        )
        .unwrap();
        for widen in ["compact", "full"] {
            fs::write(
                ws.path().join(".agents/advisor.toml"),
                format!("read_file_render = \"{widen}\"\n"),
            )
            .unwrap();
            let loaded = Config::load(data.path(), Some(ws.path()));
            assert_eq!(
                loaded.config.read_file_render,
                ReadFileRenderMode::Locator,
                "workspace must not widen Locator -> {widen}"
            );
        }

        // Global Compact (default or explicit) -> workspace CANNOT widen to Full, MAY narrow to Locator
        fs::write(
            data.path().join("advisor.toml"),
            "read_file_render = \"compact\"\n",
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "read_file_render = \"full\"\n",
        )
        .unwrap();
        assert_eq!(
            Config::load(data.path(), Some(ws.path()))
                .config
                .read_file_render,
            ReadFileRenderMode::Compact
        );
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "read_file_render = \"locator\"\n",
        )
        .unwrap();
        assert_eq!(
            Config::load(data.path(), Some(ws.path()))
                .config
                .read_file_render,
            ReadFileRenderMode::Locator
        );

        // Global Full -> workspace MAY narrow to Compact or Locator
        fs::write(
            data.path().join("advisor.toml"),
            "read_file_render = \"full\"\n",
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "read_file_render = \"compact\"\n",
        )
        .unwrap();
        assert_eq!(
            Config::load(data.path(), Some(ws.path()))
                .config
                .read_file_render,
            ReadFileRenderMode::Compact
        );
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "read_file_render = \"locator\"\n",
        )
        .unwrap();
        assert_eq!(
            Config::load(data.path(), Some(ws.path()))
                .config
                .read_file_render,
            ReadFileRenderMode::Locator
        );

        // Invalid global read_file_render MUST recover include_reasoning = false & redact_path_globs
        // and fall back read_file_render to Compact without allowing workspace to widen!
        fs::write(
            data.path().join("advisor.toml"),
            r#"
include_reasoning = false
redact_path_globs = ["*.corp-secret"]
read_file_render = "bogus_render_mode"
"#,
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "include_reasoning = true\nread_file_render = \"full\"\n",
        )
        .unwrap();
        let recovered = Config::load(data.path(), Some(ws.path()));
        assert!(recovered.global_load_warning.is_some());
        assert!(!recovered.config.include_reasoning);
        assert!(
            recovered
                .config
                .redact_path_globs
                .contains(&"*.corp-secret".to_string())
        );
        assert_eq!(
            recovered.config.read_file_render,
            ReadFileRenderMode::Compact
        );
    }
}
