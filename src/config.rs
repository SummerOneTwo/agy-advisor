use std::collections::BTreeSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use globset::GlobSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::safety;
use crate::state::sha256_hex;

/// Maximum permitted size for a single `advisor.toml` configuration file (1 MiB, SF3-1).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Failure category returned by the strict single-read config snapshot loader (SF3-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLoadErrorKind {
    Symlink,
    NonRegularFile,
    TooLarge,
    InvalidUtf8,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoadError {
    pub path: PathBuf,
    pub kind: ConfigLoadErrorKind,
    pub message: String,
}

impl fmt::Display for ConfigLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

impl std::error::Error for ConfigLoadError {}

/// Metadata stamp captured from an open verified regular config file descriptor (SF3-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFileStat {
    pub dev: Option<u64>,
    pub ino: Option<u64>,
    pub len: u64,
    pub modified: Option<SystemTime>,
}

impl ConfigFileStat {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (Some(meta.dev()), Some(meta.ino()))
        };
        #[cfg(not(unix))]
        let (dev, ino) = (None, None);
        Self {
            dev,
            ino,
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    fn canonical_json(&self) -> serde_json::Value {
        let modified_json = self.modified.map(|t| match t.duration_since(UNIX_EPOCH) {
            Ok(d) => serde_json::json!({ "secs": d.as_secs(), "nanos": d.subsec_nanos() }),
            Err(e) => {
                let d = e.duration();
                serde_json::json!({ "before_epoch_secs": d.as_secs(), "nanos": d.subsec_nanos() })
            }
        });
        serde_json::json!({
            "dev": self.dev,
            "ino": self.ino,
            "len": self.len,
            "modified": modified_json,
        })
    }
}

/// Exact single-read snapshot of a config file: the bytes parsed for TOML are the exact bytes
/// hashed into `content_sha256` and stamped in `stat` (SF3-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFileSnapshot {
    pub path: PathBuf,
    pub stat: ConfigFileStat,
    pub content_sha256: String,
    pub bytes: Vec<u8>,
}

impl ConfigFileSnapshot {
    fn canonical_json(&self) -> serde_json::Value {
        serde_json::json!({
            "stat": self.stat.canonical_json(),
            "content_sha256": self.content_sha256,
        })
    }
}

/// Authoritative single-read config snapshot pairing the parsed `Config` with exact content
/// fingerprints and a canonical `privacy_policy_sha256` (SF3-1).
#[derive(Debug, Clone)]
pub struct LoadedConfigSnapshot {
    pub loaded: LoadedConfig,
    pub config: Config,
    pub global_snapshot: Option<ConfigFileSnapshot>,
    pub workspace_snapshot: Option<ConfigFileSnapshot>,
    /// Full content SHA-256 + `(dev, ino, len, mtime)` fingerprint of global & workspace configs.
    pub fingerprint: String,
    /// Lightweight metadata-only fingerprint matching `stat_config_files`.
    pub stat_fingerprint: String,
    /// Canonical SHA-256 over effective privacy settings (`include_reasoning`, sorted effective
    /// `redact_path_globs`, and `read_file_render`).
    pub privacy_policy_sha256: String,
}

/// Compute a canonical SHA-256 digest over the privacy-relevant fields of an effective `Config`:
/// `include_reasoning`, sorted deduplicated `redact_path_globs`, and `read_file_render`.
pub fn compute_privacy_policy_sha256(cfg: &Config) -> String {
    let globs: Vec<String> = cfg
        .redact_path_globs
        .iter()
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let payload = serde_json::json!({
        "v": 1,
        "include_reasoning": cfg.include_reasoning,
        "read_file_render": cfg.read_file_render,
        "redact_path_globs": globs,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&bytes)
}

fn compute_full_config_fingerprint(
    global: Option<&ConfigFileSnapshot>,
    workspace: Option<&ConfigFileSnapshot>,
) -> String {
    let payload = serde_json::json!({
        "v": 1,
        "global": global.map(ConfigFileSnapshot::canonical_json),
        "workspace": workspace.map(ConfigFileSnapshot::canonical_json),
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&bytes)
}

fn compute_stat_config_fingerprint(
    global: Option<&ConfigFileStat>,
    workspace: Option<&ConfigFileStat>,
) -> String {
    let payload = serde_json::json!({
        "v": 1,
        "global": global.map(ConfigFileStat::canonical_json),
        "workspace": workspace.map(ConfigFileStat::canonical_json),
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&bytes)
}

fn open_verified_regular_config_file(
    path: &Path,
) -> Result<Option<(File, fs::Metadata)>, ConfigLoadError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::Symlink,
                    message: "refusing symlink config file".to_string(),
                });
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EISDIR | libc::ENXIO | libc::EOPNOTSUPP)
                ) =>
            {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::NonRegularFile,
                    message: "refusing non-regular config file".to_string(),
                });
            }
            Err(e) => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::Io,
                    message: format!("open failed: {e}"),
                });
            }
        }
    };

    #[cfg(not(unix))]
    let file = {
        match fs::symlink_metadata(path) {
            Ok(lm) if lm.file_type().is_symlink() => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::Symlink,
                    message: "refusing symlink config file".to_string(),
                });
            }
            Ok(lm) if !lm.file_type().is_file() => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::NonRegularFile,
                    message: "refusing non-regular config file".to_string(),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::Io,
                    message: format!("stat failed: {e}"),
                });
            }
        }
        match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ConfigLoadError {
                    path: path.to_path_buf(),
                    kind: ConfigLoadErrorKind::Io,
                    message: format!("open failed: {e}"),
                });
            }
        }
    };

    let meta = file.metadata().map_err(|e| ConfigLoadError {
        path: path.to_path_buf(),
        kind: ConfigLoadErrorKind::Io,
        message: format!("fstat failed: {e}"),
    })?;
    if !meta.is_file() {
        return Err(ConfigLoadError {
            path: path.to_path_buf(),
            kind: ConfigLoadErrorKind::NonRegularFile,
            message: "refusing non-regular config file (FIFO/socket/device/directory)".to_string(),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigLoadError {
            path: path.to_path_buf(),
            kind: ConfigLoadErrorKind::TooLarge,
            message: format!(
                "config file size {} exceeds limit of {} bytes",
                meta.len(),
                MAX_CONFIG_FILE_BYTES
            ),
        });
    }
    Ok(Some((file, meta)))
}

fn open_verified_workspace_config_file(
    workspace_root: &Path,
) -> Result<Option<(PathBuf, File, fs::Metadata)>, ConfigLoadError> {
    let agents_path = workspace_root.join(".agents");
    let cfg_path = agents_path.join("advisor.toml");

    // Refuse symlink or non-directory `.agents` before touching `advisor.toml`.
    let ws_fd = match ConfinedDir::open_existing_if_exists(workspace_root) {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(None),
        Err(_) => {
            // Workspace root itself may be a user-created symlink; canonicalize root only.
            match fs::canonicalize(workspace_root) {
                Ok(canon_ws) => match ConfinedDir::open_existing(&canon_ws) {
                    Ok(d) => d,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(ConfigLoadError {
                            path: cfg_path,
                            kind: ConfigLoadErrorKind::Io,
                            message: format!("open workspace root failed: {e}"),
                        });
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(ConfigLoadError {
                        path: cfg_path,
                        kind: ConfigLoadErrorKind::Io,
                        message: format!("resolve workspace root failed: {e}"),
                    });
                }
            }
        }
    };

    let agents_fd = match ws_fd.open_subdir_if_exists(".agents") {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(None),
        Err(e) => {
            let msg = e.to_string();
            let kind = if msg.contains("symlink") {
                ConfigLoadErrorKind::Symlink
            } else if msg.contains("non-directory") || msg.contains("not a directory") {
                ConfigLoadErrorKind::NonRegularFile
            } else {
                ConfigLoadErrorKind::Io
            };
            return Err(ConfigLoadError {
                path: agents_path,
                kind,
                message: msg,
            });
        }
    };

    let file = match agents_fd.open_readonly_file_if_exists("advisor.toml") {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(None),
        Err(e) => {
            let msg = e.to_string();
            let kind = if msg.contains("symlink") {
                ConfigLoadErrorKind::Symlink
            } else if msg.contains("non-regular") {
                ConfigLoadErrorKind::NonRegularFile
            } else {
                ConfigLoadErrorKind::Io
            };
            return Err(ConfigLoadError {
                path: cfg_path,
                kind,
                message: msg,
            });
        }
    };

    let meta = file.metadata().map_err(|e| ConfigLoadError {
        path: cfg_path.clone(),
        kind: ConfigLoadErrorKind::Io,
        message: format!("fstat failed: {e}"),
    })?;
    if !meta.is_file() {
        return Err(ConfigLoadError {
            path: cfg_path,
            kind: ConfigLoadErrorKind::NonRegularFile,
            message: "refusing non-regular config file (FIFO/socket/device/directory)".to_string(),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigLoadError {
            path: cfg_path,
            kind: ConfigLoadErrorKind::TooLarge,
            message: format!(
                "config file size {} exceeds limit of {} bytes",
                meta.len(),
                MAX_CONFIG_FILE_BYTES
            ),
        });
    }
    Ok(Some((cfg_path, file, meta)))
}

fn read_snapshot_from_open_file(
    path: PathBuf,
    file: File,
    meta: fs::Metadata,
) -> Result<ConfigFileSnapshot, ConfigLoadError> {
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| ConfigLoadError {
            path: path.clone(),
            kind: ConfigLoadErrorKind::Io,
            message: format!("read failed: {e}"),
        })?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigLoadError {
            path,
            kind: ConfigLoadErrorKind::TooLarge,
            message: format!(
                "config file exceeded limit of {} bytes during read",
                MAX_CONFIG_FILE_BYTES
            ),
        });
    }
    std::str::from_utf8(&bytes).map_err(|e| ConfigLoadError {
        path: path.clone(),
        kind: ConfigLoadErrorKind::InvalidUtf8,
        message: format!("invalid UTF-8: {e}"),
    })?;
    let stat = limited
        .into_inner()
        .metadata()
        .ok()
        .map(|m| ConfigFileStat::from_metadata(&m))
        .unwrap_or_else(|| ConfigFileStat::from_metadata(&meta));
    let content_sha256 = sha256_hex(&bytes);
    Ok(ConfigFileSnapshot {
        path,
        stat,
        content_sha256,
        bytes,
    })
}

fn read_global_config_snapshot(
    data_dir: &Path,
) -> Result<Option<ConfigFileSnapshot>, ConfigLoadError> {
    let path = data_dir.join("advisor.toml");
    let Some((file, meta)) = open_verified_regular_config_file(&path)? else {
        return Ok(None);
    };
    read_snapshot_from_open_file(path, file, meta).map(Some)
}

fn read_workspace_config_snapshot(
    workspace_root: &Path,
) -> Result<Option<ConfigFileSnapshot>, ConfigLoadError> {
    let Some((path, file, meta)) = open_verified_workspace_config_file(workspace_root)? else {
        return Ok(None);
    };
    read_snapshot_from_open_file(path, file, meta).map(Some)
}

/// Lightweight, non-blocking metadata fingerprint of global and workspace `advisor.toml` files
/// (SF3-1). Fails explicitly on symlinks, FIFOs/devices/directories, oversized files, or I/O
/// errors instead of silently degrading to `None`.
pub fn stat_config_files(
    data_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<String, ConfigLoadError> {
    let global_stat = open_verified_regular_config_file(&data_dir.join("advisor.toml"))?
        .map(|(_, m)| ConfigFileStat::from_metadata(&m));
    let ws_stat = match workspace_root {
        Some(ws) => open_verified_workspace_config_file(ws)?
            .map(|(_, _, m)| ConfigFileStat::from_metadata(&m)),
        None => None,
    };
    Ok(compute_stat_config_fingerprint(
        global_stat.as_ref(),
        ws_stat.as_ref(),
    ))
}

/// Full-content + metadata fingerprint of global and workspace `advisor.toml` files (SF3-1).
/// Reads each regular file once (bounded to `MAX_CONFIG_FILE_BYTES`) and fails explicitly on
/// symlinks, non-regular files, oversized files, invalid UTF-8, or I/O errors.
pub fn fingerprint_config_files(
    data_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<String, ConfigLoadError> {
    let global_snap = read_global_config_snapshot(data_dir)?;
    let ws_snap = match workspace_root {
        Some(ws) => read_workspace_config_snapshot(ws)?,
        None => None,
    };
    Ok(compute_full_config_fingerprint(
        global_snap.as_ref(),
        ws_snap.as_ref(),
    ))
}

/// Single-read bounded regular-file configuration loader (SF3-1).
///
/// Opens global `<data_dir>/advisor.toml` and workspace `<ws>/.agents/advisor.toml` (if present)
/// **once each** on Unix with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies each is
/// a regular file bounded to `MAX_CONFIG_FILE_BYTES`, parses TOML from those exact bytes with full
/// `sanitize_workspace_overlay` sanitization, and returns exact content/stat fingerprints plus a
/// canonical `privacy_policy_sha256`.
pub fn load_with_snapshot(
    data_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<LoadedConfigSnapshot, ConfigLoadError> {
    let global_snapshot = read_global_config_snapshot(data_dir)?;
    let workspace_snapshot = match workspace_root {
        Some(ws) => read_workspace_config_snapshot(ws)?,
        None => None,
    };

    let global_input = match &global_snapshot {
        Some(s) => {
            let text = std::str::from_utf8(&s.bytes).map_err(|e| ConfigLoadError {
                path: s.path.clone(),
                kind: ConfigLoadErrorKind::InvalidUtf8,
                message: format!("invalid UTF-8: {e}"),
            })?;
            Some((s.path.as_path(), text))
        }
        None => None,
    };
    let ws_input = match &workspace_snapshot {
        Some(s) => {
            let text = std::str::from_utf8(&s.bytes).map_err(|e| ConfigLoadError {
                path: s.path.clone(),
                kind: ConfigLoadErrorKind::InvalidUtf8,
                message: format!("invalid UTF-8: {e}"),
            })?;
            Some((s.path.as_path(), text))
        }
        None => None,
    };

    let loaded = parse_loaded_config_from_slices(global_input, ws_input, None);
    let config = loaded.config.clone();
    let fingerprint =
        compute_full_config_fingerprint(global_snapshot.as_ref(), workspace_snapshot.as_ref());
    let stat_fingerprint = compute_stat_config_fingerprint(
        global_snapshot.as_ref().map(|s| &s.stat),
        workspace_snapshot.as_ref().map(|s| &s.stat),
    );
    let privacy_policy_sha256 = compute_privacy_policy_sha256(&config);

    Ok(LoadedConfigSnapshot {
        loaded,
        config,
        global_snapshot,
        workspace_snapshot,
        fingerprint,
        stat_fingerprint,
        privacy_policy_sha256,
    })
}

fn parse_loaded_config_from_slices(
    global: Option<(&Path, &str)>,
    workspace: Option<(&Path, &str)>,
    initial_global_warning: Option<String>,
) -> LoadedConfig {
    let base_val = toml::Value::try_from(Config::default())
        .unwrap_or_else(|_| toml::Value::Table(toml::Table::new()));

    // Layer 1: validate global config independently so bad workspace TOML can NEVER wipe it.
    // If global TOML has an invalid value on one key (e.g. a bad enum or type on a new field),
    // recover valid/safety keys (especially `include_reasoning = false` and `redact_path_globs`)
    // instead of silently discarding the whole file, and emit a diagnostic warning.
    let mut global_merged = base_val;
    let mut global_path = None;
    let mut global_raw = None;
    let mut global_load_warning = initial_global_warning;
    if let Some((global_candidate, content)) = global {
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
                        global_path = Some(global_candidate.to_path_buf());
                    }
                    Err(parse_err) => {
                        global_load_warning = Some(format!(
                            "invalid global config in {}: {parse_err}; preserved valid safety settings and fell back to defaults for invalid field(s)",
                            global_candidate.display()
                        ));
                        if let Some(tbl) = val.as_table() {
                            let recovered = recover_valid_global_toml_keys(&mut global_merged, tbl);
                            if !recovered.is_empty() {
                                global_raw = Some(recovered);
                                global_path = Some(global_candidate.to_path_buf());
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
    if let Some((ws_candidate, content)) = workspace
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
            workspace_path = Some(ws_candidate.to_path_buf());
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
        let mut initial_global_warning = None;
        let global_snap = match read_global_config_snapshot(data_dir) {
            Ok(snap) => snap,
            Err(err) => {
                initial_global_warning = Some(format!(
                    "failed to read global config {}: {}",
                    err.path.display(),
                    err.message
                ));
                None
            }
        };
        let ws_snap =
            workspace_root.and_then(|ws| read_workspace_config_snapshot(ws).ok().flatten());

        let global_slice = global_snap.as_ref().and_then(|s| {
            std::str::from_utf8(&s.bytes)
                .ok()
                .map(|t| (s.path.as_path(), t))
        });
        let ws_slice = ws_snap.as_ref().and_then(|s| {
            std::str::from_utf8(&s.bytes)
                .ok()
                .map(|t| (s.path.as_path(), t))
        });

        parse_loaded_config_from_slices(global_slice, ws_slice, initial_global_warning)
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

fn validate_single_segment(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid single path segment: {name:?}"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn path_to_cstring(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains interior NUL: {}", path.display()),
        )
    })
}

#[cfg(unix)]
fn seg_to_cstring(name: &str) -> io::Result<std::ffi::CString> {
    validate_single_segment(name)?;
    std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("segment contains interior NUL: {name:?}"),
        )
    })
}

#[cfg(unix)]
fn retry_eintr<F>(mut f: F) -> io::Result<libc::c_int>
where
    F: FnMut() -> libc::c_int,
{
    loop {
        let rc = f();
        if rc >= 0 {
            return Ok(rc);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
fn fstatat_no_follow(
    dirfd: libc::c_int,
    c_name: &std::ffi::CStr,
) -> io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dirfd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        return Ok(Some(st));
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(err)
    }
}

#[cfg(unix)]
fn is_mode_symlink(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
fn is_mode_dir(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

/// Verified non-symlink directory handle backed by an open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
/// file descriptor on Unix (`openat` / `mkdirat` / `fchmod` / `renameat` / `fstatat`) and
/// symlink-checked path confinement on non-Unix platforms (MF3-7).
pub struct ConfinedDir {
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    path: PathBuf,
}

impl ConfinedDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    pub fn dev_ino(&self) -> io::Result<(u64, u64)> {
        use std::os::fd::AsRawFd;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(self.fd.as_raw_fd(), &mut st) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    /// Open an existing directory without following a symlink at the leaf (`O_NOFOLLOW | O_DIRECTORY`).
    pub fn open_existing(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::FromRawFd;
            let c_path = path_to_cstring(path)?;
            let raw_fd = match retry_eintr(|| unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink directory: {}", path.display()),
                    ));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("refusing symlink directory: {}", path.display()),
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-directory: {}", path.display()),
                    ));
                }
                Err(e) => return Err(e),
            };
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
            Ok(Self {
                fd,
                path: path.to_path_buf(),
            })
        }
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink directory: {}", path.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing non-directory: {}", path.display()),
                ));
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    pub fn open_existing_if_exists(path: &Path) -> io::Result<Option<Self>> {
        match Self::open_existing(path) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Open or create a private `0700` directory, refusing any pre-existing symlink or
    /// non-directory at `path` and setting permissions via `fchmod(fd, 0o700)` on Unix.
    pub fn open_or_create_private(path: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink destination: {}", path.display()),
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing non-directory destination: {}", path.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(path)?;
            }
            Err(e) => return Err(e),
        }
        let dir = Self::open_existing(path).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("symlink") {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink destination: {}", path.display()),
                )
            } else {
                e
            }
        })?;
        dir.fchmod_private()?;
        Ok(dir)
    }

    pub fn fchmod_private(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            retry_eintr(|| unsafe { libc::fchmod(self.fd.as_raw_fd(), 0o700 as libc::mode_t) })?;
        }
        Ok(())
    }

    /// Open a direct child directory via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
    pub fn open_subdir(&self, name: &str) -> io::Result<Self> {
        validate_single_segment(name)?;
        let child_path = self.path.join(name);
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let c_name = seg_to_cstring(name)?;
            let raw_fd = match retry_eintr(|| unsafe {
                libc::openat(
                    self.fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink directory: {}", child_path.display()),
                    ));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    if let Ok(Some(st)) = fstatat_no_follow(self.fd.as_raw_fd(), &c_name)
                        && is_mode_symlink(st.st_mode)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("refusing symlink directory: {}", child_path.display()),
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-directory: {}", child_path.display()),
                    ));
                }
                Err(e) => return Err(e),
            };
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
            Ok(Self {
                fd,
                path: child_path,
            })
        }
        #[cfg(not(unix))]
        {
            Self::open_existing(&child_path)
        }
    }

    pub fn open_subdir_if_exists(&self, name: &str) -> io::Result<Option<Self>> {
        match self.open_subdir(name) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Create (via `mkdirat`) or open a direct child directory without following symlinks and
    /// apply `0700` permissions via `fchmod` on the opened descriptor.
    pub fn open_or_create_private_subdir(&self, name: &str) -> io::Result<Self> {
        validate_single_segment(name)?;
        let child_path = self.path.join(name);
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let c_name = seg_to_cstring(name)?;
            match fstatat_no_follow(self.fd.as_raw_fd(), &c_name)? {
                Some(st) if is_mode_symlink(st.st_mode) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink destination: {}", child_path.display()),
                    ));
                }
                Some(st) if !is_mode_dir(st.st_mode) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refusing non-directory destination: {}",
                            child_path.display()
                        ),
                    ));
                }
                Some(_) => {}
                None => {
                    if let Err(e) = retry_eintr(|| unsafe {
                        libc::mkdirat(self.fd.as_raw_fd(), c_name.as_ptr(), 0o700 as libc::mode_t)
                    }) && e.kind() != io::ErrorKind::AlreadyExists
                    {
                        return Err(e);
                    }
                }
            }
            let sub = self.open_subdir(name).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("symlink") {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink destination: {}", child_path.display()),
                    )
                } else {
                    e
                }
            })?;
            sub.fchmod_private()?;
            Ok(sub)
        }
        #[cfg(not(unix))]
        {
            Self::open_or_create_private(&child_path)
        }
    }

    /// Walk a relative path segment-by-segment under `self`, refusing symlinks, `..`, or roots.
    pub fn open_rel_dir(&self, rel: &Path) -> io::Result<Self> {
        let mut cur = self.try_clone()?;
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let seg_str = seg.to_str().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("non-UTF-8 path segment in {}", rel.display()),
                        )
                    })?;
                    cur = cur.open_subdir(seg_str)?;
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-relative path segment in {}", rel.display()),
                    ));
                }
            }
        }
        Ok(cur)
    }

    /// Walk or create a relative path segment-by-segment under `self` with `0700` permissions.
    pub fn open_or_create_private_rel_dir(&self, rel: &Path) -> io::Result<Self> {
        let mut cur = self.try_clone()?;
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let seg_str = seg.to_str().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("non-UTF-8 path segment in {}", rel.display()),
                        )
                    })?;
                    cur = cur.open_or_create_private_subdir(seg_str)?;
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-relative path segment in {}", rel.display()),
                    ));
                }
            }
        }
        Ok(cur)
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let dup_fd = retry_eintr(|| unsafe {
                libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0)
            })?;
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) };
            Ok(Self {
                fd,
                path: self.path.clone(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                path: self.path.clone(),
            })
        }
    }

    /// Open a direct child regular file read-only via `openat(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`.
    pub fn open_readonly_file_if_exists(&self, name: &str) -> io::Result<Option<File>> {
        validate_single_segment(name)?;
        let child_path = self.path.join(name);
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let c_name = seg_to_cstring(name)?;
            let raw_fd = match retry_eintr(|| unsafe {
                libc::openat(
                    self.fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            }) {
                Ok(fd) => fd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink: {}", child_path.display()),
                    ));
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EISDIR | libc::ENXIO | libc::EOPNOTSUPP)
                    ) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-regular file: {}", child_path.display()),
                    ));
                }
                Err(e) => return Err(e),
            };
            let file = unsafe { File::from_raw_fd(raw_fd) };
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing non-regular file: {}", child_path.display()),
                ));
            }
            Ok(Some(file))
        }
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(&child_path) {
                Ok(lm) if lm.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink: {}", child_path.display()),
                    ));
                }
                Ok(lm) if !lm.file_type().is_file() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-regular file: {}", child_path.display()),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            }
            let file = match File::open(&child_path) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing non-regular file: {}", child_path.display()),
                ));
            }
            Ok(Some(file))
        }
    }

    /// Read a direct child regular file (with optional byte bound) through `self`'s verified dirfd.
    pub fn read_regular_file(
        &self,
        name: &str,
        max_bytes: Option<u64>,
    ) -> io::Result<Option<Vec<u8>>> {
        let Some(mut file) = self.open_readonly_file_if_exists(name)? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        if let Some(limit) = max_bytes {
            let meta = file.metadata()?;
            if meta.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "file {} exceeds maximum size {} bytes",
                        self.path.join(name).display(),
                        limit
                    ),
                ));
            }
            file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
            if buf.len() as u64 > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "file {} exceeded maximum size {} bytes",
                        self.path.join(name).display(),
                        limit
                    ),
                ));
            }
        } else {
            file.read_to_end(&mut buf)?;
        }
        Ok(Some(buf))
    }

    /// Atomically write a private `0600` regular file strictly inside `self`'s verified dirfd via
    /// `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)` + `fchmod` + `fsync` +
    /// `renameat`, refusing any pre-existing symlink or directory at `name`.
    pub fn write_private_file_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        validate_single_segment(name)?;
        let dst_path = self.path.join(name);
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let c_name = seg_to_cstring(name)?;

            if let Some(st) = fstatat_no_follow(self.fd.as_raw_fd(), &c_name)? {
                if is_mode_symlink(st.st_mode) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink destination: {}", dst_path.display()),
                    ));
                }
                if is_mode_dir(st.st_mode) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing directory destination: {}", dst_path.display()),
                    ));
                }
            }

            let pid = std::process::id();
            let mut chosen_tmp: Option<(std::ffi::CString, File)> = None;
            for _ in 0..32 {
                let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".{name}.tmp.{pid}.{seq}");
                let c_tmp = seg_to_cstring(&tmp_name)?;
                match retry_eintr(|| unsafe {
                    libc::openat(
                        self.fd.as_raw_fd(),
                        c_tmp.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                }) {
                    Ok(raw_fd) => {
                        let f = unsafe { File::from_raw_fd(raw_fd) };
                        chosen_tmp = Some((c_tmp, f));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            let (c_tmp, mut tmp_file) = chosen_tmp.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("failed to allocate unique temp file for {name}"),
                )
            })?;

            let write_res = (|| -> io::Result<()> {
                retry_eintr(|| unsafe {
                    libc::fchmod(tmp_file.as_raw_fd(), 0o600 as libc::mode_t)
                })?;
                tmp_file.write_all(bytes)?;
                tmp_file.sync_all()?;
                Ok(())
            })();
            drop(tmp_file);
            if let Err(e) = write_res {
                unsafe {
                    libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
                return Err(e);
            }

            if let Some(st) = fstatat_no_follow(self.fd.as_raw_fd(), &c_name)? {
                if is_mode_symlink(st.st_mode) {
                    unsafe {
                        libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink destination: {}", dst_path.display()),
                    ));
                }
                if is_mode_dir(st.st_mode) {
                    unsafe {
                        libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing directory destination: {}", dst_path.display()),
                    ));
                }
            }

            if let Err(e) = retry_eintr(|| unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    self.fd.as_raw_fd(),
                    c_name.as_ptr(),
                )
            }) {
                unsafe {
                    libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
                return Err(e);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(&dst_path) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink destination: {}", dst_path.display()),
                    ));
                }
                Ok(m) if m.file_type().is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing directory destination: {}", dst_path.display()),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let pid = std::process::id();
            let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self.path.join(format!(".{name}.tmp.{pid}.{seq}"));
            let write_res = (|| -> io::Result<()> {
                let mut f = create_private_file_exclusive(&tmp_path)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            if let Err(e) = fs::rename(&tmp_path, &dst_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            Ok(())
        }
    }

    /// Open or create a private `0600` read-write regular file strictly inside `self`'s dirfd
    /// without following symlinks (`O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC`).
    pub fn open_private_rw(&self, name: &str) -> io::Result<File> {
        validate_single_segment(name)?;
        let child_path = self.path.join(name);
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let c_name = seg_to_cstring(name)?;
            let raw_fd = match retry_eintr(|| unsafe {
                libc::openat(
                    self.fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            }) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink: {}", child_path.display()),
                    ));
                }
                Err(e) if e.raw_os_error() == Some(libc::EISDIR) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-regular file: {}", child_path.display()),
                    ));
                }
                Err(e) => return Err(e),
            };
            let file = unsafe { File::from_raw_fd(raw_fd) };
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing non-regular file: {}", child_path.display()),
                ));
            }
            let _ =
                retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) });
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(&child_path) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing symlink: {}", child_path.display()),
                    ));
                }
                Ok(m) if !m.file_type().is_file() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-regular file: {}", child_path.display()),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            open_private_rw(&child_path)
        }
    }

    /// Unlink a direct child file inside `self` without following symlinks (no-op if missing).
    pub fn unlink_file_if_exists(&self, name: &str) -> io::Result<()> {
        validate_single_segment(name)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let c_name = seg_to_cstring(name)?;
            match retry_eintr(|| unsafe { libc::unlinkat(self.fd.as_raw_fd(), c_name.as_ptr(), 0) })
            {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::remove_file(self.path.join(name)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
    }

    /// Atomically rename entry `src_name` in `self` to `dst_name` in `dst_dir` via `renameat`.
    pub fn rename_entry_to(
        &self,
        src_name: &str,
        dst_dir: &ConfinedDir,
        dst_name: &str,
    ) -> io::Result<()> {
        validate_single_segment(src_name)?;
        validate_single_segment(dst_name)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let c_src = seg_to_cstring(src_name)?;
            let c_dst = seg_to_cstring(dst_name)?;
            retry_eintr(|| unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    c_src.as_ptr(),
                    dst_dir.fd.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            })?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            fs::rename(self.path.join(src_name), dst_dir.path.join(dst_name))
        }
    }

    /// Enumerate direct child entry names via `fdopendir`/`readdir` on Unix (zero path re-resolution).
    pub fn read_entry_names(&self) -> io::Result<Vec<OsString>> {
        #[cfg(unix)]
        {
            use std::ffi::CStr;
            use std::os::fd::AsRawFd;
            use std::os::unix::ffi::OsStringExt;

            struct DirGuard(*mut libc::DIR);
            impl Drop for DirGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            libc::closedir(self.0);
                        }
                    }
                }
            }

            let dup_fd = retry_eintr(|| unsafe {
                libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0)
            })?;
            let dirp = unsafe { libc::fdopendir(dup_fd) };
            if dirp.is_null() {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(dup_fd);
                }
                return Err(err);
            }
            let guard = DirGuard(dirp);
            unsafe {
                libc::rewinddir(guard.0);
            }
            let mut out = Vec::new();
            loop {
                let entry = unsafe { libc::readdir(guard.0) };
                if entry.is_null() {
                    break;
                }
                let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                out.push(OsString::from_vec(bytes.to_vec()));
            }
            Ok(out)
        }
        #[cfg(not(unix))]
        {
            let mut out = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                let entry = entry?;
                out.push(entry.file_name());
            }
            Ok(out)
        }
    }

    /// Verify a child entry's `symlink_metadata` is NOT a symlink (useful when callers also
    /// inspect child directory entries).
    pub fn is_child_non_symlink_dir(&self, name: &OsStr) -> bool {
        let Some(name_str) = name.to_str() else {
            return false;
        };
        if validate_single_segment(name_str).is_err() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let Ok(c_name) = seg_to_cstring(name_str) else {
                return false;
            };
            matches!(
                fstatat_no_follow(self.fd.as_raw_fd(), &c_name),
                Ok(Some(st)) if is_mode_dir(st.st_mode) && !is_mode_symlink(st.st_mode)
            )
        }
        #[cfg(not(unix))]
        {
            fs::symlink_metadata(self.path.join(name_str))
                .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        }
    }
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let _ = ConfinedDir::open_or_create_private(path)?;
    Ok(())
}

pub fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        if let Ok(file) = opts.open(path)
            && file.metadata().is_ok_and(|m| m.is_file())
        {
            let _ =
                retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) });
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Create/truncate a file directly with `0600` mode on Unix (eliminates `0644 -> 0600` TOCTOU window)
/// and `O_NOFOLLOW | O_CLOEXEC` so symlinks at the final path component are never followed.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let _ = retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) });
    }
    Ok(file)
}

/// Create a brand-new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` on Unix) with `0600` mode.
pub fn create_private_file_exclusive(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let _ = retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) });
    }
    Ok(file)
}

/// Open/create a read-write file directly with `0600` mode without truncating or following symlinks.
pub fn open_private_rw(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let _ = retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) });
    }
    Ok(file)
}

/// Open/create an append-only file directly with `0600` mode (and Windows shared access)
/// without following symlinks at the final path component.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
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

    #[test]
    fn sf3_1_load_with_snapshot_matches_fingerprints_and_tracks_privacy_policy_hash() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();

        fs::write(
            data.path().join("advisor.toml"),
            "include_reasoning = true\nreview_interval = 3\nread_file_render = \"full\"\n",
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "redact_path_globs = [\"vault/**\"]\nread_file_render = \"compact\"\n",
        )
        .unwrap();

        let snap1 = load_with_snapshot(data.path(), Some(ws.path())).unwrap();
        assert_eq!(snap1.config.review_interval, 3);
        assert_eq!(snap1.config.read_file_render, ReadFileRenderMode::Compact);
        assert!(snap1.config.redact_path_globs.contains(&"vault/**".into()));
        assert_eq!(
            fingerprint_config_files(data.path(), Some(ws.path())).unwrap(),
            snap1.fingerprint
        );
        assert_eq!(
            stat_config_files(data.path(), Some(ws.path())).unwrap(),
            snap1.stat_fingerprint
        );
        assert_eq!(
            snap1.privacy_policy_sha256,
            compute_privacy_policy_sha256(&snap1.config)
        );

        // Changing non-privacy setting changes fingerprint, NOT privacy_policy_sha256
        fs::write(
            data.path().join("advisor.toml"),
            "include_reasoning = true\nreview_interval = 5\nread_file_render = \"full\"\n",
        )
        .unwrap();
        let snap2 = load_with_snapshot(data.path(), Some(ws.path())).unwrap();
        assert_ne!(snap2.fingerprint, snap1.fingerprint);
        assert_eq!(snap2.privacy_policy_sha256, snap1.privacy_policy_sha256);

        // Adding a workspace redact glob changes BOTH fingerprint and privacy_policy_sha256
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "redact_path_globs = [\"vault/**\", \"secrets/**\"]\nread_file_render = \"compact\"\n",
        )
        .unwrap();
        let snap3 = load_with_snapshot(data.path(), Some(ws.path())).unwrap();
        assert_ne!(snap3.fingerprint, snap2.fingerprint);
        assert_ne!(snap3.privacy_policy_sha256, snap2.privacy_policy_sha256);

        // Tightening include_reasoning = false changes privacy_policy_sha256 even if ws tries true
        fs::write(
            data.path().join("advisor.toml"),
            "include_reasoning = false\nreview_interval = 5\nread_file_render = \"full\"\n",
        )
        .unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "include_reasoning = true\nredact_path_globs = [\"vault/**\", \"secrets/**\"]\nread_file_render = \"compact\"\n",
        )
        .unwrap();
        let snap4 = load_with_snapshot(data.path(), Some(ws.path())).unwrap();
        assert!(!snap4.config.include_reasoning);
        assert_ne!(snap4.privacy_policy_sha256, snap3.privacy_policy_sha256);

        // Changing read_file_render (compact -> locator) changes privacy_policy_sha256
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "redact_path_globs = [\"vault/**\", \"secrets/**\"]\nread_file_render = \"locator\"\n",
        )
        .unwrap();
        let snap5 = load_with_snapshot(data.path(), Some(ws.path())).unwrap();
        assert_eq!(snap5.config.read_file_render, ReadFileRenderMode::Locator);
        assert_ne!(snap5.privacy_policy_sha256, snap4.privacy_policy_sha256);

        // Oversized config file (> MAX_CONFIG_FILE_BYTES) fails explicitly with TooLarge!
        let oversized = vec![b'#'; (MAX_CONFIG_FILE_BYTES as usize) + 16];
        fs::write(ws.path().join(".agents/advisor.toml"), &oversized).unwrap();
        let err_big = load_with_snapshot(data.path(), Some(ws.path())).unwrap_err();
        assert_eq!(err_big.kind, ConfigLoadErrorKind::TooLarge);
        let fp_big = fingerprint_config_files(data.path(), Some(ws.path())).unwrap_err();
        assert_eq!(fp_big.kind, ConfigLoadErrorKind::TooLarge);

        // Invalid UTF-8 config file fails explicitly with InvalidUtf8!
        fs::write(ws.path().join(".agents/advisor.toml"), [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            load_with_snapshot(data.path(), Some(ws.path()))
                .unwrap_err()
                .kind,
            ConfigLoadErrorKind::InvalidUtf8
        );
        assert_eq!(
            fingerprint_config_files(data.path(), Some(ws.path()))
                .unwrap_err()
                .kind,
            ConfigLoadErrorKind::InvalidUtf8
        );

        // Directory at advisor.toml fails explicitly with NonRegularFile!
        fs::remove_file(ws.path().join(".agents/advisor.toml")).unwrap();
        fs::create_dir(ws.path().join(".agents/advisor.toml")).unwrap();
        assert_eq!(
            load_with_snapshot(data.path(), Some(ws.path()))
                .unwrap_err()
                .kind,
            ConfigLoadErrorKind::NonRegularFile
        );
        assert_eq!(
            stat_config_files(data.path(), Some(ws.path()))
                .unwrap_err()
                .kind,
            ConfigLoadErrorKind::NonRegularFile
        );
    }

    #[cfg(unix)]
    #[test]
    fn sf3_1_and_mf3_7_reject_symlinks_fifos_and_support_confined_dir_atomic_writes() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(ws.join(".agents")).unwrap();

        // 1. Symlinked global advisor.toml must fail explicitly (NOT silently None!)
        let target = tmp.path().join("real.toml");
        fs::write(&target, "review_interval = 9\n").unwrap();
        symlink(&target, data.join("advisor.toml")).unwrap();
        let err_sym = load_with_snapshot(&data, Some(&ws)).unwrap_err();
        assert_eq!(err_sym.kind, ConfigLoadErrorKind::Symlink);
        assert_eq!(
            fingerprint_config_files(&data, Some(&ws)).unwrap_err().kind,
            ConfigLoadErrorKind::Symlink
        );
        assert_eq!(
            stat_config_files(&data, Some(&ws)).unwrap_err().kind,
            ConfigLoadErrorKind::Symlink
        );
        // Config::load degrades gracefully with a clear warning instead of following the symlink
        let degraded = Config::load(&data, Some(&ws));
        assert!(degraded.global_load_warning.is_some());
        assert_eq!(
            degraded.config.review_interval,
            Config::default().review_interval
        );
        fs::remove_file(data.join("advisor.toml")).unwrap();

        // 2. FIFO at workspace `.agents/advisor.toml` MUST be rejected immediately without blocking!
        let fifo_path = ws.join(".agents/advisor.toml");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let mk_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(mk_rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
        let err_fifo = load_with_snapshot(&data, Some(&ws)).unwrap_err();
        assert_eq!(err_fifo.kind, ConfigLoadErrorKind::NonRegularFile);
        assert_eq!(
            fingerprint_config_files(&data, Some(&ws)).unwrap_err().kind,
            ConfigLoadErrorKind::NonRegularFile
        );
        assert_eq!(
            stat_config_files(&data, Some(&ws)).unwrap_err().kind,
            ConfigLoadErrorKind::NonRegularFile
        );
        // Config::load must also return immediately without blocking on FIFO
        let _ = Config::load(&data, Some(&ws));
        fs::remove_file(&fifo_path).unwrap();

        // 3. Symlinked `.agents` directory in workspace must also be rejected!
        let outside_agents = tmp.path().join("outside_agents");
        fs::create_dir_all(&outside_agents).unwrap();
        fs::write(outside_agents.join("advisor.toml"), "review_interval = 7\n").unwrap();
        fs::remove_dir_all(ws.join(".agents")).unwrap();
        symlink(&outside_agents, ws.join(".agents")).unwrap();
        let err_agents_sym = load_with_snapshot(&data, Some(&ws)).unwrap_err();
        assert_eq!(err_agents_sym.kind, ConfigLoadErrorKind::Symlink);

        // 4. ConfinedDir primitives: dirfd atomic write (0600), fchmod (0700), symlink refusal
        let root_path = tmp.path().join("confined_root");
        let root = ConfinedDir::open_or_create_private(&root_path).unwrap();
        assert_eq!(
            fs::metadata(&root_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let sub = root.open_or_create_private_subdir("sub").unwrap();
        assert_eq!(
            fs::metadata(root_path.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        sub.write_private_file_atomic("secret.txt", b"hello-dirfd")
            .unwrap();
        assert_eq!(
            fs::metadata(root_path.join("sub/secret.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            sub.read_regular_file("secret.txt", Some(1024))
                .unwrap()
                .unwrap(),
            b"hello-dirfd"
        );

        // Symlink inside confined dir refused for read, write, and subdir open
        let outside_file = tmp.path().join("outside_target.txt");
        fs::write(&outside_file, "DO_NOT_TOUCH").unwrap();
        symlink(&outside_file, root_path.join("sub/evil_link")).unwrap();
        assert!(sub.read_regular_file("evil_link", None).is_err());
        assert!(
            sub.write_private_file_atomic("evil_link", b"overwrite")
                .is_err()
        );
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "DO_NOT_TOUCH");

        let outside_dir = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, root_path.join("evil_sub")).unwrap();
        assert!(root.open_subdir("evil_sub").is_err());
        assert!(root.open_or_create_private_subdir("evil_sub").is_err());
    }
}
