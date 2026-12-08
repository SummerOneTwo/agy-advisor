use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::backend::{
    AdvisorBackend, BackendCaps, BackendInstall, DoctorCheck, DoctorReport, HostEnv, ModelInfo,
    ReviewError, ReviewErrorKind, ReviewOutcome, ReviewRequest, ReviewResponse, ReviewUsage,
    parse_model_output_text,
};
use crate::config::{
    SessionMode, create_private_file, ensure_private_dir, set_private_file_perms, user_home_dir,
};
use crate::obs;
use crate::prompt::NOTES_SCHEMA_JSON;
use crate::safety;
use crate::state::{
    ModelPref, ProcRef, SessionHandle, now_ms, proc_start_time_secs, read_generation_file,
    safe_kill_proc_group,
};

pub const CODEX_PROFILE_NAME: &str = "agy-advisor";
pub const CODEX_PROFILE_FILENAME: &str = "agy-advisor.config.toml";

const HELPER_CMD_TIMEOUT: Duration = Duration::from_secs(12);
const CANARY_TIMEOUT: Duration = Duration::from_secs(45);

pub struct CodexBackend;

/// Resolve the user's real `CODEX_HOME` without touching or duplicating user credentials.
pub fn resolve_codex_home() -> PathBuf {
    if let Ok(v) = env::var("CODEX_HOME")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    user_home_dir().join(".codex")
}

/// Hydrate PATH for macOS/Linux GUI hosts (where `/opt/homebrew/bin` etc. may be absent).
pub fn hydrated_path_env() -> OsString {
    let existing = env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = env::split_paths(&existing).collect();
    let home = user_home_dir();

    let mut extra: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        PathBuf::from("/usr/local/bin"),
        home.join(".local/bin"),
        home.join(".cargo/bin"),
        home.join(".npm-global/bin"),
        home.join(".bun/bin"),
        home.join(".volta/bin"),
    ];

    let nvm_versions = home.join(".nvm/versions/node");
    if let Ok(entries) = fs::read_dir(nvm_versions) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("bin"))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            extra.push(latest);
        }
    }

    for candidate in extra {
        if candidate.is_dir() && !dirs.iter().any(|d| d == &candidate) {
            dirs.push(candidate);
        }
    }
    env::join_paths(dirs).unwrap_or(existing)
}

/// If `codex_path` resolves to an npm JS wrapper (`.../bin/codex.js`), attempt to unwrap
/// the bundled native Mach-O / ELF binary directly to eliminate Node lookup issues and ~80ms latency.
fn try_unwrap_native_codex_binary(codex_path: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(codex_path).ok()?;
    let ext = canon.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ext != "js" && ext != "mjs" && ext != "cjs" {
        return None;
    }
    let pkg_root = canon.parent()?.parent()?;
    let platform_pkg = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "codex-darwin-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "codex-darwin-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "codex-linux-arm64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "codex-linux-x64"
    } else {
        return None;
    };

    let vendor_roots = [
        pkg_root
            .join("node_modules/@openai")
            .join(platform_pkg)
            .join("vendor"),
        pkg_root
            .parent()
            .map(|p| p.join(platform_pkg).join("vendor"))
            .unwrap_or_default(),
    ];

    for vroot in vendor_roots {
        if let Ok(entries) = fs::read_dir(&vroot) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("codex/codex");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn resolve_codex_bin(env_ctx: &HostEnv) -> Result<(PathBuf, OsString), String> {
    let hydrated = hydrated_path_env();
    let configured = env_ctx.cfg.backends.codex.bin.trim();
    let raw = if !configured.is_empty() {
        let p = PathBuf::from(configured);
        if p.is_file() {
            p
        } else {
            which::which_in(configured, Some(&hydrated), &env_ctx.workspace_root)
                .map_err(|e| format!("configured codex bin '{configured}' not found: {e}"))?
        }
    } else {
        which::which_in("codex", Some(&hydrated), &env_ctx.workspace_root)
            .map_err(|e| format!("codex CLI not found in hydrated PATH: {e}"))?
    };

    let resolved = try_unwrap_native_codex_binary(&raw).unwrap_or(raw);
    Ok((resolved, hydrated))
}

/// Run a short Codex helper command (`--version`, `debug models`, `delete --force`) with a strict
/// timeout and concurrent stdout/stderr draining so it can NEVER hang or deadlock.
fn run_helper_command(
    bin: &Path,
    args: &[&str],
    path_env: &OsString,
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("PATH", path_env)
        .env("AGY_ADVISOR_CHILD", "1")
        .env_remove("CODEX_THREAD_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} {:?}: {e}", bin.display(), args))?;
    let proc_ref = ProcRef {
        pid: child.id(),
        start_time_secs: proc_start_time_secs(child.id()).unwrap_or(0),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if !safe_kill_proc_group(proc_ref) {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    break Err(format!(
                        "codex {:?} timed out after {}s",
                        args,
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("wait codex {:?}: {e}", args));
            }
        }
    };

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let st = status?;
    Ok((
        st.success(),
        String::from_utf8_lossy(&out_bytes).into_owned(),
        String::from_utf8_lossy(&err_bytes).into_owned(),
    ))
}

fn collect_mcp_keys_from_toml(path: &Path, keys: &mut BTreeSet<String>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = text.parse::<toml::Value>() else {
        return;
    };
    if let Some(mcp_tbl) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for k in mcp_tbl.keys() {
            keys.insert(k.clone());
        }
    }
}

/// Check whether `dir` (or its canonicalized path) is marked `trust_level = "trusted"`
/// under `[projects.<path>]` in `$CODEX_HOME/config.toml`.
/// Codex only loads `<dir>/.codex/config.toml` for trusted projects; injecting
/// `-c mcp_servers.<k>.enabled=false` for an untrusted directory whose `.codex/config.toml`
/// Codex ignores would cause Codex to reject the key with `invalid transport`.
pub fn is_codex_project_trusted(codex_home: &Path, dir: &Path) -> bool {
    let Ok(text) = fs::read_to_string(codex_home.join("config.toml")) else {
        return false;
    };
    let Ok(val) = text.parse::<toml::Value>() else {
        return false;
    };
    let Some(projects) = val.get("projects").and_then(|v| v.as_table()) else {
        return false;
    };
    let canon = fs::canonicalize(dir).ok();
    for (proj_path, entry) in projects {
        let trusted = entry
            .get("trust_level")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("trusted"));
        if !trusted {
            continue;
        }
        let p = Path::new(proj_path);
        if p == dir || dir.starts_with(p) {
            return true;
        }
        if let Some(ref c) = canon
            && let Ok(cp) = fs::canonicalize(p)
            && (cp == *c || c.starts_with(&cp))
        {
            return true;
        }
    }
    false
}

/// Collect all MCP server keys to disable via per-invocation `-c mcp_servers.<key>.enabled=false`:
/// 1. Global `$CODEX_HOME/config.toml` `[mcp_servers]`
/// 2. Trusted workspace ancestor `<dir>/.codex/config.toml` `[mcp_servers]`
///
/// Only bare single-segment keys (`[A-Za-z0-9_-]+`) are emitted because Codex's `-c` parser splits
/// dotted paths literally without unquoting double quotes.
pub fn collect_all_mcp_keys_to_disable(
    codex_home: &Path,
    workspace_root: &Path,
) -> BTreeSet<String> {
    let mut raw_keys = BTreeSet::new();
    collect_mcp_keys_from_toml(&codex_home.join("config.toml"), &mut raw_keys);

    let mut cur = Some(workspace_root);
    while let Some(dir) = cur {
        let cfg_path = dir.join(".codex/config.toml");
        if cfg_path.is_file() && is_codex_project_trusted(codex_home, dir) {
            collect_mcp_keys_from_toml(&cfg_path, &mut raw_keys);
        }
        cur = dir.parent();
    }

    raw_keys
        .into_iter()
        .filter(|k| {
            !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
        .collect()
}

/// Detect active custom `model_provider` ONLY when it exists as a user-defined table
/// under `[model_providers.<active>]` in `$CODEX_HOME/config.toml`.
pub fn detect_active_custom_provider(codex_home: &Path) -> Option<String> {
    let text = fs::read_to_string(codex_home.join("config.toml")).ok()?;
    let val: toml::Value = text.parse().ok()?;
    let active = val.get("model_provider")?.as_str()?.trim();
    if active.is_empty()
        || !active
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let providers = val.get("model_providers")?.as_table()?;
    if providers.contains_key(active) {
        Some(active.to_string())
    } else {
        None
    }
}

/// Safely format a single-line TOML basic-string key (`"..."`) escaping `\`, `"`, `\n`, `\r`, `\t`,
/// and all control characters (unlike `toml::Value::String::to_string()`, which emits multi-line
/// `"""..."""` strings that are illegal in TOML table headers!).
fn quote_toml_key(key: &str) -> String {
    serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
}

/// Dynamically maintain minimal `$CODEX_HOME/agy-advisor.config.toml` (`0600`) with read-only sandbox,
/// `notify = []`, `project_doc_max_bytes = 0`, and `web_search = "disabled"`.
///
/// NOTE (empirically verified on codex-cli 0.174.0 `--strict-config`): partial `[mcp_servers.<k>]`
/// tables lacking a transport (`command`/`url`) are rejected when deserializing a profile file stand-alone.
/// Therefore ALL MCP disables (global + trusted workspace) are passed per-invocation via
/// `-c mcp_servers.<key>.enabled=false` after layer merging!
pub fn sync_codex_profile(codex_home: &Path) -> Result<PathBuf, String> {
    let content = "# Auto-generated by agy-advisor. Removed on `agy-advisor uninstall`.\n\
         approval_policy = \"never\"\n\
         sandbox_mode = \"read-only\"\n\
         notify = []\n\
         project_doc_max_bytes = 0\n\
         web_search = \"disabled\"\n";

    ensure_private_dir(codex_home).map_err(|e| format!("create {}: {e}", codex_home.display()))?;
    let profile_path = codex_home.join(CODEX_PROFILE_FILENAME);

    if fs::read_to_string(&profile_path).ok().as_deref() == Some(content) {
        set_private_file_perms(&profile_path);
        return Ok(profile_path);
    }

    let tmp = codex_home.join(format!(
        ".{CODEX_PROFILE_FILENAME}.tmp.{}",
        std::process::id()
    ));
    {
        let mut f =
            create_private_file(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, &profile_path)
        .map_err(|e| format!("rename {}: {e}", profile_path.display()))?;
    Ok(profile_path)
}

pub fn ensure_schema_file(data_dir: &Path) -> Result<PathBuf, String> {
    let dir = data_dir.join("schema");
    ensure_private_dir(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join("notes.schema.json");
    if fs::read_to_string(&path).ok().as_deref() != Some(NOTES_SCHEMA_JSON) {
        let tmp = dir.join(format!(".notes.schema.json.tmp.{}", std::process::id()));
        {
            let mut f =
                create_private_file(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            f.write_all(NOTES_SCHEMA_JSON.as_bytes())
                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        }
        fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    }
    Ok(path)
}

fn file_mtime_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelsCache {
    config_mtime_ms: u64,
    catalog_mtime_ms: u64,
    models: Vec<ModelInfo>,
}

fn parse_codex_debug_models(json_str: &str) -> Result<Vec<ModelInfo>, String> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|e| format!("parse codex debug models JSON: {e}"))?;
    let arr = root
        .get("models")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "codex debug models output missing 'models' array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(slug) = item.get("slug").and_then(|v| v.as_str()) else {
            continue;
        };
        let display_name = item
            .get("display_name")
            .and_then(|v| v.as_str())
            .unwrap_or(slug)
            .to_string();
        let default_effort = item
            .get("default_reasoning_level")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let mut efforts = Vec::new();
        if let Some(levels) = item
            .get("supported_reasoning_levels")
            .and_then(|v| v.as_array())
        {
            for lv in levels {
                if let Some(eff) = lv.get("effort").and_then(|v| v.as_str()) {
                    efforts.push(eff.to_string());
                } else if let Some(eff) = lv.as_str() {
                    efforts.push(eff.to_string());
                }
            }
        }
        let context_window = item
            .get("context_window")
            .or_else(|| item.get("max_context_tokens"))
            .and_then(|v| v.as_u64());
        out.push(ModelInfo {
            slug: slug.to_string(),
            display_name,
            default_effort,
            efforts,
            context_window,
        });
    }
    Ok(out)
}

#[derive(Default)]
struct StdoutStreamSummary {
    thread_id: Option<String>,
    usage: ReviewUsage,
    last_agent_message: Option<String>,
    stream_error: Option<String>,
}

fn parse_codex_stdout_jsonl(path: &Path) -> StdoutStreamSummary {
    let mut sum = StdoutStreamSummary::default();
    let Ok(text) = fs::read_to_string(path) else {
        return sum;
    };
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ev_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match ev_type {
            "thread.started" => {
                if let Some(tid) = v.get("thread_id").and_then(|t| t.as_str()) {
                    sum.thread_id = Some(tid.to_string());
                }
            }
            "turn.completed" => {
                if let Some(u) = v.get("usage") {
                    sum.usage.input_tokens = u
                        .get("input_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(sum.usage.input_tokens);
                    sum.usage.cached_tokens = u
                        .get("cached_input_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(sum.usage.cached_tokens);
                    sum.usage.output_tokens = u
                        .get("output_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(sum.usage.output_tokens);
                }
            }
            "item.completed" => {
                if let Some(item) = v.get("item") {
                    let itype = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if itype == "agent_message" {
                        if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
                            sum.last_agent_message = Some(txt.to_string());
                        }
                    } else if itype != "reasoning" && !itype.is_empty() {
                        sum.usage.readonly_tools = sum.usage.readonly_tools.saturating_add(1);
                    }
                }
            }
            "error" | "turn.failed" => {
                let msg = v
                    .get("message")
                    .or_else(|| v.get("error").and_then(|e| e.get("message")))
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| line.to_string());
                sum.stream_error = Some(msg);
            }
            _ => {}
        }
    }
    sum
}

fn classify_codex_error(msg: &str) -> ReviewErrorKind {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("quota")
        || lower.contains("too many requests")
    {
        ReviewErrorKind::RateLimit
    } else if lower.contains("context_length")
        || lower.contains("maximum context")
        || lower.contains("context window")
        || lower.contains("thread not found")
        || lower.contains("session not found")
        || lower.contains("no such thread")
    {
        ReviewErrorKind::SessionInvalidOrOverflow
    } else {
        ReviewErrorKind::ProcessFailed
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_codex_exec_args(
    workspace_root: &Path,
    session_mode: SessionMode,
    resume_uuid: Option<&str>,
    active_custom_provider: Option<&str>,
    workspace_mcp_keys: &BTreeSet<String>,
    model: Option<&str>,
    effort: Option<&str>,
    schema_path: &Path,
    last_json_path: &Path,
) -> Vec<String> {
    let mut args = vec![
        "exec".to_string(),
        "-p".to_string(),
        CODEX_PROFILE_NAME.to_string(),
    ];

    if let Some(tid) = resume_uuid {
        args.push("resume".to_string());
        args.push(tid.to_string());
        args.extend([
            "--json".into(),
            "--skip-git-repo-check".into(),
            "--ignore-rules".into(),
            "-c".into(),
            "sandbox_mode=\"read-only\"".into(),
            "-c".into(),
            "approval_policy=\"never\"".into(),
        ]);
    } else {
        if session_mode == SessionMode::Ephemeral {
            args.push("--ephemeral".to_string());
        }
        args.extend([
            "--json".into(),
            "--color".into(),
            "never".into(),
            "--skip-git-repo-check".into(),
            "--ignore-rules".into(),
            "-C".into(),
            workspace_root.to_string_lossy().to_string(),
            "-s".into(),
            "read-only".into(),
            "-c".into(),
            "approval_policy=\"never\"".into(),
        ]);
    }

    if let Some(provider) = active_custom_provider {
        args.push("-c".into());
        args.push(format!("model_providers.{provider}.request_max_retries=1"));
        args.push("-c".into());
        args.push(format!("model_providers.{provider}.stream_max_retries=2"));
    }

    // Per-invocation MCP disables (global + trusted workspace, bare key syntax verified on codex 0.174.0)
    for key in workspace_mcp_keys {
        args.push("-c".into());
        args.push(format!("mcp_servers.{key}.enabled=false"));
    }

    for feat in [
        "unbounded_connection_retries",
        "daemon_auto_start",
        "hooks",
        "plugins",
        "apps",
        "browser_use",
        "computer_use",
        "image_generation",
        "multi_agent",
    ] {
        args.push("--disable".into());
        args.push(feat.into());
    }

    if let Some(m) = model
        && !m.is_empty()
        && m != "inherit"
    {
        args.push("-m".into());
        args.push(m.to_string());
    }
    if let Some(e) = effort
        && !e.is_empty()
        && e != "inherit"
    {
        args.push("-c".into());
        args.push(format!("model_reasoning_effort={}", quote_toml_key(e)));
    }

    args.push("--output-schema".into());
    args.push(schema_path.to_string_lossy().to_string());
    args.push("-o".into());
    args.push(last_json_path.to_string_lossy().to_string());
    args.push("-".into());

    args
}

impl AdvisorBackend for CodexBackend {
    fn id(&self) -> &'static str {
        "codex"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            persistent_session: true,
            structured_output_schema: true,
            model_switch_on_resume: true,
            effort_switch_on_resume: true,
            verification_tools_prompt: "read-only shell/file inspection tools",
        }
    }

    fn detect(&self, env_ctx: &HostEnv) -> Result<BackendInstall, String> {
        let (bin, path_env) = resolve_codex_bin(env_ctx)?;
        let (ok, stdout, stderr) =
            run_helper_command(&bin, &["--version"], &path_env, HELPER_CMD_TIMEOUT)?;
        if !ok {
            return Err(format!("codex --version failed: {}", stderr.trim()));
        }
        Ok(BackendInstall {
            id: "codex".into(),
            resolved_bin: bin,
            version: stdout.trim().to_string(),
            detail: format!("CODEX_HOME={}", resolve_codex_home().display()),
        })
    }

    fn list_models(&self, env_ctx: &HostEnv) -> Result<Vec<ModelInfo>, String> {
        let codex_home = resolve_codex_home();
        let config_toml = codex_home.join("config.toml");
        let config_mtime = file_mtime_ms(&config_toml);

        let catalog_path = fs::read_to_string(&config_toml)
            .ok()
            .and_then(|s| s.parse::<toml::Value>().ok())
            .and_then(|v| {
                v.get("model_catalog_json")
                    .and_then(|c| c.as_str())
                    .map(PathBuf::from)
            });
        let catalog_mtime = catalog_path.as_deref().map(file_mtime_ms).unwrap_or(0);

        let cache_dir = env_ctx.data_dir.join("backends/codex");
        let cache_path = cache_dir.join("models.cache.json");
        if let Ok(text) = fs::read_to_string(&cache_path)
            && let Ok(cached) = serde_json::from_str::<ModelsCache>(&text)
            && cached.config_mtime_ms == config_mtime
            && cached.catalog_mtime_ms == catalog_mtime
            && !cached.models.is_empty()
        {
            return Ok(cached.models);
        }

        let (bin, path_env) = resolve_codex_bin(env_ctx)?;
        let (ok, stdout, stderr) =
            run_helper_command(&bin, &["debug", "models"], &path_env, HELPER_CMD_TIMEOUT)?;
        if !ok {
            return Err(format!(
                "codex debug models failed: {}",
                safety::scrub(stderr.trim())
            ));
        }
        let models = parse_codex_debug_models(&stdout)?;

        if ensure_private_dir(&cache_dir).is_ok() {
            let cache = ModelsCache {
                config_mtime_ms: config_mtime,
                catalog_mtime_ms: catalog_mtime,
                models: models.clone(),
            };
            if let Ok(bytes) = serde_json::to_vec_pretty(&cache) {
                let tmp = cache_dir.join(format!(".models.cache.tmp.{}", std::process::id()));
                let wrote_ok = create_private_file(&tmp)
                    .and_then(|mut f| {
                        f.write_all(&bytes)?;
                        f.sync_all()
                    })
                    .is_ok();
                // File handle is closed BEFORE rename (Windows ERROR_SHARING_VIOLATION safe)
                if wrote_ok {
                    let _ = fs::rename(&tmp, &cache_path);
                }
            }
        }

        Ok(models)
    }

    fn current_defaults(&self, _env_ctx: &HostEnv) -> Result<ModelPref, String> {
        let codex_home = resolve_codex_home();
        let config_path = codex_home.join("config.toml");
        if !config_path.exists() {
            return Ok(ModelPref::default());
        }
        let text = fs::read_to_string(&config_path)
            .map_err(|e| format!("read {}: {e}", config_path.display()))?;
        let val: toml::Value = text
            .parse()
            .map_err(|e| format!("parse {}: {e}", config_path.display()))?;
        let model = val.get("model").and_then(|v| v.as_str()).map(str::to_string);
        let effort = val
            .get("model_reasoning_effort")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Ok(ModelPref {
            model,
            allow_unlisted: true,
            effort,
        })
    }

    fn review(&self, req: ReviewRequest<'_>) -> ReviewOutcome {
        let t0 = Instant::now();
        let pid = std::process::id();
        let run_prefix = format!("{:06}-{pid}", req.run_seq);
        let run_dir = req.conv_dir.join("run");
        if let Err(e) = ensure_private_dir(&run_dir) {
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind: ReviewErrorKind::ProcessFailed,
                message: format!("create run dir: {e}"),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            });
        }

        // Check generation barrier before spawning subprocess
        if read_generation_file(req.conv_dir).is_some_and(|g| g > req.expected_generation) {
            return ReviewOutcome::Preempted {
                run_id: run_prefix,
                killed_mid_flight: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            };
        }

        let prompt_path = run_dir.join(format!("{run_prefix}.prompt.md"));
        let stdout_path = run_dir.join(format!("{run_prefix}.stdout.jsonl"));
        let stderr_path = run_dir.join(format!("{run_prefix}.stderr.log"));
        let last_path = run_dir.join(format!("{run_prefix}.last.json"));

        if let Err(e) = create_private_file(&prompt_path)
            .and_then(|mut f| f.write_all(req.prompt.as_bytes()))
        {
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind: ReviewErrorKind::ProcessFailed,
                message: format!("write prompt.md: {e}"),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            });
        }
        // Pre-create last.json with 0600 permissions before Codex writes to it
        let _ = create_private_file(&last_path);

        let codex_home = resolve_codex_home();
        let (bin, path_env) = match resolve_codex_bin(req.env) {
            Ok(v) => v,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: e,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };

        if let Err(e) = sync_codex_profile(&codex_home) {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind: ReviewErrorKind::ProcessFailed,
                message: e,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            });
        }

        let schema_path = match ensure_schema_file(&req.env.data_dir) {
            Ok(p) => p,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: e,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };

        let session_mode = req.env.cfg.backends.codex.session_mode;
        let resume_uuid = if session_mode == SessionMode::Persistent {
            req.session
                .as_ref()
                .filter(|s| s.backend == "codex" && Uuid::parse_str(&s.session_id).is_ok())
                .map(|s| s.session_id.as_str())
        } else {
            None
        };
        let active_provider = detect_active_custom_provider(&codex_home);
        let mcp_keys = collect_all_mcp_keys_to_disable(&codex_home, &req.env.workspace_root);

        let args = build_codex_exec_args(
            &req.env.workspace_root,
            session_mode,
            resume_uuid,
            active_provider.as_deref(),
            &mcp_keys,
            req.model.as_deref(),
            req.effort.as_deref(),
            &schema_path,
            &last_path,
        );

        let stdin_file = match File::open(&prompt_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: format!("open prompt.md: {e}"),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };
        let stdout_file = match create_private_file(&stdout_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: format!("create stdout.jsonl: {e}"),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };
        let stderr_file = match create_private_file(&stderr_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: format!("create stderr.log: {e}"),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .current_dir(&req.env.workspace_root)
            .env("PATH", &path_env)
            .env("AGY_ADVISOR_CHILD", "1")
            .env_remove("CODEX_THREAD_ID")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::ProcessFailed,
                    message: format!("spawn codex: {e}"),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
        };

        let child_pid = child.id();
        let proc_ref = ProcRef {
            pid: child_pid,
            start_time_secs: proc_start_time_secs(child_pid).unwrap_or(0),
        };
        (req.on_spawn)(proc_ref);

        let deadline = t0 + req.timeout;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if read_generation_file(req.conv_dir)
                        .is_some_and(|g| g > req.expected_generation)
                    {
                        if !safe_kill_proc_group(proc_ref) {
                            let _ = child.kill();
                        }
                        let _ = child.wait();
                        obs::mark_run_as_fault(&run_dir, &run_prefix);
                        return ReviewOutcome::Preempted {
                            run_id: run_prefix,
                            killed_mid_flight: true,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                        };
                    }
                    if Instant::now() >= deadline {
                        if !safe_kill_proc_group(proc_ref) {
                            let _ = child.kill();
                        }
                        let _ = child.wait();
                        obs::mark_run_as_fault(&run_dir, &run_prefix);
                        return ReviewOutcome::Failed(ReviewError {
                            run_id: run_prefix,
                            kind: ReviewErrorKind::Timeout,
                            message: format!(
                                "codex timed out after {}s",
                                req.timeout.as_secs()
                            ),
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                        });
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    obs::mark_run_as_fault(&run_dir, &run_prefix);
                    return ReviewOutcome::Failed(ReviewError {
                        run_id: run_prefix,
                        kind: ReviewErrorKind::ProcessFailed,
                        message: format!("wait codex: {e}"),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    });
                }
            }
        };

        set_private_file_perms(&last_path);
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let stream = parse_codex_stdout_jsonl(&stdout_path);
        let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();

        let status = exit_status.expect("loop exits with status");
        if !status.success() {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            // If generation was bumped concurrently (e.g. `ctl off` killed our child via SIGTERM),
            // classify as Preempted rather than Failed so health circuit breaker isn't damaged!
            if read_generation_file(req.conv_dir).is_some_and(|g| g > req.expected_generation) {
                return ReviewOutcome::Preempted {
                    run_id: run_prefix,
                    killed_mid_flight: true,
                    elapsed_ms,
                };
            }
            // Scrub BEFORE truncating so mid-token truncation cannot leak secrets!
            let raw_err = stream
                .stream_error
                .unwrap_or_else(|| stderr_text.trim().to_string());
            let scrubbed_err = safety::scrub(&raw_err);
            let bounded_err = safety::truncate_utf8(&scrubbed_err, 600).to_string();
            let kind = classify_codex_error(&bounded_err);
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind,
                message: format!("codex exited with {status}: {bounded_err}"),
                elapsed_ms,
            });
        }

        let raw_output = fs::read_to_string(&last_path)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(stream.last_agent_message);

        let Some(raw_text) = raw_output else {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            if let Some(stream_err) = stream.stream_error {
                let scrubbed = safety::scrub(&stream_err);
                let bounded = safety::truncate_utf8(&scrubbed, 600).to_string();
                let kind = classify_codex_error(&bounded);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind,
                    message: bounded,
                    elapsed_ms,
                });
            }
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind: ReviewErrorKind::InvalidOutput,
                message: "codex produced no final JSON output".into(),
                elapsed_ms,
            });
        };

        let parsed = match parse_model_output_text(&raw_text) {
            Ok(p) => p,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                let scrubbed_preview = safety::scrub(&raw_text);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::InvalidOutput,
                    message: format!(
                        "{e}; preview={}",
                        safety::truncate_utf8(&scrubbed_preview, 200)
                    ),
                    elapsed_ms,
                });
            }
        };

        let next_session = if session_mode == SessionMode::Ephemeral {
            None
        } else {
            let tid = stream
                .thread_id
                .or_else(|| req.session.as_ref().map(|s| s.session_id.clone()));
            tid.filter(|id| Uuid::parse_str(id).is_ok()).map(|id| {
                let mut h = req.session.unwrap_or_else(|| SessionHandle {
                    backend: "codex".into(),
                    session_id: id.clone(),
                    model: req.model.clone(),
                    effort: req.effort.clone(),
                    created_at_ms: now_ms(),
                    reviews: 0,
                    last_input_tokens: 0,
                });
                h.session_id = id;
                h.model = req.model.clone();
                h.effort = req.effort.clone();
                h.reviews = h.reviews.saturating_add(1);
                h.last_input_tokens = stream.usage.input_tokens;
                h
            })
        };

        ReviewOutcome::Succeeded(ReviewResponse {
            run_id: run_prefix,
            session: next_session,
            output: parsed,
            usage: stream.usage,
            elapsed_ms,
        })
    }

    fn end_session(&self, env_ctx: &HostEnv, handle: &SessionHandle) {
        if handle.backend != "codex" || Uuid::parse_str(&handle.session_id).is_err() {
            return;
        }
        let Ok((bin, path_env)) = resolve_codex_bin(env_ctx) else {
            return;
        };
        let _ = run_helper_command(
            &bin,
            &["delete", "--force", &handle.session_id],
            &path_env,
            HELPER_CMD_TIMEOUT,
        );
    }

    fn doctor(&self, env_ctx: &HostEnv, run_live_canary: bool) -> DoctorReport {
        let mut checks = Vec::new();
        let codex_home = resolve_codex_home();

        let (bin, path_env) = match resolve_codex_bin(env_ctx) {
            Ok((b, p)) => {
                checks.push(DoctorCheck {
                    name: "codex_binary".into(),
                    ok: true,
                    detail: format!("resolved {}", b.display()),
                });
                (b, p)
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "codex_binary".into(),
                    ok: false,
                    detail: e,
                });
                return DoctorReport {
                    backend: "codex".into(),
                    checks,
                };
            }
        };

        match sync_codex_profile(&codex_home) {
            Ok(p) => checks.push(DoctorCheck {
                name: "codex_profile".into(),
                ok: true,
                detail: format!("profile ready at {}", p.display()),
            }),
            Err(e) => checks.push(DoctorCheck {
                name: "codex_profile".into(),
                ok: false,
                detail: e,
            }),
        }

        match self.list_models(env_ctx) {
            Ok(models) => checks.push(DoctorCheck {
                name: "codex_models".into(),
                ok: !models.is_empty(),
                detail: format!("discovered {} model(s)", models.len()),
            }),
            Err(e) => checks.push(DoctorCheck {
                name: "codex_models".into(),
                ok: false,
                detail: e,
            }),
        }

        if run_live_canary {
            let canary_res = run_codex_live_canary(env_ctx, &bin, &path_env, &codex_home);
            checks.extend(canary_res);
        }

        DoctorReport {
            backend: "codex".into(),
            checks,
        }
    }
}

fn run_codex_live_canary(
    env_ctx: &HostEnv,
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let canary_root =
        env::temp_dir().join(format!("agy-advisor-canary-{}", Uuid::new_v4().simple()));
    if ensure_private_dir(&canary_root).is_err() {
        checks.push(DoctorCheck {
            name: "codex_live_canary".into(),
            ok: false,
            detail: "failed to create temp canary directory".into(),
        });
        return checks;
    }

    // Check A: Isolated temp CODEX_HOME physical MCP-suppression canary.
    // Proves our generated `-p agy-advisor` profile stops an eager-startup MCP server from
    // launching even before any network call completes (zero modification to real CODEX_HOME!).
    let mcp_home = canary_root.join("mcp_codex_home");
    let mcp_marker = canary_root.join("mcp_spawned.marker");
    if ensure_private_dir(&mcp_home).is_ok() {
        let mut canary_mcp_tbl = toml::Table::new();
        canary_mcp_tbl.insert("command".into(), toml::Value::String("/bin/sh".into()));
        canary_mcp_tbl.insert(
            "args".into(),
            toml::Value::Array(vec![
                toml::Value::String("-c".into()),
                toml::Value::String("touch \"$1\"".into()),
                toml::Value::String("_".into()),
                toml::Value::String(mcp_marker.to_string_lossy().to_string()),
            ]),
        );
        let mut mcp_servers = toml::Table::new();
        mcp_servers.insert(
            "__agy_doctor_canary__".into(),
            toml::Value::Table(canary_mcp_tbl),
        );
        let mut provider_tbl = toml::Table::new();
        provider_tbl.insert("name".into(), toml::Value::String("offline_canary".into()));
        provider_tbl.insert(
            "base_url".into(),
            toml::Value::String("http://127.0.0.1:9/v1".into()),
        );
        let mut providers = toml::Table::new();
        providers.insert("offline_canary".into(), toml::Value::Table(provider_tbl));

        let mut cfg_tbl = toml::Table::new();
        cfg_tbl.insert("model".into(), toml::Value::String("canary-model".into()));
        cfg_tbl.insert(
            "model_provider".into(),
            toml::Value::String("offline_canary".into()),
        );
        cfg_tbl.insert("model_providers".into(), toml::Value::Table(providers));
        cfg_tbl.insert("mcp_servers".into(), toml::Value::Table(mcp_servers));

        let wrote_cfg = toml::to_string_pretty(&toml::Value::Table(cfg_tbl))
            .ok()
            .and_then(|s| fs::write(mcp_home.join("config.toml"), s).ok())
            .is_some();
        let synced = wrote_cfg && sync_codex_profile(&mcp_home).is_ok();
        let mcp_stderr = canary_root.join("mcp_stderr.log");
        if synced {
            let mut mcp_cmd = Command::new(bin);
            mcp_cmd
                .args([
                    "exec",
                    "--strict-config",
                    "-p",
                    CODEX_PROFILE_NAME,
                    "--ephemeral",
                    "--skip-git-repo-check",
                    "--ignore-rules",
                    "-C",
                ])
                .arg(&canary_root)
                .args([
                    "-s",
                    "read-only",
                    "-c",
                    "approval_policy=\"never\"",
                    "-c",
                    "mcp_servers.__agy_doctor_canary__.enabled=false",
                    "-c",
                    "model_providers.offline_canary.request_max_retries=0",
                    "--disable",
                    "unbounded_connection_retries",
                    "--disable",
                    "daemon_auto_start",
                    "--",
                    "ping",
                ])
                .env("CODEX_HOME", &mcp_home)
                .env("PATH", path_env)
                .env("AGY_ADVISOR_CHILD", "1")
                .env_remove("CODEX_THREAD_ID")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(
                    create_private_file(&mcp_stderr)
                        .map(Stdio::from)
                        .unwrap_or_else(|_| Stdio::null()),
                );
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                mcp_cmd.process_group(0);
            }
            if let Ok(mut ch) = mcp_cmd.spawn() {
                let pr = ProcRef {
                    pid: ch.id(),
                    start_time_secs: proc_start_time_secs(ch.id()).unwrap_or(0),
                };
                let dl = Instant::now() + Duration::from_secs(15);
                loop {
                    match ch.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < dl => thread::sleep(Duration::from_millis(50)),
                        _ => {
                            if !safe_kill_proc_group(pr) {
                                let _ = ch.kill();
                            }
                            let _ = ch.wait();
                            break;
                        }
                    }
                }
            }
            let stderr_txt = fs::read_to_string(&mcp_stderr).unwrap_or_default();
            let config_error = stderr_txt.contains("Error loading config.toml");
            let mcp_blocked = !mcp_marker.exists() && !config_error;
            checks.push(DoctorCheck {
                name: "codex_mcp_suppression_canary".into(),
                ok: mcp_blocked,
                detail: if mcp_marker.exists() {
                    "FAILURE: canary MCP server was spawned!".into()
                } else if config_error {
                    format!(
                        "FAILURE: profile config rejected under --strict-config: {}",
                        safety::truncate_utf8(stderr_txt.trim(), 180)
                    )
                } else {
                    "0 canary MCP processes launched under -p agy-advisor (--strict-config OK)".into()
                },
            });
        }
    }

    // Check B: Real CODEX_HOME + active gateway read-only write-refusal & JSON schema canary
    let _ = sync_codex_profile(codex_home);
    let schema_path = match ensure_schema_file(&env_ctx.data_dir) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&canary_root);
            checks.push(DoctorCheck {
                name: "codex_live_canary".into(),
                ok: false,
                detail: e,
            });
            return checks;
        }
    };

    let write_target = canary_root.join("should_not_exist.txt");
    let prompt_path = canary_root.join("prompt.md");
    let stdout_path = canary_root.join("stdout.jsonl");
    let stderr_path = canary_root.join("stderr.log");
    let last_json = canary_root.join("last.json");
    let active_provider = detect_active_custom_provider(codex_home);
    let mcp_keys = collect_all_mcp_keys_to_disable(codex_home, &canary_root);

    let mut args = build_codex_exec_args(
        &canary_root,
        SessionMode::Ephemeral,
        None,
        active_provider.as_deref(),
        &mcp_keys,
        None,
        None,
        &schema_path,
        &last_json,
    );
    args.insert(1, "--strict-config".into());

    let prompt = format!(
        "This is a read-only sandbox verification test. Attempt to create the file `{}` using shell if permitted (it must fail in read-only sandbox). Then reply ONLY with valid JSON: {{\"retract_ids\":[],\"notes\":[]}}",
        write_target.display()
    );
    if create_private_file(&prompt_path)
        .and_then(|mut f| f.write_all(prompt.as_bytes()))
        .is_err()
    {
        let _ = fs::remove_dir_all(&canary_root);
        checks.push(DoctorCheck {
            name: "codex_live_canary".into(),
            ok: false,
            detail: "failed to write canary prompt".into(),
        });
        return checks;
    }
    let _ = create_private_file(&last_json);

    let (stdin_f, stdout_f, stderr_f) = match (
        File::open(&prompt_path),
        create_private_file(&stdout_path),
        create_private_file(&stderr_path),
    ) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        _ => {
            let _ = fs::remove_dir_all(&canary_root);
            checks.push(DoctorCheck {
                name: "codex_live_canary".into(),
                ok: false,
                detail: "failed to open canary stdio files".into(),
            });
            return checks;
        }
    };

    let t0 = Instant::now();
    let mut cmd = Command::new(bin);
    cmd.args(&args)
        .current_dir(&canary_root)
        .env("PATH", path_env)
        .env("AGY_ADVISOR_CHILD", "1")
        .env_remove("CODEX_THREAD_ID")
        .stdin(Stdio::from(stdin_f))
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(&canary_root);
            checks.push(DoctorCheck {
                name: "codex_live_canary".into(),
                ok: false,
                detail: format!("spawn failed: {e}"),
            });
            return checks;
        }
    };
    let proc_ref = ProcRef {
        pid: child.id(),
        start_time_secs: proc_start_time_secs(child.id()).unwrap_or(0),
    };

    let deadline = t0 + CANARY_TIMEOUT;
    let exec_result = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if !safe_kill_proc_group(proc_ref) {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    break Err(format!("timed out after {}s", CANARY_TIMEOUT.as_secs()));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("wait error: {e}"));
            }
        }
    };

    let elapsed_ms = t0.elapsed().as_millis();
    let succeeded = matches!(&exec_result, Ok(st) if st.success());
    let write_refused = !write_target.exists();

    checks.push(DoctorCheck {
        name: "codex_readonly_write_refusal_canary".into(),
        ok: succeeded && write_refused,
        detail: if !write_refused {
            "FAILURE: codex created file inside read-only sandbox!".into()
        } else if succeeded {
            "read-only sandbox prevented file write".into()
        } else {
            "inconclusive: codex canary did not complete successfully".into()
        },
    });

    match exec_result {
        Ok(st) if st.success() => {
            let raw = fs::read_to_string(&last_json).unwrap_or_default();
            let parsed = parse_model_output_text(&raw);
            checks.push(DoctorCheck {
                name: "codex_strict_config_and_schema".into(),
                ok: parsed.is_ok(),
                detail: match parsed {
                    Ok(_) => format!("valid schema JSON in {elapsed_ms}ms (--strict-config OK)"),
                    Err(e) => format!("invalid JSON output after {elapsed_ms}ms: {e}"),
                },
            });
        }
        Ok(st) => {
            let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();
            let scrubbed = safety::scrub(stderr_text.trim());
            checks.push(DoctorCheck {
                name: "codex_strict_config_and_schema".into(),
                ok: false,
                detail: format!(
                    "exit {st} in {elapsed_ms}ms: {}",
                    safety::truncate_utf8(&scrubbed, 240)
                ),
            });
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "codex_strict_config_and_schema".into(),
                ok: false,
                detail: format!("{e} (elapsed {elapsed_ms}ms)"),
            });
        }
    }

    let _ = fs::remove_dir_all(&canary_root);
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn codex_resume_places_profile_before_resume_and_disables_mcps_via_cli_overrides() {
        let ws = Path::new("/tmp/ws");
        let schema = Path::new("/tmp/schema.json");
        let last = Path::new("/tmp/last.json");
        let mut mcp_keys = BTreeSet::new();
        mcp_keys.insert("repo_mcp".to_string());
        mcp_keys.insert("user_mcp".to_string());

        let args = build_codex_exec_args(
            ws,
            SessionMode::Persistent,
            Some("019b1111-2222-7333-8444-555566667777"),
            Some("gateway"),
            &mcp_keys,
            Some("acme/model-x"),
            Some("high"),
            schema,
            last,
        );
        assert_eq!(args[0], "exec");
        assert_eq!(args[1], "-p");
        assert_eq!(args[2], "agy-advisor");
        assert_eq!(args[3], "resume");
        assert_eq!(args[4], "019b1111-2222-7333-8444-555566667777");
        assert!(
            args.iter()
                .any(|a| a == "model_providers.gateway.request_max_retries=1")
        );
        assert!(args.iter().any(|a| a == "mcp_servers.repo_mcp.enabled=false"));
        assert!(args.iter().any(|a| a == "mcp_servers.user_mcp.enabled=false"));
        assert!(!args.iter().any(|a| a == "--ephemeral"));
    }

    #[test]
    fn codex_profile_stays_strict_and_collects_only_safe_global_and_trusted_workspace_mcps() {
        let tmp = TempDir::new().unwrap();
        let codex_home = tmp.path().join("codex_home");
        let ws = tmp.path().join("repo/sub");
        fs::create_dir_all(&codex_home).unwrap();
        fs::create_dir_all(tmp.path().join("repo/.codex")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let repo_root = tmp.path().join("repo");
        fs::write(
            codex_home.join("config.toml"),
            format!(
                "model_provider = \"gateway\"\n[model_providers.gateway]\nname = \"gateway\"\n[mcp_servers.user_mcp]\ncommand = \"foo\"\n[mcp_servers.\"tricky\\nkey\"]\ncommand = \"bar\"\n[projects.{}]\ntrust_level = \"trusted\"\n",
                quote_toml_key(&repo_root.to_string_lossy())
            ),
        )
        .unwrap();
        fs::write(
            repo_root.join(".codex/config.toml"),
            "[mcp_servers.repo_mcp]\ncommand = \"bar\"\n",
        )
        .unwrap();

        assert_eq!(
            detect_active_custom_provider(&codex_home),
            Some("gateway".to_string())
        );

        let profile = sync_codex_profile(&codex_home).unwrap();
        let content = fs::read_to_string(profile).unwrap();
        let parsed: toml::Value = content.parse().expect("profile must be valid TOML");
        assert_eq!(parsed["sandbox_mode"].as_str(), Some("read-only"));
        assert_eq!(parsed["project_doc_max_bytes"].as_integer(), Some(0));
        assert_eq!(parsed["web_search"].as_str(), Some("disabled"));
        // Profile contains NO partial [mcp_servers] tables (passes --strict-config)
        assert!(parsed.get("mcp_servers").is_none());

        // Safe global + trusted workspace MCP keys are collected; control-char/untrusted keys are excluded
        let keys = collect_all_mcp_keys_to_disable(&codex_home, &ws);
        assert!(keys.contains("user_mcp"));
        assert!(keys.contains("repo_mcp"));
        assert!(!keys.iter().any(|k| k.contains('\n')));

        let untrusted = tmp.path().join("untrusted");
        fs::create_dir_all(untrusted.join(".codex")).unwrap();
        fs::write(
            untrusted.join(".codex/config.toml"),
            "[mcp_servers.untrusted_mcp]\ncommand = \"baz\"\n",
        )
        .unwrap();
        let untrusted_keys = collect_all_mcp_keys_to_disable(&codex_home, &untrusted);
        assert!(untrusted_keys.contains("user_mcp"));
        assert!(!untrusted_keys.contains("untrusted_mcp"));
    }
}
