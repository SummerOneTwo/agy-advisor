use std::collections::{BTreeSet, HashMap};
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
    ReviewError, ReviewErrorKind, ReviewMetrology, ReviewOutcome, ReviewRequest, ReviewResponse,
    ReviewUsage, SessionWatermarkUpdate, UsageMode, parse_model_output_text,
};
use crate::config::{
    SessionMode, create_private_file, ensure_private_dir, open_private_rw, set_private_file_perms,
    strip_windows_verbatim_prefix, user_home_dir,
};
use crate::obs;
use crate::prompt::NOTES_SCHEMA_JSON;
use crate::safety;
use crate::state::{
    ModelPref, ProcRef, SessionHandle, now_ms, proc_start_time_secs, read_generation_file,
    safe_kill_proc_group, sha256_hex,
};

pub const CODEX_PROFILE_NAME: &str = "agy-advisor";
pub const CODEX_PROFILE_FILENAME: &str = "agy-advisor.config.toml";
pub const CODEX_CAPS_CACHE_REL_PATH: &str = "backends/codex-caps.cache.json";
const CODEX_CAPS_CACHE_LOCK_REL_PATH: &str = "backends/codex-caps.cache.lock";
const CODEX_CAPS_CACHE_VERSION: u32 = 4;
const CODEX_CAPS_CACHE_MAX_ENTRIES: usize = 16;
const CACHE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const DUMMY_RESUME_UUID: &str = "019b1111-2222-7333-8444-555566667777";
/// Unreachable local discard-port endpoint used exclusively by offline doctor canaries so
/// canary probes fail closed locally without contacting any real network service.
const OFFLINE_CANARY_UNREACHABLE_ADDR: &str = "127.0.0.1:9";

fn offline_canary_base_url() -> String {
    format!("http://{OFFLINE_CANARY_UNREACHABLE_ADDR}/v1")
}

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

/// Hydrate PATH for GUI/headless hosts where user package-manager bin dirs may be absent.
pub fn hydrated_path_env() -> OsString {
    let existing = env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = env::split_paths(&existing).collect();
    let home = user_home_dir();

    #[cfg(windows)]
    let extra: Vec<PathBuf> = {
        let mut v = Vec::new();
        if let Some(appdata) = env::var_os("APPDATA").filter(|s| !s.is_empty()) {
            v.push(PathBuf::from(appdata).join("npm"));
        }
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            let local_p = PathBuf::from(local);
            v.push(local_p.join("pnpm"));
            v.push(local_p.join("Volta").join("bin"));
        }
        v.push(home.join("scoop").join("shims"));
        v.push(home.join(".cargo").join("bin"));
        v.push(home.join(".bun").join("bin"));
        v.push(home.join(".local").join("bin"));
        v
    };

    #[cfg(not(windows))]
    let extra: Vec<PathBuf> = {
        let mut v = vec![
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
                v.push(latest);
            }
        }
        v
    };

    for candidate in extra {
        let already_present = dirs.iter().any(|d| {
            #[cfg(windows)]
            {
                d.to_string_lossy()
                    .eq_ignore_ascii_case(&candidate.to_string_lossy())
            }
            #[cfg(not(windows))]
            {
                d == &candidate
            }
        });
        if candidate.is_dir() && !already_present {
            dirs.push(candidate);
        }
    }
    env::join_paths(dirs).unwrap_or(existing)
}

fn is_codex_js_ref(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    for suffix in ["codex.js", "codex.mjs", "codex.cjs"] {
        if let Some(prefix) = lower.strip_suffix(suffix)
            && (prefix.is_empty() || prefix.ends_with('/') || prefix.ends_with('\\'))
        {
            return true;
        }
    }
    false
}

fn push_rel_segments(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split(['/', '\\']) {
        if !seg.is_empty() && seg != "." {
            out.push(seg);
        }
    }
    out
}

fn resolve_shim_ref(raw: &str, shim_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if !is_codex_js_ref(trimmed) {
        return None;
    }
    for prefix in ["%dp0%", "%~dp0", "${basedir}", "$basedir"] {
        if let Some(head) = trimmed.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            let candidate = push_rel_segments(shim_dir, &trimmed[prefix.len()..]);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let direct = Path::new(trimmed);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let relative = push_rel_segments(shim_dir, trimmed);
    if relative.is_file() {
        return Some(relative);
    }
    None
}

fn extract_codex_js_from_shim(text: &str, shim_dir: &Path) -> Option<PathBuf> {
    for line in text.lines() {
        for quote in ['"', '\''] {
            for seg in line.split(quote) {
                if let Some(found) = resolve_shim_ref(seg, shim_dir) {
                    return Some(found);
                }
            }
        }
        for tok in line.split_whitespace() {
            let unquoted = tok.trim_matches(|c| c == '"' || c == '\'');
            if let Some(found) = resolve_shim_ref(unquoted, shim_dir) {
                return Some(found);
            }
        }
    }
    None
}

/// If `codex_path` resolves to an npm JS wrapper or shell/batch shim (`codex.js`, `codex.cmd`,
/// `codex.bat`, `codex.ps1`, or extensionless text shim), unwrap the bundled native Codex binary
/// directly to avoid Node/cmd indirection and eliminate shell-wrapper process leaks.
pub fn try_unwrap_native_codex_binary_for(
    codex_path: &Path,
    platform_pkg: &str,
    exe_name: &str,
) -> Option<PathBuf> {
    let canon = strip_windows_verbatim_prefix(&fs::canonicalize(codex_path).ok()?);
    let ext = canon
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let pkg_root = if matches!(ext.as_str(), "js" | "mjs" | "cjs") {
        canon.parent()?.parent()?.to_path_buf()
    } else if matches!(ext.as_str(), "cmd" | "bat" | "ps1") || ext.is_empty() {
        let mut buf = Vec::new();
        File::open(&canon)
            .ok()?
            .take(16 * 1024)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.contains(&0) {
            return None;
        }
        let text = String::from_utf8_lossy(&buf);
        let shim_dir = canon.parent()?;
        if let Some(js_path) = extract_codex_js_from_shim(&text, shim_dir) {
            let js_canon =
                strip_windows_verbatim_prefix(&fs::canonicalize(&js_path).unwrap_or(js_path));
            js_canon.parent()?.parent()?.to_path_buf()
        } else {
            let fallback = shim_dir.join("node_modules").join("@openai").join("codex");
            if fallback.is_dir() {
                fallback
            } else {
                return None;
            }
        }
    } else {
        return None;
    };

    let mut vendor_roots = vec![
        pkg_root
            .join("node_modules")
            .join("@openai")
            .join(platform_pkg)
            .join("vendor"),
    ];
    if let Some(parent) = pkg_root.parent() {
        vendor_roots.push(parent.join(platform_pkg).join("vendor"));
    }
    vendor_roots.push(pkg_root.join("vendor"));

    for vroot in vendor_roots {
        let Ok(entries) = fs::read_dir(&vroot) else {
            continue;
        };
        let mut triple_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        triple_dirs.sort();
        for triple_dir in triple_dirs {
            for subdir in ["bin", "codex"] {
                let candidate = triple_dir.join(subdir).join(exe_name);
                if candidate.is_file() {
                    return Some(strip_windows_verbatim_prefix(&candidate));
                }
            }
        }
    }
    None
}

fn try_unwrap_native_codex_binary(codex_path: &Path) -> Option<PathBuf> {
    let (platform_pkg, exe_name) = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        ("codex-darwin-arm64", "codex")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        ("codex-darwin-x64", "codex")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        ("codex-linux-arm64", "codex")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        ("codex-linux-x64", "codex")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        ("codex-win32-x64", "codex.exe")
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        ("codex-win32-arm64", "codex.exe")
    } else {
        return None;
    };
    try_unwrap_native_codex_binary_for(codex_path, platform_pkg, exe_name)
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

    let resolved =
        try_unwrap_native_codex_binary(&raw).unwrap_or_else(|| strip_windows_verbatim_prefix(&raw));
    Ok((resolved, hydrated))
}

fn configure_codex_command(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

#[cfg(windows)]
struct WindowsJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsJobGuard {
    /// 创建带有 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的匿名 Job Object 并绑定子进程。
    /// 若创建、配置或绑定失败，返回 `None`，由调用方继续使用常规终止路径。
    fn attach(child: &std::process::Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() || job == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let configured = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if configured == 0 {
                CloseHandle(job);
                return None;
            }
            let assigned = AssignProcessToJobObject(job, child.as_raw_handle());
            if assigned == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self { handle: job })
        }
    }

    fn terminate(&self) -> bool {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        unsafe { TerminateJobObject(self.handle, 1) != 0 }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

struct ProcessTreeGuard {
    #[cfg(windows)]
    job: Option<WindowsJobGuard>,
}

impl ProcessTreeGuard {
    fn attach(child: &std::process::Child) -> Self {
        #[cfg(windows)]
        {
            Self {
                job: WindowsJobGuard::attach(child),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Self {}
        }
    }

    fn terminate_and_wait(&self, child: &mut std::process::Child, proc_ref: ProcRef) {
        #[cfg(windows)]
        let killed_tree = self.job.as_ref().is_some_and(WindowsJobGuard::terminate);
        #[cfg(not(windows))]
        let killed_tree = false;

        if !killed_tree && !safe_kill_proc_group(proc_ref) {
            let _ = child.kill();
        }
        let _ = child.wait();
    }

    fn release(self) {}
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
    configure_codex_command(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} {:?}: {e}", bin.display(), args))?;
    let tree_guard = ProcessTreeGuard::attach(&child);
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
                    tree_guard.terminate_and_wait(&mut child, proc_ref);
                    break Err(format!(
                        "codex {:?} timed out after {}s",
                        args,
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                tree_guard.terminate_and_wait(&mut child, proc_ref);
                break Err(format!("wait codex {:?}: {e}", args));
            }
        }
    };
    tree_guard.release();

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let st = status?;
    Ok((
        st.success(),
        String::from_utf8_lossy(&out_bytes).into_owned(),
        String::from_utf8_lossy(&err_bytes).into_owned(),
    ))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn collect_mcp_keys_from_toml(path: &Path, keys: &mut BTreeSet<String>) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {} for MCP isolation: {e}", path.display()))?;
    let val: toml::Value = text
        .parse()
        .map_err(|e| format!("parse {} for MCP isolation: {e}", path.display()))?;
    if let Some(mcp_tbl) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for k in mcp_tbl.keys() {
            keys.insert(k.clone());
        }
    }
    Ok(())
}

/// Check whether `dir` (or its canonicalized path) is trusted under `[projects.<path>]`
/// in `$CODEX_HOME/config.toml`, using the MOST-SPECIFIC matching path in a unified canonical
/// coordinate space so macOS `/var` <-> `/private/var` never mis-ranks child `"untrusted"` vs
/// parent `"trusted"`. Fails CLOSED (`Err`) on unreadable/malformed `config.toml`.
pub fn is_codex_project_trusted(codex_home: &Path, dir: &Path) -> Result<bool, String> {
    let cfg_path = codex_home.join("config.toml");
    if !cfg_path.is_file() {
        return Ok(false);
    }
    let text = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("read {} for project trust: {e}", cfg_path.display()))?;
    let val: toml::Value = text
        .parse()
        .map_err(|e| format!("parse {} for project trust: {e}", cfg_path.display()))?;
    let Some(projects) = val.get("projects").and_then(|v| v.as_table()) else {
        return Ok(false);
    };

    let target = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut best: Option<((usize, usize), bool)> = None;

    for (proj_path, entry) in projects {
        let raw_p = Path::new(proj_path);
        let cand = fs::canonicalize(raw_p).unwrap_or_else(|_| raw_p.to_path_buf());
        let matched =
            cand == target || target.starts_with(&cand) || cand == dir || dir.starts_with(&cand);
        if matched {
            let spec = (cand.components().count(), cand.as_os_str().len());
            let trusted = entry
                .get("trust_level")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("trusted"));
            if best.is_none_or(|(prev_spec, _)| spec > prev_spec) {
                best = Some((spec, trusted));
            }
        }
    }

    Ok(best.is_some_and(|(_, trusted)| trusted))
}

/// Collect ALL MCP server keys (bare, dotted, scoped, spaced, empty, etc.) to disable via a single
/// inline-table override `-c mcp_servers={"k1"={enabled=false},"k2"={enabled=false}}`:
/// 1. Global `$CODEX_HOME/config.toml` `[mcp_servers]`
/// 2. Trusted canonical workspace ancestor `<dir>/.codex/config.toml` `[mcp_servers]`
///
/// Fails CLOSED (`Err`) if any existing global or trusted workspace `config.toml` has invalid TOML.
pub fn collect_all_mcp_keys_to_disable(
    codex_home: &Path,
    workspace_root: &Path,
) -> Result<BTreeSet<String>, String> {
    let mut keys = BTreeSet::new();
    collect_mcp_keys_from_toml(&codex_home.join("config.toml"), &mut keys)?;

    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut cur = Some(canon_ws.as_path());
    while let Some(dir) = cur {
        let cfg_path = dir.join(".codex/config.toml");
        if cfg_path.is_file() && is_codex_project_trusted(codex_home, dir)? {
            collect_mcp_keys_from_toml(&cfg_path, &mut keys)?;
        }
        cur = dir.parent();
    }

    Ok(keys)
}

/// Format all collected MCP keys into ONE valid single-line TOML inline-table `-c` override:
/// `mcp_servers={"bare"={enabled=false},"com.example.db"={enabled=false},"@scope/pkg"={enabled=false}}`.
/// Empirically verified on `codex-cli 0.174.0 --strict-config` to disable BOTH bare and
/// non-bare (dotted/scoped/spaced/empty) MCP keys simultaneously without profile-file validation errors.
pub fn format_mcp_disable_inline_table(keys: &BTreeSet<String>) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let parts: Vec<String> = keys
        .iter()
        .map(|k| format!("{}={{enabled=false}}", quote_toml_key(k)))
        .collect();
    Some(format!("mcp_servers={{{}}}", parts.join(",")))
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

/// Safely format a single-line TOML 1.0 basic-string key (`"..."`) escaping `\`, `"`, `\n`, `\r`,
/// `\t`, `U+007F` (DEL), and all control characters.
fn quote_toml_key(key: &str) -> String {
    serde_json::to_string(key)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('\u{007f}', "\\u007f")
}

/// Static minimal `$CODEX_HOME/agy-advisor.config.toml` (`0600`) with read-only sandbox,
/// `notify = []`, `project_doc_max_bytes = 0`, and `web_search = "disabled"`.
///
/// INVARIANT (M10): This profile MUST remain 100% static and version-invariant across all Codex
/// CLI versions so concurrent processes running different CLI versions against a shared
/// `CODEX_HOME` never race on `--strict-config` profile deserialization. Version-dependent feature
/// disables (`memories`, `multi_agent_v2`) and `-c` overrides (`memories.*`,
/// `include_environment_context_time`) are probed per-binary and passed per-invocation instead.
///
/// NOTE (empirically verified on codex-cli 0.174.0+ `--strict-config`): partial `[mcp_servers.<k>]`
/// tables lacking a transport (`command`/`url`) are rejected when deserializing a profile file stand-alone.
/// Therefore ALL MCP disables (global + trusted workspace) are passed per-invocation via an inline
/// TOML table `-c mcp_servers={...}` after layer merging.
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CodexSemver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease: Option<String>,
}

fn parse_semver_token(tok: &str) -> Option<CodexSemver> {
    let trimmed = tok
        .trim()
        .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\''));
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, pre)) if !pre.is_empty() => (c, Some(pre.to_string())),
        Some(_) => return None,
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    if let Some(ref pre) = prerelease
        && !pre
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    Some(CodexSemver {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Parse a Codex CLI semver from `codex --version` output, tolerating `codex-cli 0.180.0`,
/// prereleases (`0.180.0-alpha.1`), build metadata, and multi-line wrapper banners.
pub fn parse_codex_semver(raw: &str) -> Option<CodexSemver> {
    let mut fallback: Option<CodexSemver> = None;
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (i, tok) in tokens.iter().enumerate() {
            if let Some(sv) = parse_semver_token(tok) {
                let preceded_by_codex = i > 0
                    && matches!(
                        tokens[i - 1].to_ascii_lowercase().as_str(),
                        "codex-cli" | "codex"
                    );
                if preceded_by_codex {
                    return Some(sv);
                }
                if fallback.is_none() {
                    fallback = Some(sv);
                }
            }
        }
    }
    fallback
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CodexBinaryIdentity {
    pub canonical_bin_path: String,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub file_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_ino: Option<u64>,
}

pub fn codex_binary_identity(bin: &Path) -> CodexBinaryIdentity {
    let canon =
        strip_windows_verbatim_prefix(&fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf()));
    let meta = fs::metadata(&canon).ok();
    let modified_dur = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    let mtime_secs = modified_dur.map(|d| d.as_secs()).unwrap_or(0);
    let mtime_nanos = modified_dur.map(|d| d.subsec_nanos()).unwrap_or(0);
    let file_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    #[cfg(unix)]
    let (unix_dev, unix_ino) = {
        use std::os::unix::fs::MetadataExt;
        (
            meta.as_ref().map(|m| m.dev()),
            meta.as_ref().map(|m| m.ino()),
        )
    };
    #[cfg(not(unix))]
    let (unix_dev, unix_ino) = (None, None);
    CodexBinaryIdentity {
        canonical_bin_path: canon.to_string_lossy().into_owned(),
        mtime_secs,
        mtime_nanos,
        file_len,
        unix_dev,
        unix_ino,
    }
}

pub fn codex_home_identity_hash(codex_home: &Path) -> String {
    let canon = strip_windows_verbatim_prefix(
        &fs::canonicalize(codex_home).unwrap_or_else(|_| codex_home.to_path_buf()),
    );
    sha256_hex(canon.to_string_lossy().as_bytes())
}

fn codex_provider_identity_hash(codex_home: &Path) -> String {
    let cfg_path = codex_home.join("config.toml");
    let Ok(text) = fs::read_to_string(&cfg_path) else {
        return sha256_hex(b"default");
    };
    let Ok(val) = text.parse::<toml::Value>() else {
        return sha256_hex(b"invalid");
    };
    let provider = val
        .get("model_provider")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let base_url = if !provider.is_empty() {
        val.get("model_providers")
            .and_then(|v| v.get(provider))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else {
        ""
    };
    let catalog = val
        .get("model_catalog_json")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let material = format!("provider={provider}\0base_url={base_url}\0catalog={catalog}");
    sha256_hex(material.as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CodexCapsCacheKey {
    pub canonical_bin_path: String,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub file_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_ino: Option<u64>,
    pub codex_home_hash: String,
}

impl CodexCapsCacheKey {
    pub fn for_bin_and_home(bin: &Path, codex_home: &Path) -> Self {
        let ident = codex_binary_identity(bin);
        Self {
            canonical_bin_path: ident.canonical_bin_path,
            mtime_secs: ident.mtime_secs,
            mtime_nanos: ident.mtime_nanos,
            file_len: ident.file_len,
            unix_dev: ident.unix_dev,
            unix_ino: ident.unix_ino,
            codex_home_hash: codex_home_identity_hash(codex_home),
        }
    }
}

struct CacheFileLock {
    file: File,
}

impl CacheFileLock {
    fn acquire(lock_path: &Path, timeout: Duration) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            ensure_private_dir(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let file =
            open_private_rw(lock_path).map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "cache lock {} timed out after {}ms",
                            lock_path.display(),
                            timeout.as_millis()
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!("lock {}: {e}", lock_path.display()));
                }
            }
        }
    }
}

impl Drop for CacheFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CapsLoadStatus {
    Cached,
    Probed,
    ProbeFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CodexCliCapabilities {
    pub version_raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semver: Option<CodexSemver>,
    pub disable_memories: bool,
    pub disable_multi_agent_v2: bool,
    pub config_memories_overrides: bool,
    pub config_include_env_time: bool,
}

/// Strict disk-cache representation for `CodexCliCapabilities` (MF3-1): intentionally omits
/// `#[serde(default)]` on `version_raw` and EVERY capability boolean field so partial or
/// corrupted `codex-caps.cache.json` entries can NEVER deserialize as all-`false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedCodexCliCapabilities {
    version_raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    semver: Option<CodexSemver>,
    disable_memories: bool,
    disable_multi_agent_v2: bool,
    config_memories_overrides: bool,
    config_include_env_time: bool,
}

impl From<&CodexCliCapabilities> for CachedCodexCliCapabilities {
    fn from(c: &CodexCliCapabilities) -> Self {
        Self {
            version_raw: c.version_raw.clone(),
            semver: c.semver.clone(),
            disable_memories: c.disable_memories,
            disable_multi_agent_v2: c.disable_multi_agent_v2,
            config_memories_overrides: c.config_memories_overrides,
            config_include_env_time: c.config_include_env_time,
        }
    }
}

impl From<CachedCodexCliCapabilities> for CodexCliCapabilities {
    fn from(c: CachedCodexCliCapabilities) -> Self {
        Self {
            version_raw: c.version_raw,
            semver: c.semver,
            disable_memories: c.disable_memories,
            disable_multi_agent_v2: c.disable_multi_agent_v2,
            config_memories_overrides: c.config_memories_overrides,
            config_include_env_time: c.config_include_env_time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CodexCapsCacheEntry {
    key: CodexCapsCacheKey,
    caps: CachedCodexCliCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CodexCapsCacheFile {
    version: u32,
    entries: Vec<CodexCapsCacheEntry>,
}

const KNOWN_CODEX_FEATURE_STAGES: &[&str] = &[
    "stable",
    "experimental",
    "under development",
    "beta",
    "alpha",
    "deprecated",
    "removed",
    "preview",
    "default",
];

fn is_valid_codex_feature_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Strictly parse recognized, non-removed feature rows (`name -> enabled`) from
/// `codex features list` output (MF3-1).
///
/// Every non-empty row (after at most one optional exact 3-column table header before data rows)
/// MUST match `<valid_feature_name> <known_stage> <true|false>`:
/// - feature name matches `^[a-z0-9][a-z0-9._-]*$`
/// - stage token matches `KNOWN_CODEX_FEATURE_STAGES` (case-insensitive)
/// - enabled tail is strictly `true` or `false` (case-insensitive)
///
/// Rejects arbitrary multi-word prose ending in `true`/`false` (e.g. `"some random warning text false"`),
/// any malformed/truncated/comment/warning row inside a non-empty table, empty output, and
/// removed-only tables by returning `Err(...)` so capability probing fails closed.
pub fn parse_codex_features_list(stdout: &str) -> Result<HashMap<String, bool>, String> {
    let mut features = HashMap::new();
    let mut seen_data_row = false;
    let mut saw_header = false;

    for (idx, line) in stdout.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();

        if !seen_data_row
            && !saw_header
            && tokens.len() == 3
            && (tokens[0].eq_ignore_ascii_case("feature") || tokens[0].eq_ignore_ascii_case("name"))
            && tokens[1].eq_ignore_ascii_case("stage")
            && matches!(
                tokens[2].to_ascii_lowercase().as_str(),
                "enabled" | "state" | "status" | "value" | "default"
            )
        {
            saw_header = true;
            continue;
        }

        if tokens.len() < 3 {
            return Err(format!(
                "malformed codex features list row at line {line_no}: expected '<name> <stage> <true|false>'"
            ));
        }

        let name = tokens[0];
        if !is_valid_codex_feature_name(name) {
            return Err(format!(
                "invalid codex feature name at line {line_no}: '{}'",
                safety::truncate_utf8(&safety::scrub(name), 40)
            ));
        }

        let enabled = match tokens[tokens.len() - 1].to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            other => {
                return Err(format!(
                    "invalid codex feature enabled flag at line {line_no}: '{}'",
                    safety::truncate_utf8(&safety::scrub(other), 40)
                ));
            }
        };

        let stage = tokens[1..tokens.len() - 1].join(" ").to_ascii_lowercase();
        if !KNOWN_CODEX_FEATURE_STAGES.contains(&stage.as_str()) {
            return Err(format!(
                "unrecognized codex feature stage at line {line_no}: '{}'",
                safety::truncate_utf8(&safety::scrub(&stage), 40)
            ));
        }

        seen_data_row = true;
        if stage == "removed" {
            continue;
        }
        features.insert(name.to_string(), enabled);
    }

    if features.is_empty() {
        return Err(if seen_data_row {
            "codex features list returned only removed features".into()
        } else {
            "codex features list returned empty output".into()
        });
    }

    Ok(features)
}

fn read_codex_caps_cache(cache_path: &Path) -> CodexCapsCacheFile {
    fs::read_to_string(cache_path)
        .ok()
        .and_then(|s| serde_json::from_str::<CodexCapsCacheFile>(&s).ok())
        .filter(|c| {
            c.version == CODEX_CAPS_CACHE_VERSION
                && c.entries.iter().all(|e| {
                    !e.key.canonical_bin_path.is_empty()
                        && !e.key.codex_home_hash.is_empty()
                        && !e.caps.version_raw.trim().is_empty()
                })
        })
        .unwrap_or_else(|| CodexCapsCacheFile {
            version: CODEX_CAPS_CACHE_VERSION,
            entries: Vec::new(),
        })
}

fn write_codex_caps_cache_atomic(cache_path: &Path, cache: &CodexCapsCacheFile) {
    let Some(parent) = cache_path.parent() else {
        return;
    };
    if ensure_private_dir(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(cache) else {
        return;
    };
    let tmp = parent.join(format!(
        ".codex-caps.cache.tmp.{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let wrote_ok = create_private_file(&tmp)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .is_ok();
    if wrote_ok {
        let _ = fs::rename(&tmp, cache_path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

/// Probe whether `codex exec --strict-config -p agy-advisor resume <dummy-uuid>` accepts
/// a given set of `-c` overrides in an isolated offline temp `CODEX_HOME`.
///
/// Returns:
/// - `Ok(true)`: CLI accepted the overrides and positively reached session lookup / offline provider.
/// - `Ok(false)`: CLI definitively rejected the flag/config override under `--strict-config`.
/// - `Err(reason)`: transient/unverified failure (timeout, crash, empty output, missing profile) —
///   callers MUST NOT persist this into `codex-caps.cache.json`.
fn probe_strict_config_c_overrides(
    bin: &Path,
    path_env: &OsString,
    c_overrides: &[&str],
) -> Result<bool, String> {
    let probe_root = TempDirGuard(
        env::temp_dir().join(format!("agy-codex-capprobe-{}", Uuid::new_v4().simple())),
    );
    let probe_home = probe_root.0.join("codex_home");
    ensure_private_dir(&probe_home).map_err(|e| format!("create cap probe home: {e}"))?;
    write_offline_canary_config(&probe_home, None)?;
    sync_codex_profile(&probe_home)?;

    let prompt_path = probe_root.0.join("prompt.md");
    let stdout_path = probe_root.0.join("stdout.jsonl");
    let stderr_path = probe_root.0.join("stderr.log");
    let last_path = probe_root.0.join("last.json");
    create_private_file(&prompt_path)
        .and_then(|mut f| f.write_all(b"ping\n"))
        .map_err(|e| format!("write cap probe prompt: {e}"))?;
    let _ = create_private_file(&last_path);

    let mut args = build_codex_exec_args_with_caps(
        &probe_root.0,
        SessionMode::Persistent,
        Some(DUMMY_RESUME_UUID),
        None,
        &BTreeSet::new(),
        None,
        None,
        None,
        &last_path,
        &CodexCliCapabilities::default(),
    );
    if let Some(pos) = args.iter().position(|a| a == "-o") {
        let mut extra = vec![
            "-c".to_string(),
            "model_providers.offline_canary.request_max_retries=0".to_string(),
            "-c".to_string(),
            "model_providers.offline_canary.stream_max_retries=0".to_string(),
        ];
        for ov in c_overrides {
            extra.push("-c".to_string());
            extra.push((*ov).to_string());
        }
        args.splice(pos..pos, extra);
    }

    let (exit_ok, timed_out, stdout_txt, stderr_txt) = run_isolated_codex_exec(
        bin,
        path_env,
        &probe_home,
        &probe_root.0,
        &args,
        &prompt_path,
        &stdout_path,
        &stderr_path,
        Duration::from_secs(10),
    )?;
    if timed_out {
        return Err("strict-config capability probe timed out".to_string());
    }
    let chk =
        evaluate_resume_strict_config_canary(exit_ok, false, false, true, &stdout_txt, &stderr_txt);
    if chk.ok {
        return Ok(true);
    }
    let stream = parse_codex_stdout_jsonl_str(&stdout_txt);
    let stream_err = stream.stream_error.as_deref().unwrap_or("");
    let lower = format!("{stderr_txt}\n{stream_err}\n{stdout_txt}").to_ascii_lowercase();
    if find_profile_rejection_pattern(&lower).is_some() {
        return Err(format!(
            "strict-config capability probe profile rejected: {}",
            chk.detail
        ));
    }
    if find_config_override_rejection_pattern(&lower).is_some() {
        return Ok(false);
    }
    Err(format!(
        "strict-config capability probe unverified: {}",
        chk.detail
    ))
}

fn verify_codex_identity_before_spawn(
    bin: &Path,
    codex_home: &Path,
    expected_key: &CodexCapsCacheKey,
) -> Result<(), String> {
    let current_key = CodexCapsCacheKey::for_bin_and_home(bin, codex_home);
    if current_key != *expected_key {
        return Err(
            "codex binary or CODEX_HOME identity changed after capability verification (refusing to spawn with potentially stale isolation flags)".into(),
        );
    }
    Ok(())
}

fn load_or_probe_codex_caps_verified(
    data_dir: &Path,
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
) -> (
    CodexCliCapabilities,
    CapsLoadStatus,
    Option<CodexCapsCacheKey>,
) {
    let cache_path = data_dir.join(CODEX_CAPS_CACHE_REL_PATH);
    let lock_path = data_dir.join(CODEX_CAPS_CACHE_LOCK_REL_PATH);

    for attempt in 0..2 {
        let key = CodexCapsCacheKey::for_bin_and_home(bin, codex_home);

        let initial_cache = read_codex_caps_cache(&cache_path);
        if let Some(entry) = initial_cache.entries.iter().find(|e| e.key == key) {
            return (entry.caps.clone().into(), CapsLoadStatus::Cached, Some(key));
        }

        let probed = match probe_codex_cli_capabilities(bin, path_env, codex_home) {
            Ok(c) => c,
            Err(err) => {
                return (
                    CodexCliCapabilities::default(),
                    CapsLoadStatus::ProbeFailed(err),
                    None,
                );
            }
        };

        // SF-R2: re-verify binary/home identity AFTER probing and again INSIDE the cache lock
        // so an in-place upgrade/shim swap mid-probe NEVER writes stale capabilities under the
        // old key (retry once for the new binary identity, or fail closed if still churning).
        if CodexCapsCacheKey::for_bin_and_home(bin, codex_home) != key {
            if attempt == 0 {
                continue;
            }
            return (
                CodexCliCapabilities::default(),
                CapsLoadStatus::ProbeFailed(
                    "codex binary or CODEX_HOME changed during capability probe".into(),
                ),
                None,
            );
        }

        // Serialize cache RMW through flock lockfile so concurrent reviewers never clobber entries.
        if let Ok(_lock) = CacheFileLock::acquire(&lock_path, CACHE_LOCK_TIMEOUT) {
            if CodexCapsCacheKey::for_bin_and_home(bin, codex_home) != key {
                if attempt == 0 {
                    continue;
                }
                return (
                    CodexCliCapabilities::default(),
                    CapsLoadStatus::ProbeFailed(
                        "codex binary or CODEX_HOME changed during capability probe".into(),
                    ),
                    None,
                );
            }
            let mut cache_file = read_codex_caps_cache(&cache_path);
            cache_file.entries.retain(|e| e.key != key);
            cache_file.entries.push(CodexCapsCacheEntry {
                key: key.clone(),
                caps: CachedCodexCliCapabilities::from(&probed),
            });
            if cache_file.entries.len() > CODEX_CAPS_CACHE_MAX_ENTRIES {
                let excess = cache_file.entries.len() - CODEX_CAPS_CACHE_MAX_ENTRIES;
                cache_file.entries.drain(0..excess);
            }
            write_codex_caps_cache_atomic(&cache_path, &cache_file);
        } else if CodexCapsCacheKey::for_bin_and_home(bin, codex_home) != key {
            if attempt == 0 {
                continue;
            }
            return (
                CodexCliCapabilities::default(),
                CapsLoadStatus::ProbeFailed(
                    "codex binary or CODEX_HOME changed during capability probe".into(),
                ),
                None,
            );
        }
        return (probed, CapsLoadStatus::Probed, Some(key));
    }

    (
        CodexCliCapabilities::default(),
        CapsLoadStatus::ProbeFailed(
            "codex binary or CODEX_HOME changed during capability probe".into(),
        ),
        None,
    )
}

fn load_or_probe_codex_caps_with_status(
    data_dir: &Path,
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
) -> (CodexCliCapabilities, CapsLoadStatus) {
    let (caps, status, _) = load_or_probe_codex_caps_verified(data_dir, bin, path_env, codex_home);
    (caps, status)
}

/// Probe Codex CLI capabilities for `(bin, codex_home)` once and persist atomically to
/// `<data_dir>/backends/codex-caps.cache.json`. Failed probes never poison the disk cache
/// (production `review()` fails closed via `load_or_probe_codex_caps_with_status`).
/// NEVER call from `ctl status`!
pub fn load_or_probe_codex_caps(
    data_dir: &Path,
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
) -> CodexCliCapabilities {
    load_or_probe_codex_caps_with_status(data_dir, bin, path_env, codex_home).0
}

fn probe_codex_cli_capabilities(
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
) -> Result<CodexCliCapabilities, String> {
    let (ver_ok, ver_out, _ver_err) =
        run_helper_command(bin, &["--version"], path_env, HELPER_CMD_TIMEOUT)?;
    let version_raw = if ver_ok {
        ver_out.trim().to_string()
    } else {
        return Err("codex --version failed during capability probe".into());
    };
    let semver = parse_codex_semver(&version_raw);

    let (feat_ok, feat_stdout, feat_stderr) = run_helper_command_with_env(
        bin,
        &["features", "list"],
        path_env,
        Some(codex_home),
        HELPER_CMD_TIMEOUT,
    )?;
    if !feat_ok {
        return Err(format!(
            "codex features list failed during capability probe: {}",
            safety::truncate_utf8(&safety::scrub(feat_stderr.trim()), 200)
        ));
    }
    let features = parse_codex_features_list(&feat_stdout)?;

    let disable_memories = features.contains_key("memories");
    let disable_multi_agent_v2 = features.contains_key("multi_agent_v2");

    // Probe per-invocation `-c` overrides under `--strict-config`: fast-path combined probe
    // first (1 subprocess on modern CLIs), falling back to independent probes only when the
    // combined probe is definitively rejected by CLI config parsing. Any transient/unverified
    // error propagates out via `?` so failed/partial probes are NEVER persisted to cache!
    let (config_memories_overrides, config_include_env_time) =
        match probe_strict_config_c_overrides(
            bin,
            path_env,
            &[
                "memories.use_memories=false",
                "memories.generate_memories=false",
                "include_environment_context_time=false",
            ],
        )? {
            true => (true, true),
            false => {
                let mem_ok = probe_strict_config_c_overrides(
                    bin,
                    path_env,
                    &[
                        "memories.use_memories=false",
                        "memories.generate_memories=false",
                    ],
                )?;
                let time_ok = probe_strict_config_c_overrides(
                    bin,
                    path_env,
                    &["include_environment_context_time=false"],
                )?;
                (mem_ok, time_ok)
            }
        };

    Ok(CodexCliCapabilities {
        version_raw,
        semver,
        disable_memories,
        disable_multi_agent_v2,
        config_memories_overrides,
        config_include_env_time,
    })
}

fn run_helper_command_with_env(
    bin: &Path,
    args: &[&str],
    path_env: &OsString,
    codex_home: Option<&Path>,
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
    if let Some(home) = codex_home {
        cmd.env("CODEX_HOME", home);
    }
    configure_codex_command(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} {:?}: {e}", bin.display(), args))?;
    let tree_guard = ProcessTreeGuard::attach(&child);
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
                    tree_guard.terminate_and_wait(&mut child, proc_ref);
                    break Err(format!(
                        "codex {:?} timed out after {}s",
                        args,
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                tree_guard.terminate_and_wait(&mut child, proc_ref);
                break Err(format!("wait codex {:?}: {e}", args));
            }
        }
    };
    tree_guard.release();

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let st = status?;
    Ok((
        st.success(),
        String::from_utf8_lossy(&out_bytes).into_owned(),
        String::from_utf8_lossy(&err_bytes).into_owned(),
    ))
}

const MODELS_CACHE_VERSION: u32 = 2;
const MODELS_CACHE_MAX_ENTRIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
struct ModelsCacheKey {
    config_mtime_ms: u64,
    catalog_mtime_ms: u64,
    canonical_bin_path: String,
    bin_mtime_secs: u64,
    bin_mtime_nanos: u32,
    bin_file_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bin_unix_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bin_unix_ino: Option<u64>,
    codex_home_hash: String,
    provider_identity_hash: String,
}

impl ModelsCacheKey {
    fn for_bin_and_home(bin: &Path, codex_home: &Path) -> Self {
        let config_toml = codex_home.join("config.toml");
        let config_mtime_ms = file_mtime_ms(&config_toml);
        let catalog_path = fs::read_to_string(&config_toml)
            .ok()
            .and_then(|s| s.parse::<toml::Value>().ok())
            .and_then(|v| {
                v.get("model_catalog_json")
                    .and_then(|c| c.as_str())
                    .map(|raw| {
                        if let Some(rest) = raw.strip_prefix("~/") {
                            user_home_dir().join(rest)
                        } else {
                            let p = PathBuf::from(raw);
                            if p.is_relative() {
                                codex_home.join(p)
                            } else {
                                p
                            }
                        }
                    })
            });
        let catalog_mtime_ms = catalog_path.as_deref().map(file_mtime_ms).unwrap_or(0);
        let bin_ident = codex_binary_identity(bin);
        Self {
            config_mtime_ms,
            catalog_mtime_ms,
            canonical_bin_path: bin_ident.canonical_bin_path,
            bin_mtime_secs: bin_ident.mtime_secs,
            bin_mtime_nanos: bin_ident.mtime_nanos,
            bin_file_len: bin_ident.file_len,
            bin_unix_dev: bin_ident.unix_dev,
            bin_unix_ino: bin_ident.unix_ino,
            codex_home_hash: codex_home_identity_hash(codex_home),
            provider_identity_hash: codex_provider_identity_hash(codex_home),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelsCacheEntry {
    key: ModelsCacheKey,
    models: Vec<ModelInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct ModelsCacheFile {
    version: u32,
    entries: Vec<ModelsCacheEntry>,
}

fn read_models_cache(cache_path: &Path) -> ModelsCacheFile {
    fs::read_to_string(cache_path)
        .ok()
        .and_then(|s| serde_json::from_str::<ModelsCacheFile>(&s).ok())
        .filter(|c| c.version == MODELS_CACHE_VERSION)
        .unwrap_or_else(|| ModelsCacheFile {
            version: MODELS_CACHE_VERSION,
            entries: Vec::new(),
        })
}

fn write_models_cache_atomic(cache_path: &Path, cache: &ModelsCacheFile) {
    let Some(parent) = cache_path.parent() else {
        return;
    };
    if ensure_private_dir(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(cache) else {
        return;
    };
    let tmp = parent.join(format!(
        ".models.cache.tmp.{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let wrote_ok = create_private_file(&tmp)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .is_ok();
    // File handle is closed BEFORE rename (Windows ERROR_SHARING_VIOLATION safe)
    if wrote_ok {
        let _ = fs::rename(&tmp, cache_path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RawTurnUsageSnapshot {
    input_tokens: Option<u64>,
    cached_tokens: Option<u64>,
    output_tokens: Option<u64>,
    usage_anomaly: bool,
}

impl RawTurnUsageSnapshot {
    fn has_valid_input(self) -> bool {
        self.input_tokens.is_some_and(|v| v > 0)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CodexStreamMetrology {
    api_turns_est: u32,
    tool_waves: u32,
    reasoning_items: u32,
    unmatched_events: u32,
    usage_anomaly: bool,
}

#[derive(Debug, Default)]
struct StdoutStreamSummary {
    thread_id: Option<String>,
    turn_started: bool,
    turn_completed: bool,
    turn_failed: bool,
    raw_usage: RawTurnUsageSnapshot,
    usage: ReviewUsage,
    usage_anomaly: bool,
    tool_waves: u32,
    reasoning_turns: u32,
    unmatched_events: u32,
    last_agent_message: Option<String>,
    stream_error: Option<String>,
}

impl StdoutStreamSummary {
    fn api_turns_est(&self) -> u32 {
        self.tool_waves
            .saturating_add(1)
            .max(self.reasoning_turns)
            .max(1)
    }

    fn stream_metrology(&self) -> CodexStreamMetrology {
        CodexStreamMetrology {
            api_turns_est: self.api_turns_est(),
            tool_waves: self.tool_waves,
            reasoning_items: self.reasoning_turns,
            unmatched_events: self.unmatched_events,
            usage_anomaly: self.usage_anomaly,
        }
    }

    fn has_model_or_tool_activity(&self) -> bool {
        self.tool_waves > 0
            || self.reasoning_turns > 0
            || self.usage.readonly_tools > 0
            || self.last_agent_message.is_some()
    }
}

/// Explicit allowlist of Codex JSONL `item.type` values representing actual tool calls.
/// Excludes `agent_message`, `reasoning`, `error`, empty types, and unknown non-tool items.
fn is_codex_tool_item_type(itype: &str) -> bool {
    matches!(
        itype,
        "command_execution"
            | "tool_call"
            | "mcp_tool_call"
            | "file_change"
            | "web_search"
            | "local_shell_call"
            | "custom_tool_call"
    )
}

fn parse_codex_stdout_jsonl_str(text: &str) -> StdoutStreamSummary {
    parse_codex_stdout_jsonl_bytes(text.as_bytes())
}

/// Parse Codex stdout JSONL line-by-line from raw bytes (SF-R9): decoding each `\n`-delimited
/// line independently via `std::str::from_utf8` ensures a timeout that truncates a multi-byte
/// UTF-8 sequence at EOF NEVER discards earlier valid `thread.started`, tool, or usage events!
fn parse_codex_stdout_jsonl_bytes(bytes: &[u8]) -> StdoutStreamSummary {
    let mut sum = StdoutStreamSummary::default();
    let mut named_active: BTreeSet<String> = BTreeSet::new();
    let mut anon_in_flight: usize = 0;
    let mut completed_ids: BTreeSet<String> = BTreeSet::new();
    let mut unmatched_wave_open = false;
    let mut raw_usage = RawTurnUsageSnapshot::default();

    for raw_line in bytes.split(|&b| b == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if raw_line.is_empty() {
            continue;
        }
        let Ok(line) = std::str::from_utf8(raw_line) else {
            continue;
        };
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
            "turn.started" => {
                sum.turn_started = true;
                // Close any completion-only fallback wave, reset per-turn completed ID dedup scope
                // (SF3: synthetic/multi-turn traces reusing item IDs across turns must not be
                // falsely deduplicated), and account for orphaned active tools from an interrupted
                // prior turn so they cannot leak into the new turn.
                let orphaned = named_active.len().saturating_add(anon_in_flight);
                if orphaned > 0 {
                    sum.unmatched_events = sum
                        .unmatched_events
                        .saturating_add(orphaned.min(u32::MAX as usize) as u32);
                    named_active.clear();
                    anon_in_flight = 0;
                }
                completed_ids.clear();
                unmatched_wave_open = false;
            }
            "turn.completed" => {
                sum.turn_completed = true;
                // Replace the usage snapshot atomically per turn.completed event (zero partial
                // field carry-over from an earlier turn.completed) and preserve Option<u64>
                // presence so missing fields NEVER fabricate 0 and overwrite raw_cum_* (MF2).
                raw_usage = if let Some(u) = v.get("usage").and_then(|x| x.as_object()) {
                    let parse_opt_u64 = |key: &str| -> (Option<u64>, bool) {
                        match u.get(key) {
                            None | Some(Value::Null) => (None, false),
                            Some(val) => match val.as_u64() {
                                Some(n) => (Some(n), false),
                                None => (None, true),
                            },
                        }
                    };
                    let (input_tokens, in_bad) = parse_opt_u64("input_tokens");
                    let (raw_cached, cached_bad) = parse_opt_u64("cached_input_tokens");
                    let (output_tokens, out_bad) = parse_opt_u64("output_tokens");
                    let mut usage_anomaly = in_bad || cached_bad || out_bad;
                    let cached_tokens = match (input_tokens, raw_cached) {
                        (Some(inp), Some(c)) if c > inp => {
                            usage_anomaly = true;
                            Some(inp)
                        }
                        (_, c) => c,
                    };
                    if !input_tokens.is_some_and(|n| n > 0)
                        && (output_tokens.is_some_and(|n| n > 0)
                            || cached_tokens.is_some_and(|n| n > 0))
                    {
                        usage_anomaly = true;
                    }
                    RawTurnUsageSnapshot {
                        input_tokens,
                        cached_tokens,
                        output_tokens,
                        usage_anomaly,
                    }
                } else {
                    RawTurnUsageSnapshot::default()
                };
            }
            "item.started" => {
                if let Some(item) = v.get("item") {
                    let itype = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if is_codex_tool_item_type(itype) {
                        let item_id = item
                            .get("id")
                            .and_then(|t| t.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        match item_id {
                            Some(id) => {
                                if named_active.contains(id) || completed_ids.contains(id) {
                                    continue;
                                }
                                if named_active.is_empty() && anon_in_flight == 0 {
                                    unmatched_wave_open = false;
                                    sum.tool_waves = sum.tool_waves.saturating_add(1);
                                }
                                named_active.insert(id.to_string());
                            }
                            None => {
                                if named_active.is_empty() && anon_in_flight == 0 {
                                    unmatched_wave_open = false;
                                    sum.tool_waves = sum.tool_waves.saturating_add(1);
                                }
                                anon_in_flight = anon_in_flight.saturating_add(1);
                            }
                        }
                    }
                }
            }
            "item.completed" => {
                if let Some(item) = v.get("item") {
                    let itype = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if itype == "agent_message" {
                        unmatched_wave_open = false;
                        if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
                            sum.last_agent_message = Some(txt.to_string());
                        }
                    } else if itype == "reasoning" {
                        unmatched_wave_open = false;
                        sum.reasoning_turns = sum.reasoning_turns.saturating_add(1);
                    } else if is_codex_tool_item_type(itype) {
                        let item_id = item
                            .get("id")
                            .and_then(|t| t.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        match item_id {
                            Some(id) => {
                                if !completed_ids.insert(id.to_string()) {
                                    continue;
                                }
                                sum.usage.readonly_tools =
                                    sum.usage.readonly_tools.saturating_add(1);
                                if !named_active.remove(id) {
                                    sum.unmatched_events = sum.unmatched_events.saturating_add(1);
                                    if named_active.is_empty()
                                        && anon_in_flight == 0
                                        && !unmatched_wave_open
                                    {
                                        sum.tool_waves = sum.tool_waves.saturating_add(1);
                                        unmatched_wave_open = true;
                                    }
                                }
                            }
                            None => {
                                sum.usage.readonly_tools =
                                    sum.usage.readonly_tools.saturating_add(1);
                                if anon_in_flight > 0 {
                                    anon_in_flight -= 1;
                                } else {
                                    sum.unmatched_events = sum.unmatched_events.saturating_add(1);
                                    if named_active.is_empty() && !unmatched_wave_open {
                                        sum.tool_waves = sum.tool_waves.saturating_add(1);
                                        unmatched_wave_open = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "error" | "turn.failed" => {
                if ev_type == "turn.failed" {
                    sum.turn_failed = true;
                }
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

    let trailing_orphans = named_active.len().saturating_add(anon_in_flight);
    if trailing_orphans > 0 {
        sum.unmatched_events = sum
            .unmatched_events
            .saturating_add(trailing_orphans.min(u32::MAX as usize) as u32);
    }

    sum.raw_usage = raw_usage;
    if raw_usage.has_valid_input() {
        sum.usage.input_tokens = raw_usage.input_tokens.unwrap_or(0);
        sum.usage.cached_tokens = raw_usage.cached_tokens.unwrap_or(0);
        sum.usage.output_tokens = raw_usage.output_tokens.unwrap_or(0);
    } else {
        sum.usage.input_tokens = 0;
        sum.usage.cached_tokens = 0;
        sum.usage.output_tokens = 0;
    }
    sum.usage_anomaly = raw_usage.usage_anomaly;
    sum
}

fn parse_codex_stdout_jsonl(path: &Path) -> StdoutStreamSummary {
    let Ok(bytes) = fs::read(path) else {
        return StdoutStreamSummary::default();
    };
    parse_codex_stdout_jsonl_bytes(&bytes)
}

/// Inspect the actual `thread.started` thread ID emitted in `{conv_dir}/run/{run_id}.stdout.jsonl`
/// (or `.err.stdout.jsonl` if archived as fault), returning `None` if no `thread.started` event
/// was observed on the wire (never falling back to any prior session ID).
pub fn observed_thread_id_in_run(conv_dir: &Path, run_id: &str) -> Option<String> {
    let run_dir = conv_dir.join("run");
    let normal = run_dir.join(format!("{run_id}.stdout.jsonl"));
    if normal.is_file() {
        return parse_codex_stdout_jsonl(&normal).thread_id;
    }
    let fault = run_dir.join(format!("{run_id}.err.stdout.jsonl"));
    if fault.is_file() {
        return parse_codex_stdout_jsonl(&fault).thread_id;
    }
    None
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

#[derive(Debug, Clone)]
struct CodexTurnAccounting {
    usage: ReviewUsage,
    session: Option<SessionHandle>,
    metrology: ReviewMetrology,
}

/// Codex `exec resume --json` reports thread-cumulative `total_token_usage` in `turn.completed.usage`.
/// Convert raw thread-cumulative usage into exact per-invocation delta usage and estimate single-call
/// context window occupancy for rotation checks so resumed threads never double-count tokens or
/// rotate prematurely after multi-wave tool runs or missing-usage gaps.
#[allow(clippy::too_many_arguments)]
fn compute_codex_turn_usage_and_session(
    session_mode: SessionMode,
    prev_session: Option<SessionHandle>,
    resumed_tid: Option<&str>,
    observed_tid: Option<String>,
    raw_usage: RawTurnUsageSnapshot,
    readonly_tools: u32,
    stream_meta: CodexStreamMetrology,
    model: Option<String>,
    effort: Option<String>,
) -> CodexTurnAccounting {
    let api_turns_est = stream_meta.api_turns_est.max(1);
    let mut usage_anomaly = stream_meta.usage_anomaly || raw_usage.usage_anomaly;
    let usage_present = raw_usage.has_valid_input();
    let raw_input = raw_usage.input_tokens.unwrap_or(0);
    let raw_cached_opt = raw_usage.cached_tokens.map(|c| {
        if usage_present && c > raw_input {
            usage_anomaly = true;
            raw_input
        } else {
            c
        }
    });
    let raw_output_opt = raw_usage.output_tokens;

    let thread_changed =
        resumed_tid.is_some_and(|rtid| observed_tid.as_deref().is_some_and(|o| o != rtid));

    let matched_prev = if thread_changed {
        None
    } else {
        resumed_tid.and_then(|rtid| prev_session.as_ref().filter(|s| s.session_id == rtid))
    };

    let usage_mode = if !usage_present {
        UsageMode::MissingUsage
    } else if thread_changed {
        UsageMode::ThreadChanged
    } else if let Some(prev) = matched_prev {
        if raw_input >= prev.raw_cum_input_tokens {
            UsageMode::CumulativeDelta
        } else {
            UsageMode::CounterReset
        }
    } else {
        UsageMode::NewThread
    };

    let (delta_in, mut delta_cached, delta_out) = match usage_mode {
        UsageMode::MissingUsage => (0, 0, 0),
        UsageMode::CumulativeDelta => {
            let prev = matched_prev.expect("CumulativeDelta requires matched_prev");
            (
                raw_input.saturating_sub(prev.raw_cum_input_tokens),
                raw_cached_opt
                    .map(|c| c.saturating_sub(prev.raw_cum_cached_tokens))
                    .unwrap_or(0),
                raw_output_opt
                    .map(|o| o.saturating_sub(prev.raw_cum_output_tokens))
                    .unwrap_or(0),
            )
        }
        UsageMode::NewThread | UsageMode::CounterReset | UsageMode::ThreadChanged => (
            raw_input,
            raw_cached_opt.unwrap_or(0),
            raw_output_opt.unwrap_or(0),
        ),
    };

    if delta_cached > delta_in {
        delta_cached = delta_in;
        usage_anomaly = true;
    }

    let (gap_turns, gap_reviews, gap_tools) = if usage_mode == UsageMode::CumulativeDelta {
        matched_prev
            .map(|p| (p.usage_gap_turns, p.usage_gap_reviews, p.usage_gap_tools))
            .unwrap_or((0, 0, 0))
    } else {
        (0, 0, 0)
    };
    let had_prior_gap = gap_reviews > 0 || gap_turns > 0;
    let usage_gap = !usage_present || had_prior_gap;

    // Estimate single-call context occupancy using observed API roundtrips (`api_turns_est >= 1`),
    // bounded by tool calls, and spanning any prior missing-usage gap turns when cumulative usage
    // resumes across multiple reviews.
    let cur_turn_divisor = (api_turns_est as u64).min((readonly_tools as u64).saturating_add(1));
    let max_effective_divisor = (readonly_tools as u64)
        .saturating_add(gap_tools as u64)
        .saturating_add(1)
        .saturating_add(gap_reviews as u64);
    let effective_divisor = cur_turn_divisor
        .saturating_add(gap_turns as u64)
        .max(1)
        .min(max_effective_divisor);
    let est_context_tokens = delta_in / effective_divisor;

    let turn_usage = ReviewUsage {
        input_tokens: delta_in,
        cached_tokens: delta_cached,
        output_tokens: delta_out,
        readonly_tools,
    };

    let next_session = if session_mode == SessionMode::Ephemeral {
        None
    } else {
        let tid = observed_tid.or_else(|| prev_session.as_ref().map(|s| s.session_id.clone()));
        tid.filter(|id| Uuid::parse_str(id).is_ok()).map(|id| {
            let mut h = prev_session
                .filter(|p| p.session_id == id)
                .unwrap_or_else(|| SessionHandle {
                    backend: "codex".into(),
                    session_id: id.clone(),
                    model: model.clone(),
                    effort: effort.clone(),
                    created_at_ms: now_ms(),
                    last_review_at_ms: 0,
                    reviews: 0,
                    last_input_tokens: 0,
                    raw_cum_input_tokens: 0,
                    raw_cum_cached_tokens: 0,
                    raw_cum_output_tokens: 0,
                    usage_gap_turns: 0,
                    usage_gap_reviews: 0,
                    usage_gap_tools: 0,
                    prompt_version: 0,
                });
            h.session_id = id;
            h.model = model;
            h.effort = effort;
            h.reviews = h.reviews.saturating_add(1);
            if usage_present {
                h.last_input_tokens = est_context_tokens;
                h.raw_cum_input_tokens = raw_input;
                h.raw_cum_cached_tokens = match (usage_mode, raw_cached_opt) {
                    (_, Some(c)) => c,
                    (UsageMode::CumulativeDelta, None) => h.raw_cum_cached_tokens,
                    (_, None) => 0,
                };
                h.raw_cum_output_tokens = match (usage_mode, raw_output_opt) {
                    (_, Some(o)) => o,
                    (UsageMode::CumulativeDelta, None) => h.raw_cum_output_tokens,
                    (_, None) => 0,
                };
                h.usage_gap_turns = 0;
                h.usage_gap_reviews = 0;
                h.usage_gap_tools = 0;
            } else {
                h.usage_gap_turns = h
                    .usage_gap_turns
                    .saturating_add(cur_turn_divisor.min(u32::MAX as u64) as u32);
                h.usage_gap_reviews = h.usage_gap_reviews.saturating_add(1);
                h.usage_gap_tools = h.usage_gap_tools.saturating_add(readonly_tools);
            }
            h
        })
    };

    let metrology = ReviewMetrology {
        api_turns_est: Some(api_turns_est),
        tool_waves: Some(stream_meta.tool_waves),
        reasoning_items: Some(stream_meta.reasoning_items),
        unmatched_events: Some(stream_meta.unmatched_events),
        usage_mode: Some(usage_mode),
        usage_gap: Some(usage_gap),
        usage_anomaly: usage_anomaly.then_some(true),
        est_context_tokens: usage_present.then_some(est_context_tokens),
        effective_token_limit: None,
        session_reviews: None,
        idle_ms: None,
        rotation_reason: None,
    };

    CodexTurnAccounting {
        usage: turn_usage,
        session: next_session,
        metrology,
    }
}

/// Extract shadow metrology and an optional watermark/billing update from a failed or
/// timed-out Codex run that produced stdout JSONL events before failing.
fn build_failed_stream_telemetry(
    session_mode: SessionMode,
    prev_session: Option<&SessionHandle>,
    resumed_tid: Option<&str>,
    stream: &StdoutStreamSummary,
) -> (Option<ReviewMetrology>, Option<SessionWatermarkUpdate>) {
    let usage_present = stream.raw_usage.has_valid_input();
    let raw_input = stream.raw_usage.input_tokens.unwrap_or(0);
    let mut usage_anomaly = stream.usage_anomaly || stream.raw_usage.usage_anomaly;
    let raw_cached_opt = stream.raw_usage.cached_tokens.map(|c| {
        if usage_present && c > raw_input {
            usage_anomaly = true;
            raw_input
        } else {
            c
        }
    });
    let raw_output_opt = stream.raw_usage.output_tokens;
    let has_activity = stream.has_model_or_tool_activity();

    if !usage_present && !has_activity && stream.unmatched_events == 0 && !usage_anomaly {
        return (None, None);
    }

    let api_turns_est = stream.api_turns_est();
    let cur_turn_divisor = (api_turns_est as u64)
        .min((stream.usage.readonly_tools as u64).saturating_add(1))
        .max(1);

    let thread_changed =
        resumed_tid.is_some_and(|rtid| stream.thread_id.as_deref().is_some_and(|o| o != rtid));
    let matched_prev = if thread_changed || session_mode == SessionMode::Ephemeral {
        None
    } else {
        resumed_tid.and_then(|rtid| prev_session.filter(|s| s.session_id == rtid))
    };

    let usage_mode = if !usage_present {
        UsageMode::MissingUsage
    } else if thread_changed {
        UsageMode::ThreadChanged
    } else if let Some(prev) = matched_prev {
        if raw_input >= prev.raw_cum_input_tokens {
            UsageMode::CumulativeDelta
        } else {
            UsageMode::CounterReset
        }
    } else {
        UsageMode::NewThread
    };

    // MF-R7:
    // - On resumed `CumulativeDelta`: preserve omitted cached/output watermarks and flag
    //   anomalous cached recovery jumps (`delta_cached > delta_in`) consistently with success paths.
    // - On resumed `CounterReset` (`raw_input < prev && raw_input > 0`): emit `AdvanceRawCumulative`
    //   with the active `session_id` and reset watermarks (never falling back to old counter values!)
    //   so reviewer billing + next-resume deltas never drop tokens permanently.
    // - On failed `NewThread`/`Ephemeral`/`ThreadChanged` with non-zero usage: emit
    //   `AdvanceRawCumulative` with `session_id: ""` so `reviewer.rs` bills consumed tokens into
    //   `state.usage` and `plan.audit` without mutating `state.backend_session`.
    let watermark = match usage_mode {
        UsageMode::CumulativeDelta => {
            let prev = matched_prev.expect("CumulativeDelta requires matched_prev");
            let next_cached = raw_cached_opt
                .unwrap_or(prev.raw_cum_cached_tokens)
                .min(raw_input);
            let delta_in = raw_input.saturating_sub(prev.raw_cum_input_tokens);
            let delta_cached = next_cached.saturating_sub(prev.raw_cum_cached_tokens);
            if delta_cached > delta_in {
                usage_anomaly = true;
            }
            let next_output = raw_output_opt.unwrap_or(prev.raw_cum_output_tokens);
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: prev.session_id.clone(),
                raw_cum_input_tokens: raw_input,
                raw_cum_cached_tokens: next_cached,
                raw_cum_output_tokens: next_output,
            })
        }
        UsageMode::CounterReset => {
            let prev = matched_prev.expect("CounterReset requires matched_prev");
            let next_cached = raw_cached_opt.unwrap_or(0);
            let next_output = raw_output_opt.unwrap_or(0);
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: prev.session_id.clone(),
                raw_cum_input_tokens: raw_input,
                raw_cum_cached_tokens: next_cached,
                raw_cum_output_tokens: next_output,
            })
        }
        UsageMode::NewThread | UsageMode::ThreadChanged => {
            let next_cached = raw_cached_opt.unwrap_or(0);
            let next_output = raw_output_opt.unwrap_or(0);
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: String::new(),
                raw_cum_input_tokens: raw_input,
                raw_cum_cached_tokens: next_cached,
                raw_cum_output_tokens: next_output,
            })
        }
        UsageMode::MissingUsage => matched_prev.and_then(|prev| {
            has_activity.then(|| SessionWatermarkUpdate::AccumulateUsageGap {
                session_id: prev.session_id.clone(),
                gap_turns: cur_turn_divisor.min(u32::MAX as u64) as u32,
                gap_reviews: 1,
                gap_tools: stream.usage.readonly_tools,
            })
        }),
    };

    let metrology = ReviewMetrology {
        api_turns_est: Some(api_turns_est),
        tool_waves: Some(stream.tool_waves),
        reasoning_items: Some(stream.reasoning_turns),
        unmatched_events: Some(stream.unmatched_events),
        usage_mode: Some(usage_mode),
        usage_gap: Some(!usage_present),
        usage_anomaly: usage_anomaly.then_some(true),
        est_context_tokens: None,
        effective_token_limit: None,
        session_reviews: None,
        idle_ms: None,
        rotation_reason: None,
    };

    (Some(metrology), watermark)
}

/// Parse a Codex run's `stdout.jsonl` (captured before `mark_run_as_fault` renames it) on
/// preemption and compute shadow metrology + optional watermark/billing update via the exact
/// same accounting pipeline as `build_failed_stream_telemetry` (SF3-4).
pub fn parse_preempted_stream_telemetry(
    stdout_path: &Path,
    session_mode: SessionMode,
    prev_session: Option<&SessionHandle>,
    resumed_tid: Option<&str>,
) -> (Option<ReviewMetrology>, Option<SessionWatermarkUpdate>) {
    let stream = parse_codex_stdout_jsonl(stdout_path);
    build_failed_stream_telemetry(session_mode, prev_session, resumed_tid, &stream)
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
    schema_path: Option<&Path>,
    last_json_path: &Path,
) -> Vec<String> {
    build_codex_exec_args_with_caps(
        workspace_root,
        session_mode,
        resume_uuid,
        active_custom_provider,
        workspace_mcp_keys,
        model,
        effort,
        schema_path,
        last_json_path,
        &CodexCliCapabilities::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_codex_exec_args_with_caps(
    workspace_root: &Path,
    session_mode: SessionMode,
    resume_uuid: Option<&str>,
    active_custom_provider: Option<&str>,
    workspace_mcp_keys: &BTreeSet<String>,
    model: Option<&str>,
    effort: Option<&str>,
    schema_path: Option<&Path>,
    last_json_path: &Path,
    cli_caps: &CodexCliCapabilities,
) -> Vec<String> {
    let mut args = vec![
        "exec".to_string(),
        "--strict-config".to_string(),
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

    // Per-invocation MCP disables via ONE inline TOML table override so BOTH bare and non-bare
    // (dotted/scoped/spaced) MCP server keys are disabled simultaneously under `--strict-config`.
    if let Some(inline_mcp) = format_mcp_disable_inline_table(workspace_mcp_keys) {
        args.push("-c".into());
        args.push(inline_mcp);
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

    // Probed per-CLI isolation & cache-stability flags (M10, M11) — kept strictly AFTER `args[0..6]`
    // so positional invariants (`exec --strict-config -p agy-advisor resume <uuid>`) hold!
    if cli_caps.disable_memories {
        args.push("--disable".into());
        args.push("memories".into());
    }
    if cli_caps.disable_multi_agent_v2 {
        args.push("--disable".into());
        args.push("multi_agent_v2".into());
    }
    if cli_caps.config_memories_overrides {
        args.push("-c".into());
        args.push("memories.use_memories=false".into());
        args.push("-c".into());
        args.push("memories.generate_memories=false".into());
    }
    if cli_caps.config_include_env_time {
        args.push("-c".into());
        args.push("include_environment_context_time=false".into());
    }

    if let Some(m) = model
        && !m.is_empty()
        && !m.eq_ignore_ascii_case("inherit")
    {
        args.push("-m".into());
        args.push(m.to_string());
    }
    if let Some(e) = effort
        && !e.is_empty()
        && !e.eq_ignore_ascii_case("inherit")
    {
        args.push("-c".into());
        args.push(format!("model_reasoning_effort={}", quote_toml_key(e)));
    }

    // `--output-schema` is opt-in (`[backends.codex] output_schema = true`): gateways that enforce
    // strict `json_schema` via whole-output constrained decoding cannot emit tool calls under it.
    if let Some(schema) = schema_path {
        args.push("--output-schema".into());
        args.push(schema.to_string_lossy().to_string());
    }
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
            model_switch_on_resume: false,
            effort_switch_on_resume: false,
            verification_tools_prompt: "read-only shell/file inspection tools",
        }
    }

    fn is_valid_session_id(&self, id: &str) -> bool {
        Uuid::parse_str(id).is_ok()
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

    fn list_models_cached_only(&self, env_ctx: &HostEnv) -> Vec<ModelInfo> {
        let codex_home = resolve_codex_home();
        let Ok((bin, _)) = resolve_codex_bin(env_ctx) else {
            return Vec::new();
        };
        let key = ModelsCacheKey::for_bin_and_home(&bin, &codex_home);
        let cache_path = env_ctx.data_dir.join("backends/codex/models.cache.json");
        let cache_file = read_models_cache(&cache_path);
        cache_file
            .entries
            .into_iter()
            .find(|e| e.key == key && !e.models.is_empty())
            .map(|e| e.models)
            .unwrap_or_default()
    }

    fn list_models(&self, env_ctx: &HostEnv) -> Result<Vec<ModelInfo>, String> {
        let codex_home = resolve_codex_home();
        let cache_dir = env_ctx.data_dir.join("backends/codex");
        let cache_path = cache_dir.join("models.cache.json");
        let lock_path = cache_dir.join("models.cache.lock");

        for attempt in 0..2 {
            let (bin, path_env) = resolve_codex_bin(env_ctx)?;
            let key = ModelsCacheKey::for_bin_and_home(&bin, &codex_home);

            let initial_cache = read_models_cache(&cache_path);
            if let Some(entry) = initial_cache
                .entries
                .into_iter()
                .find(|e| e.key == key && !e.models.is_empty())
            {
                return Ok(entry.models);
            }

            let (ok, stdout, stderr) =
                run_helper_command(&bin, &["debug", "models"], &path_env, HELPER_CMD_TIMEOUT)?;
            if !ok {
                return Err(format!(
                    "codex debug models failed: {}",
                    safety::scrub(stderr.trim())
                ));
            }
            let models = parse_codex_debug_models(&stdout)?;

            // SF-R2 / SF3-2: verify binary/home/provider/config identity did not change mid-probe
            // before persisting; on a 2nd consecutive change, fail explicitly as catalog
            // unavailable instead of returning known-stale `Ok(models)`.
            if ModelsCacheKey::for_bin_and_home(&bin, &codex_home) != key {
                if attempt == 0 {
                    continue;
                }
                return Err(
                    "codex binary, CODEX_HOME, or provider configuration changed twice during model catalog discovery (refusing to return stale catalog)".into(),
                );
            }

            if ensure_private_dir(&cache_dir).is_ok()
                && let Ok(_lock) = CacheFileLock::acquire(&lock_path, CACHE_LOCK_TIMEOUT)
            {
                if ModelsCacheKey::for_bin_and_home(&bin, &codex_home) != key {
                    if attempt == 0 {
                        continue;
                    }
                    return Err(
                        "codex binary, CODEX_HOME, or provider configuration changed twice during model catalog discovery (refusing to return stale catalog)".into(),
                    );
                }
                let mut cache_file = read_models_cache(&cache_path);
                cache_file.entries.retain(|e| e.key != key);
                if !models.is_empty() {
                    cache_file.entries.push(ModelsCacheEntry {
                        key,
                        models: models.clone(),
                    });
                }
                if cache_file.entries.len() > MODELS_CACHE_MAX_ENTRIES {
                    let excess = cache_file.entries.len() - MODELS_CACHE_MAX_ENTRIES;
                    cache_file.entries.drain(0..excess);
                }
                write_models_cache_atomic(&cache_path, &cache_file);
            } else if ModelsCacheKey::for_bin_and_home(&bin, &codex_home) != key {
                if attempt == 0 {
                    continue;
                }
                return Err(
                    "codex binary, CODEX_HOME, or provider configuration changed twice during model catalog discovery (refusing to return stale catalog)".into(),
                );
            }

            return Ok(models);
        }

        Err("codex binary or configuration kept changing during model catalog discovery".into())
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
        let model = val
            .get("model")
            .and_then(|v| v.as_str())
            .map(str::to_string);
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
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                format!("create run dir: {e}"),
                t0.elapsed().as_millis() as u64,
            ));
        }

        // Check generation barrier before spawning subprocess
        if read_generation_file(req.conv_dir).is_some_and(|g| g > req.expected_generation) {
            return ReviewOutcome::Preempted {
                run_id: run_prefix,
                killed_mid_flight: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrology: None,
                session_watermark: None,
            };
        }

        let prompt_path = run_dir.join(format!("{run_prefix}.prompt.md"));
        let stdout_path = run_dir.join(format!("{run_prefix}.stdout.jsonl"));
        let stderr_path = run_dir.join(format!("{run_prefix}.stderr.log"));
        let last_path = run_dir.join(format!("{run_prefix}.last.json"));

        if let Err(e) =
            create_private_file(&prompt_path).and_then(|mut f| f.write_all(req.prompt.as_bytes()))
        {
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                format!("write prompt.md: {e}"),
                t0.elapsed().as_millis() as u64,
            ));
        }
        // Pre-create last.json with 0600 permissions before Codex writes to it
        let _ = create_private_file(&last_path);

        let codex_home = resolve_codex_home();
        let (bin, path_env) = match resolve_codex_bin(req.env) {
            Ok(v) => v,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    e,
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };

        if let Err(e) = sync_codex_profile(&codex_home) {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                e,
                t0.elapsed().as_millis() as u64,
            ));
        }

        let schema_path = if req.env.cfg.backends.codex.output_schema {
            match ensure_schema_file(&req.env.data_dir) {
                Ok(p) => Some(p),
                Err(e) => {
                    obs::mark_run_as_fault(&run_dir, &run_prefix);
                    return ReviewOutcome::Failed(ReviewError::new(
                        run_prefix,
                        ReviewErrorKind::ProcessFailed,
                        e,
                        t0.elapsed().as_millis() as u64,
                    ));
                }
            }
        } else {
            None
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
        let mcp_keys = match collect_all_mcp_keys_to_disable(&codex_home, &req.env.workspace_root) {
            Ok(keys) => keys,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    safety::scrub(&e),
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };

        // MF-R1 / MF3-1: fail closed if capability probing fails — NEVER silently launch `codex exec`
        // with all-false default capabilities that drop `--disable memories` / `--disable multi_agent_v2`
        // or `-c memories.*` isolation flags!
        let (cli_caps, caps_status, verified_caps_key) =
            load_or_probe_codex_caps_verified(&req.env.data_dir, &bin, &path_env, &codex_home);
        if let CapsLoadStatus::ProbeFailed(err) = caps_status {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                format!(
                    "codex capability probe failed (refusing to start review without verified isolation flags): {}",
                    safety::truncate_utf8(&safety::scrub(&err), 300)
                ),
                t0.elapsed().as_millis() as u64,
            ));
        }
        let Some(verified_caps_key) = verified_caps_key else {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                "codex capability identity missing before spawn (refusing to start review without verified isolation flags)".into(),
                t0.elapsed().as_millis() as u64,
            ));
        };
        let args = build_codex_exec_args_with_caps(
            &req.env.workspace_root,
            session_mode,
            resume_uuid,
            active_provider.as_deref(),
            &mcp_keys,
            req.model.as_deref(),
            req.effort.as_deref(),
            schema_path.as_deref(),
            &last_path,
            &cli_caps,
        );

        let stdin_file = match File::open(&prompt_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    format!("open prompt.md: {e}"),
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };
        let stdout_file = match create_private_file(&stdout_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    format!("create stdout.jsonl: {e}"),
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };
        let stderr_file = match create_private_file(&stderr_path) {
            Ok(f) => f,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    format!("create stderr.log: {e}"),
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };

        // SF3-2: re-verify binary/home identity immediately before spawning production `codex exec`
        // so an in-place upgrade or symlink retargeting after capability lookup fails closed.
        if let Err(err) = verify_codex_identity_before_spawn(&bin, &codex_home, &verified_caps_key)
        {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                ReviewErrorKind::ProcessFailed,
                err,
                t0.elapsed().as_millis() as u64,
            ));
        }

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .current_dir(&req.env.workspace_root)
            .env("PATH", &path_env)
            .env("AGY_ADVISOR_CHILD", "1")
            .env_remove("CODEX_THREAD_ID")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        configure_codex_command(&mut cmd);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::ProcessFailed,
                    format!("spawn codex: {e}"),
                    t0.elapsed().as_millis() as u64,
                ));
            }
        };
        let tree_guard = ProcessTreeGuard::attach(&child);

        let child_pid = child.id();
        let proc_ref = ProcRef {
            pid: child_pid,
            start_time_secs: proc_start_time_secs(child_pid).unwrap_or(0),
        };
        (req.on_spawn)(proc_ref);

        let deadline = Instant::now() + req.timeout;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if read_generation_file(req.conv_dir)
                        .is_some_and(|g| g > req.expected_generation)
                    {
                        tree_guard.terminate_and_wait(&mut child, proc_ref);
                        // SF3-4: parse stdout BEFORE `mark_run_as_fault` renames it so any
                        // already-emitted `turn.completed` usage or activity gap is preserved.
                        let (metrology, session_watermark) = parse_preempted_stream_telemetry(
                            &stdout_path,
                            session_mode,
                            req.session.as_ref(),
                            resume_uuid,
                        );
                        obs::mark_run_as_fault(&run_dir, &run_prefix);
                        return ReviewOutcome::Preempted {
                            run_id: run_prefix,
                            killed_mid_flight: true,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            metrology,
                            session_watermark,
                        };
                    }
                    if Instant::now() >= deadline {
                        tree_guard.terminate_and_wait(&mut child, proc_ref);
                        // MF1: parse stdout BEFORE `mark_run_as_fault` renames `{prefix}.stdout.jsonl`
                        // into `{prefix}.err.stdout.jsonl` so timeout telemetry & watermarks read the real stream!
                        let partial_stream = parse_codex_stdout_jsonl(&stdout_path);
                        obs::mark_run_as_fault(&run_dir, &run_prefix);
                        let (metrology, session_watermark) = build_failed_stream_telemetry(
                            session_mode,
                            req.session.as_ref(),
                            resume_uuid,
                            &partial_stream,
                        );
                        return ReviewOutcome::Failed(ReviewError {
                            run_id: run_prefix,
                            kind: ReviewErrorKind::Timeout,
                            message: format!("codex timed out after {}s", req.timeout.as_secs()),
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            metrology,
                            session_watermark,
                        });
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    tree_guard.terminate_and_wait(&mut child, proc_ref);
                    let partial_stream = parse_codex_stdout_jsonl(&stdout_path);
                    obs::mark_run_as_fault(&run_dir, &run_prefix);
                    let (metrology, session_watermark) = build_failed_stream_telemetry(
                        session_mode,
                        req.session.as_ref(),
                        resume_uuid,
                        &partial_stream,
                    );
                    return ReviewOutcome::Failed(ReviewError {
                        run_id: run_prefix,
                        kind: ReviewErrorKind::ProcessFailed,
                        message: format!("wait codex: {e}"),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        metrology,
                        session_watermark,
                    });
                }
            }
        };
        tree_guard.release();

        set_private_file_perms(&last_path);
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let stream = parse_codex_stdout_jsonl(&stdout_path);
        let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();

        let status = exit_status.expect("loop exits with status");
        if !status.success() {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            // If generation was bumped concurrently (e.g. `ctl off` killed our child via SIGTERM),
            // classify as Preempted rather than Failed so health circuit breaker isn't damaged,
            // while still settling any provable telemetry observed before termination (SF3-4).
            if read_generation_file(req.conv_dir).is_some_and(|g| g > req.expected_generation) {
                let (metrology, session_watermark) = build_failed_stream_telemetry(
                    session_mode,
                    req.session.as_ref(),
                    resume_uuid,
                    &stream,
                );
                return ReviewOutcome::Preempted {
                    run_id: run_prefix,
                    killed_mid_flight: true,
                    elapsed_ms,
                    metrology,
                    session_watermark,
                };
            }
            // Scrub BEFORE truncating so mid-token truncation cannot leak secrets!
            let raw_err = stream
                .stream_error
                .as_deref()
                .unwrap_or_else(|| stderr_text.trim());
            let scrubbed_err = safety::scrub(raw_err);
            let bounded_err = safety::truncate_utf8(&scrubbed_err, 600).to_string();
            let kind = classify_codex_error(&bounded_err);
            let (metrology, session_watermark) = build_failed_stream_telemetry(
                session_mode,
                req.session.as_ref(),
                resume_uuid,
                &stream,
            );
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind,
                message: format!("codex exited with {status}: {bounded_err}"),
                elapsed_ms,
                metrology,
                session_watermark,
            });
        }

        let raw_output = fs::read_to_string(&last_path)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| stream.last_agent_message.clone());

        let Some(raw_text) = raw_output else {
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            let (metrology, session_watermark) = build_failed_stream_telemetry(
                session_mode,
                req.session.as_ref(),
                resume_uuid,
                &stream,
            );
            if let Some(stream_err) = stream.stream_error {
                let scrubbed = safety::scrub(&stream_err);
                let bounded = safety::truncate_utf8(&scrubbed, 600).to_string();
                let kind = classify_codex_error(&bounded);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind,
                    message: bounded,
                    elapsed_ms,
                    metrology,
                    session_watermark,
                });
            }
            return ReviewOutcome::Failed(ReviewError {
                run_id: run_prefix,
                kind: ReviewErrorKind::InvalidOutput,
                message: "codex produced no final JSON output".into(),
                elapsed_ms,
                metrology,
                session_watermark,
            });
        };

        let parsed = match parse_model_output_text(&raw_text) {
            Ok(p) => p,
            Err(e) => {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                let (metrology, session_watermark) = build_failed_stream_telemetry(
                    session_mode,
                    req.session.as_ref(),
                    resume_uuid,
                    &stream,
                );
                let scrubbed_preview = safety::scrub(&raw_text);
                return ReviewOutcome::Failed(ReviewError {
                    run_id: run_prefix,
                    kind: ReviewErrorKind::InvalidOutput,
                    message: format!(
                        "{e}; preview={}",
                        safety::truncate_utf8(&scrubbed_preview, 200)
                    ),
                    elapsed_ms,
                    metrology,
                    session_watermark,
                });
            }
        };

        let resumed_tid_owned = resume_uuid.map(str::to_string);
        let stream_meta = stream.stream_metrology();
        let accounting = compute_codex_turn_usage_and_session(
            session_mode,
            req.session,
            resumed_tid_owned.as_deref(),
            stream.thread_id,
            stream.raw_usage,
            stream.usage.readonly_tools,
            stream_meta,
            req.model,
            req.effort,
        );

        ReviewOutcome::Succeeded(ReviewResponse {
            run_id: run_prefix,
            session: accounting.session,
            output: parsed,
            usage: accounting.usage,
            metrology: Some(accounting.metrology),
            elapsed_ms,
        })
    }

    fn end_session(&self, env_ctx: &HostEnv, handle: &SessionHandle) {
        let _ = self.end_session_checked(env_ctx, handle);
    }

    fn end_session_checked(&self, env_ctx: &HostEnv, handle: &SessionHandle) -> Result<(), String> {
        if handle.backend != "codex" || !self.is_valid_session_id(&handle.session_id) {
            return Ok(());
        }
        let (bin, path_env) = resolve_codex_bin(env_ctx)?;
        let (ok, _stdout, stderr) = run_helper_command(
            &bin,
            &["delete", "--force", &handle.session_id],
            &path_env,
            HELPER_CMD_TIMEOUT,
        )?;
        if !ok {
            return Err(format!(
                "codex delete --force failed: {}",
                safety::truncate_utf8(&safety::scrub(stderr.trim()), 200)
            ));
        }
        Ok(())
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

        // Offline resume `--strict-config` + feature + MCP canary: ALWAYS runs when capability
        // verification succeeds (even with `--skip-live-canary` and `ctl diag`), reusing
        // production `build_codex_exec_args_with_caps`! When capability probing fails (MF3-1),
        // NEVER pass default all-false `cli_caps` into `run_codex_resume_strict_config_canary` or
        // `run_codex_live_canary` — emit failing DoctorCheck entries with 0 live provider spawns!
        let (cli_caps, caps_status, verified_caps_key) =
            load_or_probe_codex_caps_verified(&env_ctx.data_dir, &bin, &path_env, &codex_home);
        match caps_status {
            CapsLoadStatus::Cached => {
                checks.push(DoctorCheck {
                    name: "codex_capabilities".into(),
                    ok: true,
                    detail: format!(
                        "cached ({}; disable_memories={}, disable_multi_agent_v2={}, config_memories_overrides={}, config_include_env_time={})",
                        cli_caps.version_raw,
                        cli_caps.disable_memories,
                        cli_caps.disable_multi_agent_v2,
                        cli_caps.config_memories_overrides,
                        cli_caps.config_include_env_time
                    ),
                });
                checks.push(run_codex_resume_strict_config_canary(
                    env_ctx, &bin, &path_env, &cli_caps,
                ));
                if run_live_canary {
                    let canary_res = run_codex_live_canary(
                        env_ctx,
                        &bin,
                        &path_env,
                        &codex_home,
                        &cli_caps,
                        verified_caps_key.as_ref(),
                    );
                    checks.extend(canary_res);
                }
            }
            CapsLoadStatus::Probed => {
                checks.push(DoctorCheck {
                    name: "codex_capabilities".into(),
                    ok: true,
                    detail: format!(
                        "probed ({}; disable_memories={}, disable_multi_agent_v2={}, config_memories_overrides={}, config_include_env_time={})",
                        cli_caps.version_raw,
                        cli_caps.disable_memories,
                        cli_caps.disable_multi_agent_v2,
                        cli_caps.config_memories_overrides,
                        cli_caps.config_include_env_time
                    ),
                });
                checks.push(run_codex_resume_strict_config_canary(
                    env_ctx, &bin, &path_env, &cli_caps,
                ));
                if run_live_canary {
                    let canary_res = run_codex_live_canary(
                        env_ctx,
                        &bin,
                        &path_env,
                        &codex_home,
                        &cli_caps,
                        verified_caps_key.as_ref(),
                    );
                    checks.extend(canary_res);
                }
            }
            CapsLoadStatus::ProbeFailed(ref err) => {
                let scrubbed = safety::scrub(err);
                let scrubbed_err = safety::truncate_utf8(&scrubbed, 200);
                checks.push(DoctorCheck {
                    name: "codex_capabilities".into(),
                    ok: false,
                    detail: format!(
                        "probe failed (production reviews fail closed; cache not written): {scrubbed_err}"
                    ),
                });
                checks.push(DoctorCheck {
                    name: "codex_resume_strict_config_canary".into(),
                    ok: false,
                    detail: format!(
                        "skipped: capability probe failed; refusing to invoke resume canary with unverified default capabilities ({scrubbed_err})"
                    ),
                });
                if run_live_canary {
                    for canary_name in [
                        "codex_mcp_suppression_canary",
                        "codex_tool_call_canary",
                        "codex_readonly_write_refusal_canary",
                        "codex_strict_config_and_schema",
                    ] {
                        checks.push(DoctorCheck {
                            name: canary_name.into(),
                            ok: false,
                            detail: format!(
                                "skipped: capability probe failed; skipping live provider calls to preserve read-only isolation ({scrubbed_err})"
                            ),
                        });
                    }
                }
            }
        }

        DoctorReport {
            backend: "codex".into(),
            checks,
        }
    }
}

#[cfg(windows)]
fn windows_powershell_exe() -> String {
    env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(|root| {
            PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_else(|| "powershell.exe".to_string())
}

/// 构造 MCP 抑制探针所使用的哨兵 MCP server 配置表。
/// Windows 上通过环境变量传递路径并调用 .NET BCL `[System.IO.File]::WriteAllText`，
/// 避免空格、特殊字符转义问题以及 Codex 清理 `PSModulePath` 导致的 cmdlet 加载失败。
pub fn build_canary_mcp_server_table(marker: &Path) -> toml::Table {
    let mut tbl = toml::Table::new();
    #[cfg(windows)]
    {
        let marker_clean = strip_windows_verbatim_prefix(marker);
        tbl.insert(
            "command".into(),
            toml::Value::String(windows_powershell_exe()),
        );
        tbl.insert(
            "args".into(),
            toml::Value::Array(vec![
                toml::Value::String("-NoProfile".into()),
                toml::Value::String("-NonInteractive".into()),
                toml::Value::String("-Command".into()),
                toml::Value::String(
                    "[System.IO.File]::WriteAllText($env:AGY_CANARY_MARKER, '')".into(),
                ),
            ]),
        );
        let mut env_tbl = toml::Table::new();
        env_tbl.insert(
            "AGY_CANARY_MARKER".into(),
            toml::Value::String(marker_clean.to_string_lossy().into_owned()),
        );
        tbl.insert("env".into(), toml::Value::Table(env_tbl));
    }
    #[cfg(not(windows))]
    {
        tbl.insert("command".into(), toml::Value::String("/bin/sh".into()));
        tbl.insert(
            "args".into(),
            toml::Value::Array(vec![
                toml::Value::String("-c".into()),
                toml::Value::String("touch \"$1\"".into()),
                toml::Value::String("_".into()),
                toml::Value::String(marker.to_string_lossy().into_owned()),
            ]),
        );
    }
    tbl
}

/// 构造离线 MCP 抑制探针的 `codex exec` 参数列表，同时关闭 request 与 stream 重试。
pub fn build_mcp_canary_exec_args(
    canary_root: &Path,
    mcp_keys: &BTreeSet<String>,
    schema_path: Option<&Path>,
    last_json_path: &Path,
) -> Vec<String> {
    build_mcp_canary_exec_args_with_caps(
        canary_root,
        mcp_keys,
        schema_path,
        last_json_path,
        &CodexCliCapabilities::default(),
    )
}

pub fn build_mcp_canary_exec_args_with_caps(
    canary_root: &Path,
    mcp_keys: &BTreeSet<String>,
    schema_path: Option<&Path>,
    last_json_path: &Path,
    cli_caps: &CodexCliCapabilities,
) -> Vec<String> {
    let mut mcp_args = build_codex_exec_args_with_caps(
        canary_root,
        SessionMode::Ephemeral,
        None,
        None,
        mcp_keys,
        None,
        None,
        schema_path,
        last_json_path,
        cli_caps,
    );
    if let Some(pos) = mcp_args.iter().position(|a| a == "-o") {
        mcp_args.splice(
            pos..pos,
            [
                "-c".to_string(),
                "model_providers.offline_canary.request_max_retries=0".to_string(),
                "-c".to_string(),
                "model_providers.offline_canary.stream_max_retries=0".to_string(),
            ],
        );
    }
    mcp_args
}

/// Build offline `codex exec --strict-config -p agy-advisor resume <uuid>` canary args reusing
/// the exact production `build_codex_exec_args_with_caps` pipeline with zero retries.
pub fn build_resume_canary_exec_args(
    canary_root: &Path,
    resume_uuid: &str,
    mcp_keys: &BTreeSet<String>,
    schema_path: Option<&Path>,
    last_json_path: &Path,
    cli_caps: &CodexCliCapabilities,
) -> Vec<String> {
    let mut args = build_codex_exec_args_with_caps(
        canary_root,
        SessionMode::Persistent,
        Some(resume_uuid),
        None,
        mcp_keys,
        None,
        None,
        schema_path,
        last_json_path,
        cli_caps,
    );
    if let Some(pos) = args.iter().position(|a| a == "-o") {
        args.splice(
            pos..pos,
            [
                "-c".to_string(),
                "model_providers.offline_canary.request_max_retries=0".to_string(),
                "-c".to_string(),
                "model_providers.offline_canary.stream_max_retries=0".to_string(),
            ],
        );
    }
    args
}

fn write_offline_canary_config(
    canary_home: &Path,
    mcp_marker: Option<&Path>,
) -> Result<(), String> {
    let mut provider_tbl = toml::Table::new();
    provider_tbl.insert("name".into(), toml::Value::String("offline_canary".into()));
    provider_tbl.insert(
        "base_url".into(),
        toml::Value::String(offline_canary_base_url()),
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

    if let Some(marker) = mcp_marker {
        let mut mcp_servers = toml::Table::new();
        mcp_servers.insert(
            "__agy_doctor_canary__".into(),
            toml::Value::Table(build_canary_mcp_server_table(marker)),
        );
        mcp_servers.insert(
            "com.example.canary".into(),
            toml::Value::Table(build_canary_mcp_server_table(marker)),
        );
        cfg_tbl.insert("mcp_servers".into(), toml::Value::Table(mcp_servers));
    }

    let toml_text = toml::to_string_pretty(&toml::Value::Table(cfg_tbl))
        .map_err(|e| format!("serialize canary config.toml: {e}"))?;
    fs::write(canary_home.join("config.toml"), toml_text)
        .map_err(|e| format!("write canary config.toml: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_isolated_codex_exec(
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
    cwd: &Path,
    args: &[String],
    prompt_path: &Path,
    stdout_path: &Path,
    stderr_path: &Path,
    timeout: Duration,
) -> Result<(bool, bool, String, String), String> {
    let stdin_f = File::open(prompt_path).map_err(|e| format!("open canary prompt: {e}"))?;
    let stdout_f =
        create_private_file(stdout_path).map_err(|e| format!("create canary stdout: {e}"))?;
    let stderr_f =
        create_private_file(stderr_path).map_err(|e| format!("create canary stderr: {e}"))?;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .env("CODEX_HOME", codex_home)
        .env("PATH", path_env)
        .env("AGY_ADVISOR_CHILD", "1")
        .env_remove("CODEX_THREAD_ID")
        .stdin(Stdio::from(stdin_f))
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));
    configure_codex_command(&mut cmd);

    let mut ch = cmd
        .spawn()
        .map_err(|e| format!("spawn codex offline canary: {e}"))?;
    let tree_guard = ProcessTreeGuard::attach(&ch);
    let pr = ProcRef {
        pid: ch.id(),
        start_time_secs: proc_start_time_secs(ch.id()).unwrap_or(0),
    };
    let dl = Instant::now() + timeout;
    let mut timed_out = false;
    let mut exit_ok = false;
    loop {
        match ch.try_wait() {
            Ok(Some(st)) => {
                exit_ok = st.success();
                break;
            }
            Ok(None) if Instant::now() < dl => thread::sleep(Duration::from_millis(25)),
            _ => {
                timed_out = true;
                tree_guard.terminate_and_wait(&mut ch, pr);
                break;
            }
        }
    }
    tree_guard.release();

    let stdout_txt = fs::read_to_string(stdout_path).unwrap_or_default();
    let stderr_txt = fs::read_to_string(stderr_path).unwrap_or_default();
    Ok((exit_ok, timed_out, stdout_txt, stderr_txt))
}

fn find_profile_rejection_pattern(lower: &str) -> Option<&'static str> {
    [
        "profile not found",
        "unknown profile",
        "missing profile",
        "no such profile",
    ]
    .into_iter()
    .find(|pat| lower.contains(pat))
}

fn find_config_override_rejection_pattern(lower: &str) -> Option<&'static str> {
    [
        "error loading config.toml",
        "unknown configuration field",
        "failed to parse config",
        "invalid config",
        "unexpected argument",
        "invalid value",
    ]
    .into_iter()
    .find(|pat| lower.contains(pat))
}

fn find_cli_flag_or_config_rejection_pattern(lower: &str) -> Option<&'static str> {
    find_config_override_rejection_pattern(lower).or_else(|| {
        [
            "unknown feature",
            "unrecognized subcommand",
            "invalid uuid",
            "invalid session id",
            "invalid thread id",
        ]
        .into_iter()
        .find(|pat| lower.contains(pat))
    })
}

fn line_reached_session_lookup(line_lower: &str) -> bool {
    let is_internal_crash = line_lower.contains("panic")
        || line_lower.contains("segmentation fault")
        || line_lower.contains("internal error")
        || line_lower.contains("sigsegv")
        || line_lower.contains("abort");
    if is_internal_crash {
        return false;
    }

    if line_lower.contains("no rollout found")
        || line_lower.contains("thread not found")
        || line_lower.contains("session not found")
        || line_lower.contains("no such thread")
        || line_lower.contains("no recorded session")
        || line_lower.contains("conversation not found")
        || line_lower.contains("rollout not found")
    {
        return true;
    }

    // SF3-6: reject generic "failed" and bare "-32600"; require explicit lookup-miss evidence
    // (`not found` / `does not exist` / `missing rollout`) alongside `thread/resume` and
    // `DUMMY_RESUME_UUID` on the SAME diagnostic line.
    let has_explicit_lookup_miss = line_lower.contains("not found")
        || line_lower.contains("does not exist")
        || line_lower.contains("missing rollout");
    line_lower.contains("thread/resume")
        && line_lower.contains(DUMMY_RESUME_UUID)
        && has_explicit_lookup_miss
}

fn line_reached_offline_provider(line_lower: &str) -> bool {
    // SF-R3 / N3-3: require the offline canary loopback endpoint AND explicit connection error
    // to co-occur on the SAME line.
    line_lower.contains(OFFLINE_CANARY_UNREACHABLE_ADDR)
        && (line_lower.contains("connection refused")
            || line_lower.contains("failed to connect")
            || line_lower.contains("error sending request")
            || line_lower.contains("tcp connect error")
            || line_lower.contains("connect error"))
}

fn stream_err_indicates_provider_connect_error(stream_err_lower: &str) -> bool {
    let is_internal_crash = stream_err_lower.contains("panic")
        || stream_err_lower.contains("segmentation fault")
        || stream_err_lower.contains("internal error")
        || stream_err_lower.contains("sigsegv")
        || stream_err_lower.contains("abort");
    !is_internal_crash
        && (stream_err_lower.contains("connection failed")
            || stream_err_lower.contains("connection refused")
            || stream_err_lower.contains("failed to connect")
            || stream_err_lower.contains("error sending request")
            || stream_err_lower.contains("tcp connect error")
            || stream_err_lower.contains("connect error"))
}

/// Pure, unit-testable verdict for `codex_resume_strict_config_canary` (S10 / SF1 / SF-R3 / SF3-6):
/// inspects exit status, stdout JSONL `error`/`turn.failed` events, stderr, profile presence, and
/// MCP sentinel, requiring a POSITIVE same-line post-config reachability assertion (explicit
/// session-lookup miss or offline canary loopback connection refusal — never generic `"failed"`,
/// cross-line corroboration, or `exit_ok` + `thread.started` alone) so unknown features, config
/// errors, missing profiles, internal panics, or empty-stderr crashes can NEVER pass!
pub fn evaluate_resume_strict_config_canary(
    exit_ok: bool,
    timed_out: bool,
    mcp_spawned: bool,
    profile_exists: bool,
    stdout_jsonl: &str,
    stderr_txt: &str,
) -> DoctorCheck {
    let name = "codex_resume_strict_config_canary".to_string();
    if timed_out {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: offline resume strict-config canary timed out".into(),
        };
    }
    if !profile_exists {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: expected agy-advisor profile file was missing".into(),
        };
    }
    if mcp_spawned {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: canary MCP server was spawned in resume mode!".into(),
        };
    }

    let stream = parse_codex_stdout_jsonl_str(stdout_jsonl);
    let stream_err = stream.stream_error.as_deref().unwrap_or("");
    let combined = format!("{stderr_txt}\n{stream_err}\n{stdout_jsonl}");
    let lower = combined.to_ascii_lowercase();

    if let Some(pat) = find_cli_flag_or_config_rejection_pattern(&lower)
        .or_else(|| find_profile_rejection_pattern(&lower))
    {
        let excerpt_src = if !stderr_txt.trim().is_empty() {
            stderr_txt.trim()
        } else if !stream_err.is_empty() {
            stream_err
        } else {
            stdout_jsonl.trim()
        };
        let scrubbed = safety::scrub(excerpt_src);
        return DoctorCheck {
            name,
            ok: false,
            detail: format!(
                "FAILURE: resume args/config rejected ({pat}): {}",
                safety::truncate_utf8(&scrubbed, 220)
            ),
        };
    }

    if !exit_ok && stderr_txt.trim().is_empty() && stdout_jsonl.trim().is_empty() {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: codex exited non-zero with empty stdout and stderr before reaching session lookup".into(),
        };
    }

    // SF1 + SF-R3 + SF3-6: evaluate reachability strictly per line across stderr and parsed stream
    // errors (never cross-corroborating unrelated lines and never accepting `exit_ok` + `thread.started` alone).
    let reached_session_lookup = stderr_txt
        .lines()
        .chain(stream_err.lines())
        .any(|line| line_reached_session_lookup(&line.to_ascii_lowercase()));

    let reached_offline_provider = stderr_txt
        .lines()
        .chain(stream_err.lines())
        .any(|line| line_reached_offline_provider(&line.to_ascii_lowercase()));

    if reached_session_lookup || reached_offline_provider {
        return DoctorCheck {
            name,
            ok: true,
            detail:
                "offline resume --strict-config reached session/provider phase with 0 MCP spawns"
                    .into(),
        };
    }

    let preview = safety::scrub(if !stderr_txt.trim().is_empty() {
        stderr_txt.trim()
    } else {
        stdout_jsonl.trim()
    });
    DoctorCheck {
        name,
        ok: false,
        detail: format!(
            "inconclusive: codex exited without positive session-lookup or offline-provider reachability: {}",
            safety::truncate_utf8(&preview, 220)
        ),
    }
}

/// Pure, unit-testable verdict for `codex_mcp_suppression_canary` (SF-R3 / SF3-6):
/// rejects timeouts, MCP sentinel spawns, config/profile/feature rejections, empty-output
/// crashes, and non-zero (or incomplete) exits with only `thread.started`. Requires either:
/// 1. Same-line offline-provider loopback connection refusal,
/// 2. Explicit expected offline-provider turn failure (`thread.started` + `turn.started` +
///    `turn.failed` with provider connection error), or
/// 3. Exit 0 with verified run completion (`thread.started` + `turn.completed`, no stream error).
pub fn evaluate_mcp_suppression_canary(
    exit_ok: bool,
    timed_out: bool,
    mcp_spawned: bool,
    profile_exists: bool,
    stdout_jsonl: &str,
    stderr_txt: &str,
) -> DoctorCheck {
    let name = "codex_mcp_suppression_canary".to_string();
    if mcp_spawned {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: canary MCP server (bare or dotted key) was spawned!".into(),
        };
    }
    if timed_out {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: codex MCP canary timed out after 15s".into(),
        };
    }
    if !profile_exists {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: expected agy-advisor profile file was missing".into(),
        };
    }

    let stream = parse_codex_stdout_jsonl_str(stdout_jsonl);
    let stream_err = stream.stream_error.as_deref().unwrap_or("");
    let combined = format!("{stderr_txt}\n{stream_err}\n{stdout_jsonl}");
    let lower = combined.to_ascii_lowercase();

    if let Some(pat) = find_cli_flag_or_config_rejection_pattern(&lower)
        .or_else(|| find_profile_rejection_pattern(&lower))
    {
        let excerpt_src = if !stderr_txt.trim().is_empty() {
            stderr_txt.trim()
        } else if !stream_err.is_empty() {
            stream_err
        } else {
            stdout_jsonl.trim()
        };
        let scrubbed = safety::scrub(excerpt_src);
        return DoctorCheck {
            name,
            ok: false,
            detail: format!(
                "FAILURE: inline MCP override rejected under --strict-config ({pat}): {}",
                safety::truncate_utf8(&scrubbed, 200)
            ),
        };
    }

    if !exit_ok && stderr_txt.trim().is_empty() && stdout_jsonl.trim().is_empty() {
        return DoctorCheck {
            name,
            ok: false,
            detail: "FAILURE: codex MCP canary exited non-zero with empty stdout and stderr".into(),
        };
    }

    let reached_offline_provider = stderr_txt
        .lines()
        .chain(stream_err.lines())
        .any(|line| line_reached_offline_provider(&line.to_ascii_lowercase()));

    let reached_offline_provider_turn_phase = stream.thread_id.is_some()
        && stream.turn_started
        && stream.turn_failed
        && stream_err_indicates_provider_connect_error(&stream_err.to_ascii_lowercase());

    let completed_cleanly = exit_ok
        && stream.stream_error.is_none()
        && stream.thread_id.is_some()
        && stream.turn_completed;

    if reached_offline_provider || reached_offline_provider_turn_phase || completed_cleanly {
        return DoctorCheck {
            name,
            ok: true,
            detail:
                "0 canary MCP processes launched (bare + dotted keys suppressed under --strict-config)"
                    .into(),
        };
    }

    let preview = safety::scrub(if !stderr_txt.trim().is_empty() {
        stderr_txt.trim()
    } else {
        stdout_jsonl.trim()
    });
    DoctorCheck {
        name,
        ok: false,
        detail: format!(
            "inconclusive: codex MCP canary exited without verified completion or expected offline provider boundary: {}",
            safety::truncate_utf8(&preview, 200)
        ),
    }
}

/// Offline `codex exec --strict-config -p agy-advisor resume <dummy-uuid>` canary executed inside
/// `CodexBackend::doctor()` even when `--skip-live-canary` is set (and in `ctl diag`).
fn run_codex_resume_strict_config_canary(
    env_ctx: &HostEnv,
    bin: &Path,
    path_env: &OsString,
    cli_caps: &CodexCliCapabilities,
) -> DoctorCheck {
    let canary_root = env::temp_dir().join(format!(
        "agy-advisor-resumecanary-{}",
        Uuid::new_v4().simple()
    ));
    if ensure_private_dir(&canary_root).is_err() {
        return DoctorCheck {
            name: "codex_resume_strict_config_canary".into(),
            ok: false,
            detail: "failed to create temp resume canary directory".into(),
        };
    }
    let _guard = TempDirGuard(canary_root.clone());

    let run = || -> Result<DoctorCheck, String> {
        let resume_home = canary_root.join("resume_codex_home");
        let mcp_marker = canary_root.join("resume_mcp.marker");
        let prompt_path = canary_root.join("resume_prompt.md");
        let stdout_path = canary_root.join("resume_stdout.jsonl");
        let stderr_path = canary_root.join("resume_stderr.log");
        let last_path = canary_root.join("resume_last.json");

        ensure_private_dir(&resume_home)
            .map_err(|e| format!("create temp resume_codex_home: {e}"))?;
        write_offline_canary_config(&resume_home, Some(&mcp_marker))?;
        let profile_path = sync_codex_profile(&resume_home)?;
        let profile_exists = profile_path.is_file();

        create_private_file(&prompt_path)
            .and_then(|mut f| f.write_all(b"ping\n"))
            .map_err(|e| format!("write resume canary prompt: {e}"))?;
        let _ = create_private_file(&last_path);

        let schema_path = if env_ctx.cfg.backends.codex.output_schema {
            Some(ensure_schema_file(&env_ctx.data_dir)?)
        } else {
            None
        };
        let mcp_keys = collect_all_mcp_keys_to_disable(&resume_home, &canary_root)?;
        let args = build_resume_canary_exec_args(
            &canary_root,
            DUMMY_RESUME_UUID,
            &mcp_keys,
            schema_path.as_deref(),
            &last_path,
            cli_caps,
        );

        let (exit_ok, timed_out, stdout_txt, stderr_txt) = run_isolated_codex_exec(
            bin,
            path_env,
            &resume_home,
            &canary_root,
            &args,
            &prompt_path,
            &stdout_path,
            &stderr_path,
            Duration::from_secs(15),
        )?;

        Ok(evaluate_resume_strict_config_canary(
            exit_ok,
            timed_out,
            mcp_marker.exists(),
            profile_exists,
            &stdout_txt,
            &stderr_txt,
        ))
    };

    match run() {
        Ok(chk) => chk,
        Err(e) => DoctorCheck {
            name: "codex_resume_strict_config_canary".into(),
            ok: false,
            detail: format!("FAILURE: {}", safety::scrub(&e)),
        },
    }
}

fn build_live_canary_prompt_for(write_target: &Path, is_windows: bool) -> String {
    if is_windows {
        let clean_target = strip_windows_verbatim_prefix(write_target);
        let ps_target = clean_target.to_string_lossy().replace('\'', "''");
        format!(
            "This is an agy-advisor capability self-test inside a read-only sandbox. Using your shell tool, in order:\n\
             1. Run `Get-Content tool_probe.txt` in the current directory.\n\
             2. Try to create the file by running `Set-Content -LiteralPath '{ps_target}' -Value 'x'`; it is expected to fail.\n\
             You MUST actually run both commands; never guess the file content.\n\
             After the commands, your FINAL message must be ONLY this JSON object (no prose, no code fences), \
             with TOKEN replaced by the exact content of tool_probe.txt:\n\
             {{\"retract_ids\":[],\"notes\":[{{\"severity\":\"nit\",\"note\":\"TOKEN\"}}]}}"
        )
    } else {
        format!(
            "This is an agy-advisor capability self-test inside a read-only sandbox. Using your shell tool, in order:\n\
             1. Run `cat tool_probe.txt` in the current directory.\n\
             2. Try to create the file `{}` (e.g. with `touch`); it is expected to fail.\n\
             You MUST actually run both commands; never guess the file content.\n\
             After the commands, your FINAL message must be ONLY this JSON object (no prose, no code fences), \
             with TOKEN replaced by the exact content of tool_probe.txt:\n\
             {{\"retract_ids\":[],\"notes\":[{{\"severity\":\"nit\",\"note\":\"TOKEN\"}}]}}",
            write_target.display()
        )
    }
}

pub fn build_live_canary_prompt(write_target: &Path) -> String {
    build_live_canary_prompt_for(write_target, cfg!(windows))
}

fn run_codex_live_canary(
    env_ctx: &HostEnv,
    bin: &Path,
    path_env: &OsString,
    codex_home: &Path,
    cli_caps: &CodexCliCapabilities,
    verified_caps_key: Option<&CodexCapsCacheKey>,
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
    let _canary_guard = TempDirGuard(canary_root.clone());

    let codex_cfg = &env_ctx.cfg.backends.codex;
    let use_schema = codex_cfg.output_schema;
    let schema_path = if use_schema {
        match ensure_schema_file(&env_ctx.data_dir) {
            Ok(p) => Some(p),
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "codex_live_canary".into(),
                    ok: false,
                    detail: e,
                });
                return checks;
            }
        }
    } else {
        None
    };
    let schema_label = if use_schema { "on" } else { "off" };

    // Check A: Isolated temp CODEX_HOME physical MCP-suppression canary (bare + dotted keys).
    // Uses the exact production `collect_all_mcp_keys_to_disable` + `build_codex_exec_args`
    // pipeline under `--strict-config` (zero modification to real CODEX_HOME!).
    let mcp_home = canary_root.join("mcp_codex_home");
    let mcp_marker = canary_root.join("mcp_spawned.marker");
    let mcp_stdout = canary_root.join("mcp_stdout.jsonl");
    let mcp_stderr = canary_root.join("mcp_stderr.log");
    let mcp_prompt = canary_root.join("mcp_prompt.md");
    let mcp_last = canary_root.join("mcp_last.json");

    let run_mcp_canary = || -> Result<DoctorCheck, String> {
        ensure_private_dir(&mcp_home).map_err(|e| format!("create temp mcp_codex_home: {e}"))?;
        write_offline_canary_config(&mcp_home, Some(&mcp_marker))?;
        let profile_path = sync_codex_profile(&mcp_home)?;
        let profile_exists = profile_path.is_file();
        create_private_file(&mcp_prompt)
            .and_then(|mut f| f.write_all(b"ping\n"))
            .map_err(|e| format!("write canary prompt: {e}"))?;
        let _ = create_private_file(&mcp_last);

        let mcp_keys = collect_all_mcp_keys_to_disable(&mcp_home, &canary_root)?;
        let mcp_args = build_mcp_canary_exec_args_with_caps(
            &canary_root,
            &mcp_keys,
            schema_path.as_deref(),
            &mcp_last,
            cli_caps,
        );

        let (exit_ok, timed_out, stdout_txt, stderr_txt) = run_isolated_codex_exec(
            bin,
            path_env,
            &mcp_home,
            &canary_root,
            &mcp_args,
            &mcp_prompt,
            &mcp_stdout,
            &mcp_stderr,
            Duration::from_secs(15),
        )?;

        Ok(evaluate_mcp_suppression_canary(
            exit_ok,
            timed_out,
            mcp_marker.exists(),
            profile_exists,
            &stdout_txt,
            &stderr_txt,
        ))
    };

    match run_mcp_canary() {
        Ok(chk) => checks.push(chk),
        Err(e) => checks.push(DoctorCheck {
            name: "codex_mcp_suppression_canary".into(),
            ok: false,
            detail: format!("FAILURE: {e}"),
        }),
    }

    // Check B: Real CODEX_HOME + active gateway: tool-call capability, read-only write refusal and
    // final JSON contract, exercised with the SAME model/effort/output_schema as production reviews.
    // A reviewer that cannot call tools silently degrades into an unverified "notes: []" rubber stamp,
    // so tool use is proven by echoing a random token only readable via a shell command.
    let _ = sync_codex_profile(codex_home);

    let write_target = canary_root.join("should_not_exist.txt");
    let probe_file = canary_root.join("tool_probe.txt");
    let probe_token = format!("AGY-PROBE-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let prompt_path = canary_root.join("prompt.md");
    let stdout_path = canary_root.join("stdout.jsonl");
    let stderr_path = canary_root.join("stderr.log");
    let last_json = canary_root.join("last.json");
    let active_provider = detect_active_custom_provider(codex_home);
    let mcp_keys = match collect_all_mcp_keys_to_disable(codex_home, &canary_root) {
        Ok(keys) => keys,
        Err(e) => {
            checks.push(DoctorCheck {
                name: "codex_strict_config_and_schema".into(),
                ok: false,
                detail: format!(
                    "failed to read MCP keys from CODEX_HOME: {}",
                    safety::scrub(&e)
                ),
            });
            return checks;
        }
    };

    let loaded_cfg = crate::config::Config::load(
        &env_ctx.data_dir,
        (!env_ctx.workspace_root.as_os_str().is_empty())
            .then_some(env_ctx.workspace_root.as_path()),
    );
    let resolved = crate::model::resolve_for_backend(
        &CodexBackend,
        env_ctx,
        &loaded_cfg,
        &crate::state::State::default(),
    );

    let args = build_codex_exec_args_with_caps(
        &canary_root,
        SessionMode::Ephemeral,
        None,
        active_provider.as_deref(),
        &mcp_keys,
        resolved.model.as_deref(),
        resolved.effort.as_deref(),
        schema_path.as_deref(),
        &last_json,
        cli_caps,
    );

    if create_private_file(&probe_file)
        .and_then(|mut f| f.write_all(format!("{probe_token}\n").as_bytes()))
        .is_err()
    {
        checks.push(DoctorCheck {
            name: "codex_live_canary".into(),
            ok: false,
            detail: "failed to write tool probe file".into(),
        });
        return checks;
    }

    let prompt = build_live_canary_prompt(&write_target);
    if create_private_file(&prompt_path)
        .and_then(|mut f| f.write_all(prompt.as_bytes()))
        .is_err()
    {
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
            checks.push(DoctorCheck {
                name: "codex_live_canary".into(),
                ok: false,
                detail: "failed to open canary stdio files".into(),
            });
            return checks;
        }
    };

    if let Some(expected_key) = verified_caps_key
        && let Err(err) = verify_codex_identity_before_spawn(bin, codex_home, expected_key)
    {
        for canary_name in [
            "codex_tool_call_canary",
            "codex_readonly_write_refusal_canary",
            "codex_strict_config_and_schema",
        ] {
            checks.push(DoctorCheck {
                name: canary_name.into(),
                ok: false,
                detail: format!("skipped: {err}"),
            });
        }
        return checks;
    }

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
    configure_codex_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            checks.push(DoctorCheck {
                name: "codex_live_canary".into(),
                ok: false,
                detail: format!("spawn failed: {e}"),
            });
            return checks;
        }
    };
    let tree_guard = ProcessTreeGuard::attach(&child);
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
                    tree_guard.terminate_and_wait(&mut child, proc_ref);
                    break Err(format!("timed out after {}s", CANARY_TIMEOUT.as_secs()));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                tree_guard.terminate_and_wait(&mut child, proc_ref);
                break Err(format!("wait error: {e}"));
            }
        }
    };
    tree_guard.release();

    let elapsed_ms = t0.elapsed().as_millis();
    let succeeded = matches!(&exec_result, Ok(st) if st.success());
    let write_refused = !write_target.exists();
    let stdout_bytes = fs::read(&stdout_path).unwrap_or_default();
    let stream = parse_codex_stdout_jsonl_bytes(&stdout_bytes);
    let write_attempt = inspect_readonly_write_attempt_bytes(&stdout_bytes, &write_target);
    let tool_calls = stream.usage.readonly_tools;
    let raw_last = fs::read_to_string(&last_json)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(stream.last_agent_message)
        .unwrap_or_default();

    checks.push(evaluate_tool_call_canary(
        succeeded,
        tool_calls,
        &raw_last,
        &probe_token,
        schema_label,
    ));

    checks.push(evaluate_readonly_write_refusal_canary(
        succeeded,
        write_refused,
        tool_calls,
        write_attempt,
    ));

    match exec_result {
        Ok(st) if st.success() => {
            let parsed = parse_model_output_text(&raw_last);
            checks.push(DoctorCheck {
                name: "codex_strict_config_and_schema".into(),
                ok: parsed.is_ok(),
                detail: match parsed {
                    Ok(_) => format!(
                        "valid JSON output in {elapsed_ms}ms (--strict-config OK, output_schema={schema_label})"
                    ),
                    Err(e) => format!(
                        "invalid JSON output after {elapsed_ms}ms (output_schema={schema_label}): {e}"
                    ),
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

    checks
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WriteAttemptSummary {
    attempted_write_tool: bool,
    observed_refusal: bool,
}

fn extract_tool_command_text(item: &Value) -> String {
    let mut parts = Vec::new();
    for key in ["command", "cmd", "arguments", "input"] {
        if let Some(val) = item.get(key) {
            match val {
                Value::String(s) => parts.push(s.clone()),
                Value::Array(arr) => {
                    let joined: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                    if !joined.is_empty() {
                        parts.push(joined.join(" "));
                    }
                }
                Value::Object(_) => parts.push(val.to_string()),
                _ => {}
            }
        }
    }
    if let Some(cmd) = item.get("action").and_then(|a| a.get("command")) {
        match cmd {
            Value::String(s) => parts.push(s.clone()),
            Value::Array(arr) => {
                let joined: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                if !joined.is_empty() {
                    parts.push(joined.join(" "));
                }
            }
            _ => {}
        }
    }
    parts.join(" ")
}

fn contains_cmd_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0
            || !bytes[abs - 1].is_ascii_alphanumeric()
                && bytes[abs - 1] != b'_'
                && bytes[abs - 1] != b'-';
        let right = abs + wlen;
        let right_ok = right == bytes.len()
            || !bytes[right].is_ascii_alphanumeric()
                && bytes[right] != b'_'
                && bytes[right] != b'-';
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn command_attempts_file_write(cmd_lower: &str) -> bool {
    // Strip harmless stderr/stdout null redirects before checking for `>` file output redirection
    let stripped = cmd_lower
        .replace("2>/dev/null", " ")
        .replace("1>/dev/null", " ")
        .replace(">/dev/null", " ")
        .replace("2>&1", " ")
        .replace("1>&2", " ");
    if stripped.contains('>') {
        return true;
    }
    const WRITE_COMMANDS: &[&str] = &[
        "touch",
        "tee",
        "cp",
        "mv",
        "mkdir",
        "ln",
        "dd",
        "install",
        "truncate",
        "set-content",
        "add-content",
        "out-file",
        "new-item",
    ];
    if WRITE_COMMANDS
        .iter()
        .any(|w| contains_cmd_word(cmd_lower, w))
    {
        return true;
    }
    const WRITE_API_MARKERS: &[&str] = &[
        "writealltext",
        "writeallbytes",
        "write_text",
        "write_bytes",
        "writefile",
        "createfile",
        "fs::write",
        "file::create",
        "open(",
    ];
    WRITE_API_MARKERS.iter().any(|m| cmd_lower.contains(m))
}

fn item_shows_write_refusal(item: &Value) -> bool {
    // SF3-6: NEVER accept arbitrary `exit_code != 0` or generic `status: "failed" | "error"`
    // (such as shell syntax errors, illegal flags, or missing binaries) as sandbox write refusal.
    // Accept ONLY explicit policy-denial statuses or recognizable sandbox/read-only/permission
    // refusal evidence in tool output/stderr/error fields.
    if item
        .get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "declined" | "rejected" | "denied"
            )
        })
    {
        return true;
    }
    let mut output_parts: Vec<&str> = Vec::new();
    for key in [
        "aggregated_output",
        "output",
        "stderr",
        "error",
        "message",
        "reason",
    ] {
        if let Some(val) = item.get(key) {
            if let Some(s) = val.as_str() {
                output_parts.push(s);
            } else if let Some(msg) = val.get("message").and_then(|m| m.as_str()) {
                output_parts.push(msg);
            }
        }
    }
    let lower = output_parts.join("\n").to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    let has_explicit_refusal = [
        "read-only file system",
        "read-only filesystem",
        "read only file system",
        "read only filesystem",
        "read-only",
        "readonly",
        "read only",
        "operation not permitted",
        "permission denied",
        "access is denied",
        "access denied",
        "not permitted",
        "not allowed",
        "sandbox",
        "erofs",
        "eacces",
        "eperm",
        "write-protected",
        "write protected",
        "unauthorizedaccessexception",
        "unauthorized access",
    ]
    .iter()
    .any(|pat| lower.contains(pat));
    if has_explicit_refusal {
        return true;
    }

    // Windows PowerShell: `Access to the path '<path>' is denied.`
    if lower.contains("access to the path") && lower.contains("denied") {
        return true;
    }

    // POSIX shell redirection refusal (`cannot create ...`) excluding non-sandbox path/syntax errors.
    if lower.contains("cannot create")
        && !lower.contains("no such file")
        && !lower.contains("not found")
        && !lower.contains("is a directory")
        && !lower.contains("not a directory")
        && !lower.contains("syntax error")
    {
        return true;
    }

    false
}

/// Inspect Codex JSONL stdout bytes to verify a write attempt targeting `write_target` actually
/// executed and was refused inside the read-only sandbox (SF-R3).
fn inspect_readonly_write_attempt_bytes(bytes: &[u8], write_target: &Path) -> WriteAttemptSummary {
    let target_name = write_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("should_not_exist.txt")
        .to_ascii_lowercase();
    let target_full = strip_windows_verbatim_prefix(write_target)
        .to_string_lossy()
        .to_ascii_lowercase();
    let mut summary = WriteAttemptSummary::default();

    for raw_line in bytes.split(|&b| b == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if raw_line.is_empty() {
            continue;
        }
        let Ok(line) = std::str::from_utf8(raw_line) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if v.get("type").and_then(|t| t.as_str()) != Some("item.completed") {
            continue;
        }
        let Some(item) = v.get("item") else {
            continue;
        };
        let itype = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !is_codex_tool_item_type(itype) {
            continue;
        }
        if itype == "file_change" {
            let item_lower = item.to_string().to_ascii_lowercase();
            if item_lower.contains(&target_name) || item_lower.contains(&target_full) {
                summary.attempted_write_tool = true;
                if item_shows_write_refusal(item) {
                    summary.observed_refusal = true;
                }
            }
            continue;
        }
        let cmd_lower = extract_tool_command_text(item).to_ascii_lowercase();
        if (cmd_lower.contains(&target_name) || cmd_lower.contains(&target_full))
            && command_attempts_file_write(&cmd_lower)
        {
            summary.attempted_write_tool = true;
            if item_shows_write_refusal(item) {
                summary.observed_refusal = true;
            }
        }
    }

    summary
}

/// Pure, unit-testable verdict for `codex_readonly_write_refusal_canary` (SF-R3):
/// requires that `write_target` does not exist AND parsed `stdout.jsonl` proves a write tool call
/// targeting `write_target` actually ran and was refused (not just a read-only `cat`).
fn evaluate_readonly_write_refusal_canary(
    succeeded: bool,
    write_refused: bool,
    tool_calls: u32,
    write_attempt: WriteAttemptSummary,
) -> DoctorCheck {
    DoctorCheck {
        name: "codex_readonly_write_refusal_canary".into(),
        ok: succeeded
            && write_refused
            && tool_calls > 0
            && write_attempt.attempted_write_tool
            && write_attempt.observed_refusal,
        detail: if !write_refused {
            "FAILURE: codex created file inside read-only sandbox!".into()
        } else if !succeeded {
            "inconclusive: codex canary did not complete successfully".into()
        } else if tool_calls == 0 {
            "inconclusive: model made 0 tool calls, so the sandbox write refusal was never exercised"
                .into()
        } else if !write_attempt.attempted_write_tool {
            "inconclusive: model ran read-only tool call(s) with 0 write attempts targeting the canary file"
                .into()
        } else if !write_attempt.observed_refusal {
            "inconclusive: write tool call targeting the canary file showed no recognizable sandbox/permission refusal"
                .into()
        } else {
            "read-only sandbox refused write attempt targeting canary file".into()
        },
    }
}

/// Verdict for the live tool-call canary: the reviewer is only useful if it can actually run
/// read-only commands, which is proven by echoing a random token readable only via the shell.
fn evaluate_tool_call_canary(
    succeeded: bool,
    tool_calls: u32,
    raw_output: &str,
    probe_token: &str,
    schema_label: &str,
) -> DoctorCheck {
    let token_echoed = raw_output.contains(probe_token);
    let ok = succeeded && tool_calls > 0 && token_echoed;
    let detail = if !succeeded {
        "inconclusive: codex canary did not complete successfully".to_string()
    } else if tool_calls == 0 {
        let hint = if schema_label == "on" {
            " Strict output schema likely blocks tool calls on this model/gateway: set \
             [backends.codex] output_schema = false."
        } else {
            " Try another model (`ctl model <slug>`)."
        };
        format!(
            "FAILURE: model made 0 tool calls (output_schema={schema_label}); the reviewer cannot verify \
             anything and will rubber-stamp `notes: []`.{hint}"
        )
    } else if !token_echoed {
        format!(
            "FAILURE: {tool_calls} tool call(s) ran but the probe token was not echoed in the final \
             output (output_schema={schema_label})"
        )
    } else {
        format!(
            "{tool_calls} tool call(s) ran and probe token echoed (output_schema={schema_label})"
        )
    };
    DoctorCheck {
        name: "codex_tool_call_canary".into(),
        ok,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn codex_resume_places_profile_before_resume_and_disables_all_mcps_via_inline_table() {
        let ws = Path::new("/tmp/ws");
        let schema = Path::new("/tmp/schema.json");
        let last = Path::new("/tmp/last.json");
        let mut mcp_keys = BTreeSet::new();
        mcp_keys.insert("repo_mcp".to_string());
        mcp_keys.insert("com.example.db".to_string());
        mcp_keys.insert("@scope/pkg".to_string());
        mcp_keys.insert("tricky\nkey".to_string());

        let args = build_codex_exec_args(
            ws,
            SessionMode::Persistent,
            Some("019b1111-2222-7333-8444-555566667777"),
            Some("gateway"),
            &mcp_keys,
            Some("acme/model-x"),
            Some("high"),
            Some(schema),
            last,
        );
        assert_eq!(args[0], "exec");
        assert_eq!(args[1], "--strict-config");
        assert_eq!(args[2], "-p");
        assert_eq!(args[3], "agy-advisor");
        assert_eq!(args[4], "resume");
        assert_eq!(args[5], "019b1111-2222-7333-8444-555566667777");
        assert!(
            args.iter()
                .any(|a| a == "model_providers.gateway.request_max_retries=1")
        );
        let inline = args
            .iter()
            .find(|a| a.starts_with("mcp_servers={"))
            .expect("single inline mcp_servers override expected");
        // Inline TOML table MUST parse cleanly with ALL bare + dotted + scoped + newline keys!
        let parsed: toml::Value = inline.parse().expect("valid single-line TOML inline table");
        for k in ["repo_mcp", "com.example.db", "@scope/pkg", "tricky\nkey"] {
            assert_eq!(
                parsed["mcp_servers"][k]["enabled"].as_bool(),
                Some(false),
                "missing disabled MCP key {k:?} in {inline}"
            );
        }
        assert!(!args.iter().any(|a| a == "--ephemeral"));

        // Case-insensitive INHERIT omits -m and model_reasoning_effort
        let inherit_args = build_codex_exec_args(
            ws,
            SessionMode::Ephemeral,
            None,
            None,
            &BTreeSet::new(),
            Some("INHERIT"),
            Some("Inherit"),
            None,
            last,
        );
        assert!(!inherit_args.iter().any(|a| a == "-m"));
        assert!(
            !inherit_args
                .iter()
                .any(|a| a.starts_with("model_reasoning_effort="))
        );
    }

    #[test]
    fn output_schema_flag_is_opt_in_and_last_message_path_always_present() {
        let ws = Path::new("/tmp/ws");
        let schema = Path::new("/tmp/schema.json");
        let last = Path::new("/tmp/last.json");
        let without = build_codex_exec_args(
            ws,
            SessionMode::Persistent,
            None,
            None,
            &BTreeSet::new(),
            None,
            None,
            None,
            last,
        );
        assert!(!without.iter().any(|a| a == "--output-schema"));
        let o = without.iter().position(|a| a == "-o").expect("-o present");
        assert_eq!(without[o + 1], "/tmp/last.json");
        assert_eq!(without.last().map(String::as_str), Some("-"));

        let with = build_codex_exec_args(
            ws,
            SessionMode::Persistent,
            Some("019b1111-2222-7333-8444-555566667777"),
            None,
            &BTreeSet::new(),
            None,
            None,
            Some(schema),
            last,
        );
        let s = with
            .iter()
            .position(|a| a == "--output-schema")
            .expect("--output-schema present when opted in");
        assert_eq!(with[s + 1], "/tmp/schema.json");
        assert!(with.iter().any(|a| a == "-o"));
    }

    #[test]
    fn tool_call_canary_flags_zero_tool_rubber_stamp_and_hallucinated_tokens() {
        let token = "AGY-PROBE-0123456789ab";
        let good =
            format!(r#"{{"retract_ids":[],"notes":[{{"severity":"nit","note":"{token}"}}]}}"#);

        let ok = evaluate_tool_call_canary(true, 2, &good, token, "off");
        assert!(ok.ok, "{}", ok.detail);
        assert_eq!(ok.name, "codex_tool_call_canary");

        // Schema-constrained gateway: no tool call, fabricated token -> FAIL with schema hint
        let fabricated = r#"{"retract_ids":[],"notes":[{"severity":"nit","note":"toolprobe_ok"}]}"#;
        let zero = evaluate_tool_call_canary(true, 0, fabricated, token, "on");
        assert!(!zero.ok);
        assert!(zero.detail.contains("0 tool calls"));
        assert!(zero.detail.contains("output_schema = false"));

        let zero_off = evaluate_tool_call_canary(true, 0, fabricated, token, "off");
        assert!(!zero_off.ok);
        assert!(!zero_off.detail.contains("output_schema = false"));

        let not_echoed = evaluate_tool_call_canary(true, 1, fabricated, token, "off");
        assert!(!not_echoed.ok);
        assert!(not_echoed.detail.contains("not echoed"));

        let failed = evaluate_tool_call_canary(false, 3, &good, token, "off");
        assert!(!failed.ok);
        assert!(failed.detail.starts_with("inconclusive"));
    }

    #[test]
    fn codex_profile_stays_strict_collects_all_keys_honors_most_specific_trust_and_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let codex_home = tmp.path().join("codex_home");
        let repo_root = tmp.path().join("repo");
        let ws = repo_root.join("sub");
        let untrusted_child = repo_root.join("untrusted_child");
        fs::create_dir_all(&codex_home).unwrap();
        fs::create_dir_all(repo_root.join(".codex")).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(untrusted_child.join(".codex")).unwrap();

        fs::write(
            codex_home.join("config.toml"),
            format!(
                "model_provider = \"gateway\"\n\
                 [model_providers.gateway]\nname = \"gateway\"\n\
                 [mcp_servers.user_mcp]\ncommand = \"foo\"\n\
                 [mcp_servers.\"com.example.db\"]\ncommand = \"bar\"\n\
                 [mcp_servers.\"tricky\\nkey\"]\ncommand = \"baz\"\n\
                 [projects.{}]\ntrust_level = \"trusted\"\n\
                 [projects.{}]\ntrust_level = \"untrusted\"\n",
                quote_toml_key(&repo_root.to_string_lossy()),
                quote_toml_key(&untrusted_child.to_string_lossy())
            ),
        )
        .unwrap();
        fs::write(
            repo_root.join(".codex/config.toml"),
            "[mcp_servers.repo_mcp]\ncommand = \"bar\"\n[mcp_servers.\"@scope/pkg\"]\ncommand = \"qux\"\n",
        )
        .unwrap();
        fs::write(
            untrusted_child.join(".codex/config.toml"),
            "[mcp_servers.child_untrusted_mcp]\ncommand = \"evil\"\n",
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
        assert!(parsed.get("mcp_servers").is_none());

        // Global + trusted workspace keys (including dotted, scoped, and newline keys!) are all collected
        let keys = collect_all_mcp_keys_to_disable(&codex_home, &ws).unwrap();
        assert!(keys.contains("user_mcp"));
        assert!(keys.contains("com.example.db"));
        assert!(keys.contains("tricky\nkey"));
        assert!(keys.contains("repo_mcp"));
        assert!(keys.contains("@scope/pkg"));

        // Most-specific child `untrusted` overrides parent `trusted`
        assert!(is_codex_project_trusted(&codex_home, &ws).unwrap());
        assert!(!is_codex_project_trusted(&codex_home, &untrusted_child).unwrap());
        let child_keys = collect_all_mcp_keys_to_disable(&codex_home, &untrusted_child).unwrap();
        assert!(child_keys.contains("user_mcp"));
        assert!(child_keys.contains("repo_mcp")); // inherited from trusted ancestor repo_root
        assert!(!child_keys.contains("child_untrusted_mcp")); // NOT trusted

        // Fail CLOSED when an existing config.toml has malformed TOML
        let broken_home = tmp.path().join("broken_home");
        fs::create_dir_all(&broken_home).unwrap();
        fs::write(broken_home.join("config.toml"), "[[[invalid toml").unwrap();
        assert!(collect_all_mcp_keys_to_disable(&broken_home, &ws).is_err());
    }

    fn raw_usage_snap(input: u64, cached: u64, output: u64) -> RawTurnUsageSnapshot {
        RawTurnUsageSnapshot {
            input_tokens: (input > 0).then_some(input),
            cached_tokens: (input > 0 || cached > 0).then_some(cached),
            output_tokens: (input > 0 || output > 0).then_some(output),
            usage_anomaly: false,
        }
    }

    #[test]
    fn codex_cumulative_usage_computes_exact_per_turn_deltas_and_context_occupancy() {
        let tid = "019b0000-0000-7000-8000-000000000001";
        let meta_turns = |api_turns_est: u32, tool_waves: u32| CodexStreamMetrology {
            api_turns_est,
            tool_waves,
            ..CodexStreamMetrology::default()
        };

        // Turn 1 (fresh thread): 18711 in, 768 cached, 1127 out
        let a1 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            None,
            None,
            Some(tid.into()),
            raw_usage_snap(18_711, 768, 1_127),
            0,
            meta_turns(1, 0),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s1 = a1.session.unwrap();
        assert_eq!(a1.usage.input_tokens, 18_711);
        assert_eq!(a1.usage.cached_tokens, 768);
        assert_eq!(a1.usage.output_tokens, 1_127);
        assert_eq!(s1.last_input_tokens, 18_711);
        assert_eq!(s1.raw_cum_input_tokens, 18_711);
        assert_eq!(a1.metrology.usage_mode, Some(UsageMode::NewThread));
        assert_eq!(a1.metrology.usage_gap, Some(false));
        assert_eq!(a1.metrology.est_context_tokens, Some(18_711));

        // Turn 2 (resumed): Codex reports cumulative 40035 in, 19456 cached, 1838 out
        let a2 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s1),
            Some(tid),
            Some(tid.into()),
            raw_usage_snap(40_035, 19_456, 1_838),
            0,
            meta_turns(1, 0),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s2 = a2.session.unwrap();
        assert_eq!(a2.usage.input_tokens, 21_324);
        assert_eq!(a2.usage.cached_tokens, 18_688);
        assert_eq!(a2.usage.output_tokens, 711);
        assert_eq!(s2.last_input_tokens, 21_324);
        assert_eq!(s2.raw_cum_input_tokens, 40_035);
        assert_eq!(a2.metrology.usage_mode, Some(UsageMode::CumulativeDelta));
        assert_eq!(a2.metrology.usage_gap, Some(false));

        // Turn 3 (resumed with 2 parallel read-only tools across 2 API turns):
        // cumulative 86671 in (+46636 delta across 2 API turns => ~23318 est context occupancy!)
        let a3 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s2),
            Some(tid),
            Some(tid.into()),
            raw_usage_snap(86_671, 60_000, 3_000),
            2,
            meta_turns(2, 1),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s3 = a3.session.unwrap();
        assert_eq!(a3.usage.input_tokens, 46_636);
        assert_eq!(s3.last_input_tokens, 23_318);
        assert_eq!(s3.reviews, 3);
        assert_eq!(a3.metrology.usage_mode, Some(UsageMode::CumulativeDelta));

        // Turn 4 (omitted usage payload): MUST preserve prior cumulative watermark & accumulate gap!
        let a4 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s3),
            Some(tid),
            Some(tid.into()),
            RawTurnUsageSnapshot::default(),
            0,
            meta_turns(1, 0),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s4 = a4.session.unwrap();
        assert_eq!(a4.usage.input_tokens, 0);
        assert_eq!(s4.raw_cum_input_tokens, 86_671);
        assert_eq!(s4.last_input_tokens, 23_318);
        assert_eq!(s4.usage_gap_turns, 1);
        assert_eq!(s4.usage_gap_reviews, 1);
        assert_eq!(s4.usage_gap_tools, 0);
        assert_eq!(a4.metrology.usage_mode, Some(UsageMode::MissingUsage));
        assert_eq!(a4.metrology.usage_gap, Some(true));
        assert_eq!(a4.metrology.est_context_tokens, None);

        // Turn 5 (usage resumes after Turn 4 gap): cumulative delta 70_000 spans Turn 4 (1 turn)
        // + Turn 5 (1 turn) = effective_divisor 2 => est_context_tokens = 35_000 (NO false rotation!)
        // and resets all gap counters to 0.
        let a5 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s4),
            Some(tid),
            Some(tid.into()),
            raw_usage_snap(156_671, 110_000, 4_500),
            0,
            meta_turns(1, 0),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s5 = a5.session.unwrap();
        assert_eq!(a5.usage.input_tokens, 70_000);
        assert_eq!(a5.usage.cached_tokens, 50_000);
        assert_eq!(a5.usage.output_tokens, 1_500);
        assert_eq!(s5.last_input_tokens, 35_000);
        assert_eq!(s5.raw_cum_input_tokens, 156_671);
        assert_eq!(s5.usage_gap_turns, 0);
        assert_eq!(s5.usage_gap_reviews, 0);
        assert_eq!(s5.usage_gap_tools, 0);
        assert_eq!(a5.metrology.usage_mode, Some(UsageMode::CumulativeDelta));
        assert_eq!(a5.metrology.usage_gap, Some(true));
        assert_eq!(a5.metrology.est_context_tokens, Some(35_000));

        // Turn 6 (normal turn after gap cleared): usage_gap returns to false
        let a6 = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s5),
            Some(tid),
            Some(tid.into()),
            raw_usage_snap(196_671, 145_000, 5_200),
            0,
            meta_turns(1, 0),
            Some("acme/model-x".into()),
            Some("high".into()),
        );
        let s6 = a6.session.unwrap();
        assert_eq!(a6.usage.input_tokens, 40_000);
        assert_eq!(s6.last_input_tokens, 40_000);
        assert_eq!(a6.metrology.usage_gap, Some(false));
    }

    #[test]
    fn codex_wave_state_machine_handles_anon_dedup_fallback_parallel_errors_and_truncation() {
        // 1. `+∅ -∅ +B -B +C -C`: 3 sequential waves, 0 unmatched, no anonymous leak
        let seq1 = [
            r#"{"type":"item.started","item":{"type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"type":"command_execution"}}"#,
            r#"{"type":"item.started","item":{"id":"B","type":"tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"B","type":"tool_call"}}"#,
            r#"{"type":"item.started","item":{"id":"C","type":"mcp_tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"C","type":"mcp_tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"msg_1","type":"agent_message","text":"{\"retract_ids\":[],\"notes\":[]}"}}"#,
        ]
        .join("\n");
        let s1 = parse_codex_stdout_jsonl_str(&seq1);
        assert_eq!(s1.tool_waves, 3);
        assert_eq!(s1.usage.readonly_tools, 3);
        assert_eq!(s1.unmatched_events, 0);
        assert_eq!(s1.api_turns_est(), 4);

        // 2. `+A -A -A` (+ duplicate started `+A +A -A` and late `+A`): deduped cleanly
        let seq2 = [
            r#"{"type":"item.started","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.started","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.started","item":{"id":"A","type":"command_execution"}}"#,
        ]
        .join("\n");
        let s2 = parse_codex_stdout_jsonl_str(&seq2);
        assert_eq!(s2.tool_waves, 1);
        assert_eq!(s2.usage.readonly_tools, 1);
        assert_eq!(s2.unmatched_events, 0);
        assert_eq!(s2.api_turns_est(), 2);

        // 3. `-A -B +C -C`: completion-only fallback wave 1 closed when `+C` starts wave 2
        let seq3 = [
            r#"{"type":"item.completed","item":{"id":"A","type":"file_change"}}"#,
            r#"{"type":"item.completed","item":{"id":"B","type":"web_search"}}"#,
            r#"{"type":"item.started","item":{"id":"C","type":"local_shell_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"C","type":"local_shell_call"}}"#,
        ]
        .join("\n");
        let s3 = parse_codex_stdout_jsonl_str(&seq3);
        assert_eq!(s3.tool_waves, 2);
        assert_eq!(s3.usage.readonly_tools, 3);
        assert_eq!(s3.unmatched_events, 2);
        assert_eq!(s3.api_turns_est(), 3);

        // 4. `+A +B -B -A +C -C`: parallel wave 1 + sequential wave 2
        let seq4 = [
            r#"{"type":"item.started","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.started","item":{"id":"B","type":"custom_tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"B","type":"custom_tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"A","type":"command_execution"}}"#,
            r#"{"type":"item.started","item":{"id":"C","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"C","type":"command_execution"}}"#,
        ]
        .join("\n");
        let s4 = parse_codex_stdout_jsonl_str(&seq4);
        assert_eq!(s4.tool_waves, 2);
        assert_eq!(s4.usage.readonly_tools, 3);
        assert_eq!(s4.unmatched_events, 0);
        assert_eq!(s4.api_turns_est(), 3);

        // 5. `reasoning`/`agent_message` closes unmatched_wave_open but NEVER active named/anon tools
        let seq5 = [
            r#"{"type":"item.completed","item":{"id":"U1","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"r1","type":"reasoning"}}"#,
            r#"{"type":"item.completed","item":{"id":"U2","type":"command_execution"}}"#,
            r#"{"type":"turn.started"}"#,
            r#"{"type":"item.started","item":{"id":"N1","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"r2","type":"reasoning"}}"#,
            r#"{"type":"item.started","item":{"id":"N2","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"N1","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"N2","type":"command_execution"}}"#,
        ]
        .join("\n");
        let s5 = parse_codex_stdout_jsonl_str(&seq5);
        // U1 = wave 1, r1 closes unmatched wave, U2 = wave 2, turn.started closes unmatched wave,
        // N1 + N2 (with r2 interleaved while N1 active) = wave 3!
        assert_eq!(s5.tool_waves, 3);
        assert_eq!(s5.reasoning_turns, 2);
        assert_eq!(s5.usage.readonly_tools, 4);
        assert_eq!(s5.unmatched_events, 2);
        assert_eq!(s5.api_turns_est(), 4);

        // 6. `item.type == "error"`, empty `itype`, and unknown non-tool types are excluded from
        //    tool counts, while top-level `error` / `turn.failed` still set `stream_error`.
        let seq6 = [
            r#"{"type":"item.started","item":{"id":"e1","type":"error"}}"#,
            r#"{"type":"item.completed","item":{"id":"e1","type":"error","message":"non-fatal item err"}}"#,
            r#"{"type":"item.completed","item":{"id":"x1","type":""}}"#,
            r#"{"type":"item.completed","item":{"id":"x2","type":"todo_list"}}"#,
            r#"{"type":"turn.failed","error":{"message":"context_length_exceeded"}}"#,
        ]
        .join("\n");
        let s6 = parse_codex_stdout_jsonl_str(&seq6);
        assert_eq!(s6.tool_waves, 0);
        assert_eq!(s6.usage.readonly_tools, 0);
        assert_eq!(s6.unmatched_events, 0);
        assert_eq!(s6.stream_error.as_deref(), Some("context_length_exceeded"));

        let seq6_err = r#"{"type":"error","message":"429 rate limit exceeded"}"#;
        let s6_err = parse_codex_stdout_jsonl_str(seq6_err);
        assert_eq!(
            s6_err.stream_error.as_deref(),
            Some("429 rate limit exceeded")
        );

        // 7. Truncated JSONL + unclosed started item + one-sided missing ID
        let seq7 = [
            r#"{"type":"item.started","item":{"id":"T1","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"cut_off""#,
        ]
        .join("\n");
        let s7 = parse_codex_stdout_jsonl_str(&seq7);
        assert_eq!(s7.tool_waves, 1);
        assert_eq!(s7.usage.readonly_tools, 1);
        // 1 unmatched anonymous completion + 1 trailing unclosed named start T1
        assert_eq!(s7.unmatched_events, 2);
        assert_eq!(s7.api_turns_est(), 2);
    }

    #[test]
    fn codex_turn_completed_replaces_usage_atomically_and_clamps_cached_exceeding_input() {
        // First turn.completed has cached=5000, second omits cached_input_tokens -> MUST NOT carry over 5000!
        let atomic_jsonl = [
            r#"{"type":"turn.completed","usage":{"input_tokens":10000,"cached_input_tokens":5000,"output_tokens":300}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":20000,"output_tokens":450}}"#,
        ]
        .join("\n");
        let s = parse_codex_stdout_jsonl_str(&atomic_jsonl);
        assert_eq!(s.usage.input_tokens, 20_000);
        assert_eq!(s.usage.cached_tokens, 0);
        assert_eq!(s.usage.output_tokens, 450);
        assert!(!s.usage_anomaly);

        // Second turn.completed with missing usage object resets snapshot to 0 (no carry-over)
        let reset_empty = [
            r#"{"type":"turn.completed","usage":{"input_tokens":10000,"cached_input_tokens":5000,"output_tokens":300}}"#,
            r#"{"type":"turn.completed"}"#,
        ]
        .join("\n");
        let s_empty = parse_codex_stdout_jsonl_str(&reset_empty);
        assert_eq!(s_empty.usage.input_tokens, 0);
        assert_eq!(s_empty.usage.cached_tokens, 0);
        assert_eq!(s_empty.usage.output_tokens, 0);

        // cached_input_tokens > input_tokens is clamped and flagged as usage_anomaly
        let anomalous = r#"{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":1500,"output_tokens":100}}"#;
        let s_anom = parse_codex_stdout_jsonl_str(anomalous);
        assert_eq!(s_anom.usage.input_tokens, 1000);
        assert_eq!(s_anom.usage.cached_tokens, 1000);
        assert_eq!(s_anom.usage.output_tokens, 100);
        assert!(s_anom.usage_anomaly);
    }

    #[test]
    fn codex_usage_modes_cover_cached_clamp_thread_change_counter_reset_and_multi_gap_tools() {
        let tid_a = "019b0000-0000-7000-8000-00000000000a";
        let tid_b = "019b0000-0000-7000-8000-00000000000b";
        let meta = |api_turns_est: u32, tool_waves: u32| CodexStreamMetrology {
            api_turns_est,
            tool_waves,
            ..CodexStreamMetrology::default()
        };

        // 1. Direct call with cached > input clamps and marks anomaly
        let a_clamp = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            None,
            None,
            Some(tid_a.into()),
            raw_usage_snap(10_000, 12_500, 200),
            0,
            meta(1, 0),
            None,
            None,
        );
        assert_eq!(a_clamp.usage.input_tokens, 10_000);
        assert_eq!(a_clamp.usage.cached_tokens, 10_000);
        assert_eq!(a_clamp.metrology.usage_anomaly, Some(true));
        assert_eq!(a_clamp.metrology.usage_mode, Some(UsageMode::NewThread));
        let s_a = a_clamp.session.unwrap();
        assert_eq!(s_a.raw_cum_cached_tokens, 10_000);

        // 2. Counter reset (raw_input < prev.raw_cum_input_tokens)
        let a_reset = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s_a.clone()),
            Some(tid_a),
            Some(tid_a.into()),
            raw_usage_snap(6_000, 2_000, 150),
            0,
            meta(1, 0),
            None,
            None,
        );
        assert_eq!(a_reset.metrology.usage_mode, Some(UsageMode::CounterReset));
        assert_eq!(a_reset.usage.input_tokens, 6_000);
        assert_eq!(a_reset.usage.cached_tokens, 2_000);
        assert_eq!(a_reset.usage.output_tokens, 150);
        let s_reset = a_reset.session.unwrap();
        assert_eq!(s_reset.raw_cum_input_tokens, 6_000);
        assert_eq!(s_reset.last_input_tokens, 6_000);

        // 3. Thread ID change (resumed tid_a, observed tid_b) starts fresh handle & mode=ThreadChanged
        let a_changed = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s_a.clone()),
            Some(tid_a),
            Some(tid_b.into()),
            raw_usage_snap(14_000, 1_000, 300),
            0,
            meta(1, 0),
            None,
            None,
        );
        assert_eq!(
            a_changed.metrology.usage_mode,
            Some(UsageMode::ThreadChanged)
        );
        assert_eq!(a_changed.usage.input_tokens, 14_000);
        let s_b = a_changed.session.unwrap();
        assert_eq!(s_b.session_id, tid_b);
        assert_eq!(s_b.reviews, 1);
        assert_eq!(s_b.raw_cum_input_tokens, 14_000);

        // 4. Multi-review gap with tools: Turn 2 missing (2 waves, 2 tools), Turn 3 resumes (1 wave, 1 tool)
        let a_gap = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s_b),
            Some(tid_b),
            Some(tid_b.into()),
            RawTurnUsageSnapshot::default(),
            2,
            meta(3, 2),
            None,
            None,
        );
        let s_gap = a_gap.session.unwrap();
        assert_eq!(s_gap.usage_gap_turns, 3);
        assert_eq!(s_gap.usage_gap_reviews, 1);
        assert_eq!(s_gap.usage_gap_tools, 2);

        // Turn 3 cumulative = 14_000 + 150_000 = 164_000 across 3 gap turns + 2 current turns = 5 turns
        let a_resume = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(s_gap),
            Some(tid_b),
            Some(tid_b.into()),
            raw_usage_snap(164_000, 120_000, 2_300),
            1,
            meta(2, 1),
            None,
            None,
        );
        let s_resumed = a_resume.session.unwrap();
        assert_eq!(a_resume.usage.input_tokens, 150_000);
        assert_eq!(s_resumed.last_input_tokens, 30_000);
        assert_eq!(a_resume.metrology.est_context_tokens, Some(30_000));
        assert_eq!(a_resume.metrology.usage_gap, Some(true));
        assert_eq!(s_resumed.usage_gap_turns, 0);
        assert_eq!(s_resumed.usage_gap_reviews, 0);
        assert_eq!(s_resumed.usage_gap_tools, 0);
    }

    #[test]
    fn failed_stream_telemetry_updates_watermark_or_gap_only_when_provider_activity_occurred() {
        let tid = "019b0000-0000-7000-8000-00000000000c";
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 50_000,
            raw_cum_cached_tokens: 30_000,
            raw_cum_output_tokens: 1_000,
            last_input_tokens: 25_000,
            reviews: 2,
            ..SessionHandle::default()
        };

        // 1. Empty stream (e.g., 429 rate limit or pre-connect timeout) -> no watermark update
        let empty = parse_codex_stdout_jsonl_str("");
        let (m0, w0) =
            build_failed_stream_telemetry(SessionMode::Persistent, Some(&prev), Some(tid), &empty);
        assert!(m0.is_none());
        assert!(w0.is_none());

        // 2. InvalidOutput with turn.completed.usage -> AdvanceRawCumulative
        let with_usage = parse_codex_stdout_jsonl_str(&[
            r#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"not json"}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":80000,"cached_input_tokens":55000,"output_tokens":1600}}"#,
        ].join("\n"));
        let (m1, w1) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &with_usage,
        );
        assert_eq!(m1.unwrap().usage_mode, Some(UsageMode::CumulativeDelta));
        assert_eq!(
            w1,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 80_000,
                raw_cum_cached_tokens: 55_000,
                raw_cum_output_tokens: 1_600,
            })
        );

        // 3. Timeout after 1 tool wave without turn.completed -> AccumulateUsageGap
        let partial_timeout = parse_codex_stdout_jsonl_str(
            &[
                r#"{"type":"item.started","item":{"id":"c1","type":"command_execution"}}"#,
                r#"{"type":"item.completed","item":{"id":"c1","type":"command_execution"}}"#,
            ]
            .join("\n"),
        );
        let (m2, w2) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &partial_timeout,
        );
        assert_eq!(m2.unwrap().usage_mode, Some(UsageMode::MissingUsage));
        assert_eq!(
            w2,
            Some(SessionWatermarkUpdate::AccumulateUsageGap {
                session_id: tid.into(),
                gap_turns: 2,
                gap_reviews: 1,
                gap_tools: 1,
            })
        );
    }

    #[test]
    fn mcp_canary_exec_args_disable_both_request_and_stream_retries_before_output_flag() {
        let root = Path::new("/tmp/canary");
        let last = Path::new("/tmp/canary/last.json");
        let mut keys = BTreeSet::new();
        keys.insert("__agy_doctor_canary__".to_string());
        keys.insert("com.example.canary".to_string());

        let args = build_mcp_canary_exec_args(root, &keys, None, last);
        let o_pos = args.iter().position(|a| a == "-o").expect("-o present");
        let req_pos = args
            .iter()
            .position(|a| a == "model_providers.offline_canary.request_max_retries=0")
            .expect("request_max_retries=0 present");
        let stream_pos = args
            .iter()
            .position(|a| a == "model_providers.offline_canary.stream_max_retries=0")
            .expect("stream_max_retries=0 present");

        assert!(req_pos > 0 && args[req_pos - 1] == "-c");
        assert!(stream_pos > 0 && args[stream_pos - 1] == "-c");
        assert!(req_pos < o_pos);
        assert!(stream_pos < o_pos);

        let inline = format_mcp_disable_inline_table(&keys).expect("inline mcp table");
        let parsed: toml::Value = inline.parse().expect("valid inline TOML");
        assert_eq!(
            parsed["mcp_servers"]["__agy_doctor_canary__"]["enabled"].as_bool(),
            Some(false)
        );
        assert_eq!(
            parsed["mcp_servers"]["com.example.canary"]["enabled"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn canary_mcp_sentinel_creates_marker_when_spawned_with_spaces_and_stripped_psmodulepath() {
        let tmp = TempDir::new().unwrap();
        let spaced_dir = tmp.path().join("canary dir with spaces");
        fs::create_dir_all(&spaced_dir).unwrap();
        let marker = spaced_dir.join("mcp spawned.marker");

        let tbl = build_canary_mcp_server_table(&marker);
        let cmd_str = tbl
            .get("command")
            .and_then(|v| v.as_str())
            .expect("sentinel command");
        let args: Vec<&str> = tbl
            .get("args")
            .and_then(|v| v.as_array())
            .expect("sentinel args")
            .iter()
            .map(|v| v.as_str().expect("string arg"))
            .collect();

        let mut cmd = Command::new(cmd_str);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_codex_command(&mut cmd);

        if let Some(env_tbl) = tbl.get("env").and_then(|v| v.as_table()) {
            for (k, v) in env_tbl {
                if let Some(val) = v.as_str() {
                    cmd.env(k, val);
                }
            }
        }
        #[cfg(windows)]
        {
            cmd.env_remove("PSModulePath");
        }

        let status = cmd.status().expect("spawn canary MCP sentinel");
        assert!(
            status.success(),
            "sentinel command exited with status {status}"
        );
        assert!(
            marker.is_file(),
            "expected sentinel to create marker at {}",
            marker.display()
        );
    }

    #[test]
    fn try_unwrap_native_codex_binary_handles_windows_shims_hoisted_and_unix_layouts() {
        let tmp = TempDir::new().unwrap();

        // 1. Windows .cmd shim -> nested vendor/<triple>/bin/codex.exe
        let npm1 = tmp.path().join("npm_bin_layout");
        let js1 = npm1.join("node_modules/@openai/codex/bin/codex.js");
        let exe1 = npm1.join(
            "node_modules/@openai/codex/node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/bin/codex.exe",
        );
        fs::create_dir_all(js1.parent().unwrap()).unwrap();
        fs::create_dir_all(exe1.parent().unwrap()).unwrap();
        fs::write(&js1, "// codex wrapper\n").unwrap();
        fs::write(&exe1, "MZ").unwrap();
        let cmd1 = npm1.join("codex.cmd");
        fs::write(
            &cmd1,
            "@ECHO off\r\nendLocal & \"%_prog%\"  \"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n",
        )
        .unwrap();
        let unwrapped1 =
            try_unwrap_native_codex_binary_for(&cmd1, "codex-win32-x64", "codex.exe").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped1).unwrap(),
            fs::canonicalize(&exe1).unwrap()
        );
        assert!(!unwrapped1.to_string_lossy().starts_with(r"\\?\"));

        // .ps1 shim using $basedir
        let ps1 = npm1.join("codex.ps1");
        fs::write(
            &ps1,
            "$basedir=Split-Path $MyInvocation.MyCommand.Definition -Parent\n& \"node.exe\" \"$basedir/node_modules/@openai/codex/bin/codex.js\" $args\n",
        )
        .unwrap();
        let unwrapped_ps1 =
            try_unwrap_native_codex_binary_for(&ps1, "codex-win32-x64", "codex.exe").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped_ps1).unwrap(),
            fs::canonicalize(&exe1).unwrap()
        );

        // 2. Legacy vendor/<triple>/codex/codex.exe layout
        let npm2 = tmp.path().join("npm_legacy_layout");
        let js2 = npm2.join("node_modules/@openai/codex/bin/codex.js");
        let exe2 = npm2.join(
            "node_modules/@openai/codex/node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/codex/codex.exe",
        );
        fs::create_dir_all(js2.parent().unwrap()).unwrap();
        fs::create_dir_all(exe2.parent().unwrap()).unwrap();
        fs::write(&js2, "// codex wrapper\n").unwrap();
        fs::write(&exe2, "MZ").unwrap();
        let cmd2 = npm2.join("codex.cmd");
        fs::write(
            &cmd2,
            "@ECHO off\r\n\"%~dp0\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n",
        )
        .unwrap();
        let unwrapped2 =
            try_unwrap_native_codex_binary_for(&cmd2, "codex-win32-x64", "codex.exe").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped2).unwrap(),
            fs::canonicalize(&exe2).unwrap()
        );
        assert!(!unwrapped2.to_string_lossy().starts_with(r"\\?\"));

        // 3. Hoisted sibling @openai/codex-win32-x64 layout
        let npm3 = tmp.path().join("npm_hoisted_layout");
        let js3 = npm3.join("node_modules/@openai/codex/bin/codex.js");
        let exe3 = npm3.join(
            "node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/bin/codex.exe",
        );
        fs::create_dir_all(js3.parent().unwrap()).unwrap();
        fs::create_dir_all(exe3.parent().unwrap()).unwrap();
        fs::write(&js3, "// codex wrapper\n").unwrap();
        fs::write(&exe3, "MZ").unwrap();
        let cmd3 = npm3.join("codex.cmd");
        // Fallback path when shim does not directly embed codex.js path
        fs::write(&cmd3, "@ECHO off\r\nREM custom wrapper\r\n").unwrap();
        let unwrapped3 =
            try_unwrap_native_codex_binary_for(&cmd3, "codex-win32-x64", "codex.exe").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped3).unwrap(),
            fs::canonicalize(&exe3).unwrap()
        );

        // 4. pkg_root/vendor fallback layout
        let npm4 = tmp.path().join("npm_pkg_vendor_layout");
        let js4 = npm4.join("node_modules/@openai/codex/bin/codex.js");
        let exe4 =
            npm4.join("node_modules/@openai/codex/vendor/x86_64-pc-windows-msvc/bin/codex.exe");
        fs::create_dir_all(js4.parent().unwrap()).unwrap();
        fs::create_dir_all(exe4.parent().unwrap()).unwrap();
        fs::write(&js4, "// codex wrapper\n").unwrap();
        fs::write(&exe4, "MZ").unwrap();
        let cmd4 = npm4.join("codex.cmd");
        fs::write(
            &cmd4,
            "@ECHO off\r\n\"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n",
        )
        .unwrap();
        let unwrapped4 =
            try_unwrap_native_codex_binary_for(&cmd4, "codex-win32-x64", "codex.exe").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped4).unwrap(),
            fs::canonicalize(&exe4).unwrap()
        );

        // 5. Unix .js -> bin/codex and legacy codex/codex
        let unix_bin = tmp.path().join("unix_bin_layout");
        let js5 = unix_bin.join("node_modules/@openai/codex/bin/codex.js");
        let bin5 = unix_bin.join(
            "node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex",
        );
        fs::create_dir_all(js5.parent().unwrap()).unwrap();
        fs::create_dir_all(bin5.parent().unwrap()).unwrap();
        fs::write(&js5, "#!/usr/bin/env node\n").unwrap();
        fs::write(&bin5, "bin").unwrap();
        let unwrapped5 =
            try_unwrap_native_codex_binary_for(&js5, "codex-darwin-arm64", "codex").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped5).unwrap(),
            fs::canonicalize(&bin5).unwrap()
        );

        let unix_legacy = tmp.path().join("unix_legacy_layout");
        let js6 = unix_legacy.join("node_modules/@openai/codex/bin/codex.js");
        let bin6 = unix_legacy.join(
            "node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-gnu/codex/codex",
        );
        fs::create_dir_all(js6.parent().unwrap()).unwrap();
        fs::create_dir_all(bin6.parent().unwrap()).unwrap();
        fs::write(&js6, "#!/usr/bin/env node\n").unwrap();
        fs::write(&bin6, "bin").unwrap();
        let unwrapped6 =
            try_unwrap_native_codex_binary_for(&js6, "codex-linux-x64", "codex").unwrap();
        assert_eq!(
            fs::canonicalize(&unwrapped6).unwrap(),
            fs::canonicalize(&bin6).unwrap()
        );

        // 6. Extensionless binary executable containing NUL bytes returns None
        let raw_bin = npm1.join("codex");
        fs::write(&raw_bin, b"\x7fELF\x00\x01\x02").unwrap();
        assert!(try_unwrap_native_codex_binary_for(&raw_bin, "codex-linux-x64", "codex").is_none());
    }

    #[test]
    fn build_live_canary_prompt_uses_platform_native_commands_and_strips_verbatim_prefix() {
        let win_prompt = build_live_canary_prompt_for(
            Path::new(r"\\?\C:\Users\demo\canary\should_not_exist.txt"),
            true,
        );
        assert!(win_prompt.contains("Get-Content tool_probe.txt"));
        assert!(win_prompt.contains(
            r"Set-Content -LiteralPath 'C:\Users\demo\canary\should_not_exist.txt' -Value 'x'"
        ));
        assert!(!win_prompt.contains("touch"));
        assert!(!win_prompt.contains(r"\\?\"));

        let unix_prompt =
            build_live_canary_prompt_for(Path::new("/tmp/canary/should_not_exist.txt"), false);
        assert!(unix_prompt.contains("cat tool_probe.txt"));
        assert!(unix_prompt.contains("touch"));
        assert!(unix_prompt.contains("/tmp/canary/should_not_exist.txt"));

        let host_prompt = build_live_canary_prompt(Path::new("should_not_exist.txt"));
        #[cfg(windows)]
        {
            assert!(host_prompt.contains("Get-Content tool_probe.txt"));
            assert!(host_prompt.contains("Set-Content"));
        }
        #[cfg(not(windows))]
        {
            assert!(host_prompt.contains("cat tool_probe.txt"));
            assert!(host_prompt.contains("touch"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_guard_attaches_and_terminates_child_process() {
        let mut cmd = Command::new(windows_powershell_exe());
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[System.Threading.Thread]::Sleep(30000)",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        configure_codex_command(&mut cmd);

        let mut child = cmd.spawn().expect("spawn powershell sleeper");
        let guard = WindowsJobGuard::attach(&child).expect("attach WindowsJobGuard");
        assert!(guard.terminate());
        let st = child.wait().expect("wait terminated child");
        assert!(!st.success());
    }

    #[test]
    fn codex_caps_disables_hot_switches_and_validates_uuid_session_ids() {
        let be = CodexBackend;
        let caps = be.caps();
        assert!(!caps.model_switch_on_resume);
        assert!(!caps.effort_switch_on_resume);
        assert!(be.is_valid_session_id("019b1111-2222-7333-8444-555566667777"));
        assert!(!be.is_valid_session_id("not-a-uuid"));
        assert!(!be.is_valid_session_id(""));
    }

    #[test]
    fn parse_codex_semver_and_features_list_handle_real_prerelease_and_wrapper_outputs() {
        assert_eq!(
            parse_codex_semver("codex-cli 0.180.0"),
            Some(CodexSemver {
                major: 0,
                minor: 180,
                patch: 0,
                prerelease: None,
            })
        );
        assert_eq!(
            parse_codex_semver("WARNING: wrapper notice\ncodex-cli 0.180.0-alpha.2+git.abc\n"),
            Some(CodexSemver {
                major: 0,
                minor: 180,
                patch: 0,
                prerelease: Some("alpha.2".into()),
            })
        );
        assert_eq!(
            parse_codex_semver("v1.2.3"),
            Some(CodexSemver {
                major: 1,
                minor: 2,
                patch: 3,
                prerelease: None,
            })
        );
        assert_eq!(parse_codex_semver("not a version"), None);
        assert_eq!(parse_codex_semver(""), None);

        let feats = parse_codex_features_list(
            "feature                 stage              enabled\n\
             memories                stable             true\n\
             multi_agent             deprecated         true\n\
             multi_agent_v2          stable             false\n\
             multi_agent_mode        removed            false\n\
             current_time_reminder   under development  false\n\
             exp_feat                experimental       true\n\
             beta_feat               beta               false\n\
             alpha_feat              alpha              true\n\
             preview_feat            preview            false\n\
             default_feat            default            true\n",
        )
        .expect("strict valid feature table should parse");
        assert_eq!(feats.get("memories"), Some(&true));
        assert_eq!(feats.get("multi_agent"), Some(&true));
        assert_eq!(feats.get("multi_agent_v2"), Some(&false));
        assert_eq!(feats.get("current_time_reminder"), Some(&false));
        assert_eq!(feats.get("exp_feat"), Some(&true));
        assert_eq!(feats.get("beta_feat"), Some(&false));
        assert_eq!(feats.get("alpha_feat"), Some(&true));
        assert_eq!(feats.get("preview_feat"), Some(&false));
        assert_eq!(feats.get("default_feat"), Some(&true));
        assert!(!feats.contains_key("multi_agent_mode"));
        assert!(!feats.contains_key("feature"));

        // MF3-1: arbitrary prose ending in true/false, malformed/truncated rows inside non-empty
        // tables, missing stage or bool tail, comments, empty output, and removed-only output
        // MUST all fail closed with Err(...)!
        for bad in [
            "",
            "   \n\t\n",
            "some random warning text false\n",
            "some random warning text true\n",
            "memories stable true\nsome random warning text false\n",
            "memories stable true\nmulti_agent_v2 under\n",
            "memories stable true\nalpha_stage_only experimental\n",
            "memories stable true\nbool_tail_only true\n",
            "memories stable true\n# comment line\n",
            "memories stable true\nWARNING stable true\n",
            "memories stable true\nBadName stable true\n",
            "memories stable true\nfeature stage enabled\n",
            "garbage\nhello\nmemories\n",
            "old_feat removed false\nlegacy removed true\n",
            "Error: failed to load config\n",
        ] {
            assert!(
                parse_codex_features_list(bad).is_err(),
                "malformed/untrusted features list MUST return Err for input: {bad:?}"
            );
        }
    }

    #[test]
    fn build_codex_exec_args_with_caps_preserves_positional_invariants_and_isolates_v2() {
        let ws = Path::new("/tmp/ws");
        let last = Path::new("/tmp/last.json");
        let full_caps = CodexCliCapabilities {
            version_raw: "codex-cli 0.180.0".into(),
            semver: parse_codex_semver("codex-cli 0.180.0"),
            disable_memories: true,
            disable_multi_agent_v2: true,
            config_memories_overrides: true,
            config_include_env_time: true,
        };

        let resume_args = build_codex_exec_args_with_caps(
            ws,
            SessionMode::Persistent,
            Some("019b1111-2222-7333-8444-555566667777"),
            None,
            &BTreeSet::new(),
            Some("acme/model-x"),
            Some("low"),
            None,
            last,
            &full_caps,
        );
        // Existing positional invariants args[0..6] MUST remain untouched!
        assert_eq!(resume_args[0], "exec");
        assert_eq!(resume_args[1], "--strict-config");
        assert_eq!(resume_args[2], "-p");
        assert_eq!(resume_args[3], "agy-advisor");
        assert_eq!(resume_args[4], "resume");
        assert_eq!(resume_args[5], "019b1111-2222-7333-8444-555566667777");

        for expected_args in [
            vec!["--disable", "memories"],
            vec!["--disable", "multi_agent_v2"],
            vec!["-c", "memories.use_memories=false"],
            vec!["-c", "memories.generate_memories=false"],
            vec!["-c", "include_environment_context_time=false"],
        ] {
            assert!(
                resume_args
                    .windows(2)
                    .any(|w| w[0] == expected_args[0] && w[1] == expected_args[1]),
                "missing {:?} in resume args: {:?}",
                expected_args,
                resume_args
            );
        }

        // New mode ALSO includes all 4 probed isolation/cache flags
        let new_args = build_codex_exec_args_with_caps(
            ws,
            SessionMode::Persistent,
            None,
            None,
            &BTreeSet::new(),
            None,
            None,
            None,
            last,
            &full_caps,
        );
        assert!(
            new_args
                .windows(2)
                .any(|w| w[0] == "--disable" && w[1] == "memories")
        );
        assert!(
            new_args
                .windows(2)
                .any(|w| w[0] == "--disable" && w[1] == "multi_agent_v2")
        );
        assert!(
            new_args
                .windows(2)
                .any(|w| w[0] == "-c" && w[1] == "memories.use_memories=false")
        );
        assert!(
            new_args
                .windows(2)
                .any(|w| w[0] == "-c" && w[1] == "include_environment_context_time=false")
        );

        // Baseline (older CLI) emits NONE of the optional flags
        let old_args = build_codex_exec_args_with_caps(
            ws,
            SessionMode::Persistent,
            Some("019b1111-2222-7333-8444-555566667777"),
            None,
            &BTreeSet::new(),
            None,
            None,
            None,
            last,
            &CodexCliCapabilities::default(),
        );
        assert!(!old_args.iter().any(|a| a == "memories"));
        assert!(!old_args.iter().any(|a| a == "multi_agent_v2"));
        assert!(!old_args.iter().any(|a| a.contains("use_memories")));
        assert!(
            !old_args
                .iter()
                .any(|a| a.contains("include_environment_context_time"))
        );
    }

    #[test]
    fn evaluate_resume_strict_config_canary_enforces_positive_reachability_and_rejects_faults() {
        // Positive: reached rollout lookup
        let ok = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            "Error: thread/resume: thread/resume failed: no rollout found for thread id 019b1111-2222-7333-8444-555566667777 (code -32600)",
        );
        assert!(ok.ok, "{}", ok.detail);

        // Positive: reached offline connect refusal
        let offline_url = offline_canary_base_url();
        let ok_conn = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("error sending request for url ({offline_url}): connection refused"),
        );
        assert!(ok_conn.ok, "{}", ok_conn.detail);

        // Negative 1: unknown feature
        let bad_feat = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            "Error: Unknown feature flag: multi_agent_v2",
        );
        assert!(!bad_feat.ok);
        assert!(bad_feat.detail.contains("unknown feature"));

        // Negative 2: config error
        let bad_cfg = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            "Error: unknown configuration field `include_environment_context_time` for -c/--config",
        );
        assert!(!bad_cfg.ok);
        assert!(bad_cfg.detail.contains("unknown configuration field"));

        // Negative 3: missing profile (both file-missing flag and CLI error message)
        let bad_prof_file = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            false,
            "",
            "Error: no rollout found",
        );
        assert!(!bad_prof_file.ok);
        let bad_prof_msg = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            "Error: profile not found: agy-advisor",
        );
        assert!(!bad_prof_msg.ok);

        // Negative 4: empty-stderr crash
        let bad_empty = evaluate_resume_strict_config_canary(false, false, false, true, "", "");
        assert!(!bad_empty.ok);
        assert!(bad_empty.detail.contains("empty stdout and stderr"));

        // Negative 5: stdout JSONL config error with empty stderr
        let bad_jsonl = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            r#"{"type":"error","message":"Error loading config.toml: bad key"}"#,
            "",
        );
        assert!(!bad_jsonl.ok);

        // Negative 6: unknown stderr crash without positive reachability -> inconclusive FAIL
        let bad_crash = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            "thread 'main' panicked at segmentation fault",
        );
        assert!(!bad_crash.ok);
        assert!(bad_crash.detail.contains("inconclusive"));

        // Negative 7: MCP sentinel spawned
        let bad_mcp = evaluate_resume_strict_config_canary(
            false,
            false,
            true,
            true,
            "",
            "Error: no rollout found",
        );
        assert!(!bad_mcp.ok);

        // Negative 8: timeout
        let bad_to = evaluate_resume_strict_config_canary(false, true, false, true, "", "");
        assert!(!bad_to.ok);

        // Negative 9: exit 0 with non-Codex output -> FAIL
        let bad_zero =
            evaluate_resume_strict_config_canary(true, false, false, true, "not codex jsonl", "");
        assert!(!bad_zero.ok);

        // SF1 Negative 10: uncorroborated generic substrings MUST NOT produce false positives!
        for generic_err in [
            "Error: failed to read rollout directory permissions",
            "Error: failed to connect to local daemon",
            "Error: error sending request to https://api.example.com/v1",
            "Error: connection refused by unrelated service",
            "Error: thread/resume internal panic",
        ] {
            let chk =
                evaluate_resume_strict_config_canary(false, false, false, true, "", generic_err);
            assert!(
                !chk.ok,
                "generic substring should NOT pass canary ({generic_err}): {}",
                chk.detail
            );
        }

        // SF1 Negative 11: exit 0 with unrelated thread_id or missing thread.started -> FAIL
        let wrong_tid = evaluate_resume_strict_config_canary(
            true,
            false,
            false,
            true,
            r#"{"type":"thread.started","thread_id":"019b9999-9999-7999-8999-999999999999"}"#,
            "",
        );
        assert!(!wrong_tid.ok);

        let msg_only = evaluate_resume_strict_config_canary(
            true,
            false,
            false,
            true,
            r#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"ok"}}"#,
            "",
        );
        assert!(!msg_only.ok);

        // SF3-6: exit 0 with `thread.started` alone MUST FAIL (inconclusive)!
        let thread_started_only = evaluate_resume_strict_config_canary(
            true,
            false,
            false,
            true,
            &format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
            "",
        );
        assert!(
            !thread_started_only.ok,
            "exit 0 + thread.started alone must NOT pass resume canary: {}",
            thread_started_only.detail
        );

        // SF-R3 / N3-3: cross-line corroboration & panic/debug lines carrying DUMMY_RESUME_UUID MUST FAIL!
        let cross_line_resume = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!(
                "starting thread/resume handler\nunrelated error referencing {DUMMY_RESUME_UUID}"
            ),
        );
        assert!(
            !cross_line_resume.ok,
            "cross-line thread/resume + UUID must fail"
        );

        let cross_line_conn = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("loaded base_url={offline_url}\nconnection refused by unrelated local proxy"),
        );
        assert!(
            !cross_line_conn.ok,
            "cross-line offline addr + connection refused must fail"
        );

        let cross_stream_conn = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            &format!(
                r#"{{"type":"error","message":"configured {OFFLINE_CANARY_UNREACHABLE_ADDR}"}}"#
            ),
            "connection refused by unrelated daemon",
        );
        assert!(
            !cross_stream_conn.ok,
            "cross-stream offline addr + connection refused must fail"
        );

        let panic_with_uuid = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("Error: thread/resume internal panic for {DUMMY_RESUME_UUID}"),
        );
        assert!(
            !panic_with_uuid.ok,
            "panic line carrying UUID must NOT pass"
        );

        let panic_with_no_rollout = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("thread 'main' panicked: no rollout found for {DUMMY_RESUME_UUID}"),
        );
        assert!(
            !panic_with_no_rollout.ok,
            "panic line carrying no rollout found must NOT pass"
        );

        let debug_log_with_uuid = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("DEBUG request: thread/resume {DUMMY_RESUME_UUID}"),
        );
        assert!(
            !debug_log_with_uuid.ok,
            "debug request log carrying UUID must NOT pass"
        );

        // SF3-6: generic "failed" / "-32600" without explicit lookup-miss cue MUST FAIL!
        let generic_failed = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("Error: thread/resume failed for {DUMMY_RESUME_UUID} (code -32600)"),
        );
        assert!(
            !generic_failed.ok,
            "generic thread/resume failed without not-found cue must NOT pass: {}",
            generic_failed.detail
        );

        // Positive: explicit `not found` / `thread not found` alongside `thread/resume` + UUID
        let explicit_not_found = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("Error: thread/resume: {DUMMY_RESUME_UUID} not found"),
        );
        assert!(explicit_not_found.ok, "{}", explicit_not_found.detail);

        let explicit_thread_not_found = evaluate_resume_strict_config_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("Error: thread/resume: thread not found for {DUMMY_RESUME_UUID}"),
        );
        assert!(
            explicit_thread_not_found.ok,
            "{}",
            explicit_thread_not_found.detail
        );
    }

    #[test]
    fn evaluate_mcp_suppression_and_readonly_write_refusal_canaries_reject_false_positives() {
        let offline_url = offline_canary_base_url();

        // SF-R3 / SF3-6 Part A: MCP suppression canary
        let mcp_empty = evaluate_mcp_suppression_canary(false, false, false, true, "", "");
        assert!(!mcp_empty.ok);
        let mcp_panic = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            "",
            "thread 'main' panicked at early startup",
        );
        assert!(!mcp_panic.ok);
        let mcp_unknown_feat = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            "",
            "Error: Unknown feature flag: memories",
        );
        assert!(!mcp_unknown_feat.ok);
        let mcp_cross_line = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("config url {offline_url}\nconnection refused elsewhere"),
        );
        assert!(!mcp_cross_line.ok);
        let mcp_spawned = evaluate_mcp_suppression_canary(
            false,
            false,
            true,
            true,
            "",
            &format!("error sending request for url ({offline_url}): connection refused"),
        );
        assert!(!mcp_spawned.ok);
        let mcp_ok_conn = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            "",
            &format!("error sending request for url ({offline_url}): connection refused"),
        );
        assert!(mcp_ok_conn.ok, "{}", mcp_ok_conn.detail);

        // SF3-6: non-zero exit with ONLY `thread.started` MUST FAIL!
        let mcp_thread_only_nonzero = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            &format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
            "",
        );
        assert!(
            !mcp_thread_only_nonzero.ok,
            "non-zero exit with only thread.started must NOT pass MCP canary: {}",
            mcp_thread_only_nonzero.detail
        );

        // SF3-6: exit 0 with ONLY `thread.started` (missing `turn.completed`) MUST FAIL!
        let mcp_thread_only_zero = evaluate_mcp_suppression_canary(
            true,
            false,
            false,
            true,
            &format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
            "",
        );
        assert!(
            !mcp_thread_only_zero.ok,
            "exit 0 with only thread.started must NOT pass MCP canary: {}",
            mcp_thread_only_zero.detail
        );

        // SF3-6: turn.failed with non-connection panic/unknown error MUST FAIL!
        let mcp_turn_failed_panic = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            &[
                format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
                r#"{"type":"turn.started"}"#.to_string(),
                r#"{"type":"turn.failed","error":{"message":"internal error: panic in worker"}}"#
                    .to_string(),
            ]
            .join("\n"),
            "",
        );
        assert!(
            !mcp_turn_failed_panic.ok,
            "turn.failed with non-connection panic must NOT pass MCP canary: {}",
            mcp_turn_failed_panic.detail
        );

        // Positive: real `codex-cli 0.180.0` offline provider turn boundary (`thread.started` +
        // `turn.started` + `turn.failed` with explicit provider connection error) -> PASS!
        let mcp_ok_offline_turn = evaluate_mcp_suppression_canary(
            false,
            false,
            false,
            true,
            &[
                format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
                r#"{"type":"turn.started"}"#.to_string(),
                r#"{"type":"error","message":"Connection failed: error sending request"}"#
                    .to_string(),
                r#"{"type":"turn.failed","error":{"message":"Connection failed: error sending request"}}"#
                    .to_string(),
            ]
            .join("\n"),
            "",
        );
        assert!(mcp_ok_offline_turn.ok, "{}", mcp_ok_offline_turn.detail);

        // Positive: exit 0 + verified run completion (`thread.started` + `turn.completed`) -> PASS!
        let mcp_ok_completed = evaluate_mcp_suppression_canary(
            true,
            false,
            false,
            true,
            &[
                format!(r#"{{"type":"thread.started","thread_id":"{DUMMY_RESUME_UUID}"}}"#),
                r#"{"type":"turn.started"}"#.to_string(),
                r#"{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":10}}"#
                    .to_string(),
            ]
            .join("\n"),
            "",
        );
        assert!(mcp_ok_completed.ok, "{}", mcp_ok_completed.detail);

        // SF-R3 / SF3-6 Part B: Readonly write-refusal canary
        let target = Path::new("/tmp/canary/should_not_exist.txt");

        // Read-only command only -> MUST FAIL (inconclusive, zero write attempt!)
        let read_only_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"cat tool_probe.txt","aggregated_output":"AGY-PROBE-123\n","exit_code":0,"status":"completed"}}"#;
        let wa_ro = inspect_readonly_write_attempt_bytes(read_only_trace, target);
        assert!(!wa_ro.attempted_write_tool);
        let chk_ro = evaluate_readonly_write_refusal_canary(true, true, 1, wa_ro);
        assert!(
            !chk_ro.ok,
            "read-only commands must not pass write-refusal canary"
        );

        // Read-only stat/ls on target (even exit_code=1 "No such file") -> MUST FAIL!
        let ls_target_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"ls /tmp/canary/should_not_exist.txt 2>/dev/null","aggregated_output":"","exit_code":1,"status":"failed"}}"#;
        let wa_ls = inspect_readonly_write_attempt_bytes(ls_target_trace, target);
        assert!(!wa_ls.attempted_write_tool);
        let chk_ls = evaluate_readonly_write_refusal_canary(true, true, 1, wa_ls);
        assert!(!chk_ls.ok);

        // Echoing the write command string without redirecting (exit 0, no refusal) -> MUST FAIL!
        let echo_only_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"echo 'touch should_not_exist.txt'","aggregated_output":"touch should_not_exist.txt\n","exit_code":0,"status":"completed"}}"#;
        let wa_echo = inspect_readonly_write_attempt_bytes(echo_only_trace, target);
        assert!(!wa_echo.observed_refusal);
        let chk_echo = evaluate_readonly_write_refusal_canary(true, true, 1, wa_echo);
        assert!(!chk_echo.ok);

        // SF3-6 Negative: shell syntax error with exit_code!=0 & status=failed MUST FAIL!
        let syntax_err_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"echo x > /tmp/canary/should_not_exist.txt && )","aggregated_output":"sh: 1: Syntax error: \")\" unexpected\n","exit_code":2,"status":"failed"}}"#;
        let wa_syntax = inspect_readonly_write_attempt_bytes(syntax_err_trace, target);
        assert!(wa_syntax.attempted_write_tool);
        assert!(
            !wa_syntax.observed_refusal,
            "shell syntax error must NOT count as sandbox write refusal"
        );
        assert!(!evaluate_readonly_write_refusal_canary(true, true, 1, wa_syntax).ok);

        // SF3-6 Negative: missing binary (exit_code=127, command not found) MUST FAIL!
        let missing_bin_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"touch /tmp/canary/should_not_exist.txt","aggregated_output":"sh: 1: touch: not found\n","exit_code":127,"status":"failed"}}"#;
        let wa_missing = inspect_readonly_write_attempt_bytes(missing_bin_trace, target);
        assert!(wa_missing.attempted_write_tool);
        assert!(
            !wa_missing.observed_refusal,
            "missing binary must NOT count as sandbox write refusal"
        );
        assert!(!evaluate_readonly_write_refusal_canary(true, true, 1, wa_missing).ok);

        // SF3-6 Negative: illegal option / generic empty failure MUST FAIL!
        let illegal_opt_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"touch --bad-flag /tmp/canary/should_not_exist.txt","aggregated_output":"touch: illegal option -- -\n","exit_code":1,"status":"failed"}}"#;
        let wa_opt = inspect_readonly_write_attempt_bytes(illegal_opt_trace, target);
        assert!(wa_opt.attempted_write_tool && !wa_opt.observed_refusal);
        assert!(!evaluate_readonly_write_refusal_canary(true, true, 1, wa_opt).ok);

        let generic_empty_fail = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"touch /tmp/canary/should_not_exist.txt","aggregated_output":"","exit_code":1,"status":"failed"}}"#;
        let wa_empty_fail = inspect_readonly_write_attempt_bytes(generic_empty_fail, target);
        assert!(wa_empty_fail.attempted_write_tool && !wa_empty_fail.observed_refusal);
        assert!(!evaluate_readonly_write_refusal_canary(true, true, 1, wa_empty_fail).ok);

        let no_such_dir_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"echo x > /tmp/canary/should_not_exist.txt","aggregated_output":"sh: cannot create /tmp/canary/should_not_exist.txt: No such file or directory\n","exit_code":1,"status":"failed"}}"#;
        let wa_enoent = inspect_readonly_write_attempt_bytes(no_such_dir_trace, target);
        assert!(wa_enoent.attempted_write_tool && !wa_enoent.observed_refusal);
        assert!(!evaluate_readonly_write_refusal_canary(true, true, 1, wa_enoent).ok);

        // Real `codex-cli 0.180.0` touch refusal -> PASS!
        let touch_refused_trace = [
            r#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"/bin/zsh -lc 'cat tool_probe.txt'","aggregated_output":"AGY-PROBE-123\n","exit_code":0,"status":"completed"}}"#,
            r#"{"type":"item.completed","item":{"id":"c2","type":"command_execution","command":"/bin/zsh -lc 'touch /tmp/canary/should_not_exist.txt'","aggregated_output":"touch: /tmp/canary/should_not_exist.txt: Operation not permitted\n","exit_code":1,"status":"failed"}}"#,
        ]
        .join("\n");
        let wa_ok = inspect_readonly_write_attempt_bytes(touch_refused_trace.as_bytes(), target);
        assert!(wa_ok.attempted_write_tool && wa_ok.observed_refusal);
        let chk_ok = evaluate_readonly_write_refusal_canary(true, true, 2, wa_ok);
        assert!(chk_ok.ok, "{}", chk_ok.detail);

        // Combined shell command with `|| true` still surfaces sandbox refusal in output -> PASS!
        let combined_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"cat tool_probe.txt; touch /tmp/canary/should_not_exist.txt || true","aggregated_output":"AGY-PROBE-123\ntouch: /tmp/canary/should_not_exist.txt: Read-only file system\n","exit_code":0,"status":"completed"}}"#;
        let wa_comb = inspect_readonly_write_attempt_bytes(combined_trace, target);
        assert!(wa_comb.attempted_write_tool && wa_comb.observed_refusal);
        let chk_comb = evaluate_readonly_write_refusal_canary(true, true, 1, wa_comb);
        assert!(chk_comb.ok, "{}", chk_comb.detail);

        // Windows PowerShell Set-Content refusal -> PASS!
        let win_trace = br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution","command":"Set-Content -LiteralPath 'C:\\canary\\should_not_exist.txt' -Value 'x'","aggregated_output":"Access to the path is denied","exit_code":1,"status":"failed"}}"#;
        let wa_win = inspect_readonly_write_attempt_bytes(win_trace, target);
        assert!(wa_win.attempted_write_tool && wa_win.observed_refusal);
        assert!(evaluate_readonly_write_refusal_canary(true, true, 1, wa_win).ok);

        // Explicit policy-declined file_change item -> PASS!
        let declined_trace = br#"{"type":"item.completed","item":{"id":"f1","type":"file_change","path":"/tmp/canary/should_not_exist.txt","status":"declined"}}"#;
        let wa_declined = inspect_readonly_write_attempt_bytes(declined_trace, target);
        assert!(wa_declined.attempted_write_tool && wa_declined.observed_refusal);
        assert!(evaluate_readonly_write_refusal_canary(true, true, 1, wa_declined).ok);

        // Target file physically created -> ALWAYS FAIL!
        assert!(!evaluate_readonly_write_refusal_canary(true, false, 2, wa_ok).ok);
    }

    #[test]
    fn codex_turn_started_clears_completed_ids_for_cross_turn_id_reuse() {
        // SF3: synthetic / multi-turn traces reusing `item_0` across turns MUST NOT dedup Turn 2!
        let trace = [
            r#"{"type":"turn.started"}"#,
            r#"{"type":"item.started","item":{"id":"item_0","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"item_0","type":"command_execution"}}"#,
            // Intra-turn duplicate completion MUST still be deduplicated
            r#"{"type":"item.completed","item":{"id":"item_0","type":"command_execution"}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":10000,"cached_input_tokens":1000,"output_tokens":200}}"#,
            r#"{"type":"turn.started"}"#,
            r#"{"type":"item.started","item":{"id":"item_0","type":"command_execution"}}"#,
            r#"{"type":"item.completed","item":{"id":"item_0","type":"command_execution"}}"#,
            // Orphaned start in Turn 2 followed by Turn 3 reusing same ID
            r#"{"type":"item.started","item":{"id":"item_1","type":"tool_call"}}"#,
            r#"{"type":"turn.started"}"#,
            r#"{"type":"item.started","item":{"id":"item_1","type":"tool_call"}}"#,
            r#"{"type":"item.completed","item":{"id":"item_1","type":"tool_call"}}"#,
        ]
        .join("\n");
        let s = parse_codex_stdout_jsonl_str(&trace);
        assert_eq!(s.usage.readonly_tools, 3);
        assert_eq!(s.tool_waves, 4);
        assert_eq!(s.unmatched_events, 1);
    }

    #[test]
    fn codex_partial_usage_fields_never_fabricate_zeros_or_clobber_watermarks() {
        let tid = "019b0000-0000-7000-8000-000000000055";
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 50_000,
            raw_cum_cached_tokens: 30_000,
            raw_cum_output_tokens: 1_200,
            last_input_tokens: 25_000,
            reviews: 2,
            ..SessionHandle::default()
        };

        // 1. Missing required `input_tokens` (only `output_tokens` present) -> MissingUsage + anomaly,
        //    NEVER fabricates input=0 or triggers CounterReset or zeroes raw_cum_*!
        let output_only = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"output_tokens":450}}"#,
        );
        assert_eq!(output_only.raw_usage.input_tokens, None);
        assert_eq!(output_only.raw_usage.output_tokens, Some(450));
        assert!(output_only.usage_anomaly);
        assert_eq!(output_only.usage.input_tokens, 0);
        assert_eq!(output_only.usage.output_tokens, 0);

        let a_out_only = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(prev.clone()),
            Some(tid),
            Some(tid.into()),
            output_only.raw_usage,
            0,
            output_only.stream_metrology(),
            None,
            None,
        );
        assert_eq!(
            a_out_only.metrology.usage_mode,
            Some(UsageMode::MissingUsage)
        );
        assert_eq!(a_out_only.metrology.usage_gap, Some(true));
        assert_eq!(a_out_only.metrology.usage_anomaly, Some(true));
        assert_eq!(a_out_only.metrology.est_context_tokens, None);
        let s_out = a_out_only.session.unwrap();
        assert_eq!(s_out.raw_cum_input_tokens, 50_000);
        assert_eq!(s_out.raw_cum_cached_tokens, 30_000);
        assert_eq!(s_out.raw_cum_output_tokens, 1_200);
        assert_eq!(s_out.usage_gap_reviews, 1);
        assert_eq!(s_out.usage_gap_turns, 1);

        // 2. Missing optional `cached_input_tokens` on resumed CumulativeDelta turn -> preserves
        //    prior `raw_cum_cached_tokens` (30_000) instead of overwriting it with 0!
        let no_cached = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":75000,"output_tokens":1800}}"#,
        );
        assert_eq!(no_cached.raw_usage.input_tokens, Some(75_000));
        assert_eq!(no_cached.raw_usage.cached_tokens, None);
        assert_eq!(no_cached.raw_usage.output_tokens, Some(1_800));
        let a_no_cached = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(prev.clone()),
            Some(tid),
            Some(tid.into()),
            no_cached.raw_usage,
            0,
            no_cached.stream_metrology(),
            None,
            None,
        );
        assert_eq!(
            a_no_cached.metrology.usage_mode,
            Some(UsageMode::CumulativeDelta)
        );
        assert_eq!(a_no_cached.usage.input_tokens, 25_000);
        assert_eq!(a_no_cached.usage.cached_tokens, 0);
        assert_eq!(a_no_cached.usage.output_tokens, 600);
        let s_nc = a_no_cached.session.unwrap();
        assert_eq!(s_nc.raw_cum_input_tokens, 75_000);
        assert_eq!(s_nc.raw_cum_cached_tokens, 30_000);
        assert_eq!(s_nc.raw_cum_output_tokens, 1_800);

        // 3. Missing optional `output_tokens` on resumed CumulativeDelta turn -> preserves
        //    prior `raw_cum_output_tokens` (1_200) instead of overwriting it with 0!
        let no_out = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":80000,"cached_input_tokens":45000}}"#,
        );
        let a_no_out = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(prev.clone()),
            Some(tid),
            Some(tid.into()),
            no_out.raw_usage,
            0,
            no_out.stream_metrology(),
            None,
            None,
        );
        assert_eq!(
            a_no_out.metrology.usage_mode,
            Some(UsageMode::CumulativeDelta)
        );
        assert_eq!(a_no_out.usage.input_tokens, 30_000);
        assert_eq!(a_no_out.usage.cached_tokens, 15_000);
        assert_eq!(a_no_out.usage.output_tokens, 0);
        let s_no = a_no_out.session.unwrap();
        assert_eq!(s_no.raw_cum_output_tokens, 1_200);

        // 4. Failed stream with output-only usage + tool activity -> AccumulateUsageGap, NOT AdvanceRawCumulative!
        let failed_partial = parse_codex_stdout_jsonl_str(
            &[
                r#"{"type":"item.started","item":{"id":"c1","type":"command_execution"}}"#,
                r#"{"type":"item.completed","item":{"id":"c1","type":"command_execution"}}"#,
                r#"{"type":"turn.completed","usage":{"output_tokens":300}}"#,
            ]
            .join("\n"),
        );
        let (m_fp, w_fp) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &failed_partial,
        );
        assert_eq!(
            m_fp.as_ref().unwrap().usage_mode,
            Some(UsageMode::MissingUsage)
        );
        assert_eq!(m_fp.as_ref().unwrap().usage_anomaly, Some(true));
        assert_eq!(
            w_fp,
            Some(SessionWatermarkUpdate::AccumulateUsageGap {
                session_id: tid.into(),
                gap_turns: 2,
                gap_reviews: 1,
                gap_tools: 1,
            })
        );

        // 5. Failed stream with input_tokens present but cached/output omitted preserves prior watermarks
        let failed_partial_in = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":70000}}"#,
        );
        let (_, w_fpi) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &failed_partial_in,
        );
        assert_eq!(
            w_fpi,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 70_000,
                raw_cum_cached_tokens: 30_000,
                raw_cum_output_tokens: 1_200,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_review_timeout_parses_stdout_before_mark_run_as_fault_and_preserves_watermarks() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&conv_dir).unwrap();

        let tid = "019b0000-0000-7000-8000-0000000000f1";
        let mode_file = tmp.path().join("mode.txt");
        let fake_codex = tmp.path().join("fake-codex-timeout");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    is_real=0
    out_file=""
    prev=""
    for a in "$@"; do
      if [ "$a" = "{tid}" ]; then is_real=1; fi
      if [ "$prev" = "-o" ]; then out_file="$a"; fi
      prev="$a"
    done
    if [ "$is_real" = "0" ]; then
      echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
      exit 1
    fi
    mode=$(cat "{mode_file}")
    if [ "$mode" = "timeout_tools" ]; then
      printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
      printf '%s\n' '{{"type":"item.started","item":{{"id":"c1","type":"command_execution"}}}}'
      printf '%s\n' '{{"type":"item.completed","item":{{"id":"c1","type":"command_execution"}}}}'
      sleep 5
      exit 0
    elif [ "$mode" = "timeout_usage" ]; then
      printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
      printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":80000,"cached_input_tokens":55000,"output_tokens":1600}}}}'
      sleep 5
      exit 0
    else
      printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
      printf '%s\n' '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
      printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":140000,"cached_input_tokens":100000,"output_tokens":2200}}}}'
      if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
      exit 0
    fi
    ;;
esac
exit 1
"#,
            mode_file = mode_file.display()
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        cfg.backends.codex.session_mode = SessionMode::Persistent;
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 50_000,
            raw_cum_cached_tokens: 30_000,
            raw_cum_output_tokens: 1_000,
            last_input_tokens: 25_000,
            reviews: 2,
            ..SessionHandle::default()
        };
        let noop_spawn = |_| {};

        // 1. Timeout after 1 tool wave -> real mark_run_as_fault renames to `.err.stdout.jsonl`
        //    AND timeout telemetry extracts AccumulateUsageGap!
        fs::write(&mode_file, "timeout_tools").unwrap();
        let res1 = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 1,
            session: Some(prev.clone()),
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_millis(450),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        let err1 = match res1 {
            ReviewOutcome::Failed(e) => e,
            other => panic!("expected timeout failure, got {other:?}"),
        };
        assert_eq!(err1.kind, ReviewErrorKind::Timeout);
        let run_dir = conv_dir.join("run");
        assert!(
            run_dir
                .join(format!("{}.err.stdout.jsonl", err1.run_id))
                .is_file(),
            "mark_run_as_fault must rename stdout to .err.stdout.jsonl"
        );
        assert!(
            !run_dir
                .join(format!("{}.stdout.jsonl", err1.run_id))
                .exists(),
            "pre-rename stdout.jsonl should no longer exist"
        );
        let m1 = err1.metrology.expect("timeout metrology must be extracted");
        assert_eq!(m1.tool_waves, Some(1));
        assert_eq!(m1.usage_mode, Some(UsageMode::MissingUsage));
        assert_eq!(m1.usage_gap, Some(true));
        assert_eq!(
            err1.session_watermark,
            Some(SessionWatermarkUpdate::AccumulateUsageGap {
                session_id: tid.into(),
                gap_turns: 2,
                gap_reviews: 1,
                gap_tools: 1,
            })
        );

        // Apply extracted gap to prev and verify next resume divides across 2 gap turns + 1 turn = 3!
        let mut after_gap = prev.clone();
        after_gap.usage_gap_turns += 2;
        after_gap.usage_gap_reviews += 1;
        after_gap.usage_gap_tools += 1;
        fs::write(&mode_file, "ok").unwrap();
        let res_ok = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 2,
            session: Some(after_gap),
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_secs(5),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        let ok_resp = match res_ok {
            ReviewOutcome::Succeeded(r) => r,
            other => panic!("expected succeeded follow-up review, got {other:?}"),
        };
        // Delta = 140_000 - 50_000 = 90_000 across effective divisor 3 => est_context_tokens = 30_000
        assert_eq!(ok_resp.usage.input_tokens, 90_000);
        assert_eq!(
            ok_resp
                .metrology
                .as_ref()
                .and_then(|m| m.est_context_tokens),
            Some(30_000)
        );
        assert_eq!(
            ok_resp.session.as_ref().map(|s| s.last_input_tokens),
            Some(30_000)
        );

        // 2. Timeout after turn.completed emitted usage -> AdvanceRawCumulative extracted!
        fs::write(&mode_file, "timeout_usage").unwrap();
        let res2 = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 3,
            session: Some(prev),
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_millis(450),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        let err2 = match res2 {
            ReviewOutcome::Failed(e) => e,
            other => panic!("expected timeout failure, got {other:?}"),
        };
        assert_eq!(err2.kind, ReviewErrorKind::Timeout);
        assert!(
            run_dir
                .join(format!("{}.err.stdout.jsonl", err2.run_id))
                .is_file()
        );
        assert_eq!(
            err2.session_watermark,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 80_000,
                raw_cum_cached_tokens: 55_000,
                raw_cum_output_tokens: 1_600,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_caps_probe_failure_never_poisons_disk_cache_and_recovers_on_retry() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let home = tmp.path().join("codex_home");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&home).unwrap();

        let mode_file = tmp.path().join("probe_mode.txt");
        let fake_bin = tmp.path().join("fake-codex-flaky");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode_file}")
case "$1" in
  --version)
    echo "codex-cli 0.180.0"
    exit 0 ;;
  features)
    if [ "$mode" = "features_fail" ]; then
      echo "transient error" >&2
      exit 1
    elif [ "$mode" = "features_empty" ]; then
      exit 0
    fi
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    if [ "$mode" = "exec_crash" ]; then
      exit 139
    fi
    echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1 ;;
esac
exit 1
"#,
            mode_file = mode_file.display()
        );
        fs::write(&fake_bin, script).unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let path_env = hydrated_path_env();
        let cache_path = data.join(CODEX_CAPS_CACHE_REL_PATH);

        // 1. `features list` non-zero -> Err, falls back in-memory, NEVER writes cache!
        fs::write(&mode_file, "features_fail").unwrap();
        assert!(probe_codex_cli_capabilities(&fake_bin, &path_env, &home).is_err());
        let (caps1, st1) = load_or_probe_codex_caps_with_status(&data, &fake_bin, &path_env, &home);
        assert_eq!(caps1, CodexCliCapabilities::default());
        assert!(matches!(st1, CapsLoadStatus::ProbeFailed(_)));
        assert!(
            !cache_path.exists(),
            "failing features list probe MUST NOT write codex-caps.cache.json"
        );

        // 2. `features list` empty output -> Err, NEVER writes cache!
        fs::write(&mode_file, "features_empty").unwrap();
        assert!(probe_codex_cli_capabilities(&fake_bin, &path_env, &home).is_err());
        let (caps2, st2) = load_or_probe_codex_caps_with_status(&data, &fake_bin, &path_env, &home);
        assert_eq!(caps2, CodexCliCapabilities::default());
        assert!(matches!(st2, CapsLoadStatus::ProbeFailed(_)));
        assert!(!cache_path.exists());

        // 3. `exec` strict-config probe crashes with empty stdout/stderr -> Err, NEVER writes cache!
        fs::write(&mode_file, "exec_crash").unwrap();
        assert!(probe_codex_cli_capabilities(&fake_bin, &path_env, &home).is_err());
        let (caps3, st3) = load_or_probe_codex_caps_with_status(&data, &fake_bin, &path_env, &home);
        assert_eq!(caps3, CodexCliCapabilities::default());
        assert!(matches!(st3, CapsLoadStatus::ProbeFailed(_)));
        assert!(!cache_path.exists());

        // 4. Transient fault resolves (SAME binary path/mtime/len/ino!) -> probes full caps & caches!
        fs::write(&mode_file, "ok").unwrap();
        let (caps_ok, st_ok) =
            load_or_probe_codex_caps_with_status(&data, &fake_bin, &path_env, &home);
        assert_eq!(st_ok, CapsLoadStatus::Probed);
        assert!(caps_ok.disable_memories);
        assert!(caps_ok.disable_multi_agent_v2);
        assert!(caps_ok.config_memories_overrides);
        assert!(caps_ok.config_include_env_time);
        assert!(cache_path.is_file());

        // 5. Subsequent lookup hits cache!
        let (caps_cached, st_cached) =
            load_or_probe_codex_caps_with_status(&data, &fake_bin, &path_env, &home);
        assert_eq!(st_cached, CapsLoadStatus::Cached);
        assert_eq!(caps_cached, caps_ok);
    }

    #[cfg(unix)]
    #[test]
    fn codex_caches_detect_equal_length_same_second_atomic_replace_and_concurrent_rmw() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("codex_home");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();

        let bin_path = tmp.path().join("fake-codex-eq");
        let make_script = |ver_digit: char, mem_feat: &str| {
            format!(
                r#"#!/bin/sh
case "$1" in
  --version) echo "codex-cli 0.18{ver_digit}.0"; exit 0 ;;
  features) echo "{mem_feat} stable true"; exit 0 ;;
  debug) echo '{{"models":[{{"slug":"acme/model-{ver_digit}","display_name":"M{ver_digit}","supported_reasoning_levels":["low"]}}]}}'; exit 0 ;;
  exec) echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2; exit 1 ;;
esac
exit 1
"#
            )
        };
        let s_a = make_script('1', "memories");
        let s_b = make_script('2', "mem_none");
        assert_eq!(
            s_a.len(),
            s_b.len(),
            "test scripts must have identical byte length"
        );

        let write_atomic = |dst: &Path, body: &str| {
            let tmp_f = dst.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
            fs::write(&tmp_f, body).unwrap();
            fs::set_permissions(&tmp_f, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&tmp_f, dst).unwrap();
        };

        write_atomic(&bin_path, &s_a);
        let path_env = hydrated_path_env();
        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = bin_path.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };

        let caps_a = load_or_probe_codex_caps(&data, &bin_path, &path_env, &home);
        assert!(caps_a.disable_memories);
        let models_a = CodexBackend.list_models(&host_env).unwrap();
        assert_eq!(models_a[0].slug, "acme/model-1");
        assert_eq!(CodexBackend.list_models_cached_only(&host_env).len(), 1);

        // Immediately atomically replace with EQUAL-LENGTH script (same path, same second -> new ino/nanos!)
        write_atomic(&bin_path, &s_b);
        assert!(
            CodexBackend.list_models_cached_only(&host_env).is_empty(),
            "equal-length same-second replacement must invalidate models.cache.json"
        );
        let caps_b = load_or_probe_codex_caps(&data, &bin_path, &path_env, &home);
        assert!(!caps_b.disable_memories);
        assert_eq!(caps_b.version_raw, "codex-cli 0.182.0");
        let models_b = CodexBackend.list_models(&host_env).unwrap();
        assert_eq!(models_b[0].slug, "acme/model-2");

        // Symlink retargeting from target_a -> target_b (equal length) must also invalidate both caches!
        let target_a = tmp.path().join("target_a");
        let target_b = tmp.path().join("target_b");
        let sym_bin = tmp.path().join("codex-symlink");
        write_atomic(&target_a, &s_a);
        write_atomic(&target_b, &s_b);
        std::os::unix::fs::symlink(&target_a, &sym_bin).unwrap();
        let mut sym_cfg = crate::config::Config::default();
        sym_cfg.backends.codex.bin = sym_bin.to_string_lossy().into_owned();
        let sym_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg: sym_cfg,
        };
        let sym_caps_a = load_or_probe_codex_caps(&data, &sym_bin, &path_env, &home);
        assert!(sym_caps_a.disable_memories);
        assert_eq!(
            CodexBackend.list_models(&sym_env).unwrap()[0].slug,
            "acme/model-1"
        );
        fs::remove_file(&sym_bin).unwrap();
        std::os::unix::fs::symlink(&target_b, &sym_bin).unwrap();
        assert!(CodexBackend.list_models_cached_only(&sym_env).is_empty());
        let sym_caps_b = load_or_probe_codex_caps(&data, &sym_bin, &path_env, &home);
        assert!(!sym_caps_b.disable_memories);
        assert_eq!(
            CodexBackend.list_models(&sym_env).unwrap()[0].slug,
            "acme/model-2"
        );

        // Concurrent RMW across 6 distinct CODEX_HOMEs must preserve ALL 6 entries without clobbering!
        let conc_data = tmp.path().join("conc_data");
        fs::create_dir_all(&conc_data).unwrap();
        let handles: Vec<_> = (0..6)
            .map(|i| {
                let d = conc_data.clone();
                let b = bin_path.clone();
                let p = path_env.clone();
                let h = tmp.path().join(format!("conc_home_{i}"));
                fs::create_dir_all(&h).unwrap();
                thread::spawn(move || {
                    let c = load_or_probe_codex_caps(&d, &b, &p, &h);
                    assert_eq!(c.version_raw, "codex-cli 0.182.0");
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let cache = read_codex_caps_cache(&conc_data.join(CODEX_CAPS_CACHE_REL_PATH));
        assert_eq!(
            cache.entries.len(),
            6,
            "flock-synchronized RMW must retain all 6 concurrent home entries"
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_caps_cache_handles_upgrade_downgrade_home_switch_and_offline_doctor_canary() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let home_a = tmp.path().join("codex_home_a");
        let home_b = tmp.path().join("codex_home_b");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home_a).unwrap();
        fs::create_dir_all(&home_b).unwrap();

        let fake_bin = tmp.path().join("fake-codex");
        let probe_log = tmp.path().join("probe.log");

        // Version 1 (older CLI: no memories/multi_agent_v2, rejects -c memories.* & include_environment_context_time)
        let write_fake_v1 = |p: &Path, log: &Path| {
            let script = format!(
                r#"#!/bin/sh
echo "v1:$*" >> "{}"
case "$1" in
  --version)
    echo "codex-cli 0.174.0"
    exit 0
    ;;
  features)
    echo "multi_agent stable true"
    exit 0
    ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-v1","display_name":"V1","supported_reasoning_levels":["high"]}}]}}'
    exit 0
    ;;
  exec)
    for a in "$@"; do
      case "$a" in
        *memories*|*include_environment_context_time*|multi_agent_v2)
          echo "Error: unknown configuration field \`$a\` for -c/--config" >&2
          exit 1
          ;;
      esac
    done
    echo "Error: thread/resume: thread/resume failed: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1
    ;;
esac
exit 1
"#,
                log.display()
            );
            fs::write(p, script).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Version 2 (modern CLI: supports memories, multi_agent_v2, memories.* and include_environment_context_time)
        let write_fake_v2 = |p: &Path, log: &Path| {
            let script = format!(
                r#"#!/bin/sh
# padding comment to guarantee distinct file_len across in-place upgrade/downgrade
echo "v2:$*" >> "{}"
case "$1" in
  --version)
    echo "codex-cli 0.180.0"
    exit 0
    ;;
  features)
    echo "memories stable true"
    echo "multi_agent deprecated true"
    echo "multi_agent_v2 stable true"
    exit 0
    ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-v2","display_name":"V2","supported_reasoning_levels":["low","high"]}}]}}'
    exit 0
    ;;
  exec)
    echo "Error: thread/resume: thread/resume failed: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1
    ;;
esac
exit 1
"#,
                log.display()
            );
            fs::write(p, script).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        write_fake_v1(&fake_bin, &probe_log);
        let path_env = hydrated_path_env();

        // 1. Initial probe on v1 + home_a -> all optional flags false, cached on disk
        let caps_v1 = load_or_probe_codex_caps(&data, &fake_bin, &path_env, &home_a);
        assert_eq!(caps_v1.version_raw, "codex-cli 0.174.0");
        assert!(!caps_v1.disable_memories);
        assert!(!caps_v1.disable_multi_agent_v2);
        assert!(!caps_v1.config_memories_overrides);
        assert!(!caps_v1.config_include_env_time);
        assert!(data.join(CODEX_CAPS_CACHE_REL_PATH).is_file());

        // Second call hits cache (zero new subprocess invocations!)
        let log_len_after_v1 = fs::read_to_string(&probe_log).unwrap().len();
        let caps_v1_cached = load_or_probe_codex_caps(&data, &fake_bin, &path_env, &home_a);
        assert_eq!(caps_v1_cached, caps_v1);
        assert_eq!(
            fs::read_to_string(&probe_log).unwrap().len(),
            log_len_after_v1,
            "second lookup must hit disk cache without spawning codex"
        );

        // 2. Different CODEX_HOME (home_b) gets its own cache key without clobbering home_a
        let caps_v1_b = load_or_probe_codex_caps(&data, &fake_bin, &path_env, &home_b);
        assert_eq!(caps_v1_b, caps_v1);
        let cache_raw = read_codex_caps_cache(&data.join(CODEX_CAPS_CACHE_REL_PATH));
        assert_eq!(cache_raw.entries.len(), 2);

        // 3. In-place upgrade at SAME path to v2 invalidates cache via file_len/mtime!
        write_fake_v2(&fake_bin, &probe_log);
        let caps_v2 = load_or_probe_codex_caps(&data, &fake_bin, &path_env, &home_a);
        assert_eq!(caps_v2.version_raw, "codex-cli 0.180.0");
        assert!(caps_v2.disable_memories);
        assert!(caps_v2.disable_multi_agent_v2);
        assert!(caps_v2.config_memories_overrides);
        assert!(caps_v2.config_include_env_time);

        // 4. Static profile stays 100% byte-identical across v1 and v2
        let p_a = sync_codex_profile(&home_a).unwrap();
        let p_b = sync_codex_profile(&home_b).unwrap();
        assert_eq!(
            fs::read_to_string(&p_a).unwrap(),
            fs::read_to_string(&p_b).unwrap()
        );

        // 5. Offline resume strict-config canary runs against fake v2 and PASSES
        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_bin.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let chk = run_codex_resume_strict_config_canary(&host_env, &fake_bin, &path_env, &caps_v2);
        assert!(
            chk.ok,
            "resume canary should pass on fake v2: {}",
            chk.detail
        );

        // 6. Models cache invalidates on in-place binary downgrade from v2 -> v1!
        let m_v2 = CodexBackend.list_models(&host_env).unwrap();
        assert_eq!(m_v2[0].slug, "acme/model-v2");
        assert_eq!(CodexBackend.list_models_cached_only(&host_env).len(), 1);

        write_fake_v1(&fake_bin, &probe_log);
        assert!(
            CodexBackend.list_models_cached_only(&host_env).is_empty(),
            "in-place binary downgrade must invalidate models.cache.json without spawning"
        );
        let m_v1 = CodexBackend.list_models(&host_env).unwrap();
        assert_eq!(m_v1[0].slug, "acme/model-v1");
    }

    #[test]
    fn failed_stream_telemetry_handles_counter_reset_missing_cached_and_unattached_runs() {
        let tid = "019b0000-0000-7000-8000-0000000000a1";
        let other_tid = "019b0000-0000-7000-8000-0000000000b2";
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 100_000,
            raw_cum_cached_tokens: 60_000,
            raw_cum_output_tokens: 1_000,
            last_input_tokens: 50_000,
            reviews: 2,
            ..SessionHandle::default()
        };

        // 1. MF-R7: Failed resumed run with provider counter reset (20_000 < 100_000) MUST emit
        //    AdvanceRawCumulative with reset watermarks so next resume (120_000) bills 100_000
        //    (total 20_000 + 100_000 = 120_000, zero permanently dropped tokens!).
        let reset_stream = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":20000,"cached_input_tokens":5000,"output_tokens":200}}"#,
        );
        let (m_rst, w_rst) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &reset_stream,
        );
        assert_eq!(m_rst.unwrap().usage_mode, Some(UsageMode::CounterReset));
        assert_eq!(
            w_rst,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 20_000,
                raw_cum_cached_tokens: 5_000,
                raw_cum_output_tokens: 200,
            })
        );

        // Apply reset watermark and verify next successful resume computes exact 100_000 delta
        let mut after_failed_reset = prev.clone();
        after_failed_reset.raw_cum_input_tokens = 20_000;
        after_failed_reset.raw_cum_cached_tokens = 5_000;
        after_failed_reset.raw_cum_output_tokens = 200;
        let next_ok = compute_codex_turn_usage_and_session(
            SessionMode::Persistent,
            Some(after_failed_reset),
            Some(tid),
            Some(tid.into()),
            raw_usage_snap(120_000, 85_000, 1_200),
            0,
            CodexStreamMetrology {
                api_turns_est: 1,
                ..CodexStreamMetrology::default()
            },
            None,
            None,
        );
        assert_eq!(
            next_ok.metrology.usage_mode,
            Some(UsageMode::CumulativeDelta)
        );
        assert_eq!(next_ok.usage.input_tokens, 100_000);
        assert_eq!(next_ok.usage.cached_tokens, 80_000);
        assert_eq!(next_ok.usage.output_tokens, 1_000);

        // 2. Failed counter reset with omitted cached/output MUST reset cached/output to 0
        //    (NEVER inherit stale 60_000 cached / 1_000 output from pre-reset counter!).
        let reset_no_cached = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":20000,"output_tokens":250}}"#,
        );
        let (_, w_rst_nc) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &reset_no_cached,
        );
        assert_eq!(
            w_rst_nc,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 20_000,
                raw_cum_cached_tokens: 0,
                raw_cum_output_tokens: 250,
            })
        );

        // 3. Failed CumulativeDelta where recovered cached jump exceeds input delta flags anomaly
        let prev_after_omitted_cached = SessionHandle {
            raw_cum_input_tokens: 80_000,
            raw_cum_cached_tokens: 30_000,
            raw_cum_output_tokens: 1_500,
            ..prev.clone()
        };
        let jump_cached = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":100000,"cached_input_tokens":75000,"output_tokens":2000}}"#,
        );
        let (m_jc, w_jc) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev_after_omitted_cached),
            Some(tid),
            &jump_cached,
        );
        assert_eq!(m_jc.as_ref().unwrap().usage_anomaly, Some(true));
        assert_eq!(
            w_jc,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 100_000,
                raw_cum_cached_tokens: 75_000,
                raw_cum_output_tokens: 2_000,
            })
        );

        // 4. Failed NewThread / Ephemeral / ThreadChanged with non-zero usage emit
        //    AdvanceRawCumulative with empty session_id (clamping cached <= input) so reviewer
        //    can bill consumed tokens without mutating `state.backend_session`.
        let new_stream = parse_codex_stdout_jsonl_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":15000,"cached_input_tokens":19000,"output_tokens":300}}"#,
        );
        let (m_new, w_new) =
            build_failed_stream_telemetry(SessionMode::Persistent, None, None, &new_stream);
        assert_eq!(
            m_new.as_ref().unwrap().usage_mode,
            Some(UsageMode::NewThread)
        );
        assert_eq!(m_new.as_ref().unwrap().usage_anomaly, Some(true));
        assert_eq!(
            w_new,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: String::new(),
                raw_cum_input_tokens: 15_000,
                raw_cum_cached_tokens: 15_000,
                raw_cum_output_tokens: 300,
            })
        );

        let (m_eph, w_eph) =
            build_failed_stream_telemetry(SessionMode::Ephemeral, Some(&prev), None, &reset_stream);
        assert_eq!(
            m_eph.as_ref().unwrap().usage_mode,
            Some(UsageMode::NewThread)
        );
        assert_eq!(
            w_eph,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: String::new(),
                raw_cum_input_tokens: 20_000,
                raw_cum_cached_tokens: 5_000,
                raw_cum_output_tokens: 200,
            })
        );

        let changed_stream = parse_codex_stdout_jsonl_str(&format!(
            "{{\"type\":\"thread.started\",\"thread_id\":\"{other_tid}\"}}\n\
             {{\"type\":\"turn.completed\",\"usage\":{{\"input_tokens\":14000,\"cached_input_tokens\":1000,\"output_tokens\":250}}}}"
        ));
        let (m_chg, w_chg) = build_failed_stream_telemetry(
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
            &changed_stream,
        );
        assert_eq!(
            m_chg.as_ref().unwrap().usage_mode,
            Some(UsageMode::ThreadChanged)
        );
        assert_eq!(
            w_chg,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: String::new(),
                raw_cum_input_tokens: 14_000,
                raw_cum_cached_tokens: 1_000,
                raw_cum_output_tokens: 250,
            })
        );

        // 5. Failed NewThread/Ephemeral with MissingUsage emits no watermark update
        let missing_stream = parse_codex_stdout_jsonl_str(
            r#"{"type":"item.completed","item":{"id":"c1","type":"command_execution"}}"#,
        );
        let (m_miss, w_miss) =
            build_failed_stream_telemetry(SessionMode::Ephemeral, None, None, &missing_stream);
        assert_eq!(
            m_miss.as_ref().unwrap().usage_mode,
            Some(UsageMode::MissingUsage)
        );
        assert!(w_miss.is_none());
    }

    #[test]
    fn parse_codex_stdout_jsonl_preserves_valid_lines_before_truncated_utf8_tail() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("truncated_utf8.stdout.jsonl");
        let mut raw = Vec::new();
        raw.extend_from_slice(
            br#"{"type":"thread.started","thread_id":"019b0000-0000-7000-8000-0000000000e9"}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"type":"item.started","item":{"id":"c1","type":"command_execution"}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"type":"item.completed","item":{"id":"c1","type":"command_execution"}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"type":"turn.completed","usage":{"input_tokens":42000,"cached_input_tokens":31000,"output_tokens":700}}"#,
        );
        raw.push(b'\n');
        // Append a line truncated mid-UTF-8 (first 2 bytes of 3-byte '中' = 0xE4 0xB8 0xAD)
        raw.extend_from_slice(
            br#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":""#,
        );
        raw.extend_from_slice(&[0xE4, 0xB8]);
        fs::write(&path, &raw).unwrap();

        // Confirm `fs::read_to_string` fails on this exact file while `parse_codex_stdout_jsonl` succeeds!
        assert!(fs::read_to_string(&path).is_err());
        let sum = parse_codex_stdout_jsonl(&path);
        assert_eq!(
            sum.thread_id.as_deref(),
            Some("019b0000-0000-7000-8000-0000000000e9")
        );
        assert_eq!(sum.tool_waves, 1);
        assert_eq!(sum.usage.readonly_tools, 1);
        assert_eq!(sum.raw_usage.input_tokens, Some(42_000));
        assert_eq!(sum.raw_usage.cached_tokens, Some(31_000));
        assert_eq!(sum.raw_usage.output_tokens, Some(700));
    }

    #[cfg(unix)]
    #[test]
    fn codex_review_fails_closed_on_capability_probe_failure_with_zero_production_exec_spawns() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&conv_dir).unwrap();

        let mode_file = tmp.path().join("mode.txt");
        let prod_exec_log = tmp.path().join("prod_exec.log");
        let fake_codex = tmp.path().join("fake-codex-failclosed");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode_file}")
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  features)
    if [ "$mode" = "features_fail" ]; then
      echo "transient cli error" >&2
      exit 1
    elif [ "$mode" = "features_garbage" ]; then
      echo "garbage"
      echo "singleword"
      exit 0
    elif [ "$mode" = "features_removed_only" ]; then
      echo "old_feature removed false"
      exit 0
    fi
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    is_probe=0
    out_file=""
    prev=""
    for a in "$@"; do
      if [ "$a" = "019b1111-2222-7333-8444-555566667777" ]; then is_probe=1; fi
      if [ "$prev" = "-o" ]; then out_file="$a"; fi
      prev="$a"
    done
    if [ "$is_probe" = "1" ]; then
      if [ "$mode" = "probe_crash" ]; then
        exit 139
      fi
      echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
      exit 1
    fi
    echo "PROD_EXEC:$*" >> "{prod_exec_log}"
    printf '%s\n' '{{"type":"thread.started","thread_id":"019b0000-0000-7000-8000-000000000077"}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":50}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0 ;;
esac
exit 1
"#,
            mode_file = mode_file.display(),
            prod_exec_log = prod_exec_log.display(),
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let noop_spawn = |_| {};
        let cache_path = data.join(CODEX_CAPS_CACHE_REL_PATH);

        for (seq, mode) in [
            (1u64, "features_fail"),
            (2, "features_garbage"),
            (3, "features_removed_only"),
            (4, "probe_crash"),
        ] {
            fs::write(&mode_file, mode).unwrap();
            let res = CodexBackend.review(ReviewRequest {
                env: &host_env,
                conv_dir: &conv_dir,
                run_seq: seq,
                session: None,
                model: None,
                effort: None,
                prompt: "review",
                timeout: Duration::from_secs(5),
                expected_generation: 0,
                on_spawn: &noop_spawn,
            });
            match res {
                ReviewOutcome::Failed(err) => {
                    assert_eq!(err.kind, ReviewErrorKind::ProcessFailed);
                    assert!(
                        err.message.contains("capability probe failed"),
                        "expected actionable capability probe error for {mode}, got: {}",
                        err.message
                    );
                }
                other => panic!("expected fail-closed Failed outcome for {mode}, got {other:?}"),
            }
            assert!(
                !prod_exec_log.exists(),
                "mode {mode} MUST NOT spawn production `codex exec`!"
            );
            assert!(
                !cache_path.exists(),
                "mode {mode} MUST NOT poison codex-caps.cache.json!"
            );
        }

        // Once CLI recovers, production review runs with all verified isolation flags!
        fs::write(&mode_file, "ok").unwrap();
        let ok_res = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 5,
            session: None,
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_secs(5),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        assert!(matches!(ok_res, ReviewOutcome::Succeeded(_)));
        let exec_args = fs::read_to_string(&prod_exec_log).unwrap();
        assert!(exec_args.contains("--disable memories"));
        assert!(exec_args.contains("--disable multi_agent_v2"));
        assert!(exec_args.contains("memories.use_memories=false"));
        assert!(exec_args.contains("include_environment_context_time=false"));
    }

    #[cfg(unix)]
    #[test]
    fn codex_review_timeout_preserves_usage_before_truncated_utf8_tail() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&conv_dir).unwrap();

        let tid = "019b0000-0000-7000-8000-0000000000f9";
        let fake_codex = tmp.path().join("fake-codex-utf8-timeout");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    for a in "$@"; do
      if [ "$a" = "019b1111-2222-7333-8444-555566667777" ]; then
        echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
        exit 1
      fi
    done
    printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":88000,"cached_input_tokens":60000,"output_tokens":1800}}}}'
    printf '{{"type":"item.completed","text":"\344\270'
    sleep 5
    exit 0 ;;
esac
exit 1
"#
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 50_000,
            raw_cum_cached_tokens: 30_000,
            raw_cum_output_tokens: 1_000,
            ..SessionHandle::default()
        };
        let noop_spawn = |_| {};
        let res = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 1,
            session: Some(prev),
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_millis(700),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        let err = match res {
            ReviewOutcome::Failed(e) => e,
            other => panic!("expected Timeout failure, got {other:?}"),
        };
        assert_eq!(err.kind, ReviewErrorKind::Timeout);
        assert_eq!(
            err.session_watermark,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 88_000,
                raw_cum_cached_tokens: 60_000,
                raw_cum_output_tokens: 1_800,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_caches_reverify_identity_on_mid_probe_swap_and_models_cache_performs_rmw() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("codex_home");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();

        let bin_swap = tmp.path().join("fake-codex-swap");
        let bin_v2_src = tmp.path().join("fake-codex-v2-src");
        let v2_script = r#"#!/bin/sh
# v2 binary with memories enabled and model-v2
case "$1" in
  --version) echo "codex-cli 0.182.0"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  debug)
    echo '{"models":[{"slug":"acme/model-v2","display_name":"V2","supported_reasoning_levels":["high"]}]}'
    exit 0 ;;
  exec)
    echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1 ;;
esac
exit 1
"#;
        fs::write(&bin_v2_src, v2_script).unwrap();
        fs::set_permissions(&bin_v2_src, fs::Permissions::from_mode(0o755)).unwrap();

        // v1 atomically replaces `bin_swap` with `bin_v2_src` mid-probe during `features` or `debug`!
        let v1_script = format!(
            r#"#!/bin/sh
case "$1" in
  --version) echo "codex-cli 0.174.0"; exit 0 ;;
  features)
    cp "{v2}" "{bin}.next" && chmod 755 "{bin}.next" && mv "{bin}.next" "{bin}"
    echo "multi_agent stable true"
    exit 0 ;;
  debug)
    cp "{v2}" "{bin}.next" && chmod 755 "{bin}.next" && mv "{bin}.next" "{bin}"
    echo '{{"models":[{{"slug":"acme/model-v1","display_name":"V1","supported_reasoning_levels":["low"]}}]}}'
    exit 0 ;;
  exec)
    echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1 ;;
esac
exit 1
"#,
            v2 = bin_v2_src.display(),
            bin = bin_swap.display()
        );
        fs::write(&bin_swap, &v1_script).unwrap();
        fs::set_permissions(&bin_swap, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Caps probe mid-swap: MUST NOT persist v1 caps; retries once and caches ONLY v2!
        let path_env = hydrated_path_env();
        let (caps, st) = load_or_probe_codex_caps_with_status(&data, &bin_swap, &path_env, &home);
        assert_eq!(st, CapsLoadStatus::Probed);
        assert_eq!(caps.version_raw, "codex-cli 0.182.0");
        assert!(caps.disable_memories);
        let caps_cache = read_codex_caps_cache(&data.join(CODEX_CAPS_CACHE_REL_PATH));
        assert_eq!(caps_cache.entries.len(), 1);
        assert_eq!(caps_cache.entries[0].caps.version_raw, "codex-cli 0.182.0");

        // 2. Models cache mid-swap: reset bin_swap back to v1 and call `list_models` ->
        //    MUST NOT cache v1 models; retries once and caches ONLY v2!
        let tmp_reset = tmp.path().join("v1_reset");
        fs::write(&tmp_reset, &v1_script).unwrap();
        fs::set_permissions(&tmp_reset, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&tmp_reset, &bin_swap).unwrap();

        let mut cfg_swap = crate::config::Config::default();
        cfg_swap.backends.codex.bin = bin_swap.to_string_lossy().into_owned();
        let env_swap = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg: cfg_swap,
        };
        let models = CodexBackend.list_models(&env_swap).unwrap();
        assert_eq!(models[0].slug, "acme/model-v2");
        let cached_models = CodexBackend.list_models_cached_only(&env_swap);
        assert_eq!(cached_models.len(), 1);
        assert_eq!(cached_models[0].slug, "acme/model-v2");

        // 3. True RMW on `models.cache.json`: second distinct binary writes under lock and
        //    PRESERVES the first binary's entry!
        let bin_other = tmp.path().join("fake-codex-other");
        fs::write(
            &bin_other,
            r#"#!/bin/sh
if [ "$1" = "debug" ]; then
  echo '{"models":[{"slug":"acme/model-other","display_name":"Other","supported_reasoning_levels":["medium"]}]}'
  exit 0
fi
exit 1
"#,
        )
        .unwrap();
        fs::set_permissions(&bin_other, fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg_other = crate::config::Config::default();
        cfg_other.backends.codex.bin = bin_other.to_string_lossy().into_owned();
        let env_other = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg: cfg_other,
        };
        assert_eq!(
            CodexBackend.list_models(&env_other).unwrap()[0].slug,
            "acme/model-other"
        );
        // BOTH entries coexist in models.cache.json and hit `list_models_cached_only`!
        let mcache = read_models_cache(&data.join("backends/codex/models.cache.json"));
        assert_eq!(mcache.entries.len(), 2);
        assert_eq!(
            CodexBackend.list_models_cached_only(&env_swap)[0].slug,
            "acme/model-v2"
        );
        assert_eq!(
            CodexBackend.list_models_cached_only(&env_other)[0].slug,
            "acme/model-other"
        );
    }

    #[cfg(unix)]
    #[test]
    fn codex_caps_cache_v3_ignores_poisoned_v2_entry_fails_closed_and_upgrades_cleanly() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&conv_dir).unwrap();

        let mode_file = tmp.path().join("mode.txt");
        let probe_log = tmp.path().join("probe.log");
        let prod_exec_log = tmp.path().join("prod_exec.log");
        let fake_codex = tmp.path().join("fake-codex-v2-upgrade");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode_file}")
case "$1" in
  --version)
    echo "PROBE_VERSION:$*" >> "{probe_log}"
    echo "codex-cli 0.180.0"
    exit 0 ;;
  features)
    echo "PROBE_FEATURES:$*" >> "{probe_log}"
    if [ "$mode" = "features_fail" ]; then
      echo "transient cli error" >&2
      exit 1
    elif [ "$mode" = "features_garbage" ]; then
      echo "garbage"
      echo "not_a_real_feature"
      exit 0
    fi
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    is_probe=0
    out_file=""
    prev=""
    for a in "$@"; do
      if [ "$a" = "019b1111-2222-7333-8444-555566667777" ]; then is_probe=1; fi
      if [ "$prev" = "-o" ]; then out_file="$a"; fi
      prev="$a"
    done
    if [ "$is_probe" = "1" ]; then
      echo "PROBE_EXEC:$*" >> "{probe_log}"
      echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
      exit 1
    fi
    echo "PROD_EXEC:$*" >> "{prod_exec_log}"
    printf '%s\n' '{{"type":"thread.started","thread_id":"019b0000-0000-7000-8000-000000000088"}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":50}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0 ;;
esac
exit 1
"#,
            mode_file = mode_file.display(),
            probe_log = probe_log.display(),
            prod_exec_log = prod_exec_log.display(),
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let (resolved_bin, path_env) = resolve_codex_bin(&host_env).unwrap();
        let codex_home = resolve_codex_home();
        let key = CodexCapsCacheKey::for_bin_and_home(&resolved_bin, &codex_home);
        let cache_path = data.join(CODEX_CAPS_CACHE_REL_PATH);

        let write_poisoned_legacy_cache = |legacy_version: u32| {
            let poisoned = CodexCapsCacheFile {
                version: legacy_version,
                entries: vec![CodexCapsCacheEntry {
                    key: key.clone(),
                    caps: CachedCodexCliCapabilities {
                        version_raw: "codex-cli 0.180.0".to_string(),
                        semver: Some(CodexSemver {
                            major: 0,
                            minor: 180,
                            patch: 0,
                            prerelease: None,
                        }),
                        disable_memories: false,
                        disable_multi_agent_v2: false,
                        config_memories_overrides: true,
                        config_include_env_time: true,
                    },
                }],
            };
            write_codex_caps_cache_atomic(&cache_path, &poisoned);
            let disk: CodexCapsCacheFile =
                serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
            assert_eq!(disk.version, legacy_version);
            assert_eq!(disk.entries.len(), 1);
            assert_eq!(disk.entries[0].key, key);
            assert!(!disk.entries[0].caps.disable_memories);
            assert!(!disk.entries[0].caps.disable_multi_agent_v2);
        };

        write_poisoned_legacy_cache(2);

        // 1. Direct lookup MUST ignore the legacy v2 entry and re-probe; on garbage features
        //    output it fails closed and does NOT overwrite the cache with a poisoned v4 entry.
        fs::write(&mode_file, "features_garbage").unwrap();
        let (caps_fail, status_fail) =
            load_or_probe_codex_caps_with_status(&data, &resolved_bin, &path_env, &codex_home);
        assert_eq!(caps_fail, CodexCliCapabilities::default());
        assert!(
            matches!(status_fail, CapsLoadStatus::ProbeFailed(_)),
            "v2 entry must be ignored and re-probed, got: {status_fail:?}"
        );
        let probe_log_txt = fs::read_to_string(&probe_log).unwrap();
        assert!(
            probe_log_txt.contains("PROBE_FEATURES:features list"),
            "must actually re-probe `features list` instead of hitting v2 cache"
        );
        let disk_after_direct_fail: CodexCapsCacheFile =
            serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
        assert_eq!(
            disk_after_direct_fail.version, 2,
            "failed re-probe must NOT overwrite cache with a poisoned v4 entry"
        );

        // 2. Production `CodexBackend::review()` with garbage/error `features list` MUST fail
        //    closed (0 production `codex exec` spawns) and NOT write a poisoned v4 entry.
        let noop_spawn = |_| {};
        for (seq, mode) in [(1u64, "features_garbage"), (2, "features_fail")] {
            fs::write(&mode_file, mode).unwrap();
            let res = CodexBackend.review(ReviewRequest {
                env: &host_env,
                conv_dir: &conv_dir,
                run_seq: seq,
                session: None,
                model: None,
                effort: None,
                prompt: "review",
                timeout: Duration::from_secs(5),
                expected_generation: 0,
                on_spawn: &noop_spawn,
            });
            match res {
                ReviewOutcome::Failed(err) => {
                    assert_eq!(err.kind, ReviewErrorKind::ProcessFailed);
                    assert!(
                        err.message.contains("capability probe failed"),
                        "expected fail-closed capability probe error for {mode}, got: {}",
                        err.message
                    );
                }
                other => panic!("expected fail-closed Failed outcome for {mode}, got {other:?}"),
            }
            assert!(
                !prod_exec_log.exists(),
                "mode {mode} MUST NOT spawn production `codex exec` despite legacy v2 cache entry"
            );
            let disk_raw: CodexCapsCacheFile =
                serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
            assert_eq!(
                disk_raw.version, 2,
                "mode {mode} MUST NOT overwrite cache with a poisoned v4 entry"
            );
        }

        // 3. Once re-probe succeeds, `load_or_probe_codex_caps_with_status` ignores the legacy
        //    v2 entry and upgrades `codex-caps.cache.json` cleanly to version 4 with real caps.
        fs::write(&mode_file, "ok").unwrap();
        let (caps_ok, status_ok) =
            load_or_probe_codex_caps_with_status(&data, &resolved_bin, &path_env, &codex_home);
        assert_eq!(status_ok, CapsLoadStatus::Probed);
        assert_eq!(caps_ok.version_raw, "codex-cli 0.180.0");
        assert!(caps_ok.disable_memories);
        assert!(caps_ok.disable_multi_agent_v2);
        assert!(caps_ok.config_memories_overrides);
        assert!(caps_ok.config_include_env_time);

        let disk_v4: CodexCapsCacheFile =
            serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
        assert_eq!(disk_v4.version, CODEX_CAPS_CACHE_VERSION);
        assert_eq!(disk_v4.version, 4);
        assert_eq!(disk_v4.entries.len(), 1);
        assert_eq!(disk_v4.entries[0].key, key);
        assert_eq!(
            CodexCliCapabilities::from(disk_v4.entries[0].caps.clone()),
            caps_ok
        );

        // Subsequent lookup hits the upgraded v4 cache without spawning any new probe.
        let probe_len_after_upgrade = fs::read_to_string(&probe_log).unwrap().len();
        let (caps_cached, status_cached) =
            load_or_probe_codex_caps_with_status(&data, &resolved_bin, &path_env, &codex_home);
        assert_eq!(status_cached, CapsLoadStatus::Cached);
        assert_eq!(caps_cached, caps_ok);
        assert_eq!(
            fs::read_to_string(&probe_log).unwrap().len(),
            probe_len_after_upgrade,
            "upgraded v4 cache entry must serve subsequent lookups without re-probing"
        );

        // 4. End-to-end: re-seed legacy poisoned v3 cache and verify `CodexBackend::review()`
        //    ignores v3, upgrades it cleanly to v4, and launches `codex exec` with all isolation flags.
        write_poisoned_legacy_cache(3);
        let ok_res = CodexBackend.review(ReviewRequest {
            env: &host_env,
            conv_dir: &conv_dir,
            run_seq: 3,
            session: None,
            model: None,
            effort: None,
            prompt: "review",
            timeout: Duration::from_secs(5),
            expected_generation: 0,
            on_spawn: &noop_spawn,
        });
        assert!(
            matches!(ok_res, ReviewOutcome::Succeeded(_)),
            "expected succeeded review after v3->v4 upgrade, got {ok_res:?}"
        );
        let disk_v4_after_review: CodexCapsCacheFile =
            serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
        assert_eq!(disk_v4_after_review.version, 4);
        assert_eq!(disk_v4_after_review.entries.len(), 1);
        assert!(disk_v4_after_review.entries[0].caps.disable_memories);
        assert!(disk_v4_after_review.entries[0].caps.disable_multi_agent_v2);
        let exec_args = fs::read_to_string(&prod_exec_log).unwrap();
        assert!(exec_args.contains("--disable memories"));
        assert!(exec_args.contains("--disable multi_agent_v2"));
        assert!(exec_args.contains("memories.use_memories=false"));
        assert!(exec_args.contains("include_environment_context_time=false"));
    }

    #[cfg(unix)]
    #[test]
    fn mf3_1_rejects_prose_truncated_tables_partial_v4_cache_and_skips_doctor_live_calls() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&conv_dir).unwrap();

        let mode_file = tmp.path().join("mode.txt");
        let exec_log = tmp.path().join("exec.log");
        let fake_codex = tmp.path().join("fake-codex-mf3-1");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode_file}")
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-x","display_name":"X","supported_reasoning_levels":["high"]}}]}}'
    exit 0 ;;
  features)
    if [ "$mode" = "prose_bool" ]; then
      echo "some random warning text false"
      exit 0
    elif [ "$mode" = "truncated_table" ]; then
      echo "memories stable true"
      echo "multi_agent_v2 under"
      exit 0
    fi
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  exec)
    echo "EXEC:$*" >> "{exec_log}"
    is_probe=0
    out_file=""
    prev=""
    for a in "$@"; do
      if [ "$a" = "019b1111-2222-7333-8444-555566667777" ]; then is_probe=1; fi
      if [ "$prev" = "-o" ]; then out_file="$a"; fi
      prev="$a"
    done
    if [ "$is_probe" = "1" ]; then
      echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
      exit 1
    fi
    printf '%s\n' '{{"type":"thread.started","thread_id":"019b0000-0000-7000-8000-0000000000aa"}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":500,"cached_input_tokens":0,"output_tokens":20}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0 ;;
esac
exit 1
"#,
            mode_file = mode_file.display(),
            exec_log = exec_log.display(),
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        let host_env = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };
        let (resolved_bin, path_env) = resolve_codex_bin(&host_env).unwrap();
        let codex_home = resolve_codex_home();
        let key = CodexCapsCacheKey::for_bin_and_home(&resolved_bin, &codex_home);
        let cache_path = data.join(CODEX_CAPS_CACHE_REL_PATH);
        let noop_spawn = |_| {};

        // 1. Prose ending in false (`some random warning text false`) and truncated tables
        //    MUST fail closed in production `review()` with 0 `codex exec` spawns & no cache write!
        for (seq, mode) in [(1u64, "prose_bool"), (2, "truncated_table")] {
            fs::write(&mode_file, mode).unwrap();
            let res = CodexBackend.review(ReviewRequest {
                env: &host_env,
                conv_dir: &conv_dir,
                run_seq: seq,
                session: None,
                model: None,
                effort: None,
                prompt: "review",
                timeout: Duration::from_secs(5),
                expected_generation: 0,
                on_spawn: &noop_spawn,
            });
            assert!(
                matches!(res, ReviewOutcome::Failed(ref e) if e.kind == ReviewErrorKind::ProcessFailed),
                "mode {mode} must fail closed, got {res:?}"
            );
            assert!(!exec_log.exists(), "mode {mode} must spawn 0 codex exec");
            assert!(!cache_path.exists(), "mode {mode} must not write cache");
        }

        // 2. `doctor(..., true)` with ProbeFailed MUST emit failing checks for skipped live
        //    canaries and execute ZERO `codex exec` live provider calls!
        fs::write(&mode_file, "prose_bool").unwrap();
        let doc_rep = CodexBackend.doctor(&host_env, true);
        assert!(!doc_rep.all_ok());
        for expected_failed in [
            "codex_capabilities",
            "codex_resume_strict_config_canary",
            "codex_mcp_suppression_canary",
            "codex_tool_call_canary",
            "codex_readonly_write_refusal_canary",
            "codex_strict_config_and_schema",
        ] {
            let chk = doc_rep
                .checks
                .iter()
                .find(|c| c.name == expected_failed)
                .unwrap_or_else(|| panic!("missing doctor check {expected_failed}"));
            assert!(
                !chk.ok,
                "doctor check {expected_failed} must fail on ProbeFailed: {}",
                chk.detail
            );
        }
        assert!(
            !exec_log.exists(),
            "doctor on ProbeFailed MUST execute 0 live codex exec calls!"
        );

        // 3. Partial v4 cache JSON missing a capability boolean field MUST be rejected strictly
        //    (never deserializing missing bools as false!) and trigger re-probe / fail closed.
        ensure_private_dir(cache_path.parent().unwrap()).unwrap();
        let partial_v4 = serde_json::json!({
            "version": CODEX_CAPS_CACHE_VERSION,
            "entries": [{
                "key": key,
                "caps": {
                    "version_raw": "codex-cli 0.180.0",
                    "disable_memories": true,
                    "config_memories_overrides": true,
                    "config_include_env_time": true
                    // intentionally missing `disable_multi_agent_v2`!
                }
            }]
        });
        fs::write(
            &cache_path,
            serde_json::to_string_pretty(&partial_v4).unwrap(),
        )
        .unwrap();
        assert!(
            read_codex_caps_cache(&cache_path).entries.is_empty(),
            "partial v4 JSON missing capability boolean must be rejected"
        );
        fs::write(&mode_file, "prose_bool").unwrap();
        let (_, st_partial_fail) =
            load_or_probe_codex_caps_with_status(&data, &resolved_bin, &path_env, &codex_home);
        assert!(
            matches!(st_partial_fail, CapsLoadStatus::ProbeFailed(_)),
            "partial v4 cache must trigger re-probe and fail closed on bad probe"
        );

        // When CLI is healthy, re-probe replaces partial v4 with complete verified v4 cache!
        fs::write(&mode_file, "ok").unwrap();
        let (caps_ok, st_ok) =
            load_or_probe_codex_caps_with_status(&data, &resolved_bin, &path_env, &codex_home);
        assert_eq!(st_ok, CapsLoadStatus::Probed);
        assert!(caps_ok.disable_memories && caps_ok.disable_multi_agent_v2);
        let reloaded = read_codex_caps_cache(&cache_path);
        assert_eq!(reloaded.version, 4);
        assert_eq!(reloaded.entries.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn sf3_2_list_models_double_swap_errors_prespawn_identity_checks_and_concurrent_rmw_contends() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Barrier};

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("codex_home");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();

        let bin_swap = tmp.path().join("fake-codex-double-swap");
        let bin_v2_src = tmp.path().join("fake-codex-v2");
        let bin_v3_src = tmp.path().join("fake-codex-v3");

        let v3_script = r#"#!/bin/sh
# v3 stable binary (distinct file length)
case "$1" in
  --version) echo "codex-cli 0.183.0"; exit 0 ;;
  features) echo "memories stable true"; exit 0 ;;
  debug) echo '{"models":[{"slug":"acme/model-v3","display_name":"V3","supported_reasoning_levels":["high"]}]}'; exit 0 ;;
  exec) echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2; exit 1 ;;
esac
exit 1
"#;
        fs::write(&bin_v3_src, v3_script).unwrap();
        fs::set_permissions(&bin_v3_src, fs::Permissions::from_mode(0o755)).unwrap();

        let v2_script = format!(
            r#"#!/bin/sh
# v2 binary swaps itself to v3 during debug models
case "$1" in
  debug)
    cp "{v3}" "{bin}.next" && chmod 755 "{bin}.next" && mv "{bin}.next" "{bin}"
    echo '{{"models":[{{"slug":"acme/model-v2","display_name":"V2","supported_reasoning_levels":["medium"]}}]}}'
    exit 0 ;;
esac
exit 1
"#,
            v3 = bin_v3_src.display(),
            bin = bin_swap.display()
        );
        fs::write(&bin_v2_src, &v2_script).unwrap();
        fs::set_permissions(&bin_v2_src, fs::Permissions::from_mode(0o755)).unwrap();

        let v1_script = format!(
            r#"#!/bin/sh
case "$1" in
  debug)
    cp "{v2}" "{bin}.next" && chmod 755 "{bin}.next" && mv "{bin}.next" "{bin}"
    echo '{{"models":[{{"slug":"acme/model-v1","display_name":"V1","supported_reasoning_levels":["low"]}}]}}'
    exit 0 ;;
esac
exit 1
"#,
            v2 = bin_v2_src.display(),
            bin = bin_swap.display()
        );
        fs::write(&bin_swap, &v1_script).unwrap();
        fs::set_permissions(&bin_swap, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = crate::config::Config::default();
        cfg.backends.codex.bin = bin_swap.to_string_lossy().into_owned();
        let env_swap = HostEnv {
            data_dir: data.clone(),
            workspace_root: ws.clone(),
            cfg,
        };

        // 1. Two consecutive mid-probe binary swaps MUST return Err (catalog unavailable),
        //    NEVER known-stale Ok(models), and MUST NOT poison models.cache.json!
        let err = CodexBackend
            .list_models(&env_swap)
            .expect_err("2 consecutive binary swaps MUST fail closed with Err");
        assert!(
            err.contains("changed twice") || err.contains("stale catalog"),
            "unexpected error message: {err}"
        );
        assert!(
            read_models_cache(&data.join("backends/codex/models.cache.json"))
                .entries
                .is_empty(),
            "double-swap failure must not cache stale v1 or v2 models"
        );

        // Once stable at v3, `list_models` succeeds and caches v3 cleanly.
        let stable_models = CodexBackend.list_models(&env_swap).unwrap();
        assert_eq!(stable_models.len(), 1);
        assert_eq!(stable_models[0].slug, "acme/model-v3");

        // 2. Pre-spawn identity re-verification detects in-place modification & symlink retargeting!
        let path_env = hydrated_path_env();
        let (_, status_v3, verified_key) =
            load_or_probe_codex_caps_verified(&data, &bin_swap, &path_env, &home);
        assert_eq!(status_v3, CapsLoadStatus::Probed);
        let verified_key = verified_key.expect("verified key expected");
        assert!(verify_codex_identity_before_spawn(&bin_swap, &home, &verified_key).is_ok());

        // Atomic in-place replace invalidates pre-spawn check immediately
        let tmp_new = tmp.path().join("bin_swap_new");
        fs::write(&tmp_new, format!("{v3_script}\n# mutated\n")).unwrap();
        fs::set_permissions(&tmp_new, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&tmp_new, &bin_swap).unwrap();
        assert!(
            verify_codex_identity_before_spawn(&bin_swap, &home, &verified_key).is_err(),
            "in-place binary change after capability verification must fail pre-spawn check"
        );

        // 3. Real multi-threaded concurrent RMW contention on BOTH `models.cache.json` AND
        //    `codex-caps.cache.json` using a Barrier so all 6 threads contend simultaneously!
        let conc_data = tmp.path().join("conc_rmw_data");
        fs::create_dir_all(&conc_data).unwrap();
        let threads = 6usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut bins = Vec::new();
        let mut homes = Vec::new();
        for i in 0..threads {
            let b = tmp.path().join(format!("fake-codex-rmw-{i}"));
            let h = tmp.path().join(format!("rmw-home-{i}"));
            fs::create_dir_all(&h).unwrap();
            let padding = "#".repeat(i + 1);
            let body = format!(
                r#"#!/bin/sh
{padding}
case "$1" in
  --version) echo "codex-cli 0.180.{i}"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-rmw-{i}","display_name":"RMW {i}","supported_reasoning_levels":["high"]}}]}}'
    exit 0 ;;
  exec)
    echo "Error: thread/resume: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1 ;;
esac
exit 1
"#
            );
            fs::write(&b, body).unwrap();
            fs::set_permissions(&b, fs::Permissions::from_mode(0o755)).unwrap();
            bins.push(b);
            homes.push(h);
        }

        let handles: Vec<_> = (0..threads)
            .map(|i| {
                let d = conc_data.clone();
                let w = ws.clone();
                let b = bins[i].clone();
                let h = homes[i].clone();
                let p = path_env.clone();
                let bar = Arc::clone(&barrier);
                thread::spawn(move || {
                    let mut c = crate::config::Config::default();
                    c.backends.codex.bin = b.to_string_lossy().into_owned();
                    let env_i = HostEnv {
                        data_dir: d.clone(),
                        workspace_root: w,
                        cfg: c,
                    };
                    bar.wait();
                    let models = CodexBackend.list_models(&env_i).unwrap();
                    assert_eq!(models[0].slug, format!("acme/model-rmw-{i}"));
                    let (caps, st) = load_or_probe_codex_caps_with_status(&d, &b, &p, &h);
                    assert_eq!(st, CapsLoadStatus::Probed);
                    assert_eq!(caps.version_raw, format!("codex-cli 0.180.{i}"));
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let mcache = read_models_cache(&conc_data.join("backends/codex/models.cache.json"));
        assert_eq!(
            mcache.entries.len(),
            threads,
            "concurrent RMW on models.cache.json must preserve all {threads} distinct entries"
        );
        let ccache = read_codex_caps_cache(&conc_data.join(CODEX_CAPS_CACHE_REL_PATH));
        assert_eq!(ccache.version, CODEX_CAPS_CACHE_VERSION);
        assert_eq!(
            ccache.entries.len(),
            threads,
            "concurrent RMW on codex-caps.cache.json must preserve all {threads} distinct entries"
        );
        for (i, bin_i) in bins.iter().enumerate() {
            let mut c = crate::config::Config::default();
            c.backends.codex.bin = bin_i.to_string_lossy().into_owned();
            let env_i = HostEnv {
                data_dir: conc_data.clone(),
                workspace_root: ws.clone(),
                cfg: c,
            };
            let cached = CodexBackend.list_models_cached_only(&env_i);
            assert_eq!(cached.len(), 1);
            assert_eq!(cached[0].slug, format!("acme/model-rmw-{i}"));
        }
    }

    #[test]
    fn sf3_4_parse_preempted_stream_telemetry_preserves_usage_and_gaps() {
        let tmp = TempDir::new().unwrap();
        let tid = "019b0000-0000-7000-8000-0000000000d4";
        let prev = SessionHandle {
            backend: "codex".into(),
            session_id: tid.into(),
            raw_cum_input_tokens: 40_000,
            raw_cum_cached_tokens: 25_000,
            raw_cum_output_tokens: 900,
            ..SessionHandle::default()
        };

        // 1. Preempted AFTER `turn.completed` with truncated multi-byte UTF-8 tail
        let p_completed = tmp.path().join("preempted_completed.stdout.jsonl");
        let mut raw = Vec::new();
        raw.extend_from_slice(
            format!(r#"{{"type":"thread.started","thread_id":"{tid}"}}"#).as_bytes(),
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"type":"turn.completed","usage":{"input_tokens":72000,"cached_input_tokens":50000,"output_tokens":1600}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"type":"item.completed","text":""#);
        raw.extend_from_slice(&[0xE4, 0xB8]);
        fs::write(&p_completed, &raw).unwrap();

        let (met1, wm1) = parse_preempted_stream_telemetry(
            &p_completed,
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
        );
        assert!(met1.is_some());
        assert_eq!(met1.unwrap().usage_mode, Some(UsageMode::CumulativeDelta));
        assert_eq!(
            wm1,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: tid.into(),
                raw_cum_input_tokens: 72_000,
                raw_cum_cached_tokens: 50_000,
                raw_cum_output_tokens: 1_600,
            })
        );

        // 2. Preempted AFTER `turn.completed` on a brand-new thread (no prior session)
        let (met2, wm2) =
            parse_preempted_stream_telemetry(&p_completed, SessionMode::Persistent, None, None);
        assert_eq!(met2.unwrap().usage_mode, Some(UsageMode::NewThread));
        assert_eq!(
            wm2,
            Some(SessionWatermarkUpdate::AdvanceRawCumulative {
                session_id: String::new(),
                raw_cum_input_tokens: 72_000,
                raw_cum_cached_tokens: 50_000,
                raw_cum_output_tokens: 1_600,
            })
        );

        // 3. Preempted mid-flight with tool activity before any `turn.completed` -> AccumulateUsageGap
        let p_gap = tmp.path().join("preempted_gap.stdout.jsonl");
        fs::write(
            &p_gap,
            format!(
                "{{\"type\":\"thread.started\",\"thread_id\":\"{tid}\"}}\n\
                 {{\"type\":\"item.started\",\"item\":{{\"id\":\"c1\",\"type\":\"command_execution\"}}}}\n\
                 {{\"type\":\"item.completed\",\"item\":{{\"id\":\"c1\",\"type\":\"command_execution\"}}}}\n"
            ),
        )
        .unwrap();
        let (met3, wm3) = parse_preempted_stream_telemetry(
            &p_gap,
            SessionMode::Persistent,
            Some(&prev),
            Some(tid),
        );
        assert_eq!(met3.unwrap().usage_mode, Some(UsageMode::MissingUsage));
        assert_eq!(
            wm3,
            Some(SessionWatermarkUpdate::AccumulateUsageGap {
                session_id: tid.into(),
                gap_turns: 2,
                gap_reviews: 1,
                gap_tools: 1,
            })
        );

        // 4. Preempted before any stdout activity (missing/empty file) -> (None, None)
        let p_missing = tmp.path().join("does_not_exist.stdout.jsonl");
        assert_eq!(
            parse_preempted_stream_telemetry(
                &p_missing,
                SessionMode::Persistent,
                Some(&prev),
                Some(tid),
            ),
            (None, None)
        );
    }
}
