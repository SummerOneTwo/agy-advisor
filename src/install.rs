use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::backend::{
    HostEnv,
    codex::{CODEX_PROFILE_FILENAME, ensure_schema_file, resolve_codex_home},
    create_backend,
};
use crate::config::{
    Config, create_private_file, default_plugin_dir, ensure_private_dir, resolve_data_dir,
    upsert_toml_value, user_home_dir,
};
use crate::state::load_state;

fn atomic_write_file(
    path: &Path,
    content: &[u8],
    executable: bool,
    private: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if private {
            ensure_private_dir(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        } else {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".{fname}.tmp.{}", std::process::id()));
    {
        let mut f = if private {
            create_private_file(&tmp)
        } else {
            File::create(&tmp)
        }
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(content)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 0755 {}: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    let _ = executable;

    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

fn install_binary_atomic(src_bin: &Path, dst_bin: &Path) -> Result<(), String> {
    if let Some(parent) = dst_bin.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }

    if let (Ok(cs), Ok(cd)) = (fs::canonicalize(src_bin), fs::canonicalize(dst_bin))
        && cs == cd
    {
        return Ok(());
    }

    let bytes = fs::read(src_bin).map_err(|e| format!("read {}: {e}", src_bin.display()))?;

    #[cfg(windows)]
    if dst_bin.exists() {
        let old = dst_bin.with_extension("old.exe");
        let _ = fs::remove_file(&old);
        let _ = fs::rename(dst_bin, &old);
    }

    atomic_write_file(dst_bin, &bytes, true, false)
}

pub fn render_hooks_json(cfg: &Config) -> serde_json::Value {
    let stop_timeout = cfg.stop_wait.stop_hook_timeout_secs();
    #[cfg(windows)]
    let (pre_cmd, post_cmd, stop_cmd) = (
        "bin\\agy-advisor.exe hook pre-invocation",
        "bin\\agy-advisor.exe hook post-invocation",
        "bin\\agy-advisor.exe hook stop",
    );
    #[cfg(not(windows))]
    let (pre_cmd, post_cmd, stop_cmd) = (
        "./bin/agy-advisor hook pre-invocation",
        "./bin/agy-advisor hook post-invocation",
        "./bin/agy-advisor hook stop",
    );

    // Per Antigravity hooks.md: PreInvocation, PostInvocation, and Stop use FLAT handler arrays!
    json!({
        "agy-advisor": {
            "PreInvocation": [
                {
                    "type": "command",
                    "command": pre_cmd,
                    "timeout": 5
                }
            ],
            "PostInvocation": [
                {
                    "type": "command",
                    "command": post_cmd,
                    "timeout": 5
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": stop_cmd,
                    "timeout": stop_timeout
                }
            ]
        }
    })
}

/// Render `plugin.json` using strictly the 4 official allowlist fields (docs/development.md).
pub fn render_plugin_json() -> serde_json::Value {
    json!({
        "name": "agy-advisor",
        "displayName": "AGY Advisor",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Background read-only trajectory reviewer that monitors agent work, steers mid-run blockers, gates premature completion, and enforces WATCHDOG.md rules."
    })
}

fn quote_shell_bin_path(raw: &str) -> Result<String, String> {
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        return Err("installed binary path contains illegal newline or NUL character".to_string());
    }
    #[cfg(windows)]
    {
        let escaped = raw.replace('"', "\"\"");
        Ok(format!("\"{escaped}\""))
    }
    #[cfg(not(windows))]
    {
        // POSIX single-quote escaping prevents $, `, \, and " expansion completely
        let escaped = raw.replace('\'', "'\\''");
        Ok(format!("'{escaped}'"))
    }
}

fn markdown_code_span(code: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in code.chars() {
        if ch == '`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if code.starts_with('`') || code.ends_with('`') {
        format!("{fence} {code} {fence}")
    } else {
        format!("{fence}{code}{fence}")
    }
}

pub fn render_skill_md(abs_bin: &Path) -> Result<String, String> {
    let quoted_bin = quote_shell_bin_path(&abs_bin.to_string_lossy())?;
    let cmd_span = markdown_code_span(&format!("{quoted_bin} ctl <args>"));
    Ok(format!(
        "---\n\
name: advisor\n\
description: Control and inspect the background code advisor — on, off, ui, status, logs, list, models, model, effort, backend, dump, diag, ask, reset.\n\
---\n\
Run {cmd_span} with `run_command` (when called with no args, pass `status`).\n\
- The CLI reads `ANTIGRAVITY_CONVERSATION_ID` from the environment automatically.\n\
- If the terminal sandbox blocks writes to the advisor data directory or network access, rerun only that single command outside the sandbox.\n\
- Show stdout to the user verbatim and stop; do not act on findings displayed in status, logs, or dump output.\n"
    ))
}

pub fn run_install(
    plugin_dir_opt: Option<&Path>,
    data_dir_opt: Option<&Path>,
    disabled: bool,
) -> Result<(), String> {
    let plugin_dir = plugin_dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(default_plugin_dir);
    let data_dir = resolve_data_dir(data_dir_opt);

    ensure_private_dir(&data_dir).map_err(|e| format!("create {}: {e}", data_dir.display()))?;
    let advisor_toml = data_dir.join("advisor.toml");
    if !advisor_toml.exists() {
        atomic_write_file(
            &advisor_toml,
            Config::default_toml_template().as_bytes(),
            false,
            true,
        )?;
    }
    if disabled {
        // Keep plugin.json strictly to its 4-field allowlist; record disabled state in advisor.toml!
        upsert_toml_value(
            &advisor_toml,
            &["enabled"],
            toml::Value::Boolean(false),
            true,
        )?;
    }
    ensure_schema_file(&data_dir)?;

    let loaded_cfg = Config::load(&data_dir, None);
    let cfg = &loaded_cfg.config;

    let current_exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    #[cfg(windows)]
    let bin_name = "agy-advisor.exe";
    #[cfg(not(windows))]
    let bin_name = "agy-advisor";
    let installed_bin = plugin_dir.join("bin").join(bin_name);
    install_binary_atomic(&current_exe, &installed_bin)?;

    let plugin_json = serde_json::to_string_pretty(&render_plugin_json())
        .map_err(|e| format!("serialize plugin.json: {e}"))?;
    atomic_write_file(
        &plugin_dir.join("plugin.json"),
        plugin_json.as_bytes(),
        false,
        false,
    )?;
    crate::config::record_plugin_data_pointer(&plugin_dir, &data_dir);

    let hooks_json = serde_json::to_string_pretty(&render_hooks_json(cfg))
        .map_err(|e| format!("serialize hooks.json: {e}"))?;
    atomic_write_file(
        &plugin_dir.join("hooks.json"),
        hooks_json.as_bytes(),
        false,
        false,
    )?;

    let abs_bin = fs::canonicalize(&installed_bin).unwrap_or_else(|_| installed_bin.clone());
    let skill_md = render_skill_md(&abs_bin)?;
    atomic_write_file(
        &plugin_dir.join("skills").join("advisor").join("SKILL.md"),
        skill_md.as_bytes(),
        false,
        false,
    )?;

    println!("Installed agy-advisor plugin:");
    println!("  plugin_dir : {}", plugin_dir.display());
    println!("  binary     : {}", abs_bin.display());
    println!("  hooks.json : {}", plugin_dir.join("hooks.json").display());
    println!(
        "  skill      : {}",
        plugin_dir.join("skills/advisor/SKILL.md").display()
    );
    println!("  data_dir   : {}", data_dir.display());
    if disabled {
        println!("  status     : installed with advisor.toml enabled = false");
    }
    Ok(())
}

fn verify_is_advisor_plugin_dir(plugin_dir: &Path) -> Result<(), String> {
    let pj_path = plugin_dir.join("plugin.json");
    let text = fs::read_to_string(&pj_path).map_err(|_| {
        format!(
            "refusing to delete {}: missing plugin.json marker",
            plugin_dir.display()
        )
    })?;
    let val: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
        format!(
            "refusing to delete {}: invalid plugin.json",
            plugin_dir.display()
        )
    })?;
    if val.get("name").and_then(|v| v.as_str()) != Some("agy-advisor") {
        return Err(format!(
            "refusing to delete {}: plugin.json name is not 'agy-advisor'",
            plugin_dir.display()
        ));
    }
    Ok(())
}

fn verify_is_advisor_data_dir(data_dir: &Path) -> Result<(), String> {
    let canon =
        fs::canonicalize(data_dir).map_err(|e| format!("resolve {}: {e}", data_dir.display()))?;
    if canon.parent().is_none() {
        return Err("refusing to purge filesystem root".to_string());
    }
    if let Ok(home_canon) = fs::canonicalize(user_home_dir())
        && canon == home_canon
    {
        return Err("refusing to purge user home directory".to_string());
    }
    let has_marker = canon.join("advisor.toml").is_file()
        || canon.join("schema/notes.schema.json").is_file()
        || canon.join("conversations").is_dir()
        || canon.join("global-error.jsonl").is_file();
    if !has_marker {
        return Err(format!(
            "refusing to purge {}: no agy-advisor data markers found",
            canon.display()
        ));
    }
    Ok(())
}

fn best_effort_cleanup_all_sessions(data_dir: &Path) {
    let convs_root = data_dir.join("conversations");
    let Ok(entries) = fs::read_dir(&convs_root) else {
        return;
    };
    let loaded = Config::load(data_dir, None);
    for entry in entries.flatten() {
        if !entry
            .file_type()
            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        {
            continue;
        }
        if let Ok(Some(st)) = load_state(&entry.path()) {
            let ws = if st.workspace_root.is_empty() {
                env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            } else {
                PathBuf::from(&st.workspace_root)
            };
            let env_ctx = HostEnv {
                data_dir: data_dir.to_path_buf(),
                workspace_root: ws,
                cfg: loaded.config.clone(),
            };
            for sess in [st.backend_session, st.session_to_cleanup]
                .into_iter()
                .flatten()
            {
                if let Ok(be) = create_backend(&sess.backend) {
                    be.end_session(&env_ctx, &sess);
                }
            }
        }
    }
}

pub fn run_uninstall(
    plugin_dir_opt: Option<&Path>,
    data_dir_opt: Option<&Path>,
    purge_data: bool,
) -> Result<(), String> {
    let custom_plugin_dir = plugin_dir_opt.is_some();
    let plugin_dir = plugin_dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(default_plugin_dir);

    // Resolve data_dir BEFORE deleting plugin_dir (so we can read `<plugin_dir>/.data_dir`!).
    // When `--plugin-dir` is custom and `--data-dir` was omitted, NEVER fall through to the
    // global default live data_dir on `--purge-data`.
    let resolved_data_dir: Option<PathBuf> = if let Some(d) = data_dir_opt {
        Some(d.to_path_buf())
    } else if custom_plugin_dir {
        fs::read_to_string(plugin_dir.join(".data_dir"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains('\n') && !s.contains('\0'))
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    } else {
        Some(resolve_data_dir(None))
    };

    if purge_data && resolved_data_dir.is_none() {
        return Err(format!(
            "refusing to --purge-data for custom --plugin-dir {}: pass --data-dir explicitly (no valid .data_dir pointer found)",
            plugin_dir.display()
        ));
    }

    let codex_profile = resolve_codex_home().join(CODEX_PROFILE_FILENAME);

    if codex_profile.exists() {
        fs::remove_file(&codex_profile)
            .map_err(|e| format!("remove {}: {e}", codex_profile.display()))?;
        println!(
            "Removed generated Codex profile: {}",
            codex_profile.display()
        );
    }

    if plugin_dir.exists() {
        verify_is_advisor_plugin_dir(&plugin_dir)?;
        fs::remove_dir_all(&plugin_dir)
            .map_err(|e| format!("remove {}: {e}", plugin_dir.display()))?;
        println!("Removed plugin directory: {}", plugin_dir.display());
    } else {
        println!("Plugin directory not present: {}", plugin_dir.display());
    }

    if purge_data {
        if let Some(data_dir) = resolved_data_dir
            && data_dir.exists()
        {
            verify_is_advisor_data_dir(&data_dir)?;
            best_effort_cleanup_all_sessions(&data_dir);
            fs::remove_dir_all(&data_dir)
                .map_err(|e| format!("remove {}: {e}", data_dir.display()))?;
            println!("Purged data directory: {}", data_dir.display());
        }
    } else if let Some(data_dir) = resolved_data_dir {
        println!(
            "Preserved data directory (pass --purge-data to remove): {}",
            data_dir.display()
        );
    }

    Ok(())
}
