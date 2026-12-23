use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use globset::GlobSet;

use crate::safety;

const MAX_PROJECT_CONTEXT_BYTES: usize = 12 * 1024;
const MAX_WATCHDOG_BYTES: usize = 8 * 1024;
const MAX_SINGLE_FILE_READ_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub struct LoadedContext {
    pub project_context: String,
    pub watchdog: String,
}

/// Read up to `MAX_SINGLE_FILE_READ_BYTES` from a verified regular file, scrub BEFORE truncating,
/// and return at most `max_bytes` of valid UTF-8 text.
fn read_bounded_scrubbed_file(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_SINGLE_FILE_READ_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    let text = String::from_utf8_lossy(&raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let scrubbed = safety::scrub(trimmed);
    Some(safety::truncate_utf8(&scrubbed, max_bytes).to_string())
}

/// Canonicalize `candidate`, require it to be a regular file, enforce workspace confinement when
/// `canon_ws_root` is provided, and check `is_sensitive_path` on BOTH logical and canonical paths.
fn verify_confined_file(
    candidate: &Path,
    canon_ws_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Result<PathBuf, &'static str> {
    if safety::is_sensitive_path(&candidate.to_string_lossy(), redact_globs) {
        return Err("sensitive path");
    }
    let canon = fs::canonicalize(candidate).map_err(|_| "missing")?;
    if let Some(root) = canon_ws_root
        && !canon.starts_with(root)
    {
        return Err("outside workspace root");
    }
    if safety::is_sensitive_path(&canon.to_string_lossy(), redact_globs) {
        return Err("sensitive path");
    }
    let meta = fs::metadata(&canon).map_err(|_| "missing")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    Ok(canon)
}

fn looks_like_import_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains('\0')
        && !rel.contains(char::is_whitespace)
        && (rel.contains('/') || rel.contains('\\') || rel.contains('.'))
}

/// Expand `@relative/path` directives inside `WATCHDOG.md`:
/// - Ignores lines inside fenced code blocks (`` ``` `` or `~~~`) and non-path `@mentions` (`@Override`).
/// - When `confine_root` is `Some(ws_root)`, **fails closed** if `canonicalize(ws_root)` fails,
///   ensuring untrusted project `WATCHDOG.md` can NEVER escape the repository root.
fn expand_watchdog_content(
    raw: &str,
    base_dir: &Path,
    confine_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> String {
    let canon_root: Result<Option<PathBuf>, ()> = match confine_root {
        Some(r) => match fs::canonicalize(r) {
            Ok(c) => Ok(Some(c)),
            Err(_) => Err(()), // Fail CLOSED!
        },
        None => Ok(None),
    };

    let mut out = String::new();
    let mut in_fence = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if !in_fence
            && let Some(rel) = trimmed.strip_prefix('@')
            && looks_like_import_path(rel.trim())
        {
            let rel = rel.trim();
            let Ok(ref root_opt) = canon_root else {
                out.push_str(&format!(
                    "<!-- blocked @{rel} (workspace root unavailable) -->\n"
                ));
                continue;
            };
            let candidate = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                base_dir.join(rel)
            };
            match verify_confined_file(&candidate, root_opt.as_deref(), redact_globs) {
                Ok(canon_target) => {
                    if let Some(imported) = read_bounded_scrubbed_file(&canon_target, 4096) {
                        out.push_str(&format!("\n--- @{rel} ---\n{imported}\n"));
                    }
                }
                Err(reason) => {
                    out.push_str(&format!("<!-- skipped @{rel} ({reason}) -->\n"));
                }
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Load standing project instructions (`AGENTS.md`, `GEMINI.md`, `.agents/rules/*.md`)
/// and layered `WATCHDOG.md` (global `$PLUGIN_DATA/WATCHDOG.md` + workspace `WATCHDOG.md`).
/// All workspace files are canonicalized and confined strictly within `workspace_root`.
pub fn load_context(
    data_dir: &Path,
    workspace_root: &Path,
    redact_globs: &GlobSet,
) -> LoadedContext {
    load_context_inner(Some(data_dir), workspace_root, redact_globs)
}

/// Load ONLY confined project context (`AGENTS.md`, `GEMINI.md`, `.agents/rules/*.md`, and
/// workspace `WATCHDOG.md`) without the user's global `$PLUGIN_DATA/WATCHDOG.md` (used by
/// offline `replay --workspace` to avoid leaking unrelated global rules into historical replays).
pub fn load_project_only_context(workspace_root: &Path, redact_globs: &GlobSet) -> LoadedContext {
    load_context_inner(None, workspace_root, redact_globs)
}

fn load_context_inner(
    global_data_dir: Option<&Path>,
    workspace_root: &Path,
    redact_globs: &GlobSet,
) -> LoadedContext {
    let canon_ws = fs::canonicalize(workspace_root).ok();

    let mut project_parts: Vec<String> = Vec::new();
    let mut used = 0usize;

    if let Some(ref ws_root) = canon_ws {
        let mut add_project_file = |label: String, path: &Path| {
            if used >= MAX_PROJECT_CONTEXT_BYTES {
                return;
            }
            let Ok(canon) = verify_confined_file(path, Some(ws_root), redact_globs) else {
                return;
            };
            let rem = MAX_PROJECT_CONTEXT_BYTES - used;
            if let Some(body) = read_bounded_scrubbed_file(&canon, rem) {
                let block = format!("## {label}\n{body}\n");
                used += block.len();
                project_parts.push(block);
            }
        };

        for name in ["AGENTS.md", "GEMINI.md"] {
            let p = workspace_root.join(name);
            if p.exists() {
                add_project_file(name.to_string(), &p);
            }
        }

        let rules_dir = workspace_root.join(".agents").join("rules");
        if let Ok(entries) = fs::read_dir(&rules_dir) {
            let mut files: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
                .collect();
            files.sort();
            for f in files {
                let label = f
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| format!(".agents/rules/{n}"))
                    .unwrap_or_else(|| ".agents/rules/rule.md".to_string());
                add_project_file(label, &f);
            }
        }
    }

    let mut watchdog_parts = Vec::new();
    if let Some(data_dir) = global_data_dir {
        let global_wd = data_dir.join("WATCHDOG.md");
        if let Ok(canon) = verify_confined_file(&global_wd, None, redact_globs)
            && let Some(raw) = read_bounded_scrubbed_file(&canon, MAX_WATCHDOG_BYTES)
        {
            let expanded = expand_watchdog_content(&raw, data_dir, None, redact_globs);
            watchdog_parts.push(format!("[User WATCHDOG.md]\n{}", expanded.trim()));
        }
    }

    if let Some(ref ws_root) = canon_ws {
        for rel in ["WATCHDOG.md", ".agents/WATCHDOG.md"] {
            let p = workspace_root.join(rel);
            if let Ok(canon) = verify_confined_file(&p, Some(ws_root), redact_globs)
                && let Some(raw) = read_bounded_scrubbed_file(&canon, MAX_WATCHDOG_BYTES)
            {
                let base = p.parent().unwrap_or(workspace_root);
                let expanded =
                    expand_watchdog_content(&raw, base, Some(workspace_root), redact_globs);
                watchdog_parts.push(format!("[Project {rel}]\n{}", expanded.trim()));
            }
        }
    }

    let project_context = safety::truncate_utf8(
        &safety::scrub(&project_parts.join("\n")),
        MAX_PROJECT_CONTEXT_BYTES,
    )
    .to_string();
    let watchdog = safety::truncate_utf8(
        &safety::scrub(&watchdog_parts.join("\n\n")),
        MAX_WATCHDOG_BYTES,
    )
    .to_string();

    LoadedContext {
        project_context,
        watchdog,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_redact_globs;
    use tempfile::TempDir;

    #[test]
    fn project_watchdog_blocks_traversal_symlinks_missing_root_and_preserves_code_fences() {
        let data = TempDir::new().unwrap();
        let outer = TempDir::new().unwrap();
        let ws = outer.path().join("repo");
        fs::create_dir_all(ws.join(".agents/rules")).unwrap();

        let outside_secret = outer.path().join("outside.txt");
        fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_REPO").unwrap();
        fs::write(ws.join(".env"), "DB_PASS=1234567890abcdef1234").unwrap();
        fs::write(ws.join("checklist.md"), "Check error paths!").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlink inside .agents/rules pointing outside repo MUST be rejected
            symlink(&outside_secret, ws.join(".agents/rules/evil.md")).unwrap();
            // Symlink WATCHDOG.md pointing to .env MUST be rejected
            symlink(ws.join(".env"), ws.join(".agents/WATCHDOG.md")).unwrap();
        }

        fs::write(
            ws.join("WATCHDOG.md"),
            "@../outside.txt\n@.env\n@checklist.md\n@Override\n```java\n@path/inside/fence.md\n```\nAlways check locks.\n",
        )
        .unwrap();

        let globs = safety::build_globset(&default_redact_globs());
        let ctx = load_context(data.path(), &ws, &globs);

        assert!(!ctx.project_context.contains("TOP_SECRET_OUTSIDE_REPO"));
        assert!(!ctx.watchdog.contains("TOP_SECRET_OUTSIDE_REPO"));
        assert!(!ctx.watchdog.contains("DB_PASS"));
        assert!(ctx.watchdog.contains("outside workspace root"));
        assert!(ctx.watchdog.contains("sensitive path"));
        assert!(ctx.watchdog.contains("Check error paths!"));
        assert!(ctx.watchdog.contains("@Override"));
        assert!(ctx.watchdog.contains("@path/inside/fence.md"));
        assert!(ctx.watchdog.contains("Always check locks."));

        // Fail-closed check when confine_root does not exist
        let missing_root = outer.path().join("does-not-exist");
        let blocked = expand_watchdog_content("@/etc/hosts\n", &ws, Some(&missing_root), &globs);
        assert!(blocked.contains("workspace root unavailable"));
    }
}
