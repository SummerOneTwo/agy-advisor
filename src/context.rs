use std::fs;
use std::path::{Path, PathBuf};

use globset::GlobSet;

use crate::safety;

const MAX_PROJECT_CONTEXT_BYTES: usize = 12 * 1024;
const MAX_WATCHDOG_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Default)]
pub struct LoadedContext {
    pub project_context: String,
    pub watchdog: String,
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(safety::truncate_utf8(trimmed, max_bytes).to_string())
}

/// Expand `@relative/path` directives inside `WATCHDOG.md`.
/// When `confine_root` is `Some(ws_root)`, canonicalized targets MUST stay strictly inside `ws_root`
/// (blocking `../` and symlink escapes) and MUST NOT match sensitive path globs.
fn expand_watchdog_content(
    raw: &str,
    base_dir: &Path,
    confine_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> String {
    let canon_root: Option<PathBuf> = confine_root.and_then(|r| fs::canonicalize(r).ok());
    let mut out = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rel) = trimmed.strip_prefix('@') {
            let rel = rel.trim();
            if rel.is_empty() || rel.contains('\0') {
                continue;
            }
            let candidate = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                base_dir.join(rel)
            };
            let Ok(canon_target) = fs::canonicalize(&candidate) else {
                out.push_str(&format!("<!-- skipped missing @{} -->\n", rel));
                continue;
            };
            if let Some(ref root) = canon_root
                && !canon_target.starts_with(root)
            {
                out.push_str(&format!(
                    "<!-- blocked @{} (outside workspace root) -->\n",
                    rel
                ));
                continue;
            }
            if safety::is_sensitive_path(&canon_target.to_string_lossy(), redact_globs) {
                out.push_str(&format!("<!-- redacted @{} (sensitive path) -->\n", rel));
                continue;
            }
            if let Ok(imported) = fs::read_to_string(&canon_target) {
                out.push_str(&format!("\n--- @{rel} ---\n"));
                out.push_str(safety::truncate_utf8(imported.trim(), 4096));
                out.push('\n');
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Load standing project instructions (`AGENTS.md`, `GEMINI.md`, `.agents/rules/*.md`)
/// and layered `WATCHDOG.md` (global `$PLUGIN_DATA/WATCHDOG.md` + workspace `WATCHDOG.md`).
pub fn load_context(data_dir: &Path, workspace_root: &Path, redact_globs: &GlobSet) -> LoadedContext {
    let mut project_parts: Vec<String> = Vec::new();
    let mut used = 0usize;

    let mut add_project_file = |label: String, path: &Path| {
        if used >= MAX_PROJECT_CONTEXT_BYTES {
            return;
        }
        if safety::is_sensitive_path(&path.to_string_lossy(), redact_globs) {
            return;
        }
        let rem = MAX_PROJECT_CONTEXT_BYTES - used;
        if let Some(body) = read_bounded_file(path, rem) {
            let block = format!("## {label}\n{body}\n");
            used += block.len();
            project_parts.push(block);
        }
    };

    for name in ["AGENTS.md", "GEMINI.md"] {
        let p = workspace_root.join(name);
        if p.is_file() {
            add_project_file(name.to_string(), &p);
        }
    }

    let rules_dir = workspace_root.join(".agents").join("rules");
    if let Ok(entries) = fs::read_dir(&rules_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md"))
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

    let mut watchdog_parts = Vec::new();
    let global_wd = data_dir.join("WATCHDOG.md");
    if let Ok(raw) = fs::read_to_string(&global_wd)
        && !raw.trim().is_empty()
    {
        let expanded = expand_watchdog_content(&raw, data_dir, None, redact_globs);
        watchdog_parts.push(format!("[User WATCHDOG.md]\n{}", expanded.trim()));
    }

    for rel in ["WATCHDOG.md", ".agents/WATCHDOG.md"] {
        let p = workspace_root.join(rel);
        if let Ok(raw) = fs::read_to_string(&p)
            && !raw.trim().is_empty()
        {
            let base = p.parent().unwrap_or(workspace_root);
            let expanded =
                expand_watchdog_content(&raw, base, Some(workspace_root), redact_globs);
            watchdog_parts.push(format!("[Project {rel}]\n{}", expanded.trim()));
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
    fn project_watchdog_blocks_path_traversal_and_sensitive_imports() {
        let data = TempDir::new().unwrap();
        let outer = TempDir::new().unwrap();
        let ws = outer.path().join("repo");
        fs::create_dir_all(&ws).unwrap();

        let outside_secret = outer.path().join("outside.txt");
        fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_REPO").unwrap();
        fs::write(ws.path_if_needed().join(".env"), "DB_PASS=1234567890abcdef1234").unwrap();
        fs::write(ws.join("checklist.md"), "Check error paths!").unwrap();
        fs::write(
            ws.join("WATCHDOG.md"),
            "@../outside.txt\n@.env\n@checklist.md\nAlways check locks.\n",
        )
        .unwrap();

        let globs = safety::build_globset(&default_redact_globs());
        let ctx = load_context(data.path(), &ws, &globs);

        assert!(!ctx.watchdog.contains("TOP_SECRET_OUTSIDE_REPO"));
        assert!(!ctx.watchdog.contains("DB_PASS"));
        assert!(ctx.watchdog.contains("outside workspace root"));
        assert!(ctx.watchdog.contains("sensitive path"));
        assert!(ctx.watchdog.contains("Check error paths!"));
        assert!(ctx.watchdog.contains("Always check locks."));
    }

    trait PathExt {
        fn path_if_needed(&self) -> &Path;
    }
    impl PathExt for PathBuf {
        fn path_if_needed(&self) -> &Path {
            self.as_path()
        }
    }
}
