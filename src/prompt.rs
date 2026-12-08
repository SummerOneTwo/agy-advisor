use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::context::LoadedContext;
use crate::outbox::SelectedNote;
use crate::safety;
use crate::state::{Receipt, Rewind, State};
use crate::transcript::TranscriptBatch;

pub const SYSTEM_PROMPT_TEMPLATE: &str = include_str!("prompts/system.md");
pub const NOTES_SCHEMA_JSON: &str = include_str!("prompts/notes.schema.json");

pub fn render_system_prompt(
    verification_tools_prompt: &str,
    max_notes: usize,
    ctx: &LoadedContext,
) -> String {
    let project_context_block = if ctx.project_context.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\n<project-context>\nStanding project instructions (AGENTS.md / GEMINI.md / .agents/rules). Binding on the agent: enforce them, flag drift, NEVER advise against them.\n{}\n</project-context>\n",
            ctx.project_context.trim()
        )
    };
    let watchdog_block = if ctx.watchdog.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\nEspecially pay attention to:\n<attention>\n{}\n</attention>\n",
            ctx.watchdog.trim()
        )
    };

    SYSTEM_PROMPT_TEMPLATE
        .replace("{{verification_tools}}", verification_tools_prompt)
        .replace("{{max_notes}}", &max_notes.to_string())
        .replace("{{project_context_block}}", &project_context_block)
        .replace("{{watchdog_block}}", &watchdog_block)
}

/// Capture bounded `git status --porcelain` with a strict 1.5s timeout and `AGY_ADVISOR_CHILD=1`.
pub fn capture_bounded_git_status(workspace_root: &Path) -> Option<String> {
    if !workspace_root.exists() {
        return None;
    }
    let mut child = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(workspace_root)
        .env("AGY_ADVISOR_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let out = child.wait_with_output().ok()?;
                let text = String::from_utf8_lossy(&out.stdout);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return None;
                }
                let scrubbed = safety::scrub(trimmed);
                return Some(safety::truncate_utf8(&scrubbed, 2048).to_string());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

pub struct UpdateRenderInput<'a> {
    pub batch: &'a TranscriptBatch,
    pub is_final: bool,
    pub pending_notes: &'a [SelectedNote],
    pub receipts: &'a [Receipt],
    pub reconcile_note: Option<&'a str>,
    pub rewind: Option<Rewind>,
    pub digest: Option<&'a str>,
    pub ephemeral_prior_notes: &'a [String],
    pub focus: Option<&'a str>,
    pub state: &'a State,
    pub workspace_root: &'a Path,
    pub cfg: &'a Config,
}

pub fn render_update_prompt(input: &UpdateRenderInput<'_>) -> String {
    let mut out = String::new();
    let first_step = if input.batch.first_step >= 0 {
        input.batch.first_step
    } else {
        input.state.branch_max_step.max(0)
    };
    let last_step = input.batch.last_step.max(first_step);

    out.push_str(&format!(
        "### Session update\nturn {} · steps {}–{}\n",
        input.state.human_turn_seq, first_step, last_step
    ));

    if !input.receipts.is_empty() {
        let summary: Vec<String> = input
            .receipts
            .iter()
            .map(|r| match &r.detail {
                Some(d) => format!("{}={}({})@step{}", r.note_id, r.action, d, r.step),
                None => format!("{}={}@step{}", r.note_id, r.action, r.step),
            })
            .collect();
        out.push_str(&format!("[delivery receipts: {}]\n", summary.join(", ")));
    }

    if let Some(note) = input.reconcile_note {
        out.push_str(&format!("[Host note: {}]\n", note));
    }

    if let Some(rw) = input.rewind {
        out.push_str(&format!(
            "[Host note: the user rewound the conversation to step {}; steps ≥ {} you saw earlier were discarded.]\n",
            rw.to_step, rw.to_step
        ));
    }

    if let Some(focus) = input.focus
        && !focus.trim().is_empty()
    {
        out.push_str(&format!(
            "[User requested on-demand review focus: {}]\n",
            safety::scrub(focus.trim())
        ));
    }

    if let Some(digest) = input.digest
        && !digest.trim().is_empty()
    {
        out.push_str("[Context digest — recent session background]\n");
        out.push_str(digest.trim());
        out.push('\n');
    }

    if !input.ephemeral_prior_notes.is_empty() {
        out.push_str("[Previously delivered advice in this session (ephemeral mode memory)]\n");
        for item in input.ephemeral_prior_notes {
            out.push_str(&format!("- {}\n", safety::truncate_utf8(item, 220)));
        }
    }

    if !input.batch.rendered_text.trim().is_empty() {
        out.push('\n');
        out.push_str(input.batch.rendered_text.trim());
        out.push('\n');
    }

    if !input.pending_notes.is_empty() {
        out.push_str("\n[pending deferred notes not yet shown to agent]\n");
        for item in input.pending_notes {
            let ago = input
                .state
                .branch_max_step
                .saturating_sub(item.note.source_step)
                .max(0);
            out.push_str(&format!(
                "- id=\"{}\" ({}, {} steps ago): {}\n",
                item.note.id,
                item.note.severity.as_str(),
                ago,
                item.note.note
            ));
        }
        out.push_str("List ids now fixed or moot in retract_ids.\n");
    }

    if input.is_final {
        if let Some(git_st) = capture_bounded_git_status(input.workspace_root) {
            out.push_str("\n[workspace] git status --porcelain (bounded):\n");
            out.push_str(&git_st);
            out.push('\n');
        }
        out.push_str("---\n[final boundary — agent yielded]\n");
    } else {
        out.push_str("---\n[in progress — more steps follow]\n");
    }

    let _ = input.cfg;
    out
}

pub fn compose_full_prompt(
    include_system: bool,
    verification_tools_prompt: &str,
    ctx: &LoadedContext,
    update_input: &UpdateRenderInput<'_>,
) -> String {
    let update = render_update_prompt(update_input);
    if include_system {
        let sys = render_system_prompt(
            verification_tools_prompt,
            update_input.cfg.max_notes_per_update,
            ctx,
        );
        format!("{sys}\n\n{update}")
    } else {
        update
    }
}
