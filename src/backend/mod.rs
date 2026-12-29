pub mod codex;
pub mod script;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::guard::RawAdvisorNote;
use crate::state::{ModelPref, ProcRef, SessionHandle};

#[derive(Debug, Clone)]
pub struct HostEnv {
    pub data_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub cfg: Config,
}

#[derive(Debug, Clone, Copy)]
pub struct BackendCaps {
    pub persistent_session: bool,
    pub structured_output_schema: bool,
    pub model_switch_on_resume: bool,
    pub effort_switch_on_resume: bool,
    pub verification_tools_prompt: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendInstall {
    pub id: String,
    pub resolved_bin: PathBuf,
    pub version: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub default_effort: Option<String>,
    #[serde(default)]
    pub efforts: Vec<String>,
    #[serde(default)]
    pub context_window: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct ReviewUsage {
    pub input_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
    pub readonly_tools: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedModelOutput {
    #[serde(default)]
    pub retract_ids: Vec<String>,
    /// Required `"notes"` array so `{}` or arbitrary unrelated JSON objects are NEVER
    /// silently misclassified as a clean `notes: []` review!
    pub notes: Vec<RawAdvisorNote>,
}

#[derive(Debug, Clone)]
pub struct ReviewResponse {
    pub run_id: String,
    pub session: Option<SessionHandle>,
    pub output: ParsedModelOutput,
    pub usage: ReviewUsage,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewErrorKind {
    Timeout,
    RateLimit,
    SessionInvalidOrOverflow,
    InvalidOutput,
    ProcessFailed,
}

#[derive(Debug, Clone)]
pub struct ReviewError {
    pub run_id: String,
    pub kind: ReviewErrorKind,
    pub message: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone)]
pub enum ReviewOutcome {
    Succeeded(ReviewResponse),
    Preempted {
        run_id: String,
        killed_mid_flight: bool,
        elapsed_ms: u64,
    },
    Failed(ReviewError),
}

pub struct ReviewRequest<'a> {
    pub env: &'a HostEnv,
    pub conv_dir: &'a Path,
    pub run_seq: u64,
    pub session: Option<SessionHandle>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub prompt: &'a str,
    pub timeout: Duration,
    pub expected_generation: u64,
    pub on_spawn: &'a dyn Fn(ProcRef),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DoctorReport {
    pub backend: String,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn all_ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
}

pub trait AdvisorBackend: Send + Sync {
    fn id(&self) -> &'static str;
    fn caps(&self) -> BackendCaps;
    fn detect(&self, env: &HostEnv) -> Result<BackendInstall, String>;
    fn list_models(&self, env: &HostEnv) -> Result<Vec<ModelInfo>, String>;
    /// Strictly read-only cached model catalog lookup (zero subprocesses, zero filesystem writes).
    fn list_models_cached_only(&self, env: &HostEnv) -> Vec<ModelInfo> {
        let _ = env;
        Vec::new()
    }
    fn current_defaults(&self, env: &HostEnv) -> Result<ModelPref, String>;
    fn review(&self, req: ReviewRequest<'_>) -> ReviewOutcome;
    fn end_session(&self, env: &HostEnv, handle: &SessionHandle);
    fn doctor(&self, env: &HostEnv, run_live_canary: bool) -> DoctorReport;
}

pub fn create_backend(id: &str) -> Result<Box<dyn AdvisorBackend>, String> {
    match id {
        "codex" => Ok(Box::new(codex::CodexBackend)),
        "script" => Ok(Box::new(script::ScriptBackend)),
        other => Err(format!(
            "unsupported advisor backend '{other}' (available now: codex, script)"
        )),
    }
}

/// Extract a trailing JSON object containing `"notes"` from a model message (fallback when
/// a gateway model ignores Strict JSON Schema and wraps JSON in markdown fences or prose).
pub fn parse_model_output_text(raw: &str) -> Result<ParsedModelOutput, String> {
    let trimmed = raw.trim();
    if let Ok(parsed) = serde_json::from_str::<ParsedModelOutput>(trimmed) {
        return Ok(parsed);
    }

    // Try stripping ```json ... ``` code fences
    if let Some(start) = trimmed.rfind("```") {
        let before = &trimmed[..start];
        if let Some(open) = before.rfind("```") {
            let mut inner = &before[open + 3..];
            if let Some(nl) = inner.find('\n') {
                inner = &inner[nl + 1..];
            }
            if let Ok(parsed) = serde_json::from_str::<ParsedModelOutput>(inner.trim()) {
                return Ok(parsed);
            }
        }
    }

    // Scan candidate '}' positions backwards so trailing prose like `fn f() {}` after a valid
    // JSON block cannot shadow the real `{"retract_ids":...,"notes":[...]}` object.
    let bytes = trimmed.as_bytes();
    for (close_idx, &cb) in bytes.iter().enumerate().rev() {
        if cb != b'}' {
            continue;
        }
        for (open_idx, &ob) in bytes[..close_idx].iter().enumerate().rev() {
            if ob == b'{'
                && let Ok(parsed) =
                    serde_json::from_str::<ParsedModelOutput>(&trimmed[open_idx..=close_idx])
            {
                return Ok(parsed);
            }
        }
    }

    Err("output did not contain valid {\"retract_ids\":[...],\"notes\":[...]} JSON".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Severity;

    #[test]
    fn parses_strict_and_fenced_trailing_json_model_output() {
        let strict =
            r#"{"retract_ids":["n_1"],"notes":[{"severity":"blocker","note":"Fix panic"}]}"#;
        let p = parse_model_output_text(strict).unwrap();
        assert_eq!(p.retract_ids, vec!["n_1"]);
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0].severity, Severity::Blocker);

        let fenced = "Here is my review:\n```json\n{\"retract_ids\":[],\"notes\":[{\"severity\":\"concern\",\"note\":\"Check lock\"}]}\n```";
        let p2 = parse_model_output_text(fenced).unwrap();
        assert_eq!(p2.notes.len(), 1);
        assert_eq!(p2.notes[0].severity, Severity::Concern);

        // Unrelated `{}` or error objects MUST be rejected, NOT silently treated as clean `notes: []`!
        assert!(parse_model_output_text("{}").is_err());
        assert!(parse_model_output_text(r#"{"error":"gateway down"}"#).is_err());
        assert!(parse_model_output_text("Check fn foo() {}").is_err());

        // Real JSON followed by prose containing `{}` still extracts the real payload
        let with_trailing_braces = "{\"retract_ids\":[],\"notes\":[{\"severity\":\"blocker\",\"note\":\"Bug\"}]}\nNote: fn f() {}";
        let p3 = parse_model_output_text(with_trailing_braces).unwrap();
        assert_eq!(p3.notes.len(), 1);
    }
}
