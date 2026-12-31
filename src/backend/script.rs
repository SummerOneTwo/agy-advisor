use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use uuid::Uuid;

use crate::backend::{
    AdvisorBackend, BackendCaps, BackendInstall, DoctorCheck, DoctorReport, HostEnv, ModelInfo,
    ParsedModelOutput, ReviewError, ReviewErrorKind, ReviewOutcome, ReviewRequest, ReviewResponse,
    ReviewUsage,
};
use crate::config::{create_private_file, ensure_private_dir};
use crate::guard::RawAdvisorNote;
use crate::obs;
use crate::state::{ModelPref, SessionHandle, now_ms, read_generation_file};

pub struct ScriptBackend;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ScriptStepSpec {
    delay_ms: u64,
    fail: Option<String>,
    rate_limit: bool,
    context_overflow: bool,
    input_tokens: u64,
    output_tokens: u64,
    readonly_tools: u32,
    retract_ids: Vec<String>,
    notes: Vec<RawAdvisorNote>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ScriptFileSpec {
    responses: Vec<ScriptStepSpec>,
}

fn load_script_spec(env_ctx: &HostEnv) -> Result<ScriptFileSpec, String> {
    let path = env::var("AGY_ADVISOR_SCRIPT_SPEC")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let p = &env_ctx.cfg.backends.script.spec_path;
            (!p.trim().is_empty()).then(|| p.clone())
        })
        .ok_or_else(|| "AGY_ADVISOR_SCRIPT_SPEC not configured".to_string())?;
    let text = fs::read_to_string(&path).map_err(|e| format!("read script spec {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("parse script spec {path}: {e}"))
}

impl AdvisorBackend for ScriptBackend {
    fn id(&self) -> &'static str {
        "script"
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            persistent_session: true,
            structured_output_schema: true,
            model_switch_on_resume: true,
            effort_switch_on_resume: true,
            verification_tools_prompt: "scripted mock tools",
        }
    }

    fn detect(&self, _env: &HostEnv) -> Result<BackendInstall, String> {
        Ok(BackendInstall {
            id: "script".into(),
            resolved_bin: PathBuf::from("builtin://script"),
            version: "1.0.0".into(),
            detail: "deterministic test backend".into(),
        })
    }

    fn list_models(&self, _env: &HostEnv) -> Result<Vec<ModelInfo>, String> {
        Ok(self.list_models_cached_only(_env))
    }

    fn list_models_cached_only(&self, _env: &HostEnv) -> Vec<ModelInfo> {
        vec![ModelInfo {
            slug: "script/mock-v1".into(),
            display_name: "Script Mock v1".into(),
            default_effort: Some("high".into()),
            efforts: vec![
                "no_think".into(),
                "low".into(),
                "high".into(),
                "ultra".into(),
            ],
            context_window: Some(128_000),
        }]
    }

    fn current_defaults(&self, _env: &HostEnv) -> Result<ModelPref, String> {
        Ok(ModelPref {
            model: Some("script/mock-v1".into()),
            allow_unlisted: false,
            effort: Some("high".into()),
        })
    }

    fn review(&self, req: ReviewRequest<'_>) -> ReviewOutcome {
        let t0 = Instant::now();
        let pid = std::process::id();
        let run_prefix = format!("{:06}-{pid}", req.run_seq);
        let run_dir = req.conv_dir.join("run");
        let _ = ensure_private_dir(&run_dir);
        if let Ok(mut f) = create_private_file(&run_dir.join(format!("{run_prefix}.prompt.md"))) {
            let _ = f.write_all(req.prompt.as_bytes());
        }

        let spec = match load_script_spec(req.env) {
            Ok(s) => s,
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

        let idx =
            (req.run_seq.saturating_sub(1) as usize).min(spec.responses.len().saturating_sub(1));
        let step = spec.responses.get(idx).cloned().unwrap_or_default();

        // Simulate realistic work while polling generation barrier and timeout every 20ms
        let target_wait = Duration::from_millis(step.delay_ms);
        let timeout_at = t0 + req.timeout;
        while t0.elapsed() < target_wait {
            if read_generation_file(req.conv_dir).is_some_and(|g| g > req.expected_generation) {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Preempted {
                    run_id: run_prefix,
                    killed_mid_flight: true,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    metrology: None,
                    session_watermark: None,
                };
            }
            if Instant::now() >= timeout_at {
                obs::mark_run_as_fault(&run_dir, &run_prefix);
                return ReviewOutcome::Failed(ReviewError::new(
                    run_prefix,
                    ReviewErrorKind::Timeout,
                    "script backend timed out".into(),
                    t0.elapsed().as_millis() as u64,
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }

        if let Some(err_msg) = step.fail {
            if let Ok(mut f) =
                create_private_file(&run_dir.join(format!("{run_prefix}.stderr.log")))
            {
                let _ = f.write_all(err_msg.as_bytes());
            }
            obs::mark_run_as_fault(&run_dir, &run_prefix);
            let kind = if step.rate_limit {
                ReviewErrorKind::RateLimit
            } else if step.context_overflow {
                ReviewErrorKind::SessionInvalidOrOverflow
            } else {
                ReviewErrorKind::ProcessFailed
            };
            return ReviewOutcome::Failed(ReviewError::new(
                run_prefix,
                kind,
                err_msg,
                t0.elapsed().as_millis() as u64,
            ));
        }

        let output = ParsedModelOutput {
            retract_ids: step.retract_ids,
            notes: step.notes,
        };
        let last_json = serde_json::json!({
            "retract_ids": output.retract_ids,
            "notes": output.notes,
        });
        if let Ok(mut f) = create_private_file(&run_dir.join(format!("{run_prefix}.last.json"))) {
            let _ = f.write_all(last_json.to_string().as_bytes());
        }

        let mut sess = req.session.unwrap_or_else(|| SessionHandle {
            backend: "script".into(),
            session_id: Uuid::new_v4().to_string(),
            model: req.model.clone(),
            effort: req.effort.clone(),
            created_at_ms: now_ms(),
            ..SessionHandle::default()
        });
        sess.model = req.model.clone();
        sess.effort = req.effort.clone();
        sess.reviews = sess.reviews.saturating_add(1);
        sess.last_input_tokens = step.input_tokens;

        ReviewOutcome::Succeeded(ReviewResponse {
            run_id: run_prefix,
            session: Some(sess),
            output,
            usage: ReviewUsage {
                input_tokens: step.input_tokens,
                cached_tokens: 0,
                output_tokens: step.output_tokens,
                readonly_tools: step.readonly_tools,
            },
            metrology: None,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    fn end_session(&self, _env: &HostEnv, _handle: &SessionHandle) {}

    fn doctor(&self, _env: &HostEnv, _run_live_canary: bool) -> DoctorReport {
        DoctorReport {
            backend: "script".into(),
            checks: vec![DoctorCheck {
                name: "script_backend".into(),
                ok: true,
                detail: "deterministic script backend available".into(),
            }],
        }
    }
}
