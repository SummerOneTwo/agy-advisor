use crate::backend::{AdvisorBackend, HostEnv, ModelInfo};
use crate::config::{Config, LoadedConfig};
use crate::state::State;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModelSelection {
    pub model: Option<String>,
    pub model_source: String,
    pub model_fallback_note: Option<String>,
    /// Pre-fallback user/config model intent (e.g. `Some("acme/old")` or `Some("inherit:acme/default")`),
    /// allowing the reviewer to distinguish catalog-availability flapping from explicit model changes (SF5).
    pub requested_model: Option<String>,
    /// True when the winning model tier explicitly opted into `allow_unlisted`.
    pub requested_allow_unlisted: bool,
    pub effort: Option<String>,
    pub effort_source: String,
    pub effort_clamped_from: Option<String>,
    /// Pre-clamping user/config effort intent (e.g. `Some("low")` or `Some("inherit:medium")`),
    /// allowing the reviewer to distinguish transient catalog un-clamping from explicit `ctl effort` changes (SF5).
    pub requested_effort: Option<String>,
    pub context_window: Option<u64>,
    pub catalog_available: bool,
}

fn effort_rung(raw: &str) -> Option<i32> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "no_think" | "nothink" => Some(0),
        "minimal" => Some(1),
        "low" => Some(2),
        "medium" | "med" => Some(3),
        "high" => Some(4),
        "xhigh" | "extra_high" => Some(5),
        "ultra" => Some(6),
        "persistent" | "max" => Some(7),
        _ => None,
    }
}

/// Match or clamp `requested` against a model's published `supported` efforts list (docs/backends.md):
/// 1. Exact case-insensitive match or `off`/`none`/`no_think` equivalence (no clamping).
/// 2. Nearest rung on the 8-rung ladder (`0..=7`), breaking ties toward the higher rung.
pub fn match_or_clamp_effort(requested: &str, supported: &[String]) -> (String, Option<String>) {
    let req_trim = requested.trim();
    if supported.is_empty() {
        return (req_trim.to_string(), None);
    }

    if let Some(exact) = supported.iter().find(|s| s.eq_ignore_ascii_case(req_trim)) {
        return (exact.clone(), None);
    }

    let req_rung = effort_rung(req_trim);
    if req_rung == Some(0)
        && let Some(equiv) = supported.iter().find(|s| effort_rung(s) == Some(0))
    {
        return (equiv.clone(), None);
    }

    if let Some(target_rung) = req_rung {
        let mut best: Option<(&String, i32, i32)> = None;
        for cand in supported {
            let Some(cand_rung) = effort_rung(cand) else {
                continue;
            };
            let dist = (cand_rung - target_rung).abs();
            let replace = match best {
                None => true,
                Some((_, best_dist, best_rung)) => {
                    dist < best_dist || (dist == best_dist && cand_rung > best_rung)
                }
            };
            if replace {
                best = Some((cand, dist, cand_rung));
            }
        }
        if let Some((chosen, _, _)) = best {
            return (chosen.clone(), Some(req_trim.to_string()));
        }
    }

    (req_trim.to_string(), None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TierSetting {
    Unset,
    ExplicitInherit,
    Value(String),
}

fn parse_tier_setting(opt: Option<&String>) -> TierSetting {
    let Some(raw) = opt else {
        return TierSetting::Unset;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        TierSetting::Unset
    } else if trimmed.eq_ignore_ascii_case("inherit") {
        TierSetting::ExplicitInherit
    } else {
        TierSetting::Value(trimmed.to_string())
    }
}

/// Resolve effective `(model, effort)` for `backend` across the 4-tier per-backend hierarchy
/// (`session -> workspace -> global -> inherit`) per docs/backends.md.
///
/// Explicitly setting `"inherit"` in a higher tier (e.g. `/advisor model inherit` at session tier)
/// overrides lower tiers and resolves directly to `backend.current_defaults()`!
pub fn resolve_for_backend(
    backend: &dyn AdvisorBackend,
    env: &HostEnv,
    loaded_cfg: &LoadedConfig,
    state: &State,
) -> ResolvedModelSelection {
    let (catalog, catalog_available) = match backend.list_models(env) {
        Ok(models) if !models.is_empty() => (models, true),
        _ => (Vec::new(), false),
    };
    resolve_for_backend_with_catalog(backend, env, loaded_cfg, state, &catalog, catalog_available)
}

/// Strictly read-only model/effort resolution (zero subprocesses, zero filesystem writes).
/// Used by `ctl status` so cold/stale model caches never spawn `codex debug models` or touch disk.
pub fn resolve_for_backend_readonly(
    backend: &dyn AdvisorBackend,
    env: &HostEnv,
    loaded_cfg: &LoadedConfig,
    state: &State,
) -> ResolvedModelSelection {
    let catalog: Vec<ModelInfo> = backend.list_models_cached_only(env);
    let catalog_available = !catalog.is_empty();
    resolve_for_backend_with_catalog(backend, env, loaded_cfg, state, &catalog, catalog_available)
}

fn resolve_for_backend_with_catalog(
    backend: &dyn AdvisorBackend,
    env: &HostEnv,
    loaded_cfg: &LoadedConfig,
    state: &State,
    catalog: &[ModelInfo],
    catalog_available: bool,
) -> ResolvedModelSelection {
    let bid = backend.id();
    let sess_pref = state.model_overrides.get(bid);

    let (ws_model, ws_effort, ws_unlisted) = loaded_cfg
        .workspace_raw
        .as_ref()
        .map(|t| Config::backend_model_pref_from_table(t, bid))
        .unwrap_or((None, None, None));

    let (gl_model, gl_effort, gl_unlisted) = loaded_cfg
        .global_raw
        .as_ref()
        .map(|t| Config::backend_model_pref_from_table(t, bid))
        .unwrap_or((None, None, None));

    let defaults = backend.current_defaults(env).unwrap_or_default();

    // Determine desired model + source + allow_unlisted (respecting explicit "inherit" override!)
    let inherit_model_intent = || {
        Some(format!(
            "inherit:{}",
            defaults.model.as_deref().unwrap_or("")
        ))
    };
    let (desired_model, model_source, allow_unlisted, requested_model) =
        match parse_tier_setting(sess_pref.and_then(|p| p.model.as_ref())) {
            TierSetting::Value(m) => (
                Some(m.clone()),
                "session".to_string(),
                sess_pref.is_some_and(|p| p.allow_unlisted),
                Some(m),
            ),
            TierSetting::ExplicitInherit => (
                defaults.model.clone(),
                "inherit (session)".to_string(),
                true,
                inherit_model_intent(),
            ),
            TierSetting::Unset => match parse_tier_setting(ws_model.as_ref()) {
                TierSetting::Value(m) => (
                    Some(m.clone()),
                    "workspace".to_string(),
                    ws_unlisted.unwrap_or(false),
                    Some(m),
                ),
                TierSetting::ExplicitInherit => (
                    defaults.model.clone(),
                    "inherit (workspace)".to_string(),
                    true,
                    inherit_model_intent(),
                ),
                TierSetting::Unset => match parse_tier_setting(gl_model.as_ref()) {
                    TierSetting::Value(m) => (
                        Some(m.clone()),
                        "global".to_string(),
                        gl_unlisted.unwrap_or(false),
                        Some(m),
                    ),
                    TierSetting::ExplicitInherit | TierSetting::Unset => (
                        defaults.model.clone(),
                        "inherit".to_string(),
                        true,
                        inherit_model_intent(),
                    ),
                },
            },
        };

    // Validate model against catalog; gracefully fall back to inherit if an old catalog model disappeared
    let mut final_model = desired_model.clone();
    let mut final_model_source = model_source;
    let mut model_fallback_note = None;

    let mut matched_info: Option<&ModelInfo> = final_model
        .as_deref()
        .and_then(|slug| catalog.iter().find(|m| m.slug == slug));

    if matched_info.is_none()
        && !catalog.is_empty()
        && !allow_unlisted
        && !final_model_source.starts_with("inherit")
        && let Some(missing_slug) = desired_model
    {
        model_fallback_note = Some(format!(
            "model '{missing_slug}' not in catalog; fell back to inherit"
        ));
        final_model = defaults.model.clone();
        final_model_source = "inherit (fallback)".to_string();
        matched_info = final_model
            .as_deref()
            .and_then(|slug| catalog.iter().find(|m| m.slug == slug));
    }

    // Determine desired effort + source (respecting explicit "inherit" override!)
    let inherit_effort_intent = || {
        Some(format!(
            "inherit:{}",
            defaults.effort.as_deref().unwrap_or("")
        ))
    };
    let (desired_effort, effort_source, requested_effort) =
        match parse_tier_setting(sess_pref.and_then(|p| p.effort.as_ref())) {
            TierSetting::Value(e) => (Some(e.clone()), "session".to_string(), Some(e)),
            TierSetting::ExplicitInherit => (
                defaults.effort.clone(),
                "inherit (session)".to_string(),
                inherit_effort_intent(),
            ),
            TierSetting::Unset => match parse_tier_setting(ws_effort.as_ref()) {
                TierSetting::Value(e) => (Some(e.clone()), "workspace".to_string(), Some(e)),
                TierSetting::ExplicitInherit => (
                    defaults.effort.clone(),
                    "inherit (workspace)".to_string(),
                    inherit_effort_intent(),
                ),
                TierSetting::Unset => match parse_tier_setting(gl_effort.as_ref()) {
                    TierSetting::Value(e) => (Some(e.clone()), "global".to_string(), Some(e)),
                    TierSetting::ExplicitInherit => (
                        defaults.effort.clone(),
                        "inherit (global)".to_string(),
                        inherit_effort_intent(),
                    ),
                    TierSetting::Unset => {
                        let builtin = Config::backend_default_effort(bid);
                        if builtin.is_empty() || builtin.eq_ignore_ascii_case("inherit") {
                            (
                                defaults.effort.clone(),
                                "inherit".to_string(),
                                inherit_effort_intent(),
                            )
                        } else {
                            (Some(builtin.clone()), "default".to_string(), Some(builtin))
                        }
                    }
                },
            },
        };

    let (final_effort, effort_clamped_from) = match (desired_effort, matched_info) {
        (Some(req), Some(info)) if !info.efforts.is_empty() => {
            let (eff, clamped) = match_or_clamp_effort(&req, &info.efforts);
            (Some(eff), clamped)
        }
        (other, _) => (other, None),
    };

    ResolvedModelSelection {
        model: final_model,
        model_source: final_model_source,
        model_fallback_note,
        requested_model,
        requested_allow_unlisted: allow_unlisted,
        effort: final_effort,
        effort_source,
        effort_clamped_from,
        requested_effort,
        context_window: matched_info.and_then(|i| i.context_window),
        catalog_available,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::script::ScriptBackend;
    use crate::state::ModelPref;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn effort_matching_handles_no_think_aliases_and_ladder_clamping() {
        let supported = vec!["no_think".into(), "high".into(), "ultra".into()];

        assert_eq!(
            match_or_clamp_effort("off", &supported),
            ("no_think".into(), None)
        );
        assert_eq!(
            match_or_clamp_effort("none", &supported),
            ("no_think".into(), None)
        );
        assert_eq!(
            match_or_clamp_effort("ULTRA", &supported),
            ("ultra".into(), None)
        );
        assert_eq!(
            match_or_clamp_effort("medium", &supported),
            ("high".into(), Some("medium".into()))
        );
        assert_eq!(
            match_or_clamp_effort("low", &supported),
            ("high".into(), Some("low".into()))
        );
        assert_eq!(
            match_or_clamp_effort("xhigh", &supported),
            ("ultra".into(), Some("xhigh".into()))
        );
    }

    #[test]
    fn four_tier_resolution_explicit_inherit_and_catalog_fallback() {
        let data = TempDir::new().unwrap();
        let ws = TempDir::new().unwrap();
        fs::write(
            data.path().join("advisor.toml"),
            "[backends.script]\nmodel = \"script/mock-v1\"\neffort = \"ultra\"\n",
        )
        .unwrap();
        fs::create_dir_all(ws.path().join(".agents")).unwrap();
        fs::write(
            ws.path().join(".agents/advisor.toml"),
            "[backends.script]\neffort = \"medium\"\n",
        )
        .unwrap();

        let loaded = Config::load(data.path(), Some(ws.path()));
        let env = HostEnv {
            data_dir: data.path().to_path_buf(),
            workspace_root: ws.path().to_path_buf(),
            cfg: loaded.config.clone(),
        };
        let backend = ScriptBackend;

        // Tier 2 (workspace effort="medium") overrides Tier 3 (global "ultra") and clamps to "high"
        let mut st = State::default();
        let r1 = resolve_for_backend(&backend, &env, &loaded, &st);
        assert_eq!(r1.model.as_deref(), Some("script/mock-v1"));
        assert_eq!(r1.model_source, "global");
        assert_eq!(r1.effort.as_deref(), Some("high"));
        assert_eq!(r1.effort_source, "workspace");
        assert_eq!(r1.effort_clamped_from.as_deref(), Some("medium"));

        // Tier 1 explicit "inherit" MUST override workspace/global!
        st.model_overrides.insert(
            "script".into(),
            ModelPref {
                model: Some("inherit".into()),
                allow_unlisted: false,
                effort: Some("inherit".into()),
            },
        );
        let r2 = resolve_for_backend(&backend, &env, &loaded, &st);
        assert_eq!(r2.model_source, "inherit (session)");
        assert_eq!(r2.effort_source, "inherit (session)");
        assert_eq!(r2.effort.as_deref(), Some("high"));
        assert_eq!(r2.effort_clamped_from, None);

        // Missing catalog model without allow_unlisted falls back cleanly to inherit
        st.model_overrides.insert(
            "script".into(),
            ModelPref {
                model: Some("gone/old-model".into()),
                allow_unlisted: false,
                effort: None,
            },
        );
        let r3 = resolve_for_backend(&backend, &env, &loaded, &st);
        assert_eq!(r3.model_source, "inherit (fallback)");
        assert!(r3.model_fallback_note.is_some());

        // With allow_unlisted = true, custom slug is passed through verbatim
        st.model_overrides.insert(
            "script".into(),
            ModelPref {
                model: Some("custom/unlisted".into()),
                allow_unlisted: true,
                effort: Some("low".into()),
            },
        );
        let r4 = resolve_for_backend(&backend, &env, &loaded, &st);
        assert_eq!(r4.model.as_deref(), Some("custom/unlisted"));
        assert_eq!(r4.model_source, "session");
        assert_eq!(r4.model_fallback_note, None);
    }

    #[test]
    fn codex_default_effort_resolves_to_low_and_respects_explicit_global_inherit() {
        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        fs::create_dir_all(&data).unwrap();

        assert_eq!(Config::backend_default_effort("codex"), "low");
        assert_eq!(Config::backend_default_effort("script"), "inherit");

        let (eff, clamped) = match_or_clamp_effort("low", &["high".to_string()]);
        assert_eq!(eff, "high");
        assert_eq!(clamped.as_deref(), Some("low"));

        fs::write(
            data.join("advisor.toml"),
            "backend = \"script\"\n[backends.script]\neffort = \"inherit\"\n",
        )
        .unwrap();
        let loaded = Config::load(&data, None);
        let env = HostEnv {
            data_dir: data,
            workspace_root: tmp.path().to_path_buf(),
            cfg: loaded.config.clone(),
        };
        let resolved = resolve_for_backend(&ScriptBackend, &env, &loaded, &State::default());
        assert_eq!(resolved.effort_source, "inherit (global)");
        assert!(resolved.catalog_available);
    }

    #[test]
    fn catalog_available_flag_distinguishes_available_from_missing_or_failed_catalog() {
        use crate::backend::{
            BackendCaps, BackendInstall, DoctorReport, ReviewOutcome, ReviewRequest,
        };
        use crate::state::SessionHandle;

        struct FailingCatalogBackend;
        impl AdvisorBackend for FailingCatalogBackend {
            fn id(&self) -> &'static str {
                "codex"
            }
            fn caps(&self) -> BackendCaps {
                BackendCaps {
                    persistent_session: true,
                    structured_output_schema: true,
                    model_switch_on_resume: false,
                    effort_switch_on_resume: false,
                    verification_tools_prompt: "test",
                }
            }
            fn detect(&self, _env: &HostEnv) -> Result<BackendInstall, String> {
                Err("unavailable".into())
            }
            fn list_models(&self, _env: &HostEnv) -> Result<Vec<ModelInfo>, String> {
                Err("transient catalog failure".into())
            }
            fn current_defaults(&self, _env: &HostEnv) -> Result<ModelPref, String> {
                Ok(ModelPref {
                    model: Some("acme/model-x".into()),
                    allow_unlisted: true,
                    effort: Some("medium".into()),
                })
            }
            fn review(&self, _req: ReviewRequest<'_>) -> ReviewOutcome {
                unreachable!()
            }
            fn end_session(&self, _env: &HostEnv, _handle: &SessionHandle) {}
            fn doctor(&self, _env: &HostEnv, _run_live_canary: bool) -> DoctorReport {
                DoctorReport::default()
            }
        }

        let tmp = TempDir::new().unwrap();
        let loaded = Config::load(tmp.path(), None);
        let env = HostEnv {
            data_dir: tmp.path().to_path_buf(),
            workspace_root: tmp.path().to_path_buf(),
            cfg: loaded.config.clone(),
        };
        let resolved =
            resolve_for_backend(&FailingCatalogBackend, &env, &loaded, &State::default());
        assert!(!resolved.catalog_available);
        assert_eq!(resolved.model.as_deref(), Some("acme/model-x"));
        assert_eq!(resolved.effort.as_deref(), Some("low"));
    }
}
