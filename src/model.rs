use crate::backend::{AdvisorBackend, HostEnv, ModelInfo};
use crate::config::{Config, LoadedConfig};
use crate::state::State;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModelSelection {
    pub model: Option<String>,
    pub model_source: String,
    pub model_fallback_note: Option<String>,
    pub effort: Option<String>,
    pub effort_source: String,
    pub effort_clamped_from: Option<String>,
    pub context_window: Option<u64>,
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

/// Match or clamp `requested` against a model's published `supported` efforts list (DESIGN.md §8.2):
/// 1. Exact case-insensitive match or `off`/`none`/`no_think` equivalence (no clamping).
/// 2. Nearest rung on the 8-rung ladder (`0..=7`), breaking ties toward the higher rung.
pub fn match_or_clamp_effort(requested: &str, supported: &[String]) -> (String, Option<String>) {
    let req_trim = requested.trim();
    if supported.is_empty() {
        return (req_trim.to_string(), None);
    }

    // 1. Exact case-insensitive match
    if let Some(exact) = supported
        .iter()
        .find(|s| s.eq_ignore_ascii_case(req_trim))
    {
        return (exact.clone(), None);
    }

    // 2. Equivalence group: off <-> none <-> no_think
    let req_rung = effort_rung(req_trim);
    if req_rung == Some(0)
        && let Some(equiv) = supported.iter().find(|s| effort_rung(s) == Some(0))
    {
        return (equiv.clone(), None);
    }

    // 3. Ordered ladder clamping (ties choose higher rung)
    if let Some(target_rung) = req_rung {
        let mut best: Option<(&String, i32, i32)> = None; // (label, dist, rung)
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

    // Unrecognized effort token: pass through verbatim
    (req_trim.to_string(), None)
}

fn is_explicit_value(opt: Option<&String>) -> Option<&str> {
    opt.map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("inherit"))
}

/// Resolve effective `(model, effort)` for `backend` across the 4-tier per-backend hierarchy
/// (`session -> workspace -> global -> inherit`) per DESIGN.md §8.1–§8.2.
pub fn resolve_for_backend(
    backend: &dyn AdvisorBackend,
    env: &HostEnv,
    loaded_cfg: &LoadedConfig,
    state: &State,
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
    let catalog: Vec<ModelInfo> = backend.list_models(env).unwrap_or_default();

    // Determine desired model + source + allow_unlisted
    let (desired_model, model_source, allow_unlisted) =
        if let Some(m) = is_explicit_value(sess_pref.and_then(|p| p.model.as_ref())) {
            (
                Some(m.to_string()),
                "session".to_string(),
                sess_pref.is_some_and(|p| p.allow_unlisted),
            )
        } else if let Some(m) = is_explicit_value(ws_model.as_ref()) {
            (
                Some(m.to_string()),
                "workspace".to_string(),
                ws_unlisted.unwrap_or(false),
            )
        } else if let Some(m) = is_explicit_value(gl_model.as_ref()) {
            (
                Some(m.to_string()),
                "global".to_string(),
                gl_unlisted.unwrap_or(false),
            )
        } else {
            (defaults.model.clone(), "inherit".to_string(), true)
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
        && final_model_source != "inherit"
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

    // Determine desired effort + source
    let (desired_effort, effort_source) =
        if let Some(e) = is_explicit_value(sess_pref.and_then(|p| p.effort.as_ref())) {
            (Some(e.to_string()), "session".to_string())
        } else if let Some(e) = is_explicit_value(ws_effort.as_ref()) {
            (Some(e.to_string()), "workspace".to_string())
        } else if let Some(e) = is_explicit_value(gl_effort.as_ref()) {
            (Some(e.to_string()), "global".to_string())
        } else {
            (defaults.effort.clone(), "inherit".to_string())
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
        effort: final_effort,
        effort_source,
        effort_clamped_from,
        context_window: matched_info.and_then(|i| i.context_window),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effort_matching_handles_no_think_aliases_and_ladder_clamping() {
        let supported = vec!["no_think".into(), "high".into(), "ultra".into()];

        // Alias equivalence: off -> no_think without clamping
        assert_eq!(
            match_or_clamp_effort("off", &supported),
            ("no_think".into(), None)
        );
        assert_eq!(
            match_or_clamp_effort("none", &supported),
            ("no_think".into(), None)
        );

        // Exact match
        assert_eq!(
            match_or_clamp_effort("ULTRA", &supported),
            ("ultra".into(), None)
        );

        // Ladder clamping: medium(3) is closer to high(4) than no_think(0)
        assert_eq!(
            match_or_clamp_effort("medium", &supported),
            ("high".into(), Some("medium".into()))
        );

        // Tie break: low(2) is equidistant from no_think(0) and high(4) -> picks higher rung ("high")
        assert_eq!(
            match_or_clamp_effort("low", &supported),
            ("high".into(), Some("low".into()))
        );

        // xhigh(5) is equidistant from high(4) and ultra(6) -> picks higher rung ("ultra")
        assert_eq!(
            match_or_clamp_effort("xhigh", &supported),
            ("ultra".into(), Some("xhigh".into()))
        );
    }
}
