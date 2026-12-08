use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::{DoctorCheck, HostEnv, create_backend};
use crate::config::{Config, default_plugin_dir, ensure_private_dir, resolve_data_dir};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullDoctorReport {
    pub overall_ok: bool,
    pub host_checks: Vec<DoctorCheck>,
    pub backend: String,
    pub backend_checks: Vec<DoctorCheck>,
}

pub fn collect_doctor_report(
    plugin_dir_opt: Option<&Path>,
    data_dir_opt: Option<&Path>,
    workspace_root: &Path,
    skip_live_canary: bool,
) -> FullDoctorReport {
    let plugin_dir = plugin_dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(default_plugin_dir);
    let data_dir = resolve_data_dir(data_dir_opt);
    let loaded_cfg = Config::load(&data_dir, Some(workspace_root));
    let cfg = &loaded_cfg.config;

    let mut host_checks = Vec::new();

    // 1. Data directory accessibility with private 0700 perms
    let data_ok = ensure_private_dir(&data_dir).is_ok();
    host_checks.push(DoctorCheck {
        name: "data_dir".into(),
        ok: data_ok,
        detail: format!("{}", data_dir.display()),
    });

    // 2. Global advisor.toml full Config schema validation (not just raw TOML syntax)
    let global_toml = data_dir.join("advisor.toml");
    if global_toml.exists() {
        let parse_res: Result<Config, String> = fs::read_to_string(&global_toml)
            .map_err(|e| format!("read error: {e}"))
            .and_then(|s| toml::from_str::<Config>(&s).map_err(|e| format!("invalid config: {e}")));
        match parse_res {
            Ok(_) => host_checks.push(DoctorCheck {
                name: "global_config_toml".into(),
                ok: true,
                detail: format!("{} (valid schema)", global_toml.display()),
            }),
            Err(e) => host_checks.push(DoctorCheck {
                name: "global_config_toml".into(),
                ok: false,
                detail: format!("{}: {e}", global_toml.display()),
            }),
        }
    } else {
        host_checks.push(DoctorCheck {
            name: "global_config_toml".into(),
            ok: true,
            detail: "using built-in defaults (advisor.toml not yet created)".into(),
        });
    }

    // 3. Plugin bundle inspection
    let hooks_path = plugin_dir.join("hooks.json");
    if hooks_path.exists() {
        let hooks_valid = fs::read_to_string(&hooks_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .is_some_and(|v| {
                v.get("agy-advisor")
                    .and_then(|a| a.get("PreInvocation"))
                    .and_then(|x| x.as_array())
                    .is_some()
                    && v.get("agy-advisor")
                        .and_then(|a| a.get("PostInvocation"))
                        .and_then(|x| x.as_array())
                        .is_some()
                    && v.get("agy-advisor")
                        .and_then(|a| a.get("Stop"))
                        .and_then(|x| x.as_array())
                        .is_some()
            });
        host_checks.push(DoctorCheck {
            name: "plugin_hooks_json".into(),
            ok: hooks_valid,
            detail: if hooks_valid {
                format!("{} (flat arrays verified)", hooks_path.display())
            } else {
                format!(
                    "{} (INVALID schema: expected flat PreInvocation/PostInvocation/Stop arrays)",
                    hooks_path.display()
                )
            },
        });
    } else {
        host_checks.push(DoctorCheck {
            name: "plugin_hooks_json".into(),
            ok: true,
            detail: format!(
                "not installed yet at {} (run `agy-advisor install` when ready)",
                plugin_dir.display()
            ),
        });
    }

    // 4. Privacy disclosure note
    host_checks.push(DoctorCheck {
        name: "reasoning_privacy_setting".into(),
        ok: true,
        detail: if cfg.include_reasoning {
            "include_reasoning=true (primary model thinking is sent to reviewer backend; set include_reasoning=false in advisor.toml to disable)".into()
        } else {
            "include_reasoning=false (primary model thinking excluded)".into()
        },
    });

    // 5. Backend checks (including live read-only & MCP-suppression canary unless skipped)
    let host_env = HostEnv {
        data_dir: data_dir.clone(),
        workspace_root: workspace_root.to_path_buf(),
        cfg: cfg.clone(),
    };
    let (backend_name, backend_checks) = match create_backend(&cfg.backend) {
        Ok(be) => {
            let rep = be.doctor(&host_env, !skip_live_canary);
            (rep.backend, rep.checks)
        }
        Err(e) => (
            cfg.backend.clone(),
            vec![DoctorCheck {
                name: "backend_create".into(),
                ok: false,
                detail: e,
            }],
        ),
    };

    let overall_ok =
        host_checks.iter().all(|c| c.ok) && backend_checks.iter().all(|c| c.ok);

    FullDoctorReport {
        overall_ok,
        host_checks,
        backend: backend_name,
        backend_checks,
    }
}

pub fn format_doctor_report(rep: &FullDoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agy-advisor doctor (backend={}) — {}\n",
        rep.backend,
        if rep.overall_ok { "PASS" } else { "FAIL" }
    ));
    out.push_str("\n[Host & Plugin]\n");
    for c in &rep.host_checks {
        let icon = if c.ok { "OK  " } else { "FAIL" };
        out.push_str(&format!("  [{icon}] {:<36} {}\n", c.name, c.detail));
    }
    out.push_str(&format!("\n[Backend: {}]\n", rep.backend));
    for c in &rep.backend_checks {
        let icon = if c.ok { "OK  " } else { "FAIL" };
        out.push_str(&format!("  [{icon}] {:<36} {}\n", c.name, c.detail));
    }
    out
}

pub fn run_doctor(
    plugin_dir_opt: Option<&Path>,
    data_dir_opt: Option<&Path>,
    skip_live_canary: bool,
) -> Result<(), String> {
    let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let rep = collect_doctor_report(plugin_dir_opt, data_dir_opt, &ws, skip_live_canary);
    print!("{}", format_doctor_report(&rep));
    if rep.overall_ok {
        Ok(())
    } else {
        Err("one or more doctor checks failed".to_string())
    }
}
