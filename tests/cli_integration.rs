use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agy-advisor")
}

fn run_cmd(args: &[&str], env_pairs: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = Command::new(bin_path());
    cmd.args(args).env_remove("AGY_ADVISOR_CHILD");
    for &(k, v) in env_pairs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn install_and_uninstall_in_isolated_tempdir_writes_valid_flat_hooks_and_manifest() {
    let tmp = TempDir::new().unwrap();
    let plugin_dir = tmp.path().join("plugin");
    let data_dir = tmp.path().join("data");
    let codex_home = tmp.path().join("codex_home");
    fs::create_dir_all(&codex_home).unwrap();
    fs::write(codex_home.join("agy-advisor.config.toml"), "sandbox_mode = \"read-only\"\n").unwrap();

    let (ok, stdout, stderr) = run_cmd(
        &[
            "install",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(ok, "install failed: {stderr}");
    assert!(stdout.contains("Installed agy-advisor plugin"));

    // Verify plugin.json uses only official allowlist fields
    let pj: Value =
        serde_json::from_str(&fs::read_to_string(plugin_dir.join("plugin.json")).unwrap()).unwrap();
    assert_eq!(pj["name"], "agy-advisor");
    assert_eq!(pj["displayName"], "AGY Advisor");
    assert!(pj.get("hooks").is_none());

    // Verify hooks.json uses Flat arrays for PreInvocation, PostInvocation, and Stop
    let hj: Value =
        serde_json::from_str(&fs::read_to_string(plugin_dir.join("hooks.json")).unwrap()).unwrap();
    for ev in ["PreInvocation", "PostInvocation", "Stop"] {
        let arr = hj["agy-advisor"][ev].as_array().expect("flat array expected");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["type"], "command");
        assert!(arr[0].get("matcher").is_none());
    }

    // Verify SKILL.md references installed binary path
    let skill = fs::read_to_string(plugin_dir.join("skills/advisor/SKILL.md")).unwrap();
    assert!(skill.contains("ctl <args>"));
    assert!(skill.contains("agy-advisor"));
    assert!(data_dir.join("advisor.toml").is_file());
    assert!(data_dir.join("schema/notes.schema.json").is_file());

    // Uninstall removes plugin dir and generated codex profile while preserving data_dir
    let (ok2, _, stderr2) = run_cmd(
        &[
            "uninstall",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(ok2, "uninstall failed: {stderr2}");
    assert!(!plugin_dir.exists());
    assert!(!codex_home.join("agy-advisor.config.toml").exists());
    assert!(data_dir.exists());
}

#[test]
fn ctl_lifecycle_logs_dump_raw_and_scrubbed_diag_bundle() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();

    let conv_id = "conv-cli-e2e-1234";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    fs::create_dir_all(conv_dir.join("run")).unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        human_turn_seq: 2,
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Inject a canary secret into run/stderr.log to verify `ctl diag` scrubs it!
    fs::write(
        conv_dir.join("run/000001-999.err.stderr.log"),
        "Authorization: Bearer sk-proj-9999888877776666555544443333\n",
    )
    .unwrap();
    agy_advisor::obs::log_hook(
        &conv_dir,
        &agy_advisor::obs::HookEvent {
            ts_ms: 1000,
            pid: 99,
            hook: "Stop".into(),
            inv: 1,
            turn: 1,
            generation: 0,
            elapsed_ms: 4,
            action: "allow".into(),
            reason: "pure_chat_zero_wait".into(),
            detail: Value::Null,
        },
    );

    let data_str = data.to_str().unwrap();

    // `ctl list`
    let (ok, out, err) = run_cmd(&["ctl", "--data-dir", data_str, "list"], &[]);
    assert!(ok, "ctl list failed: {err}");
    assert!(out.contains(conv_id));

    // `ctl --latest status`
    let (ok, out, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok, "ctl status failed: {err}");
    assert!(out.contains("backend       : script"));

    // `ctl --latest logs` and `--run last-err`
    let (ok, out, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "logs"], &[]);
    assert!(ok, "ctl logs failed: {err}");
    assert!(out.contains("pure_chat_zero_wait"));

    let (ok, out, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "logs", "--run", "last-err"],
        &[],
    );
    assert!(ok, "ctl logs --run last-err failed: {err}");
    assert!(!out.contains("sk-proj-99998888"));
    assert!(out.contains("[REDACTED:"));

    // `ctl --latest model` & `effort` & `dump raw`
    let (ok, _, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "model", "script/mock-v1"],
        &[],
    );
    assert!(ok, "ctl model failed: {err}");
    let (ok, _, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "effort", "ultra"],
        &[],
    );
    assert!(ok, "ctl effort failed: {err}");
    let (ok, _, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "dump", "raw"],
        &[],
    );
    assert!(ok, "ctl dump raw failed: {err}");

    // `ctl --latest diag` MUST scrub injected canary secret in exported run/stderr.log!
    let diag_out = tmp.path().join("diag_bundle");
    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--latest",
            "diag",
            "--out",
            diag_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok, "ctl diag failed: {err}");
    let exported_err =
        fs::read_to_string(diag_out.join("run/000001-999.err.stderr.log")).unwrap();
    assert!(!exported_err.contains("sk-proj-99998888"));
    assert!(exported_err.contains("[REDACTED:"));

    // `ctl --latest off` & `on` & `reset`
    let (ok, _, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "off"], &[]);
    assert!(ok, "ctl off failed: {err}");
    let (ok, _, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "on"], &[]);
    assert!(ok, "ctl on failed: {err}");
    let (ok, _, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "reset"], &[]);
    assert!(ok, "ctl reset failed: {err}");
}

#[test]
fn replay_dry_render_succeeds_on_fixture_transcript() {
    let tmp = TempDir::new().unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    fs::write(
        &tr,
        concat!(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nHello\n</USER_REQUEST>"}"#,
            "\n",
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Hi there"}"#,
            "\n"
        ),
    )
    .unwrap();
    let (ok, out, err) = run_cmd(
        &["replay", "--transcript", tr.to_str().unwrap(), "--dry-render"],
        &[],
    );
    assert!(ok, "replay --dry-render failed: {err}");
    assert!(out.contains("2 meaningful steps"));
    assert!(Path::new(&tr).is_file());
}
