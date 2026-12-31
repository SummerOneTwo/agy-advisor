use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agy-advisor")
}

// GC checks state.json for conversations and the directory itself for diagnostic bundles.
fn backdate(path: &Path) {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES,
        };
        options
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    options
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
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
    fs::write(
        codex_home.join("agy-advisor.config.toml"),
        "sandbox_mode = \"read-only\"\n",
    )
    .unwrap();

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
        let arr = hj["agy-advisor"][ev]
            .as_array()
            .expect("flat array expected");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["type"], "command");
        assert!(arr[0].get("matcher").is_none());
    }

    // Verify SKILL.md references installed binary path
    let skill =
        fs::read_to_string(plugin_dir.join("skills").join("advisor").join("SKILL.md")).unwrap();
    assert!(skill.contains("ctl <args>"));
    assert!(skill.contains("agy-advisor"));
    assert!(skill.contains("ui,"));
    assert!(data_dir.join("advisor.toml").is_file());
    assert!(data_dir.join("schema").join("notes.schema.json").is_file());

    #[cfg(windows)]
    {
        assert!(
            !stdout.contains(r"\\?\"),
            "install stdout leaked verbatim prefix:\n{stdout}"
        );
        assert!(
            !stdout.contains("skills/advisor/SKILL.md"),
            "install stdout used mixed path separators:\n{stdout}"
        );
        assert!(
            !skill.contains(r"\\?\"),
            "SKILL.md leaked verbatim prefix:\n{skill}"
        );
        let installed_bin = agy_advisor::config::strip_windows_verbatim_prefix(
            &fs::canonicalize(plugin_dir.join("bin").join("agy-advisor.exe")).unwrap(),
        );
        let ps_escaped = installed_bin.to_string_lossy().replace('\'', "''");
        assert!(
            skill.contains(&format!("& '{ps_escaped}' ctl <args>")),
            "expected PowerShell call quoting in SKILL.md, got:\n{skill}"
        );

        let ps_exe = std::env::var_os("SystemRoot")
            .map(|sr| {
                Path::new(&sr)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe")
            })
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from("powershell.exe"));
        let ps_out = Command::new(ps_exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("& '{ps_escaped}' --version"),
            ])
            .output()
            .expect("spawn powershell.exe");
        assert!(
            ps_out.status.success(),
            "PowerShell invocation failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&ps_out.stdout),
            String::from_utf8_lossy(&ps_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&ps_out.stdout).contains("agy-advisor"),
            "unexpected PowerShell --version stdout: {}",
            String::from_utf8_lossy(&ps_out.stdout)
        );
    }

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
    assert!(out.contains("ui            : on [default]"));

    // `ctl --latest ui off / inherit / --global`
    let (ok, _, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "ui", "off"],
        &[],
    );
    assert!(ok, "ctl ui off failed: {err}");
    let (ok, out, _) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok && out.contains("ui            : off [session]"));

    let (ok, _, err) = run_cmd(
        &["ctl", "--data-dir", data_str, "--latest", "ui", "inherit"],
        &[],
    );
    assert!(ok, "ctl ui inherit failed: {err}");
    let (ok, out, _) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok && out.contains("ui            : on [default]"));

    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--latest",
            "ui",
            "off",
            "--global",
        ],
        &[],
    );
    assert!(ok, "ctl ui off --global failed: {err}");
    let (ok, out, _) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok && out.contains("ui            : off [global]"));

    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--latest",
            "ui",
            "inherit",
            "--global",
        ],
        &[],
    );
    assert!(ok, "ctl ui inherit --global failed: {err}");
    let (ok, out, _) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok && out.contains("ui            : on [default]"));

    // `ctl --latest logs` and `--run last-err`
    let (ok, out, err) = run_cmd(&["ctl", "--data-dir", data_str, "--latest", "logs"], &[]);
    assert!(ok, "ctl logs failed: {err}");
    assert!(out.contains("pure_chat_zero_wait"));

    let (ok, out, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--latest",
            "logs",
            "--run",
            "last-err",
        ],
        &[],
    );
    assert!(ok, "ctl logs --run last-err failed: {err}");
    assert!(!out.contains("sk-proj-99998888"));
    assert!(out.contains("[REDACTED:"));

    // `ctl --latest model` & `effort` & `dump raw`
    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--latest",
            "model",
            "script/mock-v1",
        ],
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
    let exported_err = fs::read_to_string(diag_out.join("run/000001-999.err.stderr.log")).unwrap();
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
        &[
            "replay",
            "--transcript",
            tr.to_str().unwrap(),
            "--dry-render",
        ],
        &[],
    );
    assert!(ok, "replay --dry-render failed: {err}");
    assert!(out.contains("2 meaningful steps"));
    assert!(Path::new(&tr).is_file());
}

#[test]
fn replay_step_range_preserves_prefix_pairing_async_state_and_user_workspace() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("user_ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join(".agents")).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    fs::write(
        ws.join(".agents/advisor.toml"),
        "redact_path_globs = [\"*secret_payload*\"]\n",
    )
    .unwrap();
    let keep_file = ws.join("keep_me.txt");
    fs::write(&keep_file, "user workspace must never be deleted").unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    // Step 0..1 are BEFORE --step-range 2..4 (prefix).
    // Step 1 makes 2 parallel tool calls:
    //   call 0 -> step 2: read_file on secret_payload.txt (must be redacted via prefix pairing!)
    //   call 1 -> step 3: invoke_subagent browser (opens pending_async handle!)
    // Step 3 is intentionally written AFTER step 4 (out-of-order GENERIC) to verify no early-exit bug!
    // Step 4 is PLANNER_RESPONSE with no tool calls while browser subagent is still open -> boundary=paused_awaiting_async!
    // Step 5 closes the subagent AFTER the range.
    fs::write(
        &tr,
        concat!(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck page\n</USER_REQUEST>"}"#,
            "\n",
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"secret_payload.txt\""}},{"name":"invoke_subagent","args":{"TypeName":"\"browser\"","Role":"\"Browser Checker\""}}]}"#,
            "\n",
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"SUPER_SECRET_PAYLOAD_SHOULD_NOT_LEAK"}"#,
            "\n",
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting for the browser subagent to finish."}"#,
            "\n",
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","content":"{\"conversationId\":\"sub-replay-1\"}"}"#,
            "\n",
            r#"{"step_index":5,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=sub-replay-1 content=Subagent completed"}"#,
            "\n",
            r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Now all done."}"#,
            "\n"
        ),
    )
    .unwrap();

    let env_pairs = [("PLUGIN_DATA", data.to_str().unwrap())];

    let (ok, out, err) = run_cmd(
        &[
            "replay",
            "--transcript",
            tr.to_str().unwrap(),
            "--step-range",
            "2..4",
            "--workspace",
            ws.to_str().unwrap(),
            "--dry-render",
        ],
        &env_pairs,
    );
    assert!(ok, "replay --step-range --dry-render failed: {err}");
    assert!(
        out.contains("boundary=paused_awaiting_async"),
        "expected paused_awaiting_async boundary from prefix invoke_subagent, got:\n{out}"
    );
    assert!(
        !out.contains("SUPER_SECRET_PAYLOAD_SHOULD_NOT_LEAK"),
        "prefix pairing + workspace redact_path_globs must redact step 2:\n{out}"
    );
    assert!(
        out.contains("[redacted: sensitive path]"),
        "expected sensitive path marker in step 2:\n{out}"
    );
    assert!(
        out.contains("sub-replay-1"),
        "out-of-order GENERIC step 3 after step 4 must still be rendered:\n{out}"
    );
    assert!(
        !out.contains("Now all done."),
        "step 6 past --step-range end must not be rendered:\n{out}"
    );
    assert!(
        keep_file.is_file(),
        "user --workspace directory and files MUST survive replay dry-render intact!"
    );

    // Also run live replay with deterministic script backend against --workspace and verify ws survives!
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"notes":[{"severity":"concern","note":"Replay script check"}]}]}"#,
    )
    .unwrap();
    let (ok_live, out_live, err_live) = run_cmd(
        &[
            "replay",
            "--transcript",
            tr.to_str().unwrap(),
            "--step-range",
            "5..6",
            "--workspace",
            ws.to_str().unwrap(),
            "--backend",
            "script",
        ],
        &[
            ("PLUGIN_DATA", data.to_str().unwrap()),
            ("AGY_ADVISOR_SCRIPT_SPEC", spec.to_str().unwrap()),
        ],
    );
    assert!(ok_live, "live replay with --workspace failed: {err_live}");
    assert!(out_live.contains("boundary=final"));
    assert!(out_live.contains("Replay script check"));
    assert!(
        keep_file.is_file(),
        "user --workspace directory and files MUST NEVER be deleted by live replay TempDirGuard!"
    );

    // Invalid flag combinations must fail cleanly
    let (ok_bad1, _, err_bad1) = run_cmd(
        &["replay", "--scan-all-local", "--step-range", "1..5"],
        &env_pairs,
    );
    assert!(!ok_bad1);
    assert!(err_bad1.contains("--scan-all-local"));

    let (ok_bad2, _, err_bad2) = run_cmd(
        &[
            "replay",
            "--transcript",
            tr.to_str().unwrap(),
            "--step-range",
            "10..5",
            "--dry-render",
        ],
        &env_pairs,
    );
    assert!(!ok_bad2);
    assert!(err_bad2.contains("start <= end") || err_bad2.contains("range"));

    let missing_ws = tmp.path().join("does_not_exist");
    let (ok_bad3, _, err_bad3) = run_cmd(
        &[
            "replay",
            "--transcript",
            tr.to_str().unwrap(),
            "--workspace",
            missing_ws.to_str().unwrap(),
            "--dry-render",
        ],
        &env_pairs,
    );
    assert!(!ok_bad3);
    assert!(err_bad3.contains("--workspace"));
}

#[test]
fn cli_help_version_install_disabled_uninstall_guard_and_empty_conv() {
    let (ok_h, out_h, _) = run_cmd(&["--help"], &[]);
    assert!(ok_h, "--help must exit 0");
    assert!(out_h.contains("agy-advisor"));

    let (ok_v, out_v, _) = run_cmd(&["--version"], &[]);
    assert!(ok_v, "--version must exit 0");
    assert!(out_v.contains("agy-advisor"));

    let tmp = TempDir::new().unwrap();
    let plugin_dir = tmp.path().join("plugin_disabled");
    let data_dir = tmp.path().join("data_disabled");
    let codex_home = tmp.path().join("codex_home");
    fs::create_dir_all(&codex_home).unwrap();

    let (ok_i, _, err_i) = run_cmd(
        &[
            "install",
            "--disabled",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(ok_i, "install --disabled failed: {err_i}");

    // plugin.json MUST stick strictly to the 4 official allowlist fields (no `disabled` field!)
    let pj: Value =
        serde_json::from_str(&fs::read_to_string(plugin_dir.join("plugin.json")).unwrap()).unwrap();
    let obj = pj.as_object().unwrap();
    assert_eq!(obj.len(), 4);
    assert!(obj.get("disabled").is_none());

    // `enabled = false` is persisted in advisor.toml instead
    let cfg_text = fs::read_to_string(data_dir.join("advisor.toml")).unwrap();
    let cfg_val: toml::Value = cfg_text.parse().unwrap();
    assert_eq!(cfg_val["enabled"].as_bool(), Some(false));

    // Uninstall MUST refuse a directory that lacks a valid agy-advisor plugin.json marker
    let foreign_dir = tmp.path().join("not_advisor_plugin");
    fs::create_dir_all(&foreign_dir).unwrap();
    fs::write(
        foreign_dir.join("plugin.json"),
        r#"{"name":"other-plugin"}"#,
    )
    .unwrap();
    let (ok_u, _, _) = run_cmd(
        &[
            "uninstall",
            "--plugin-dir",
            foreign_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(!ok_u, "uninstall must refuse non-agy-advisor directory");
    assert!(foreign_dir.exists());

    // Empty `--conv ""` must be rejected cleanly
    let (ok_c, _, _) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--conv",
            "   ",
            "status",
        ],
        &[],
    );
    assert!(!ok_c, "empty --conv must fail");
}

#[test]
fn ctl_diag_scrubs_env_jwt_binary_filters_global_errors_and_dump_raw_works_without_audit() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();

    let conv_id = "conv-diag-target";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    fs::create_dir_all(conv_dir.join("run")).unwrap();
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Non-UTF-8 bytes + OPENAI_API_KEY + bare JWT in stderr.log (with NO advisor.jsonl present!)
    let mut raw_stderr = Vec::new();
    raw_stderr.extend_from_slice(&[0xff, 0xfe, b'\n']);
    raw_stderr.extend_from_slice(
        b"OPENAI_API_KEY=custom_live_secret_9876543210\nbare=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
    );
    fs::write(conv_dir.join("run/000001-42.err.stderr.log"), raw_stderr).unwrap();

    // Global error log containing target conv, global (null), AND an unrelated conv
    fs::write(
        data.join("global-error.jsonl"),
        concat!(
            r#"{"ts_ms":1,"source":"hook","stage":"x","conv_id":"conv-diag-target","error":"target err"}"#,
            "\n",
            r#"{"ts_ms":2,"source":"hook","stage":"x","conv_id":null,"error":"global err"}"#,
            "\n",
            r#"{"ts_ms":3,"source":"hook","stage":"x","conv_id":"other-secret-conv","error":"UNRELATED_LEAK"}"#,
            "\n"
        ),
    )
    .unwrap();

    let data_str = data.to_str().unwrap();

    // `ctl dump raw` MUST still display run/ files even though advisor.jsonl does not exist yet
    let (ok_dump, out_dump, err_dump) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "dump",
            "raw",
        ],
        &[],
    );
    assert!(ok_dump, "ctl dump raw failed: {err_dump}");
    assert!(out_dump.contains("Recent raw backend runs"));
    assert!(out_dump.contains("[REDACTED:"));
    assert!(!out_dump.contains("custom_live_secret_9876543210"));

    // `ctl diag` MUST survive non-UTF-8, scrub env/JWT secrets, and drop unrelated conv errors
    let diag_out = tmp.path().join("diag_out");
    let (ok_diag, _, err_diag) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok_diag, "ctl diag failed: {err_diag}");
    let exp_err = fs::read_to_string(diag_out.join("run/000001-42.err.stderr.log")).unwrap();
    assert!(!exp_err.contains("custom_live_secret_9876543210"));
    assert!(!exp_err.contains("eyJhbGci"));
    assert!(exp_err.contains("[REDACTED:SECRET]"));
    assert!(exp_err.contains("[REDACTED:JWT]"));

    let exp_global = fs::read_to_string(diag_out.join("global-error.jsonl")).unwrap();
    assert!(exp_global.contains("target err"));
    assert!(exp_global.contains("global err"));
    assert!(!exp_global.contains("UNRELATED_LEAK"));
}

#[test]
fn ctl_gc_respects_active_env_conv_skips_symlinks_and_removes_expired_dirs() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("conversations")).unwrap();

    let active_id = "conv-gc-active";
    let expired_id = "conv-gc-expired";
    let active_dir = agy_advisor::state::conversation_dir(&data, active_id);
    let expired_dir = agy_advisor::state::conversation_dir(&data, expired_id);

    let mut st_a = agy_advisor::state::State {
        conv_id: active_id.into(),
        ..Default::default()
    };
    let mut st_e = agy_advisor::state::State {
        conv_id: expired_id.into(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&active_dir, &mut st_a).unwrap();
    agy_advisor::state::persist_state(&expired_dir, &mut st_e).unwrap();

    // Plant a symlink outside conversations/ to ensure list/gc NEVER follow or delete it
    let victim_dir = tmp.path().join("outside_victim");
    fs::create_dir_all(&victim_dir).unwrap();
    let mut st_v = agy_advisor::state::State {
        conv_id: "victim".into(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&victim_dir, &mut st_v).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_dir, data.join("conversations/symlinked_victim")).unwrap();

    // Plant an expired diag bundle too
    let old_diag = data.join("diag/diag-old-1");
    fs::create_dir_all(&old_diag).unwrap();
    fs::write(old_diag.join("doctor.txt"), "old diag").unwrap();

    for dir in [&active_dir, &expired_dir, &victim_dir] {
        backdate(&dir.join("state.json"));
    }
    backdate(&old_diag);

    let (ok, out, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "gc",
            "--days",
            "0",
        ],
        &[("ANTIGRAVITY_CONVERSATION_ID", active_id)],
    );
    assert!(ok, "ctl gc failed: {err}");
    assert!(
        out.contains("removed 1 conversation(s) and 1 diag bundle(s)"),
        "unexpected gc out: {out}"
    );
    assert!(
        active_dir.exists(),
        "active env conversation must be spared"
    );
    assert!(
        !expired_dir.exists(),
        "expired inactive conversation should be removed"
    );
    assert!(!old_diag.exists(), "expired diag bundle should be removed");
    assert!(
        victim_dir.exists(),
        "symlink target must NEVER be touched or deleted"
    );

    // Verify throttled auto-GC runs once, writes .last_gc_ms, and skips immediate second invocation
    let first = agy_advisor::ctl::maybe_run_auto_gc(&data, 14, active_id);
    assert!(first.is_some());
    assert!(data.join(".last_gc_ms").is_file());
    let second = agy_advisor::ctl::maybe_run_auto_gc(&data, 14, active_id);
    assert!(
        second.is_none(),
        "auto-GC must throttle within 12h interval"
    );
}

#[test]
fn ctl_converges_on_antigravity_app_data_dir_without_explicit_data_dir() {
    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("antigravity_app_data");
    let plugin_data = app_data.join("plugin_data/agy-advisor");
    let conv_id = "conv-unified-data-dir";
    let conv_dir = agy_advisor::state::conversation_dir(&plugin_data, conv_id);
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Invoking `ctl list` WITHOUT `--data-dir` and WITHOUT `PLUGIN_DATA` (only `ANTIGRAVITY_APP_DATA_DIR`,
    // exactly like Antigravity's `run_command` shell!) MUST discover `plugin_data/agy-advisor`!
    let mut cmd = Command::new(bin_path());
    cmd.args(["ctl", "list"])
        .env_remove("PLUGIN_DATA")
        .env_remove("AGY_ADVISOR_CHILD")
        .env("ANTIGRAVITY_APP_DATA_DIR", &app_data);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "ctl list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(conv_id),
        "expected ctl list to discover {conv_id} via ANTIGRAVITY_APP_DATA_DIR, got: {stdout}"
    );
}

#[test]
fn ctl_status_cold_cache_zero_write_zero_subprocess_and_ctl_list_ranks_blockers_first() {
    use agy_advisor::config::Severity;
    use agy_advisor::outbox::Outbox;
    use agy_advisor::state::{NoteProvenance, State, conversation_dir, persist_state};

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Configure a poisoned codex binary that creates a trap marker if EVER spawned!
    let trap_marker = tmp.path().join("codex_was_spawned.marker");
    #[cfg(unix)]
    let fake_codex = {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp.path().join("fake-codex");
        fs::write(&p, format!("#!/bin/sh\ntouch {:?}\nexit 99\n", trap_marker)).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(not(unix))]
    let fake_codex = tmp.path().join("nonexistent-codex.exe");

    // Global config uses codex backend + legacy `notify_desktop = true` (must be ignored cleanly!)
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"codex\"\nnotify_desktop = true\n[backends.codex]\nbin = {:?}\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();

    // Conversation A (older mtime): has a live Blocker card
    let conv_blocker = "conv-older-with-blocker";
    let dir_blocker = conversation_dir(&data, conv_blocker);
    let mut st_a = State {
        conv_id: conv_blocker.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        human_turn_seq: 3,
        ..State::default()
    };
    let ob_a = Outbox::new(&dir_blocker);
    ob_a.ensure_dirs().unwrap();
    let blk = Outbox::make_note_with_provenance(
        &mut st_a,
        0,
        12,
        Some(3),
        NoteProvenance::Final,
        Severity::Blocker,
        "Critical missing rollback guard in payment handler".into(),
        true,
    );
    ob_a.enqueue_card(&blk).unwrap();
    persist_state(&dir_blocker, &mut st_a).unwrap();
    backdate(&dir_blocker.join("state.json"));

    // Conversation B (newer mtime): clean, no cards
    let conv_clean = "conv-newer-clean";
    let dir_clean = conversation_dir(&data, conv_clean);
    let mut st_b = State {
        conv_id: conv_clean.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        human_turn_seq: 1,
        ..State::default()
    };
    persist_state(&dir_clean, &mut st_b).unwrap();

    let data_str = data.to_str().unwrap();

    // 1. Cold-cache `ctl status` (both targeted and global fallback) MUST succeed with ZERO
    //    subprocesses spawned and ZERO cache directory/file writes!
    let (ok_s, out_s, err_s) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_blocker,
            "status",
        ],
        &[],
    );
    assert!(ok_s, "ctl status failed: {err_s}");
    assert!(
        out_s.contains("queued_cards  : (1 [BLOCKER] waiting)"),
        "expected Blocker-highlighted queued_cards in status:\n{out_s}"
    );
    assert!(out_s.contains("Critical missing rollback guard"));

    let (ok_g, out_g, err_g) = run_cmd(
        &["ctl", "--data-dir", data_str, "status"],
        &[("ANTIGRAVITY_CONVERSATION_ID", "")],
    );
    assert!(ok_g, "global ctl status failed: {err_g}");
    assert!(out_g.contains("backend : codex"));

    assert!(
        !trap_marker.exists(),
        "cold-cache ctl status MUST NEVER spawn codex debug models!"
    );
    assert!(
        !data.join("backends").exists(),
        "cold-cache ctl status MUST NEVER write models.cache.json or create backends/ dir!"
    );

    // 2. `ctl list --limit 1` ranks Blocker-bearing conversation FIRST before truncation!
    let (ok_l, out_l, err_l) = run_cmd(
        &["ctl", "--data-dir", data_str, "list", "--limit", "1"],
        &[],
    );
    assert!(ok_l, "ctl list failed: {err_l}");
    assert!(
        out_l.contains(conv_blocker) && out_l.contains("[BLOCKER]"),
        "expected older Blocker conv to rank first before --limit 1:\n{out_l}"
    );
    assert!(
        !out_l.contains(conv_clean),
        "limit=1 should show only the top-ranked Blocker conv:\n{out_l}"
    );

    // 3. `ctl --latest status` MUST remain strictly chronological (resolving conv_clean)!
    let (ok_lat, out_lat, err_lat) =
        run_cmd(&["ctl", "--data-dir", data_str, "--latest", "status"], &[]);
    assert!(ok_lat, "ctl --latest status failed: {err_lat}");
    assert!(
        out_lat.contains(conv_clean),
        "--latest must stay chronological and select newest conv:\n{out_lat}"
    );
}

#[cfg(unix)]
#[test]
fn doctor_skip_live_canary_and_diag_run_offline_resume_canary_and_detect_regressions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    let codex_home = tmp.path().join("codex_home");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    fs::write(codex_home.join("config.toml"), "model = \"acme/model-x\"\n").unwrap();

    let fake_codex = tmp.path().join("fake-codex-doc");
    fs::write(
        &fake_codex,
        r#"#!/bin/sh
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  debug)
    echo '{"models":[{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}]}'
    exit 0 ;;
  exec)
    echo "Error: thread/resume: thread/resume failed: no rollout found for thread id 019b1111-2222-7333-8444-555566667777" >&2
    exit 1 ;;
esac
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"codex\"\n[backends.codex]\nbin = {:?}\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();

    // 1. `doctor --skip-live-canary` MUST still run offline `codex_resume_strict_config_canary` and PASS
    let (ok_doc, out_doc, err_doc) = run_cmd(
        &[
            "doctor",
            "--data-dir",
            data.to_str().unwrap(),
            "--skip-live-canary",
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(
        ok_doc,
        "doctor --skip-live-canary failed: {out_doc}\n{err_doc}"
    );
    assert!(
        out_doc
            .lines()
            .any(|l| l.contains("[OK  ]") && l.contains("codex_resume_strict_config_canary")),
        "expected [OK  ] codex_resume_strict_config_canary line in doctor output:\n{out_doc}"
    );
    assert!(
        out_doc
            .lines()
            .any(|l| l.contains("[OK  ]") && l.contains("codex_capabilities")),
        "expected [OK  ] codex_capabilities line in doctor output:\n{out_doc}"
    );
    assert!(data.join("backends/codex-caps.cache.json").is_file());

    // 2. `ctl diag` exports doctor.txt containing `[OK  ] codex_resume_strict_config_canary`
    let conv_id = "conv-diag-resume-canary";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    let diag_out = tmp.path().join("diag_out");
    let (ok_diag, _, err_diag) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_out.to_str().unwrap(),
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(ok_diag, "ctl diag failed: {err_diag}");
    let doctor_txt = fs::read_to_string(diag_out.join("doctor.txt")).unwrap();
    assert!(
        doctor_txt
            .lines()
            .any(|l| l.contains("[OK  ]") && l.contains("codex_resume_strict_config_canary")),
        "expected [OK  ] codex_resume_strict_config_canary line in doctor.txt:\n{doctor_txt}"
    );
    assert!(doctor_txt.contains("— PASS"));

    // 3. Broken fake CLI (unknown feature on resume) MUST FAIL `doctor --skip-live-canary`
    fs::write(
        &fake_codex,
        r#"#!/bin/sh
# different length forces cache invalidation
case "$1" in
  --version) echo "codex-cli 0.180.0"; exit 0 ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0 ;;
  debug)
    echo '{"models":[{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}]}'
    exit 0 ;;
  exec)
    echo "Error: Unknown feature flag: multi_agent_v2" >&2
    exit 1 ;;
esac
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    let (ok_bad, out_bad, _) = run_cmd(
        &[
            "doctor",
            "--data-dir",
            data.to_str().unwrap(),
            "--skip-live-canary",
        ],
        &[("CODEX_HOME", codex_home.to_str().unwrap())],
    );
    assert!(
        !ok_bad,
        "doctor MUST fail when resume canary hits Unknown feature flag:\n{out_bad}"
    );
    assert!(
        out_bad
            .lines()
            .any(|l| l.contains("[FAIL]") && l.contains("codex_resume_strict_config_canary")),
        "expected [FAIL] specifically on codex_resume_strict_config_canary line:\n{out_bad}"
    );
}

#[test]
fn ctl_diag_rescrubs_legacy_tool_ref_sensitive_paths_and_rejects_symlinks_and_non_regular_files() {
    use agy_advisor::state::{State, ToolRef, conversation_dir, persist_state};

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join(".agents")).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    // Workspace additive redact glob that was added AFTER legacy state.json was persisted!
    fs::write(
        ws.join(".agents/advisor.toml"),
        "redact_path_globs = [\"*custom_billing*\"]\n",
    )
    .unwrap();

    let conv_id = "conv-sf11-diag-hardening";
    let conv_dir = conversation_dir(&data, conv_id);
    fs::create_dir_all(conv_dir.join("run")).unwrap();

    let mut st = State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        reconcile_note: Some("token sk-proj-1111222233334444555566667777 leaked".into()),
        ..State::default()
    };
    // Legacy ToolRef entries with sensitive display_path / summary not yet redacted
    st.review_cursor.pairing.insert(
        10,
        ToolRef {
            name: "read_file".into(),
            summary: "cat /repo/.env.production".into(),
            is_sensitive: false,
            display_path: Some("/repo/.env.production".into()),
            line_range: Some("L1-20".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor.pairing.insert(
        11,
        ToolRef {
            name: "edit_file".into(),
            summary: "vault/custom_billing.yaml".into(),
            is_sensitive: false,
            display_path: Some("vault/custom_billing.yaml".into()),
            line_range: Some("L5-15".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor.pairing.insert(
        12,
        ToolRef {
            name: "read_file".into(),
            summary: "leaked/old.pem".into(),
            is_sensitive: true,
            display_path: Some("leaked/old.pem".into()),
            line_range: Some("L1-5".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor.pairing.insert(
        13,
        ToolRef {
            name: "read_file".into(),
            summary: "src/main.rs".into(),
            is_sensitive: false,
            display_path: Some("src/main.rs".into()),
            line_range: Some("L1-50".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor
        .turn_modified_paths
        .insert("src/main.rs".into());
    st.review_cursor
        .turn_modified_paths
        .insert("vault/custom_billing.yaml".into());
    st.review_cursor
        .turn_modified_paths
        .insert(".env.production".into());
    persist_state(&conv_dir, &mut st).unwrap();

    let data_str = data.to_str().unwrap();

    // 1. Happy path: structured JSON re-scrubbing redacts sensitive ToolRefs & turn_modified_paths
    let diag_clean = tmp.path().join("diag_clean");
    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_clean.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok, "ctl diag failed on legacy state: {err}");

    let exported_state_raw = fs::read_to_string(diag_clean.join("state.json")).unwrap();
    assert!(!exported_state_raw.contains(".env.production"));
    assert!(!exported_state_raw.contains("custom_billing.yaml"));
    assert!(!exported_state_raw.contains("leaked/old.pem"));
    assert!(!exported_state_raw.contains("sk-proj-11112222"));

    let exported_json: Value = serde_json::from_str(&exported_state_raw).unwrap();
    let pairing = exported_json["review_cursor"]["pairing"]
        .as_object()
        .unwrap();
    for k in ["10", "11", "12"] {
        let tr = pairing[k].as_object().unwrap();
        assert_eq!(tr["is_sensitive"].as_bool(), Some(true));
        assert_eq!(tr["summary"].as_str(), Some("[redacted: sensitive path]"));
        assert!(tr.get("display_path").is_none());
        assert!(tr.get("line_range").is_none());
    }
    let benign = pairing["13"].as_object().unwrap();
    assert_eq!(benign["is_sensitive"].as_bool(), Some(false));
    assert_eq!(benign["display_path"].as_str(), Some("src/main.rs"));
    assert_eq!(benign["summary"].as_str(), Some("src/main.rs"));
    assert_eq!(benign["line_range"].as_str(), Some("L1-50"));

    let mod_paths: Vec<&str> = exported_json["review_cursor"]["turn_modified_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(mod_paths, vec!["src/main.rs"]);

    // Original state.json on disk must remain untouched (read-only export)
    let orig_raw = fs::read_to_string(conv_dir.join("state.json")).unwrap();
    assert!(orig_raw.contains("custom_billing.yaml"));

    // 2. Non-regular file (directory named `guard.json`) MUST be rejected!
    fs::create_dir_all(conv_dir.join("guard.json")).unwrap();
    let diag_dir_err = tmp.path().join("diag_dir_err");
    let (ok_dir, _, err_dir) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_dir_err.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ok_dir, "ctl diag must reject directory named guard.json");
    assert!(
        err_dir.contains("non-regular file"),
        "expected non-regular file rejection, got: {err_dir}"
    );
    fs::remove_dir_all(conv_dir.join("guard.json")).unwrap();

    // 3. Symlinks (top-level log file, run/ file, and run/ directory) MUST all be rejected without reading!
    #[cfg(unix)]
    {
        let outside_secret = tmp.path().join("outside_secret.txt");
        fs::write(&outside_secret, "OUTSIDE_SECRET_DO_NOT_EXPORT").unwrap();

        // 3a. Symlinked conv_dir/hook.jsonl -> outside_secret.txt
        let hook_link = conv_dir.join("hook.jsonl");
        std::os::unix::fs::symlink(&outside_secret, &hook_link).unwrap();
        let diag_sym1 = tmp.path().join("diag_sym1");
        let (ok_s1, _, err_s1) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_sym1.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ok_s1, "ctl diag must reject symlinked hook.jsonl");
        assert!(err_s1.contains("symlink"), "got: {err_s1}");
        assert!(!diag_sym1.join("hook.jsonl").exists());
        fs::remove_file(&hook_link).unwrap();

        // 3b. Symlinked run/000001-1.err.stderr.log -> outside_secret.txt
        let run_link = conv_dir.join("run/000001-1.err.stderr.log");
        std::os::unix::fs::symlink(&outside_secret, &run_link).unwrap();
        let diag_sym2 = tmp.path().join("diag_sym2");
        let (ok_s2, _, err_s2) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_sym2.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ok_s2, "ctl diag must reject symlinked run/ file");
        assert!(err_s2.contains("symlink"), "got: {err_s2}");
        assert!(!diag_sym2.join("run/000001-1.err.stderr.log").exists());
        fs::remove_file(&run_link).unwrap();

        // 3c. Symlinked conv_dir/run -> outside_dir
        let outside_dir = tmp.path().join("outside_run_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::remove_dir_all(conv_dir.join("run")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, conv_dir.join("run")).unwrap();
        let diag_sym3 = tmp.path().join("diag_sym3");
        let (ok_s3, _, err_s3) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_sym3.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ok_s3, "ctl diag must reject symlinked run/ directory");
        assert!(err_s3.contains("symlink"), "got: {err_s3}");
    }
}

#[test]
fn ctl_diag_refuses_preexisting_symlink_dst_run_and_redacts_workspace_rel_symlink_and_truncated_tool_refs()
 {
    use agy_advisor::state::{State, ToolRef, conversation_dir, persist_state};

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join(".agents")).unwrap();
    fs::create_dir_all(ws.join("vault")).unwrap();
    fs::write(ws.join("vault/keys.txt"), "top secret").unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    // Workspace-relative glob (`vault/**`) that MUST match absolute paths AND symlinks to `vault/`
    fs::write(
        ws.join(".agents/advisor.toml"),
        "redact_path_globs = [\"vault/**\"]\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(ws.join("vault/keys.txt"), ws.join("benign_alias.txt")).unwrap();
    }

    let conv_id = "conv-mfr6-sfr5-diag";
    let conv_dir = conversation_dir(&data, conv_id);
    fs::create_dir_all(conv_dir.join("run")).unwrap();
    fs::write(
        conv_dir.join("run/000001-1.stderr.log"),
        "normal diagnostic line\n",
    )
    .unwrap();

    let abs_vault_file = ws.join("vault/keys.txt").to_string_lossy().into_owned();
    let mut st = State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        ..State::default()
    };
    // 1. Absolute path inside workspace matching workspace-relative glob `vault/**`
    st.review_cursor.pairing.insert(
        20,
        ToolRef {
            name: "read_file".into(),
            summary: abs_vault_file.clone(),
            is_sensitive: false,
            display_path: Some(abs_vault_file.clone()),
            line_range: Some("L1-10".into()),
            is_masking_exempt: true,
            ..ToolRef::default()
        },
    );
    // 2. Explicit `display_path_truncated: true` + `is_masking_exempt: true`
    st.review_cursor.pairing.insert(
        21,
        ToolRef {
            name: "read_file".into(),
            summary: "deep/nested/file_summary".into(),
            is_sensitive: false,
            display_path: Some("deep/nested/file_prefix...".into()),
            display_path_truncated: true,
            line_range: Some("L1-30".into()),
            is_masking_exempt: true,
            ..ToolRef::default()
        },
    );
    // 3. Legacy truncated display_path (`"..."` without `display_path_truncated: true` flag)
    st.review_cursor.pairing.insert(
        22,
        ToolRef {
            name: "read_file".into(),
            summary: "legacy/truncated/summary".into(),
            is_sensitive: false,
            display_path: Some("legacy/long/path/prefix...".into()),
            display_path_truncated: false,
            line_range: Some("L5-25".into()),
            is_masking_exempt: true,
            ..ToolRef::default()
        },
    );
    // 4. Symlink inside workspace (`benign_alias.txt` -> `vault/keys.txt`)
    #[cfg(unix)]
    st.review_cursor.pairing.insert(
        23,
        ToolRef {
            name: "read_file".into(),
            summary: "benign_alias.txt".into(),
            is_sensitive: false,
            display_path: Some("benign_alias.txt".into()),
            line_range: Some("L1-5".into()),
            is_masking_exempt: true,
            ..ToolRef::default()
        },
    );
    // 5. Truly benign non-truncated path MUST remain intact
    st.review_cursor.pairing.insert(
        24,
        ToolRef {
            name: "read_file".into(),
            summary: "src/lib.rs".into(),
            is_sensitive: false,
            display_path: Some("src/lib.rs".into()),
            line_range: Some("L1-40".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor.turn_modified_paths.insert(abs_vault_file);
    st.review_cursor
        .turn_modified_paths
        .insert("legacy/truncated/mod...".into());
    st.review_cursor
        .turn_modified_paths
        .insert("src/lib.rs".into());
    persist_state(&conv_dir, &mut st).unwrap();

    let data_str = data.to_str().unwrap();

    // SF-R5: Verify workspace-relative glob, symlink target, display_path_truncated, and legacy
    // `"..."` truncated ToolRefs are all redacted with all path/exemption fields removed!
    let diag_ok = tmp.path().join("diag_sfr5");
    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_ok.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok, "ctl diag failed: {err}");

    let exported_raw = fs::read_to_string(diag_ok.join("state.json")).unwrap();
    assert!(!exported_raw.contains("vault/keys.txt"));
    assert!(!exported_raw.contains("deep/nested/file_prefix"));
    assert!(!exported_raw.contains("legacy/long/path/prefix"));
    #[cfg(unix)]
    assert!(!exported_raw.contains("benign_alias.txt"));

    let exported: Value = serde_json::from_str(&exported_raw).unwrap();
    let pairing = exported["review_cursor"]["pairing"].as_object().unwrap();
    #[cfg(unix)]
    let redacted_keys = ["20", "21", "22", "23"];
    #[cfg(not(unix))]
    let redacted_keys = ["20", "21", "22"];
    for k in redacted_keys {
        let tr = pairing[k].as_object().unwrap();
        assert_eq!(tr["is_sensitive"].as_bool(), Some(true), "key {k}");
        assert_eq!(
            tr["summary"].as_str(),
            Some("[redacted: sensitive path]"),
            "key {k}"
        );
        assert!(tr.get("display_path").is_none(), "key {k}");
        assert!(tr.get("display_path_truncated").is_none(), "key {k}");
        assert!(tr.get("line_range").is_none(), "key {k}");
        assert!(tr.get("is_masking_exempt").is_none(), "key {k}");
    }
    let benign = pairing["24"].as_object().unwrap();
    assert_eq!(benign["is_sensitive"].as_bool(), Some(false));
    assert_eq!(benign["display_path"].as_str(), Some("src/lib.rs"));

    let mod_paths: Vec<&str> = exported["review_cursor"]["turn_modified_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(mod_paths, vec!["src/lib.rs"]);

    // MF-R6: Pre-existing symlinked `out_dir/run` MUST be refused BEFORE `ensure_private_dir`
    // touches permissions or writes any file outside the output directory!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let outside_dst = tmp.path().join("outside_dst_run");
        fs::create_dir_all(&outside_dst).unwrap();
        fs::set_permissions(&outside_dst, fs::Permissions::from_mode(0o755)).unwrap();

        let diag_pre = tmp.path().join("diag_preexisting_run_symlink");
        fs::create_dir_all(&diag_pre).unwrap();
        std::os::unix::fs::symlink(&outside_dst, diag_pre.join("run")).unwrap();

        let (ok_dst_run, _, err_dst_run) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_pre.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            !ok_dst_run,
            "ctl diag MUST refuse pre-existing symlinked out_dir/run"
        );
        assert!(
            err_dst_run.contains("symlink destination"),
            "expected symlink destination refusal, got: {err_dst_run}"
        );
        assert_eq!(
            fs::read_dir(&outside_dst).unwrap().count(),
            0,
            "no files may be written through symlinked out_dir/run"
        );
        assert_eq!(
            fs::metadata(&outside_dst).unwrap().permissions().mode() & 0o777,
            0o755,
            "ensure_private_dir must NOT modify permissions of symlink target outside out_dir"
        );

        // Pre-existing symlinked top-level `out_dir` MUST also be refused!
        let outside_top = tmp.path().join("outside_top");
        fs::create_dir_all(&outside_top).unwrap();
        let diag_top_link = tmp.path().join("diag_top_symlink");
        std::os::unix::fs::symlink(&outside_top, &diag_top_link).unwrap();
        let (ok_top, _, err_top) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_top_link.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ok_top, "ctl diag MUST refuse symlinked out_dir");
        assert!(err_top.contains("symlink destination"), "got: {err_top}");
        assert_eq!(fs::read_dir(&outside_top).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn mf3_7_gc_refuses_symlinked_trash_diag_and_conversations_roots_leaving_external_targets_untouched()
 {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();

    // 1. Symlinked `.gc-trash` escaping `data_dir` MUST be refused with external dir untouched!
    let data_trash = tmp.path().join("data_trash");
    let external_trash = tmp.path().join("external_trash_victim");
    let external_trash_child = external_trash.join("precious_dir");
    fs::create_dir_all(&data_trash).unwrap();
    fs::create_dir_all(&external_trash_child).unwrap();
    fs::write(external_trash_child.join("keep.txt"), "DO_NOT_DELETE").unwrap();
    symlink(&external_trash, data_trash.join(".gc-trash")).unwrap();

    let (ok_t, _, err_t) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_trash.to_str().unwrap(),
            "gc",
            "--days",
            "0",
        ],
        &[],
    );
    assert!(!ok_t, "gc MUST refuse symlinked .gc-trash root");
    assert!(
        err_t.contains("symlink"),
        "expected symlink refusal for .gc-trash, got: {err_t}"
    );
    assert!(
        external_trash_child.join("keep.txt").is_file(),
        "external target behind symlinked .gc-trash MUST remain untouched"
    );

    // 2. Symlinked `diag` root escaping `data_dir` MUST be refused with external dir untouched!
    let data_diag = tmp.path().join("data_diag");
    let external_diag = tmp.path().join("external_diag_victim");
    let external_diag_bundle = external_diag.join("diag-old-external");
    fs::create_dir_all(&data_diag).unwrap();
    fs::create_dir_all(&external_diag_bundle).unwrap();
    fs::write(external_diag_bundle.join("keep.txt"), "DO_NOT_DELETE").unwrap();
    symlink(&external_diag, data_diag.join("diag")).unwrap();
    backdate(&external_diag_bundle);

    let (ok_d, _, err_d) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_diag.to_str().unwrap(),
            "gc",
            "--days",
            "0",
        ],
        &[],
    );
    assert!(!ok_d, "gc MUST refuse symlinked diag root");
    assert!(
        err_d.contains("symlink"),
        "expected symlink refusal for diag, got: {err_d}"
    );
    assert!(
        external_diag_bundle.join("keep.txt").is_file(),
        "external target behind symlinked diag root MUST remain untouched"
    );

    // 3. Symlinked `conversations` root escaping `data_dir` MUST be refused with external conv untouched!
    let data_convs = tmp.path().join("data_convs");
    let external_convs = tmp.path().join("external_convs_victim");
    let external_conv = external_convs.join("conv-external-victim");
    fs::create_dir_all(&data_convs).unwrap();
    fs::create_dir_all(&external_conv).unwrap();
    let mut st_ext = agy_advisor::state::State {
        conv_id: "conv-external-victim".into(),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&external_conv, &mut st_ext).unwrap();
    symlink(&external_convs, data_convs.join("conversations")).unwrap();
    backdate(&external_conv.join("state.json"));

    let (ok_c, _, err_c) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_convs.to_str().unwrap(),
            "gc",
            "--days",
            "0",
        ],
        &[],
    );
    assert!(!ok_c, "gc MUST refuse symlinked conversations root");
    assert!(
        err_c.contains("symlink"),
        "expected symlink refusal for conversations, got: {err_c}"
    );
    assert!(
        external_conv.join("state.json").is_file(),
        "external target behind symlinked conversations root MUST remain untouched"
    );
}

#[test]
fn mf3_7_and_sf3_9_diag_refuses_overlap_and_symlinks_and_redacts_legacy_no_display_path_and_reverse_symlink()
 {
    use agy_advisor::state::{State, ToolRef, conversation_dir, persist_state};

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join(".agents")).unwrap();
    fs::create_dir_all(ws.join("vault")).unwrap();
    fs::create_dir_all(ws.join("public")).unwrap();
    fs::write(ws.join("public/ok.txt"), "public ok").unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    fs::write(
        ws.join(".agents/advisor.toml"),
        "redact_path_globs = [\"vault/**\"]\n",
    )
    .unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(ws.join("public/ok.txt"), ws.join("vault/link")).unwrap();

    let conv_id = "conv-mf3-7-sf3-9";
    let conv_dir = conversation_dir(&data, conv_id);
    fs::create_dir_all(conv_dir.join("run")).unwrap();
    fs::write(
        conv_dir.join("run/000001-1.stderr.log"),
        "Authorization: Bearer sk-proj-aaaabbbbccccddddeeeeffff1111\n",
    )
    .unwrap();

    let mut st = State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        ..State::default()
    };
    // SF3-9: Legacy ToolRef WITHOUT `display_path` (path-bearing `read_file` with unflagged 80B summary)
    st.review_cursor.pairing.insert(
        30,
        ToolRef {
            name: "read_file".into(),
            summary: "very/deep/nested/folder/name/without/ellipsis/truncated_at_80_bytes_legacy"
                .into(),
            is_sensitive: false,
            display_path: None,
            ..ToolRef::default()
        },
    );
    // SF3-9: Legacy ToolRef WITHOUT `display_path` (non-file tool `run_command` when redact globs active)
    st.review_cursor.pairing.insert(
        31,
        ToolRef {
            name: "run_command".into(),
            summary: "cat some_deep_path_prefix_without_display_path".into(),
            is_sensitive: false,
            display_path: None,
            ..ToolRef::default()
        },
    );
    // MF3-4: Reverse symlink `/ws/vault/link -> /ws/public/ok.txt` must still be redacted by `vault/**`
    #[cfg(unix)]
    {
        let abs_rev_link = ws.join("vault/link").to_string_lossy().into_owned();
        st.review_cursor.pairing.insert(
            32,
            ToolRef {
                name: "read_file".into(),
                summary: abs_rev_link.clone(),
                is_sensitive: false,
                display_path: Some(abs_rev_link.clone()),
                line_range: Some("L1-10".into()),
                ..ToolRef::default()
            },
        );
        st.review_cursor.turn_modified_paths.insert(abs_rev_link);
    }
    // Modern verified safe ToolRef MUST remain intact
    st.review_cursor.pairing.insert(
        33,
        ToolRef {
            name: "read_file".into(),
            summary: "public/ok.txt".into(),
            is_sensitive: false,
            display_path: Some("public/ok.txt".into()),
            line_range: Some("L1-10".into()),
            ..ToolRef::default()
        },
    );
    st.review_cursor
        .turn_modified_paths
        .insert("public/ok.txt".into());
    persist_state(&conv_dir, &mut st).unwrap();

    let data_str = data.to_str().unwrap();

    // 1. MF3-7: `ctl diag --out` colliding with `conv_dir`, inside `conv_dir`, `conversations`,
    //    or `data_dir` MUST be refused without creating subdirectories inside `conv_dir`!
    for bad_out in [
        conv_dir.clone(),
        conv_dir.join("nested_diag_out"),
        data.join("conversations"),
        data.join("conversations/other_out"),
        data.clone(),
    ] {
        let (ok_ov, _, err_ov) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                bad_out.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            !ok_ov,
            "ctl diag MUST refuse overlapping out_dir {}",
            bad_out.display()
        );
        assert!(
            err_ov.contains("overlapping conversation storage"),
            "unexpected overlap error for {}: {err_ov}",
            bad_out.display()
        );
    }
    assert!(
        !conv_dir.join("nested_diag_out").exists(),
        "refused nested out_dir inside conv_dir must not have been created"
    );

    // 2. MF3-7: default `ctl diag` (no `--out`) refuses symlinked `<data_dir>/diag` root,
    //    and explicit `--out` refuses pre-existing symlinked destination file in `out_dir` / `out_dir/run`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_diag_root = tmp.path().join("outside_diag_root");
        fs::create_dir_all(&outside_diag_root).unwrap();
        symlink(&outside_diag_root, data.join("diag")).unwrap();
        let (ok_sym_diag, _, err_sym_diag) = run_cmd(
            &["ctl", "--data-dir", data_str, "--conv", conv_id, "diag"],
            &[],
        );
        assert!(
            !ok_sym_diag,
            "default ctl diag MUST refuse symlinked data_dir/diag root"
        );
        assert!(
            err_sym_diag.contains("symlink"),
            "expected symlink refusal for data_dir/diag, got: {err_sym_diag}"
        );
        assert_eq!(fs::read_dir(&outside_diag_root).unwrap().count(), 0);
        fs::remove_file(data.join("diag")).unwrap();

        // Pre-existing symlinked file inside `out_dir/run` must be refused without modifying target
        let outside_victim_file = tmp.path().join("outside_victim_file.txt");
        fs::write(&outside_victim_file, "ORIGINAL_UNTOUCHED").unwrap();
        let diag_file_link = tmp.path().join("diag_file_link");
        fs::create_dir_all(diag_file_link.join("run")).unwrap();
        symlink(
            &outside_victim_file,
            diag_file_link.join("run/000001-1.stderr.log"),
        )
        .unwrap();
        let (ok_fl, _, err_fl) = run_cmd(
            &[
                "ctl",
                "--data-dir",
                data_str,
                "--conv",
                conv_id,
                "diag",
                "--out",
                diag_file_link.to_str().unwrap(),
            ],
            &[],
        );
        assert!(
            !ok_fl,
            "ctl diag MUST refuse pre-existing symlink file inside out_dir/run"
        );
        assert!(err_fl.contains("symlink destination"), "got: {err_fl}");
        assert_eq!(
            fs::read_to_string(&outside_victim_file).unwrap(),
            "ORIGINAL_UNTOUCHED"
        );
    }

    // 3. Clean dirfd-safe export verifies permissions (0700/0600), scrubbing, SF3-9 legacy
    //    no-`display_path` conservative redaction, and MF3-4 reverse-symlink redaction!
    let diag_ok = tmp.path().join("diag_dirfd_ok");
    let (ok, _, err) = run_cmd(
        &[
            "ctl",
            "--data-dir",
            data_str,
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_ok.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok, "clean ctl diag failed: {err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&diag_ok).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(diag_ok.join("run"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(diag_ok.join("state.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(diag_ok.join("run/000001-1.stderr.log"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let exported_run = fs::read_to_string(diag_ok.join("run/000001-1.stderr.log")).unwrap();
    assert!(!exported_run.contains("sk-proj-aaaabbbb"));
    assert!(exported_run.contains("[REDACTED:"));

    let exported_raw = fs::read_to_string(diag_ok.join("state.json")).unwrap();
    assert!(!exported_raw.contains("truncated_at_80_bytes_legacy"));
    assert!(!exported_raw.contains("some_deep_path_prefix_without_display_path"));
    #[cfg(unix)]
    assert!(!exported_raw.contains("vault/link"));

    let exported: Value = serde_json::from_str(&exported_raw).unwrap();
    let pairing = exported["review_cursor"]["pairing"].as_object().unwrap();
    #[cfg(unix)]
    let redacted_keys = ["30", "31", "32"];
    #[cfg(not(unix))]
    let redacted_keys = ["30", "31"];
    for k in redacted_keys {
        let tr = pairing[k].as_object().unwrap();
        assert_eq!(tr["is_sensitive"].as_bool(), Some(true), "key {k}");
        assert_eq!(
            tr["summary"].as_str(),
            Some("[redacted: sensitive path]"),
            "key {k}"
        );
        assert!(tr.get("display_path").is_none(), "key {k}");
        assert!(tr.get("line_range").is_none(), "key {k}");
    }
    let benign = pairing["33"].as_object().unwrap();
    assert_eq!(benign["is_sensitive"].as_bool(), Some(false));
    assert_eq!(benign["display_path"].as_str(), Some("public/ok.txt"));

    let mod_paths: Vec<&str> = exported["review_cursor"]["turn_modified_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(mod_paths, vec!["public/ok.txt"]);
}
