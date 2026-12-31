use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agy-advisor")
}

fn append_lines(path: &Path, lines: &[&str]) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for l in lines {
        writeln!(f, "{l}").unwrap();
    }
}

fn run_hook_bin(data_dir: &Path, script_spec: &Path, stage: &str, payload: &Value) -> Value {
    // Isolate the installed Stop timeout and the .data_dir pointer from the host plugin.
    let plugin_root = data_dir.join("plugin");
    if stage == "stop" {
        fs::create_dir_all(&plugin_root).unwrap();
        let config = agy_advisor::config::Config::load(data_dir, None).config;
        let hooks = agy_advisor::install::render_hooks_json(&config);
        fs::write(plugin_root.join("hooks.json"), hooks.to_string()).unwrap();
    }
    let mut child = Command::new(bin_path())
        .args(["hook", stage])
        .env("PLUGIN_ROOT", plugin_root)
        .env("PLUGIN_DATA", data_dir)
        .env("AGY_ADVISOR_SCRIPT_SPEC", script_spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hook {stage} failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid JSON from hook {stage}: '{stdout}' ({e})"))
}

fn assert_zero_wait_without_reviewer(conv_dir: &Path, post_reason: &str, stop_reason: &str) {
    // Process startup and host scheduling are independent of the review wait budget.
    let log = fs::read_to_string(conv_dir.join("hook.jsonl")).unwrap();
    let events: Vec<agy_advisor::obs::HookEvent> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        events.iter().any(|event| {
            event.hook == "PostInvocation"
                && event.action == "no_spawn"
                && event.reason == post_reason
        }),
        "{log}"
    );
    let stop = events
        .iter()
        .find(|event| event.hook == "Stop" && event.action == "allow")
        .unwrap_or_else(|| panic!("missing Stop decision: {log}"));
    assert_eq!(stop.reason, stop_reason);
    assert_eq!(stop.detail["waited_ms"], 0);
    assert_eq!(stop.detail["kick_bg"], false);
    assert!(
        events
            .iter()
            .all(|event| event.reason != "stop_enter_wait" && event.action != "spawn"),
        "{log}"
    );
    assert!(!conv_dir.join("advisor.jsonl").exists());
}

fn dump_conv_diagnostics(data_dir: &Path, conv_dir: &Path) -> String {
    let hook = fs::read_to_string(conv_dir.join("hook.jsonl")).unwrap_or_default();
    let rev = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap_or_default();
    let adv = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap_or_default();
    let gerr = fs::read_to_string(data_dir.join("global-error.jsonl")).unwrap_or_default();
    let run_entries: Vec<String> = fs::read_dir(conv_dir.join("run"))
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    format!(
        "run={run_entries:?}\nhook.jsonl:\n{hook}\nreviewer.jsonl:\n{rev}\nadvisor.jsonl:\n{adv}\nglobal-error.jsonl:\n{gerr}"
    )
}

fn wait_for_review_prompt(data_dir: &Path, conv_dir: &Path, timeout: Duration) {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if let Ok(entries) = fs::read_dir(conv_dir.join("run"))
            && entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(".prompt.md"))
        {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "reviewer never wrote .prompt.md within {timeout:?}:\n{}",
        dump_conv_diagnostics(data_dir, conv_dir)
    );
}

fn wait_until_reviewer_idle(data_dir: &Path, conv_id: &str, timeout: Duration) {
    let conv_dir = agy_advisor::state::conversation_dir(data_dir, conv_id);
    let dl = Instant::now() + timeout;
    while agy_advisor::state::is_reviewer_running(&conv_dir) {
        assert!(
            Instant::now() < dl,
            "reviewer still running after {timeout:?}:\n{}",
            dump_conv_diagnostics(data_dir, &conv_dir)
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn pure_chat_zero_tool_turn_stop_returns_immediately_with_zero_wait() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nstop_wait = \"20s\"\nstop_wait_on = \"tools\"\nreview_pure_chat = false\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[{"delay_ms":2000,"notes":[]}]}"#).unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-pure-chat";

    // PreInvocation(0) on empty/new transcript
    let pre = json!({
        "conversationId": conv_id,
        "workspacePaths": [ws],
        "transcriptPath": tr,
        "cwd": ws,
        "invocationNum": 0,
        "lastUserInput": "What is Rust's ownership model?"
    });
    let pre_out = run_hook_bin(&data, &spec, "pre-invocation", &pre);
    assert_eq!(pre_out, json!({}));

    // Pure text chat turn (0 tool calls)
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nWhat is Rust's ownership model?\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Ownership ensures memory safety."}"#,
        ],
    );

    // PostInvocation MUST skip spawning reviewer when review_pure_chat = false & 0 tools!
    let post_out = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "What is Rust's ownership model?",
            "error": null
        }),
    );
    assert_eq!(post_out, json!({}));

    let stop = json!({
        "conversationId": conv_id,
        "workspacePaths": [ws],
        "transcriptPath": tr,
        "cwd": ws,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "error": null
    });
    let stop_out = run_hook_bin(&data, &spec, "stop", &stop);
    assert_eq!(stop_out, json!({}));

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    assert_zero_wait_without_reviewer(&conv_dir, "pure_chat_skipped", "pure_chat_zero_wait");
}

#[test]
fn end_to_end_detached_reviewer_stop_continue_and_ui_card_delivery() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nstop_wait = \"5s\"\nmin_batch_steps = 1\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{
  "responses": [
    {
      "delay_ms": 80,
      "input_tokens": 1200,
      "output_tokens": 90,
      "readonly_tools": 1,
      "notes": [
        {"severity": "concern", "note": "Verify error path in src/lib.rs:42 before claiming done."}
      ]
    },
    {
      "delay_ms": 50,
      "input_tokens": 1500,
      "output_tokens": 30,
      "notes": []
    }
  ]
}"#,
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-e2e-continue";

    // Start conversation (PreInvocation seeds empty file)
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Refactor parser"
        }),
    );

    // Agent does real edit_file tool work + yields
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRefactor parser\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/lib.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Edited src/lib.rs"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done refactoring."}"#,
        ],
    );

    // Stop spawns detached reviewer, waits for final review (~80ms), and returns decision=continue!
    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_out["decision"], "continue");
    assert!(
        stop_out["reason"]
            .as_str()
            .unwrap()
            .contains("Verify error path in src/lib.rs:42")
    );

    // Continuation's first PreInvocation must NOT emit a metadata.user_markdown step
    // (`Stop` already injected `reason` as a system message, and metadata triggers host panic).
    let cont_pre = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Refactor parser"
        }),
    );
    assert_eq!(cont_pre, json!({}));

    // The reviewer writes its audit after releasing state.lock, so Stop can finish first.
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let timeline =
        agy_advisor::obs::render_timeline(&conv_dir, &data.join("global-error.jsonl"), 50);
    assert!(timeline.contains("continued_on_notes"));
    assert!(timeline.contains("QueuedPending"));
}

#[test]
fn stop_timeout_blocks_unverified_concern_and_delivers_late_card_on_next_human_turn() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    // 1s stop_wait, while backend takes 1600ms -> Stop times out and lets user go;
    // late review completes after Stop settles and writes into outbox/cards/!
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nstop_wait = \"1s\"\nmin_batch_steps = 1\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{
  "responses": [
    {
      "delay_ms": 1600,
      "notes": [
        {"severity": "concern", "note": "Late arriving concern for next turn card."}
      ]
    }
  ]
}"#,
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-late-card";

    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Check auth"
        }),
    );

    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck auth\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/auth.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"auth code"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Checked auth."}"#,
        ],
    );

    // Stop times out at 1s and allows turn to settle
    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_out, json!({}));

    // Wait for background reviewer to finish (~700ms more) and enqueue late note into cards/
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let dl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl {
        if !agy_advisor::outbox::Outbox::new(&conv_dir)
            .list_cards()
            .is_empty()
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        agy_advisor::outbox::Outbox::new(&conv_dir)
            .list_cards()
            .len(),
        1,
        "late review should land in outbox/cards/ after Stop settled"
    );

    // Next fresh human turn PreInvocation(0) flushes the card cleanly (even before USER_INPUT hits disk!)
    let next_pre = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Now add tests"
        }),
    );
    let injected = &next_pre["injectSteps"][0]["systemMessage"];
    assert!(
        injected["systemMessage"]
            .as_str()
            .unwrap()
            .contains("Late arriving concern for next turn card.")
    );
    assert!(
        injected.get("metadata").is_none(),
        "systemMessage must omit metadata to avoid Antigravity ScrubInternalFields panic"
    );

    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
}

#[test]
fn generation_bump_preempts_in_flight_review_and_marks_fault_run() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nreview_interval = 1\nmin_batch_steps = 1\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"delay_ms":10000,"notes":[{"severity":"nit","note":"slow"}]}]}"#,
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-preempt";

    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Do work"
        }),
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDo work\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
        ],
    );

    // PostInvocation spawns detached reviewer running the 4s scripted review
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Do work"
        }),
    );

    // Wait for reviewer to actually enter backend.review() (indicated by `.prompt.md`),
    // then bump generation barrier so preemption is deterministic even on slower CI runners.
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(8));
    agy_advisor::state::write_generation_file(&conv_dir, 1).unwrap();

    // Wait for preempted audit record to appear (well under the 10s delay!)
    let dl = Instant::now() + Duration::from_secs(5);
    let mut saw_preempted = false;
    while Instant::now() < dl {
        if let Ok(audit) = fs::read_to_string(conv_dir.join("advisor.jsonl"))
            && audit.contains("\"outcome\":\"preempted\"")
        {
            saw_preempted = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(
        saw_preempted,
        "in-flight review should have been preempted by generation bump:\n{}",
        dump_conv_diagnostics(&data, &conv_dir)
    );

    // Verify fault `.err.` files were marked in run/
    let run_files: Vec<String> = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        run_files.iter().any(|n| n.contains(".err.")),
        "preempted run should be marked .err. in run/: {run_files:?}"
    );

    // Disable so reviewer exits promptly
    if let Ok(_sl) = agy_advisor::state::StateLockGuard::acquire(&conv_dir, Duration::from_secs(1))
        && let Ok(Some(mut st)) = agy_advisor::state::load_state(&conv_dir)
    {
        st.enabled_override = Some(false);
        let _ = agy_advisor::state::persist_state(&conv_dir, &mut st);
    }
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
}

#[test]
fn rewind_invalidated_pending_blocker_is_never_delivered_or_carded() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-rewind-invalidated";

    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Step 0"
        }),
    );

    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStep 0\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Step 0"
        }),
    );

    // Enqueue a pending Blocker for step 2, then rewind transcript back to step 1!
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let gen_cur = st.generation;
    let dead_blocker = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        gen_cur,
        2,
        agy_advisor::config::Severity::Blocker,
        "DEAD BRANCH BLOCKER".into(),
        false,
    );
    ob.enqueue_pending(&dead_blocker).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Rewound fresh branch"}"#,
        ],
    );

    // Next PreInvocation syncs the rewind and MUST NOT deliver DEAD BRANCH BLOCKER!
    let pre_out = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 2,
            "lastUserInput": "Step 0"
        }),
    );
    assert_eq!(pre_out, json!({}));
    assert!(ob.list_all_pending().is_empty());
    assert!(ob.list_delivered().is_empty());
}

#[test]
fn stop_incomplete_final_review_only_continues_on_blocker_and_cards_unverified_concern() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    // Explicit wip_concern = "defer" + stop_wait = "off" verifies legacy incomplete-final behavior:
    // only Blocker resumes while unverified Concern is held for next-turn cards.
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nstop_wait = \"off\"\nwip_concern = \"defer\"\nreview_pure_chat = false\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[{"delay_ms":3000,"notes":[]}]}"#).unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-incomplete-partition";

    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Edit file"
        }),
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEdit file\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"x.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done."}"#,
        ],
    );

    // Pre-populate pending/ with 1 Blocker + 1 unverified Concern at gen 0
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let b = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Blocker,
        "CRITICAL BLOCKER".into(),
        false,
    );
    let c = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Concern,
        "UNVERIFIED CONCERN".into(),
        false,
    );
    ob.enqueue_pending(&b).unwrap();
    ob.enqueue_pending(&c).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_out["decision"], "continue");
    let reason = stop_out["reason"].as_str().unwrap();
    assert!(reason.contains("CRITICAL BLOCKER"));
    assert!(
        !reason.contains("UNVERIFIED CONCERN"),
        "unverified concern MUST NOT piggyback with blocker when final review is incomplete!"
    );
    // Unverified concern was safely moved into cards/
    let cards = ob.list_cards();
    assert_eq!(cards.len(), 1);
    assert!(cards[0].note.note.contains("UNVERIFIED CONCERN"));

    // Clean up any spawned reviewer
    if let Ok(_sl) = agy_advisor::state::StateLockGuard::acquire(&conv_dir, Duration::from_secs(1))
        && let Ok(Some(mut st2)) = agy_advisor::state::load_state(&conv_dir)
    {
        st2.enabled_override = Some(false);
        let _ = agy_advisor::state::persist_state(&conv_dir, &mut st2);
    }
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
}

#[test]
fn hook_seeds_from_tail_when_ctl_precreated_state_without_transcript_path() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nOld history turn 1\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Old reply 1"}"#,
        ],
    );
    let tr_len = fs::metadata(&tr).unwrap().len();

    let conv_id = "conv-ctl-precreated";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    // Simulate `ctl on` having pre-created state.json BEFORE the first hook runs
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        enabled_override: Some(true),
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // First PreInvocation MUST tail-seed to `tr_len` (not replay from 0!) while preserving enabled_override
    let pre_out = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "New turn"
        }),
    );
    assert_eq!(pre_out, json!({}));

    let reloaded = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(reloaded.enabled_override, Some(true));
    assert_eq!(reloaded.review_cursor.byte_offset, tr_len);
    assert_eq!(reloaded.branch_max_step, 1);
}

#[test]
fn two_phase_plan_mode_skips_wip_spawn_and_returns_zero_wait_on_stop() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nreview_interval = 1\nmin_batch_steps = 1\nstop_wait = \"10s\"\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"delay_ms":3000,"notes":[{"severity":"concern","note":"should not wait in plan mode"}]}]}"#,
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-two-phase-plan";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Prior turn"
        }),
    );

    // Establish two_phase_plan_mode via exit_plan_mode + new USER_INPUT starting a planning turn
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nPrior turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"exit_plan_mode","args":{}}]}"#,
            r#"{"step_index":2,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"Plan mode is off: executing"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done"}"#,
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nExplain logs?\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"ls\""}}]}"#,
            r#"{"step_index":6,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
            r#"{"step_index":7,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Here is the explanation."}"#,
        ],
    );

    // PostInvocation MUST skip spawning WIP review during Plan Mode
    let post_out = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Explain logs?"
        }),
    );
    assert_eq!(post_out, json!({}));

    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_out, json!({}));

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    assert_zero_wait_without_reviewer(&conv_dir, "in_plan_mode", "plan_mode_zero_wait");
}

#[test]
fn ctl_reset_preempts_active_reviewer_without_lock_timeout() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nreview_interval = 1\nmin_batch_steps = 1\n",
    )
    .unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"delay_ms":10000,"notes":[{"severity":"nit","note":"slow"}]}]}"#,
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-ctl-reset-preempt";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Run reset test"
        }),
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun reset test\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Run reset test"
        }),
    );

    // Wait for reviewer to enter the 10s scripted review, then run `ctl reset`!
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(8));
    let t0 = Instant::now();
    let out = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "reset",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl reset failed during active review: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "ctl reset should preempt promptly, took {:?}",
        t0.elapsed()
    );
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
}

#[test]
fn show_ui_toggle_switches_between_system_message_and_ephemeral_message() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-show-ui-toggle";

    // Attach conversation on turn 1
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Turn 1"
        }),
    );

    // Disable UI display for this session via `ctl ui off`
    let ui_off = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ui",
            "off",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ui_off.status.success(),
        "ctl ui off failed: {}",
        String::from_utf8_lossy(&ui_off.stderr)
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let card1 = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        1,
        agy_advisor::config::Severity::Concern,
        "Hidden UI concern note.".into(),
        true,
    );
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    ob.enqueue_card(&card1).unwrap();

    // Turn 2 PreInvocation with ui=off MUST emit ephemeralMessage (hidden system message)
    let pre_hidden = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Turn 2"
        }),
    );
    let step_hidden = &pre_hidden["injectSteps"][0];
    assert!(
        step_hidden["ephemeralMessage"]
            .as_str()
            .unwrap()
            .contains("Hidden UI concern note.")
    );
    assert!(step_hidden.get("systemMessage").is_none());

    // Turn UI back on via `ctl ui on`
    let ui_on = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ui",
            "on",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ui_on.status.success());

    let mut st2 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let card2 = agy_advisor::outbox::Outbox::make_note(
        &mut st2,
        0,
        2,
        agy_advisor::config::Severity::Concern,
        "Visible collapsible UI concern note.".into(),
        true,
    );
    agy_advisor::state::persist_state(&conv_dir, &mut st2).unwrap();
    ob.enqueue_card(&card2).unwrap();

    // Turn 3 PreInvocation with ui=on MUST emit systemMessage without metadata
    let pre_visible = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Turn 3"
        }),
    );
    let step_visible = &pre_visible["injectSteps"][0];
    assert!(
        step_visible["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap()
            .contains("Visible collapsible UI concern note.")
    );
    assert!(step_visible["systemMessage"].get("metadata").is_none());
    assert!(step_visible.get("ephemeralMessage").is_none());
}

#[test]
fn reviewer_retracts_carded_note_and_rewind_drops_cards_without_flushing() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nmin_batch_steps = 1\n",
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial check\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/lib.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"lib content"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"First answer"}"#,
        ],
    );

    let conv_id = "conv-card-retract-rewind";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();

    // Seed state at step 3
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Initial check"
        }),
    );

    // Enqueue a card that Stop timeout moved from pending/ to cards/ while undelivered
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let card_retract = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Concern,
        "False positive card to be retracted.".into(),
        true,
    );
    let retract_id = card_retract.id.clone();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    ob.enqueue_card(&card_retract).unwrap();

    // Append new steps so `ctl ask` has a fresh batch and script retracts the carded note
    append_lines(
        &tr,
        &[
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nVerify again\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Verified."}"#,
        ],
    );
    fs::write(
        &spec,
        json!({
            "responses": [
                {
                    "retract_ids": [retract_id],
                    "notes": []
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let ask_out = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask_out.status.success(),
        "ctl ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );

    // Card must be retracted from outbox/cards/ and recorded in advisor.jsonl
    assert!(
        ob.list_cards().is_empty(),
        "retract_ids must remove matching undelivered card from outbox/cards/"
    );
    let audit_log = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(audit_log.contains(&retract_id));

    // Verify prompt shown to reviewer listed the carded note under pending deferred notes
    let prompt_files: Vec<_> = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".prompt.md"))
        .collect();
    assert!(!prompt_files.is_empty());
    let prompt_text = fs::read_to_string(prompt_files[0].path()).unwrap();
    assert!(prompt_text.contains(&format!("id=\"{retract_id}\"")));

    // Part B: History rewind must invalidate cards at source_step >= rewind target before flush!
    let mut st2 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let keep_card = agy_advisor::outbox::Outbox::make_note(
        &mut st2,
        0,
        2,
        agy_advisor::config::Severity::Concern,
        "Card before rewind boundary.".into(),
        true,
    );
    let drop_card = agy_advisor::outbox::Outbox::make_note(
        &mut st2,
        0,
        5,
        agy_advisor::config::Severity::Concern,
        "Card on discarded branch.".into(),
        true,
    );
    st2.branch_max_step = 5;
    agy_advisor::state::persist_state(&conv_dir, &mut st2).unwrap();
    ob.enqueue_card(&keep_card).unwrap();
    ob.enqueue_card(&drop_card).unwrap();

    // Append rewound USER_INPUT at step_index 4 (replaces steps >= 4)
    append_lines(
        &tr,
        &[
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRewound question\n</USER_REQUEST>"}"#,
        ],
    );
    let pre_rewound = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Rewound question"
        }),
    );
    let delivered_msg = pre_rewound["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(delivered_msg.contains("Card before rewind boundary."));
    assert!(!delivered_msg.contains("Card on discarded branch."));
    assert!(ob.list_cards().is_empty());
}

#[test]
fn inflight_recovers_cards_on_cancel_and_edit_resend_without_false_commit_on_user_input() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let conv_id = "conv-inflight-cancel-edit";
    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTurn 1\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 1 done."}"#,
        ],
    );

    // Seed initial state at step 1
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Turn 1"
        }),
    );

    // Queue 2 cards from Turn 1
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let c1 = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        1,
        agy_advisor::config::Severity::Concern,
        "Card alpha must survive cancel.".into(),
        true,
    );
    let c2 = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        1,
        agy_advisor::config::Severity::Concern,
        "Card beta must survive edit-resend.".into(),
        true,
    );
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    ob.enqueue_card(&c1).unwrap();
    ob.enqueue_card(&c2).unwrap();

    // Case A (B2): PreInvocation(0) fires BEFORE USER_INPUT step 2 is flushed to transcript,
    // staging both cards into inflight/.
    let pre2 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 2,
            "lastUserInput": "Draft turn 2 prompt"
        }),
    );
    let msg2 = pre2["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg2.contains("Card alpha"));
    assert!(msg2.contains("Card beta"));
    assert_eq!(ob.list_inflight().len(), 2);
    assert!(ob.list_cards().is_empty());
    assert!(ob.list_delivered().is_empty());

    // Host flushes USER_INPUT step 2 (advancing branch_max_step from 1 -> 2!),
    // then user cancels BEFORE any DONE PLANNER_RESPONSE!
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDraft turn 2 prompt\n</USER_REQUEST>"}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 2,
            "terminationReason": "USER_CANCELED",
            "fullyIdle": false,
            "lastUserInput": "Draft turn 2 prompt"
        }),
    );

    // Must NOT false-commit on USER_INPUT step 2! Both cards must roll back to cards/!
    assert_eq!(ob.list_cards().len(), 2);
    assert!(ob.list_inflight().is_empty());
    assert!(ob.list_delivered().is_empty());

    // Case B: User edits & resends step 2 -> both cards re-inject, then a real DONE response commits them!
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEdited turn 2 prompt\n</USER_REQUEST>"}"#,
        ],
    );
    let pre2_edit = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 3,
            "lastUserInput": "Edited turn 2 prompt"
        }),
    );
    let msg2_edit = pre2_edit["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg2_edit.contains("Card alpha"));
    assert!(msg2_edit.contains("Card beta"));
    assert_eq!(ob.list_inflight().len(), 2);

    // Duplicate retry of the exact same PreInvocation must be idempotent (no overwrite, no duplicate injection)
    let retry_out = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 3,
            "lastUserInput": "Edited turn 2 prompt"
        }),
    );
    assert_eq!(retry_out, json!({}));
    assert_eq!(ob.list_inflight().len(), 2);

    // Model now emits DONE PLANNER_RESPONSE -> PostInvocation commits both cards to delivered/!
    append_lines(
        &tr,
        &[
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Handled both cards."}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 3,
            "lastUserInput": "Edited turn 2 prompt"
        }),
    );
    assert!(ob.list_inflight().is_empty());
    assert!(ob.list_cards().is_empty());
    assert_eq!(ob.list_delivered().len(), 2);
}

#[test]
fn inflight_crash_recovery_handles_partial_staging_and_committing_cutpoints() {
    use agy_advisor::config::Severity;
    use agy_advisor::hook::{ReconcileContext, ReconcileOutcome, reconcile_active_attempt};
    use agy_advisor::outbox::Outbox;
    use agy_advisor::state::{AttemptItem, AttemptOrigin, AttemptPhase, DeliveryAttempt, State};
    use agy_advisor::transcript::SyncReport;

    let tmp = TempDir::new().unwrap();
    let conv_dir = tmp.path().join("conv");
    let ob = Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let mut st = State {
        conv_id: "conv-crash".into(),
        human_turn_seq: 2,
        ..State::default()
    };
    let mut notes = Vec::new();
    for i in 0..4 {
        let n = Outbox::make_note(
            &mut st,
            0,
            10 + i,
            Severity::Concern,
            format!("Crash recovery card #{i}"),
            true,
        );
        ob.enqueue_card(&n).unwrap();
        notes.push(n);
    }

    let items: Vec<AttemptItem> = notes
        .iter()
        .map(|n| AttemptItem {
            note_id: n.id.clone(),
            orig_is_card: true,
            severity: n.severity,
            source_step: n.source_step,
            created_turn: n.created_turn,
            provenance: n.provenance,
            unknown_origin_turn: n.unknown_origin_turn,
            norm_key: agy_advisor::guard::normalize_note(&n.note),
            raw_excerpt: n.note.clone(),
            invalidated_by_rewind: false,
        })
        .collect();

    // Simulate crash mid-Staging: 2 of 4 moved into inflight/, 2 still in cards/
    ob.stage_attempt_to_inflight(&items[..2]).unwrap();
    st.active_attempt = Some(DeliveryAttempt {
        attempt_id: "att_partial_stage".into(),
        origin: AttemptOrigin::TurnStartCards,
        phase: AttemptPhase::Staging,
        generation: 0,
        branch_epoch: 0,
        human_turn_seq: 2,
        items: items.clone(),
        ..DeliveryAttempt::default()
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let outcome = reconcile_active_attempt(
        &conv_dir,
        &mut st,
        &ob,
        &SyncReport::default(),
        ReconcileContext::PreInvocation {
            is_fresh_human_turn: false,
            execution_num: 1,
            invocation_num: 0,
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        ReconcileOutcome::RolledBack {
            requeue_turn_cards: true
        }
    );
    assert!(st.active_attempt.is_none());
    assert!(ob.list_inflight().is_empty());
    assert_eq!(ob.list_cards().len(), 4);

    // Simulate crash mid-Committing: all 4 in inflight/, 2 already moved to delivered/
    ob.stage_attempt_to_inflight(&items).unwrap();
    ob.commit_attempt_to_delivered(&items[..2]).unwrap();
    st.active_attempt = Some(DeliveryAttempt {
        attempt_id: "att_partial_commit".into(),
        origin: AttemptOrigin::TurnStartCards,
        phase: AttemptPhase::Committing,
        generation: 0,
        branch_epoch: 0,
        human_turn_seq: 2,
        items: items.clone(),
        receipts_recorded: true,
        guard_recorded: true,
        ..DeliveryAttempt::default()
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let outcome2 = reconcile_active_attempt(
        &conv_dir,
        &mut st,
        &ob,
        &SyncReport::default(),
        ReconcileContext::PostInvocation,
    )
    .unwrap();
    assert_eq!(outcome2, ReconcileOutcome::Committed);
    assert!(st.active_attempt.is_none());
    assert!(ob.list_inflight().is_empty());
    assert!(ob.list_cards().is_empty());
    assert_eq!(ob.list_delivered().len(), 4);
}

#[test]
fn stop_zero_wait_steer_continues_on_ready_concern_and_keeps_nit_for_next_turn() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[{"delay_ms":3000,"notes":[]}]}"#).unwrap();
    // Default wip_concern = "steer", stop_wait = "off", immune_turns = 1
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\nwip_concern = \"steer\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-steer-stop-continue";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Refactor module"
        }),
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRefactor module\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/lib.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done refactoring."}"#,
        ],
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let c = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Concern,
        "READY CONCERN FOR ZERO-WAIT CONTINUE".into(),
        false,
    );
    let n = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Nit,
        "MINOR NIT MUST STAY CARDED".into(),
        false,
    );
    ob.enqueue_pending(&c).unwrap();
    ob.enqueue_pending(&n).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_out["decision"], "continue");
    let reason = stop_out["reason"].as_str().unwrap();
    assert!(reason.contains("READY CONCERN FOR ZERO-WAIT CONTINUE"));
    assert!(reason.contains("origin=\"stop-continue\""));
    assert!(
        !reason.contains("MINOR NIT MUST STAY CARDED"),
        "Nit must NEVER piggyback onto Stop continue!"
    );

    // Nit was carded for next turn, Concern is staged in inflight/ awaiting continuation completion
    let cards = ob.list_cards();
    assert_eq!(cards.len(), 1);
    assert!(cards[0].note.note.contains("MINOR NIT MUST STAY CARDED"));
    assert_eq!(ob.list_inflight().len(), 1);

    // Clean up spawned reviewer
    if let Ok(_sl) = agy_advisor::state::StateLockGuard::acquire(&conv_dir, Duration::from_secs(1))
        && let Ok(Some(mut st2)) = agy_advisor::state::load_state(&conv_dir)
    {
        st2.enabled_override = Some(false);
        let _ = agy_advisor::state::persist_state(&conv_dir, &mut st2);
    }
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
}

#[test]
fn mid_turn_steer_caps_at_two_concerns_with_one_turn_immunity() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-mid-turn-steer-cap";
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDo work\n</USER_REQUEST>"}"#,
        ],
    );
    // inv 1 (turn start)
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );

    // Queue 3 Concerns + 1 Nit mid-turn
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    for i in 1..=3 {
        let c = agy_advisor::outbox::Outbox::make_note(
            &mut st,
            0,
            i,
            agy_advisor::config::Severity::Concern,
            format!("Mid-turn concern #{i}"),
            false,
        );
        ob.enqueue_pending(&c).unwrap();
    }
    let nit = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        4,
        agy_advisor::config::Severity::Nit,
        "Mid-turn nit never shown".into(),
        false,
    );
    ob.enqueue_pending(&nit).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // inv 2 (mid-turn): delivers at most 2 Concerns (never Nit!)
    let pre2 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    let msg2 = pre2["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert_eq!(msg2.matches("[CONCERN]").count(), 2);
    assert!(!msg2.contains("Mid-turn nit never shown"));

    // Model completes step -> PostInvocation commits the 2 concerns & latches immune_start_inv = 2
    append_lines(
        &tr,
        &[
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"a.rs\""}}]}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );

    // inv 3 (immediately after inv 2): immune_turns = 1 blocks the 3rd Concern!
    let pre3 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 2,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    assert_eq!(pre3, json!({}));

    // inv 4 (immune window expired: 4 - 2 = 2 > 1): default cumulative cap
    // `max_wip_concerns_per_turn = 2` STILL holds the 3rd WIP Concern!
    let pre4 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 3,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    assert_eq!(pre4, json!({}));

    // A Blocker arriving after WIP concern budget is exhausted MUST still deliver immediately!
    let mut st_blk = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let blk = agy_advisor::outbox::Outbox::make_note(
        &mut st_blk,
        0,
        5,
        agy_advisor::config::Severity::Blocker,
        "Blocker exempt from WIP concern budget".into(),
        false,
    );
    ob.enqueue_pending(&blk).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st_blk).unwrap();

    let pre5 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 4,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    let msg5 = pre5["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg5.contains("[BLOCKER]"));
    assert!(!msg5.contains("Mid-turn concern"));
    assert!(!msg5.contains("Mid-turn nit never shown"));

    // Raising max_wip_concerns_per_turn to 3 lets the 3rd Concern deliver once immunity clears!
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmax_wip_concerns_per_turn = 3\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"b.rs\""}}]}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 4,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    // inv 6 is immune (6 - 5 = 1 <= 1), inv 7 delivers the 3rd Concern!
    let pre6 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 5,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    assert_eq!(pre6, json!({}));
    let pre7 = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 6,
            "executionNum": 1,
            "lastUserInput": "Do work"
        }),
    );
    let msg7 = pre7["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert_eq!(msg7.matches("[CONCERN]").count(), 1);
    assert!(!msg7.contains("Mid-turn nit never shown"));
}

#[test]
fn stop_not_fully_idle_defers_awaiting_host_stop_and_reviews_directly_as_async_pause() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"notes":[{"severity":"concern","note":"Concrete defect in launched task parameter."}]}]}"#,
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nreview_interval = 1\nmin_batch_steps = 1\nstop_wait = \"off\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-awaiting-host-stop-async-pause";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Run async workflow"
        }),
    );

    // Step 3 has no tool_calls, so PostInvocation records AwaitingHostStop and does NOT spawn
    // a speculative optimistic Final review!
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun async workflow\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"a.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"file contents"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting on background work..."}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Run async workflow"
        }),
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let st_mid = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(
        st_mid.awaiting_host_stop.is_some(),
        "PostInvocation must latch AwaitingHostStop on bare PLANNER_RESPONSE"
    );
    assert!(
        !conv_dir.join("advisor.jsonl").exists(),
        "PostInvocation must NOT spawn a speculative optimistic Final review"
    );

    // Host reports Stop(fullyIdle=false): clears AwaitingHostStop, records NotFullyIdle, and
    // kicks the reviewer directly as PriorityImmediate -> paused_awaiting_async in 1 backend call!
    let stop_out = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": false
        }),
    );
    assert_eq!(stop_out, json!({}));

    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(6));
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(8));

    let st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(
        st.awaiting_host_stop.is_none(),
        "Stop(fullyIdle=false) must clear matching AwaitingHostStop"
    );
    let audit_log = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert_eq!(
        audit_log.lines().count(),
        1,
        "expected exactly 1 backend call (zero wasted speculative Final), got:\n{audit_log}"
    );
    assert!(
        audit_log.contains("paused_awaiting_async"),
        "expected direct paused_awaiting_async review, got:\n{audit_log}"
    );
    assert!(
        st.final_targets.is_empty(),
        "async pause must NOT register a FinalTarget"
    );
}

#[test]
fn prompt_version_upgrade_rotates_once_and_preserves_confirmed_delivered_guard() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        json!({
            "responses": [
                {
                    "notes": [
                        {
                            "severity": "concern",
                            "note": "In src/auth.rs:42 missing null check on user token validation before dereferencing session."
                        },
                        {
                            "severity": "concern",
                            "note": "Add exponential retry backoff in src/http.rs:88 for transient 503 gateway timeouts."
                        }
                    ]
                },
                {
                    "notes": []
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial auth work\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done initial work."}"#,
        ],
    );

    let conv_id = "conv-prompt-ver-rotate";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Initial auth work"
        }),
    );

    // Seed an older prompt_version=1 session AND a ConfirmedDelivered guard entry
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st.backend_session = Some(agy_advisor::state::SessionHandle {
        backend: "script".into(),
        session_id: "old-script-sess-v1".into(),
        model: None,
        effort: None,
        created_at_ms: 1000,
        last_review_at_ms: 0,
        reviews: 2,
        last_input_tokens: 1000,
        raw_cum_input_tokens: 1000,
        raw_cum_cached_tokens: 0,
        raw_cum_output_tokens: 100,
        usage_gap_turns: 0,
        usage_gap_reviews: 0,
        usage_gap_tools: 0,
        prompt_version: 1,
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let mut g = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    g.record_confirmed_delivered(
        "n_old_1".to_string(),
        agy_advisor::config::Severity::Concern,
        1,
        "Missing null check in src/auth.rs:42 on user token validation before dereferencing session.",
    );
    g.save(&conv_dir).unwrap();

    // Append new steps and run `ctl ask`
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFollow up\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Updated."}"#,
        ],
    );
    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask1.status.success(),
        "ask #1 failed: {}",
        String::from_utf8_lossy(&ask1.stderr)
    );

    // Verify 1: session rotated with reason prompt_version_upgrade
    let rev_log = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert_eq!(
        rev_log.matches("prompt_version_upgrade").count(),
        1,
        "expected exactly one prompt_version_upgrade rotation:\n{rev_log}"
    );
    let st_after = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_after.backend_session.as_ref().map(|s| s.prompt_version),
        Some(agy_advisor::prompt::PROMPT_PROTOCOL_VERSION)
    );

    // Verify 2: paraphrased duplicate of ConfirmedDelivered note was STILL blocked by guard after rotation,
    // while the distinct http.rs note was admitted!
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let cards = ob.list_cards();
    assert_eq!(cards.len(), 1);
    assert!(cards[0].note.note.contains("src/http.rs:88"));
    let audit_log = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(audit_log.contains("dropped_duplicate"));

    // Verify 3: second `ctl ask` does NOT rotate again
    append_lines(
        &tr,
        &[
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck again\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All clear."}"#,
        ],
    );
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask2.status.success());
    let rev_log2 = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert_eq!(
        rev_log2.matches("prompt_version_upgrade").count(),
        1,
        "must not rotate a second time once prompt_version is current"
    );
}

#[test]
fn guard_atomic_undelivered_replacement_and_4096_entry_scaling() {
    use agy_advisor::config::Severity;
    use agy_advisor::guard::{AdvisorEmissionGuard, GuardDecision, RawAdvisorNote};
    use agy_advisor::outbox::Outbox;

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Part A: End-to-end atomic replacement of an undelivered Concern by an escalated Blocker via `ctl ask`
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        json!({
            "responses": [
                {
                    "notes": [
                        {
                            "severity": "blocker",
                            "note": "In src/db.rs:77 SQL query string concatenates untrusted user filter directly causing SQL injection."
                        }
                    ]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nWrite DB query\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Wrote query."}"#,
        ],
    );
    let conv_id = "conv-atomic-replace";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Write DB query"
        }),
    );

    let ob = Outbox::new(&conv_dir);
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let old_card = Outbox::make_note(
        &mut st,
        0,
        1,
        Severity::Concern,
        "SQL query string in src/db.rs:77 concatenates untrusted user filter directly causing injection risk.".into(),
        true,
    );
    let old_id = old_card.id.clone();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    ob.enqueue_card(&old_card).unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nVerify DB query\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Looks fine."}"#,
        ],
    );
    let ask_out = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask_out.status.success(),
        "ctl ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );

    let cards = ob.list_cards();
    assert_eq!(
        cards.len(),
        1,
        "old concern card must be atomically replaced"
    );
    assert_ne!(cards[0].note.id, old_id);
    assert_eq!(cards[0].note.severity, Severity::Blocker);
    let audit_log = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(
        audit_log.contains("replaced_undelivered"),
        "expected replaced_undelivered in advisor.jsonl, got:\n{audit_log}"
    );

    // Part B: 4096-entry guard performance budget (must complete quickly even in debug builds)
    let mut big_guard = AdvisorEmissionGuard::default();
    for i in 0..4096u32 {
        big_guard.record_confirmed_delivered(
            format!("n_{i}"),
            Severity::Concern,
            i as i64,
            &format!(
                "In src/mod_{}/file_{}.rs:{} error handler swallows io timeout during batch {}",
                i % 64,
                i % 256,
                10 + (i % 500),
                i
            ),
        );
    }
    assert_eq!(big_guard.entries.len(), 4096);
    let candidates: Vec<RawAdvisorNote> = (0..8)
        .map(|k| RawAdvisorNote {
            severity: Severity::Concern,
            note: format!("Distinct new regression in src/extra_{k}.rs:99 missing lock release."),
        })
        .collect();
    // Admission is single-threaded and CPU-bound. Exclude time descheduled by other tests.
    let start = cpu_time::ThreadTime::now();
    let decisions = big_guard.admit_for_review(candidates, &[], &[], 4);
    let elapsed = start.elapsed();
    assert_eq!(decisions.len(), 8);
    assert!(
        decisions
            .iter()
            .take(4)
            .all(|d| matches!(d.decision, GuardDecision::Admitted)),
        "first 4 distinct candidates must be admitted under max_non_blockers=4"
    );
    assert!(
        decisions
            .iter()
            .skip(4)
            .all(|d| matches!(d.decision, GuardDecision::DroppedBudgetOverflow)),
        "remaining 4 non-blockers must hit budget overflow"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "4096-entry guard admission consumed {elapsed:?} of thread CPU time"
    );

    // The oldest entry inside the 256-entry window must still suppress a repeat.
    // The immediately preceding confirmed entry must be eligible again.
    let first_recent = big_guard.entries.len() - 256;
    let boundary_notes = big_guard.entries[first_recent - 1..=first_recent]
        .iter()
        .map(|entry| RawAdvisorNote {
            severity: entry.severity,
            note: entry.raw_excerpt.clone(),
        })
        .collect();
    let boundary = big_guard.admit_for_review(boundary_notes, &[], &[], 4);
    assert_eq!(boundary[0].decision, GuardDecision::Admitted);
    assert_eq!(
        boundary[1].decision,
        GuardDecision::DroppedDuplicate(Severity::Concern)
    );
}

#[test]
fn ctl_reset_target_generation_preserves_newer_generation_inflight_attempt() {
    use agy_advisor::config::Severity;
    use agy_advisor::hook::{ReconcileContext, ReconcileOutcome, reconcile_active_attempt};
    use agy_advisor::outbox::Outbox;
    use agy_advisor::state::{AttemptItem, AttemptOrigin, AttemptPhase, DeliveryAttempt, State};
    use agy_advisor::transcript::SyncReport;

    let tmp = TempDir::new().unwrap();
    let conv_dir = tmp.path().join("conv");
    let ob = Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let mut st = State {
        conv_id: "conv-reset-gen-guard".into(),
        generation: 5,
        human_turn_seq: 3,
        ..State::default()
    };
    let note = Outbox::make_note(
        &mut st,
        5,
        20,
        Severity::Concern,
        "New-generation inflight card must NOT be rolled back by older ctl reset.".into(),
        true,
    );
    ob.enqueue_card(&note).unwrap();
    let item = AttemptItem {
        note_id: note.id.clone(),
        orig_is_card: true,
        severity: note.severity,
        source_step: note.source_step,
        created_turn: note.created_turn,
        provenance: note.provenance,
        unknown_origin_turn: note.unknown_origin_turn,
        norm_key: agy_advisor::guard::normalize_note(&note.note),
        raw_excerpt: note.note.clone(),
        invalidated_by_rewind: false,
    };
    ob.stage_attempt_to_inflight(std::slice::from_ref(&item))
        .unwrap();
    st.active_attempt = Some(DeliveryAttempt {
        attempt_id: "att_gen5".into(),
        origin: AttemptOrigin::TurnStartCards,
        phase: AttemptPhase::AwaitingEvidence,
        generation: 5,
        branch_epoch: 0,
        human_turn_seq: 3,
        items: vec![item],
        ..DeliveryAttempt::default()
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Older ctl reset with target_gen = 4 MUST leave generation-5 attempt untouched!
    let outcome = reconcile_active_attempt(
        &conv_dir,
        &mut st,
        &ob,
        &SyncReport::default(),
        ReconcileContext::ControlReset { target_gen: 4 },
    )
    .unwrap();
    assert_eq!(outcome, ReconcileOutcome::StillAwaiting);
    assert!(st.active_attempt.is_some());
    assert_eq!(ob.list_inflight().len(), 1);
    assert!(ob.list_cards().is_empty());

    // A ctl reset with target_gen = 6 (> 5) DOES roll back generation-5 attempt safely!
    let outcome2 = reconcile_active_attempt(
        &conv_dir,
        &mut st,
        &ob,
        &SyncReport::default(),
        ReconcileContext::ControlReset { target_gen: 6 },
    )
    .unwrap();
    assert_eq!(
        outcome2,
        ReconcileOutcome::RolledBack {
            requeue_turn_cards: true
        }
    );
    assert!(st.active_attempt.is_none());
    assert!(ob.list_inflight().is_empty());
    assert_eq!(ob.list_cards().len(), 1);
}

#[test]
fn inflight_rolls_back_when_older_cancel_and_newer_done_arrive_in_same_sync_batch() {
    use agy_advisor::config::Severity;
    use agy_advisor::hook::{ReconcileContext, ReconcileOutcome, reconcile_active_attempt};
    use agy_advisor::outbox::Outbox;
    use agy_advisor::state::{AttemptItem, AttemptOrigin, AttemptPhase, DeliveryAttempt, State};

    let tmp = TempDir::new().unwrap();
    let conv_dir = tmp.path().join("conv");
    let ob = Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let tr = tmp.path().join("transcript.jsonl");

    // Seed Turn 1 completed
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTurn 1\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 1 done."}"#,
        ],
    );
    let mut st = State {
        conv_id: "conv-same-batch-cancel-done".into(),
        ..State::default()
    };
    let _ = agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    assert_eq!(st.human_turn_seq, 1);

    // Stage a card at the start of Turn 2 (anchor right before Turn 2 rows)
    let anchor_off = st.meta.byte_offset;
    let anchor_step = st.branch_max_step;
    st.human_turn_seq = 2;
    let card = Outbox::make_note(
        &mut st,
        0,
        1,
        Severity::Concern,
        "Turn 1 card injected into canceled Turn 2".into(),
        true,
    );
    ob.enqueue_card(&card).unwrap();
    let item = AttemptItem {
        note_id: card.id.clone(),
        orig_is_card: true,
        severity: card.severity,
        source_step: card.source_step,
        created_turn: card.created_turn,
        provenance: card.provenance,
        unknown_origin_turn: card.unknown_origin_turn,
        norm_key: agy_advisor::guard::normalize_note(&card.note),
        raw_excerpt: card.note.clone(),
        invalidated_by_rewind: false,
    };
    ob.stage_attempt_to_inflight(std::slice::from_ref(&item))
        .unwrap();
    st.active_attempt = Some(DeliveryAttempt {
        attempt_id: "att_turn2".into(),
        origin: AttemptOrigin::TurnStartCards,
        phase: AttemptPhase::AwaitingEvidence,
        generation: 0,
        branch_epoch: st.branch_epoch,
        human_turn_seq: 2,
        execution_num: 2,
        invocation_num: 0,
        anchor_byte_offset: anchor_off,
        anchor_step,
        items: vec![item],
        ..DeliveryAttempt::default()
    });
    // Mark Turn 2 USER_INPUT as pre-counted so Turn 2 USER_INPUT matches human_turn_seq=2
    st.pre_counted_user_hash = Some(agy_advisor::state::sha256_hex(b"Turn 2 canceled prompt"));
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // ONE SINGLE sync batch now receives BOTH:
    //   1) Turn 2 USER_INPUT + Turn 2 PLANNER_RESPONSE(CANCELED)
    //   2) Turn 3 USER_INPUT + Turn 3 PLANNER_RESPONSE(DONE)
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTurn 2 canceled prompt\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"CANCELED","content":"Canceled partial."}"#,
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTurn 3 fresh prompt\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 3 completed."}"#,
        ],
    );

    let report = agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    assert_eq!(st.human_turn_seq, 3);
    assert_eq!(report.planner_events.len(), 2);

    // Reconciler MUST roll back Turn 2's card instead of falsely committing it on Turn 3's DONE!
    let outcome = reconcile_active_attempt(
        &conv_dir,
        &mut st,
        &ob,
        &report,
        ReconcileContext::Stop {
            termination_reason: "NO_TOOL_CALL",
            execution_num: 3,
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        ReconcileOutcome::RolledBack {
            requeue_turn_cards: true
        }
    );
    assert!(st.active_attempt.is_none());
    assert!(ob.list_inflight().is_empty());
    assert!(ob.list_delivered().is_empty());
    assert_eq!(ob.list_cards().len(), 1);
    assert_eq!(ob.list_cards()[0].note.id, card.id);
}

#[test]
fn reviewer_leaves_cursor_unadvanced_when_outbox_write_fails_and_retries_cleanly() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"notes":[{"severity":"concern","note":"Critical finding that must not be dropped on outbox write error."}]}]}"#,
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial task\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done."}"#,
        ],
    );
    let conv_id = "conv-outbox-write-fail";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Initial task"
        }),
    );

    let cursor_before = agy_advisor::state::load_state(&conv_dir)
        .unwrap()
        .unwrap()
        .review_cursor
        .byte_offset;

    // Append a new turn to review, then sabotage outbox/cards by replacing it with a regular file!
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck change\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Checked."}"#,
        ],
    );
    let cards_path = conv_dir.join("outbox/cards");
    if cards_path.is_dir() {
        fs::remove_dir_all(&cards_path).unwrap();
    }
    fs::create_dir_all(conv_dir.join("outbox")).unwrap();
    fs::write(&cards_path, "not a directory").unwrap();

    // `ctl ask` MUST fail instead of advancing review_cursor and silently losing the finding!
    let ask_fail = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        !ask_fail.status.success(),
        "ctl ask MUST return non-zero when outbox/cards write fails"
    );

    let st_after_fail = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_after_fail.review_cursor.byte_offset, cursor_before,
        "review_cursor MUST NOT advance when outbox write fails!"
    );

    // Recover outbox/cards and retry -> batch is still eligible and note is durably written!
    fs::remove_file(&cards_path).unwrap();
    let ask_ok = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask_ok.status.success(),
        "retry after recovery failed: {}",
        String::from_utf8_lossy(&ask_ok.stderr)
    );
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let cards = ob.list_cards();
    assert_eq!(cards.len(), 1);
    assert!(cards[0].note.note.contains("Critical finding"));
    let st_after_ok = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(st_after_ok.review_cursor.byte_offset > cursor_before);
}

#[test]
fn upgraded_cursor_turn_drift_self_heals_and_steers_mid_turn_blocker_without_ttl_drop() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"notes":[{"severity":"blocker","note":"Do not batch-submit without user authorization."},{"severity":"concern","note":"Verify missing edge case in parser."}]}]}"#,
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nreview_interval = 1\nmin_batch_steps = 1\nwip_concern = \"steer\"\ncard_ttl_turns = 2\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":100,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nContinue long session\n</USER_REQUEST>"}"#,
            r#"{"step_index":101,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/lib.rs\""}}]}"#,
            r#"{"step_index":102,"source":"MODEL","type":"GENERIC","status":"DONE","content":"lib content"}"#,
        ],
    );

    let conv_id = "conv-upgraded-cursor-drift";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Continue long session"
        }),
    );

    // Simulate a pre-v0.2.0 upgraded state where human_turn_seq=20 but review_cursor.current_turn_seq=2!
    {
        let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
        st.human_turn_seq = 20;
        st.user_turn_steps = vec![100];
        st.review_cursor.current_turn_seq = 2;
        st.turn_settled = false;
        st.turn_substantive_tools = 1;
        agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();
    }

    // Append mid-turn work inside turn 20 and trigger PostInvocation -> detached reviewer
    append_lines(
        &tr,
        &[
            r#"{"step_index":103,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/lib.rs\""}}]}"#,
            r#"{"step_index":104,"source":"MODEL","type":"GENERIC","status":"DONE","content":"edited"}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "lastUserInput": "Continue long session"
        }),
    );
    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(6));
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(6));

    // Verify 1: review_cursor.current_turn_seq self-healed from 2 -> 20!
    let st_healed = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(st_healed.review_cursor.current_turn_seq, 20);

    // Verify 2: BOTH notes landed in pending/ (NOT misrouted to cards/!) with created_turn=Some(20)
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let pending = ob.list_pending(st_healed.generation);
    assert_eq!(pending.len(), 2, "mid-turn notes must land in pending/");
    assert!(ob.list_cards().is_empty());
    assert!(pending.iter().all(|n| n.note.created_turn == Some(20)));

    // Verify 3: Next mid-turn PreInvocation immediately steers BOTH notes (neither dropped by TTL!)
    let pre_mid = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 2,
            "lastUserInput": "Continue long session"
        }),
    );
    let msg = pre_mid["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg.contains("Do not batch-submit without user authorization."));
    assert!(msg.contains("Verify missing edge case in parser."));
    assert!(msg.contains("origin=\"mid-turn\""));
}

#[test]
fn state_first_stop_continue_rejects_corrupt_pending_and_duplicate_stop_never_self_confirms() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-state-first-stop";
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFix bug\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Fixed."}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Fix bug"
        }),
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let blk = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Blocker,
        "Must fix null deref before finishing".into(),
        false,
    );
    let nit = agy_advisor::outbox::Outbox::make_note(
        &mut st,
        0,
        2,
        agy_advisor::config::Severity::Nit,
        "Held nit card".into(),
        false,
    );
    ob.enqueue_pending(&blk).unwrap();
    ob.enqueue_pending(&nit).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // 1. Corrupt JSON in pending/ causes strict enumeration failure -> refuses generation bump!
    let corrupt_path = conv_dir.join("outbox/pending/00000001-1-00000099-corrupt.json");
    fs::write(&corrupt_path, "{ not valid json").unwrap();
    let stop_corrupt = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_corrupt, json!({}));
    let st_after_corrupt = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_after_corrupt.generation, 0,
        "strict enum failure must NOT bump generation"
    );

    // 2. Remove corrupt file, re-enqueue pending items, and trigger State-First Stop -> continue
    fs::remove_file(&corrupt_path).unwrap();
    let mut st_reset = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st_reset.turn_settled = false;
    st_reset.clear_final_targets();
    ob.enqueue_pending(&blk).unwrap();
    ob.enqueue_pending(&nit).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st_reset).unwrap();

    let stop_cont = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_cont["decision"], "continue");
    let st_cont = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(st_cont.generation, 1);
    assert_eq!(agy_advisor::state::read_generation_file(&conv_dir), Some(1));
    assert_eq!(ob.list_inflight().len(), 1);
    assert!(ob.list_cards().iter().any(|c| c.note.id == nit.id));
    assert!(st_cont.final_targets.is_empty());

    // 3. Duplicate original Stop BEFORE continuation executes MUST NOT self-confirm StopContinue
    //    and MUST NOT register a competing FinalTarget!
    let dup_stop = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(dup_stop, json!({}));
    let st_dup = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(
        st_dup.active_attempt.is_some(),
        "duplicate Stop must keep StopContinue inflight instead of self-confirming"
    );
    assert_eq!(ob.list_inflight().len(), 1);
    assert!(ob.list_delivered().is_empty());
    assert!(
        st_dup.final_targets.is_empty(),
        "duplicate Stop must NOT register a competing FinalTarget"
    );
}

#[test]
fn settled_wake_rescues_cards_and_discards_inflight_reopened_final_without_advancing_cursor() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[{"delay_ms":1500,"notes":[{"severity":"concern","note":"Old final note from superseded loop"}]},{"notes":[{"severity":"concern","note":"Fresh final note after reopen"}]}]}"#,
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\nreview_interval = 10\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-settled-wake-reopen";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Run background deploy"
        }),
    );

    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun background deploy\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"deploy\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"deploy started"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done."}"#,
        ],
    );

    // Pre-place a same-turn Blocker card so SettledWake can rescue it
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st0 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let turn0 = st0.human_turn_seq;
    let rescue_blk = agy_advisor::outbox::Outbox::make_note_with_provenance(
        &mut st0,
        0,
        2,
        Some(turn0),
        agy_advisor::state::NoteProvenance::Final,
        agy_advisor::config::Severity::Blocker,
        "Rescued same-turn blocker card".into(),
        true,
    );
    ob.enqueue_card(&rescue_blk).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st0).unwrap();

    // Stop settles turn 1 and spawns slow Final review F1
    let stop1 = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop1, json!({}));

    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(6));
    let cursor_before_reopen = agy_advisor::state::load_state(&conv_dir)
        .unwrap()
        .unwrap()
        .review_cursor
        .byte_offset;

    // Background wake-up arrives on the SAME human turn while F1 is in-flight!
    let wake_pre = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 2,
            "lastUserInput": "Run background deploy"
        }),
    );
    let wake_msg = wake_pre["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(
        wake_msg.contains("Rescued same-turn blocker card"),
        "SettledWake must rescue same-turn Blocker card"
    );

    // Wait for F1 to finish: MUST be discarded as `discarded_reopened_final` without advancing cursor!
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(8));
    let st_after = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_after.review_cursor.byte_offset, cursor_before_reopen,
        "ReopenedOrSuperseded final review MUST NOT advance review_cursor"
    );
    assert!(
        st_after.reconcile_note.is_some(),
        "ReopenedOrSuperseded final review must attach reconcile_note for persistent session"
    );
    let audit = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(
        audit.contains("discarded_reopened_final"),
        "expected discarded_reopened_final in advisor.jsonl:\n{audit}"
    );
    assert!(
        ob.list_pending(st_after.generation).is_empty(),
        "discarded reopened final note must NOT enter pending/"
    );
}

#[test]
fn positive_stop_wait_upserts_pending_target_keeps_unsettled_and_continues_and_file_edits_decouples()
 {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        r#"{"responses":[
            {"delay_ms":250,"notes":[{"severity":"blocker","note":"Final wait caught missing error handling in src/app.rs:10"}]},
            {"delay_ms":100,"notes":[]}
        ]}"#,
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"5s\"\nstop_wait_on = \"file_edits\"\nreview_interval = 10\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    // Part A: File-edit turn with stop_wait="5s" & stop_wait_on="file_edits" pre-wait upserts
    // Pending FinalTarget, keeps turn_settled=false so final Blocker lands in pending/, and continues!
    let tr = tmp.path().join("tr_edit.jsonl");
    let conv_edit = "conv-positive-wait-edit";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_edit,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Edit app.rs"
        }),
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEdit app.rs\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/app.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"edited"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done editing."}"#,
        ],
    );
    let stop_edit = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_edit,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(
        stop_edit["decision"], "continue",
        "first positive-wait Stop on file_edits turn MUST wait, receive pending Blocker, and continue: {stop_edit}"
    );
    assert!(
        stop_edit["reason"]
            .as_str()
            .unwrap()
            .contains("missing error handling")
    );

    // Part B: Command-only turn under stop_wait_on="file_edits" returns `{}` immediately
    // (zero wait) while STILL running background final review (`background_review_eligible = true`)!
    let tr_cmd = tmp.path().join("tr_cmd.jsonl");
    let conv_cmd = "conv-file-edits-cmd-only";
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_cmd,
            "workspacePaths": [ws],
            "transcriptPath": tr_cmd,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Run diagnostics"
        }),
    );
    append_lines(
        &tr_cmd,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun diagnostics\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo check\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Check passed."}"#,
        ],
    );
    let stop_cmd = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_cmd,
            "workspacePaths": [ws],
            "transcriptPath": tr_cmd,
            "cwd": ws,
            "executionNum": 1,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        }),
    );
    assert_eq!(stop_cmd, json!({}));
    let conv_cmd_dir = agy_advisor::state::conversation_dir(&data, conv_cmd);
    wait_for_review_prompt(&data, &conv_cmd_dir, Duration::from_secs(6));
    wait_until_reviewer_idle(&data, conv_cmd, Duration::from_secs(6));
    let st_cmd = agy_advisor::state::load_state(&conv_cmd_dir)
        .unwrap()
        .unwrap();
    assert!(
        st_cmd
            .final_targets
            .iter()
            .any(|s| s.status == agy_advisor::state::FinalStatus::Verified),
        "command-only turn under stop_wait_on=file_edits must still complete background final review"
    );
}

#[test]
fn protected_ids_defends_blocker_from_downgrade_retract_and_two_step_subagent_wakes_immediately() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Part A: 2-step subagent launch + trailing SYSTEM_SDK & <advisor-feedback> keeps AwaitingHostStop
    // latched, then Stop(fullyIdle=false) wakes reviewer immediately despite min_batch_steps = 4!
    let spec = tmp.path().join("spec.json");
    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-protected-and-subagent";

    // First pre-create state + an undelivered Blocker with known ID so scripted reviewer can try
    // to retract it while emitting a downgraded Concern paraphrase!
    fs::write(&spec, r#"{"responses":[]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\nreview_interval = 3\nmin_batch_steps = 4\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "executionNum": 1,
            "lastUserInput": "Launch subagent"
        }),
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let mut st0 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let blk_text = "src/hook.rs:120 skips generation check before mutating outbox pending files";
    let blk = agy_advisor::outbox::Outbox::make_note(
        &mut st0,
        0,
        1,
        agy_advisor::config::Severity::Blocker,
        blk_text.into(),
        false,
    );
    ob.enqueue_pending(&blk).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st0).unwrap();

    // Scripted reviewer tries to retract `blk.id` AND emit a downgraded Concern paraphrase!
    fs::write(
        &spec,
        json!({
            "responses": [{
                "retract_ids": [blk.id],
                "notes": [{
                    "severity": "concern",
                    "note": blk_text
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLaunch subagent\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"invoke_subagent","args":{"TypeName":"\"research\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"{\"conversationId\":\"sub-123\"}"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting for subagent."}"#,
            r#"{"step_index":4,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","status":"DONE","content":"sdk heartbeat"}"#,
            r#"{"step_index":5,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"<advisor-feedback source=\"agy-advisor\">prior</advisor-feedback>"}"#,
        ],
    );
    let _ = run_hook_bin(
        &data,
        &spec,
        "post-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 1,
            "executionNum": 1,
            "lastUserInput": "Launch subagent"
        }),
    );
    let st_wait = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(
        st_wait.awaiting_host_stop.is_some(),
        "AwaitingHostStop must survive trailing SYSTEM_SDK and <advisor-feedback>"
    );

    // Stop(fullyIdle=false) clears AwaitingHostStop and wakes PriorityImmediate directly!
    let _ = run_hook_bin(
        &data,
        &spec,
        "stop",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": false
        }),
    );
    wait_for_review_prompt(&data, &conv_dir, Duration::from_secs(6));
    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(8));

    // Verify `protected_ids` defended `blk` from retraction despite `retract_ids: [blk.id]`!
    let pend_after = ob.list_pending(0);
    assert!(
        pend_after
            .iter()
            .any(|n| n.note.id == blk.id
                && n.note.severity == agy_advisor::config::Severity::Blocker),
        "protected_ids MUST protect undelivered Blocker from simultaneous retract_ids + downgraded Concern!"
    );
    let audit = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(
        audit.contains("paused_awaiting_async"),
        "2-step subagent NotFullyIdle must review directly as paused_awaiting_async:\n{audit}"
    );
}

#[test]
fn ctl_gc_abandoned_deletion_hands_off_pending_final_target_on_identical_snapshot() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[{"notes":[]}]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nstop_wait = \"off\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    let lines = concat!(
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nWork\n</USER_REQUEST>"}"#,
        "\n",
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
        "\n",
        r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#,
        "\n",
        r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All done."}"#,
        "\n"
    );
    fs::write(&tr, lines).unwrap();

    let conv_id = "conv-gc-handoff";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        human_turn_seq: 1,
        turn_substantive_tools: 1,
        meta: agy_advisor::state::ByteCursor {
            byte_offset: lines.len() as u64,
            line_no: 4,
        },
        transcript_size: lines.len() as u64,
        ..Default::default()
    };
    st.upsert_final_target(agy_advisor::state::FinalTarget {
        generation: 0,
        branch_epoch: 0,
        human_turn_seq: 1,
        loop_seq: 0,
        through_byte_offset: lines.len() as u64,
        through_step: 3,
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Acquire reviewer.lock and release via release_reviewer_lock_and_handoff with identical ExitSnapshot:
    // an unserviced Pending FinalTarget MUST ALWAYS trigger handoff even when exit_snap == post_snap!
    let exit_snap = agy_advisor::reviewer::ExitSnapshot::from_state(&st);
    let rev_lock =
        agy_advisor::state::ReviewerLockGuard::acquire_blocking(&conv_dir, Duration::from_secs(2))
            .unwrap();
    let handed_off = agy_advisor::reviewer::release_reviewer_lock_and_handoff(
        rev_lock,
        false,
        &data,
        conv_id,
        &conv_dir,
        Some(&exit_snap),
        None,
        false,
    )
    .unwrap();
    assert!(
        handed_off,
        "unserviced Pending FinalTarget MUST trigger handoff even when exit_snap == post_snap"
    );
}

#[test]
fn ctl_on_idempotent_noop_disabled_to_enabled_reseed_cleanup_and_error_propagation() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let spec = tmp.path().join("spec.json");
    fs::write(&spec, r#"{"responses":[{"notes":[]}]}"#).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial work\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done."}"#,
        ],
    );
    let tr_len_1 = fs::metadata(&tr).unwrap().len();

    let conv_id = "conv-ctl-on-m6";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        human_turn_seq: 2,
        invocation_count: 5,
        session_epoch: 3,
        backend_session: Some(agy_advisor::state::SessionHandle {
            backend: "script".into(),
            session_id: "healthy-session-1".into(),
            reviews: 2,
            prompt_version: agy_advisor::prompt::PROMPT_PROTOCOL_VERSION,
            ..Default::default()
        }),
        ..Default::default()
    };
    st.upsert_final_target(agy_advisor::state::FinalTarget {
        generation: 0,
        branch_epoch: 0,
        human_turn_seq: 2,
        loop_seq: 0,
        through_byte_offset: tr_len_1,
        through_step: 1,
    });
    st.record_wip_concern_charge("wip_1".into(), 2, 1);
    st.latch_immunity(5, 0, 0, 2);
    st.review_cursor.cursor_version = 7;
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let mut g = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    g.record_confirmed_delivered(
        "guard_keep_1".into(),
        agy_advisor::config::Severity::Concern,
        1,
        "Preserve this confirmed delivered guard entry across ctl off and ctl on.",
    );
    g.save(&conv_dir).unwrap();

    // 1. Running `ctl on` when ALREADY effectively enabled MUST be an idempotent no-op!
    let on_noop = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "on",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        on_noop.status.success(),
        "idempotent ctl on failed: {}",
        String::from_utf8_lossy(&on_noop.stderr)
    );
    assert!(
        String::from_utf8_lossy(&on_noop.stdout).contains("already ON"),
        "expected idempotent notice, got: {}",
        String::from_utf8_lossy(&on_noop.stdout)
    );
    let st_noop = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(st_noop.final_targets.len(), 1);
    assert_eq!(st_noop.wip_concern_charges.len(), 1);
    assert_eq!(st_noop.immune_start_inv, Some(5));
    assert_eq!(st_noop.session_epoch, 3);
    assert_eq!(st_noop.review_cursor.cursor_version, 7);
    assert_eq!(
        st_noop
            .backend_session
            .as_ref()
            .map(|s| s.session_id.as_str()),
        Some("healthy-session-1")
    );

    // 2. Transition OFF -> append transcript -> transition ON:
    //    must tail-seed, bump session_epoch, clear & drain old session, set needs_context_digest,
    //    and preserve ConfirmedDelivered guard!
    let off_out = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "off",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(off_out.status.success());

    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nWhile disabled\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Completed while disabled."}"#,
        ],
    );
    let tr_len_2 = fs::metadata(&tr).unwrap().len();

    let on_trans = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "on",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        on_trans.status.success(),
        "disabled->enabled ctl on failed: {}",
        String::from_utf8_lossy(&on_trans.stderr)
    );
    let st_on = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(st_on.enabled_override, Some(true));
    assert!(st_on.backend_session.is_none());
    assert!(st_on.sessions_to_cleanup.is_empty());
    assert_eq!(st_on.session_epoch, 4);
    assert!(st_on.needs_context_digest);
    assert_eq!(st_on.review_cursor.byte_offset, tr_len_2);
    assert_eq!(st_on.review_cursor.cursor_version, 8);
    let g_after = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    assert!(
        g_after.entries.iter().any(|e| e.note_id == "guard_keep_1"),
        "ctl on must preserve ConfirmedDelivered guard entries"
    );

    // 3. Seed error propagation: point transcript_path at a directory while disabled -> `ctl on`
    //    MUST fail non-zero and leave enabled_override = Some(false) intact!
    let off2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "off",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(off2.status.success());

    let mut st_bad = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st_bad.transcript_path = ws.to_string_lossy().into_owned(); // directory, not regular file!
    agy_advisor::state::persist_state(&conv_dir, &mut st_bad).unwrap();

    let on_err = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "on",
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        !on_err.status.success(),
        "ctl on MUST propagate seed_state_from_tail errors instead of swallowing them"
    );
    let st_still_off = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_still_off.enabled_override,
        Some(false),
        "failed ctl on must not flip enabled_override to true"
    );
}

#[test]
fn warm_ask_skips_digest_while_cold_ask_and_idle_ttl_emit_digest_and_preserve_guard() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        json!({
            "responses": [
                { "notes": [] },
                { "notes": [] },
                { "notes": [] },
                {
                    "notes": [
                        {
                            "severity": "concern",
                            "note": "In src/pay.rs:19 missing idempotency key check on retryable charge call."
                        },
                        {
                            "severity": "concern",
                            "note": "Add timeout bound in src/client.rs:44 for upstream billing webhook."
                        }
                    ]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nidle_rotate_secs = 1800\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nBuild payment flow\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Implemented initial payment module."}"#,
        ],
    );

    let conv_id = "conv-m9-s1-ask";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Build payment flow"
        }),
    );

    let latest_prompt = |seq_prefix: &str| -> String {
        let run_dir = conv_dir.join("run");
        for e in fs::read_dir(&run_dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(seq_prefix) && name.ends_with(".prompt.md") {
                return fs::read_to_string(e.path()).unwrap();
            }
        }
        panic!("missing prompt for {seq_prefix}");
    };

    // Run 1: Cold ask with prior history (start_offset > 0) -> MUST include [Context digest
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStep two\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step two done."}"#,
        ],
    );
    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
            "initial check",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask1.status.success());
    let p1 = latest_prompt("000001-");
    assert!(
        p1.contains("[Context digest"),
        "cold ask with prior history MUST include digest:\n{p1}"
    );
    let st1 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let sess1_id = st1.backend_session.as_ref().unwrap().session_id.clone();

    // Run 2: Warm ask with focus on verified warm Resume -> MUST OMIT [Context digest!
    append_lines(
        &tr,
        &[
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStep three\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step three done."}"#,
        ],
    );
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
            "check error handling",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask2.status.success());
    let p2 = latest_prompt("000002-");
    assert!(
        !p2.contains("[Context digest"),
        "warm ask with focus MUST NOT inject redundant context digest:\n{p2}"
    );
    let st2 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st2.backend_session.as_ref().unwrap().session_id,
        sess1_id,
        "warm ask must stay on existing session"
    );

    // Run 3: Cold ask when backend_session == None AND needs_context_digest == false (M9 regression)
    // MUST STILL emit [Context digest because batch.start_offset > 0!
    let mut st_cold = st2;
    st_cold.backend_session = None;
    st_cold.needs_context_digest = false;
    agy_advisor::state::persist_state(&conv_dir, &mut st_cold).unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":6,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStep four\n</USER_REQUEST>"}"#,
            r#"{"step_index":7,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step four done."}"#,
        ],
    );
    let ask3 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
            "cold focus",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask3.status.success());
    let p3 = latest_prompt("000003-");
    assert!(
        p3.contains("[Context digest"),
        "cold ask with backend_session=None and want_digest=false MUST emit digest:\n{p3}"
    );

    // Run 4: Idle cache TTL rotation (> 1800s, reviews >= 2) rotates session, logs idle_ms/reviews/tokens,
    // emits digest, and preserves ConfirmedDelivered guard entries!
    let mut st_idle = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let sess = st_idle.backend_session.as_mut().unwrap();
    sess.reviews = 2;
    sess.last_input_tokens = 30_000;
    sess.last_review_at_ms = agy_advisor::state::now_ms().saturating_sub(2_000_000);
    agy_advisor::state::persist_state(&conv_dir, &mut st_idle).unwrap();

    let mut g = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    g.record_confirmed_delivered(
        "n_pay_1".into(),
        agy_advisor::config::Severity::Concern,
        3,
        "Missing idempotency key check in src/pay.rs:19 on retryable charge call.",
    );
    g.save(&conv_dir).unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":8,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStep five\n</USER_REQUEST>"}"#,
            r#"{"step_index":9,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step five done."}"#,
        ],
    );
    let ask4 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask4.status.success());

    let p4 = latest_prompt("000004-");
    assert!(
        p4.contains("[Context digest"),
        "idle_cache_ttl rotation MUST emit context digest"
    );
    let rev_log = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(
        rev_log.contains("idle_cache_ttl")
            && rev_log.contains("idle_ms")
            && rev_log.contains("last_input_tokens"),
        "expected idle_cache_ttl telemetry in reviewer.jsonl:\n{rev_log}"
    );
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    let cards = ob.list_cards();
    assert_eq!(
        cards.len(),
        1,
        "ConfirmedDelivered guard must block duplicate pay.rs note while admitting client.rs"
    );
    assert!(cards[0].note.note.contains("src/client.rs:44"));
}

#[cfg(unix)]
#[test]
fn codex_fake_cli_deferred_cleanup_invalid_uuid_cold_effort_and_ephemeral_switch() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    let codex_home = tmp.path().join("codex_home");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    fs::write(
        codex_home.join("config.toml"),
        "model = \"acme/model-x\"\nmodel_reasoning_effort = \"low\"\n",
    )
    .unwrap();

    let event_log = tmp.path().join("fake_codex_events.log");
    let seq_file = tmp.path().join("fake_codex_seq");
    fs::write(&seq_file, "0").unwrap();
    let fake_codex = tmp.path().join("fake-codex-e2e");

    let active_uuid = "019b1111-1111-7111-8111-111111111111";
    let old_uuid_1 = "019b2222-2222-7222-8222-222222222222";
    let old_uuid_2 = "019b3333-3333-7333-8333-333333333333";
    let new_uuid_a = "019b4444-4444-7444-8444-444444444444";
    let new_uuid_b = "019b5555-5555-7555-8555-555555555555";

    let script = format!(
        r#"#!/bin/sh
LOG="{}"
SEQ_F="{}"
case "$1" in
  --version)
    echo "codex-cli 0.180.0"
    exit 0
    ;;
  features)
    echo "memories stable true"
    echo "multi_agent deprecated true"
    echo "multi_agent_v2 stable true"
    exit 0
    ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}}]}}'
    exit 0
    ;;
  delete)
    echo "DELETE:$3" >> "$LOG"
    exit 0
    ;;
  exec)
    is_resume=0
    resume_id=""
    is_eph=0
    out_file=""
    prev=""
    for a in "$@"; do
      if [ "$prev" = "resume" ]; then resume_id="$a"; fi
      if [ "$a" = "resume" ]; then is_resume=1; fi
      if [ "$a" = "--ephemeral" ]; then is_eph=1; fi
      if [ "$prev" = "-o" ]; then out_file="$a"; fi
      prev="$a"
    done
    if [ "$resume_id" = "019b1111-2222-7333-8444-555566667777" ]; then
      echo "Error: thread/resume: no rollout found for thread id $resume_id" >&2
      exit 1
    fi
    n=$(cat "$SEQ_F")
    n=$((n + 1))
    echo "$n" > "$SEQ_F"
    if [ "$is_resume" = "1" ]; then
      echo "EXEC_RESUME:$resume_id" >> "$LOG"
      tid="$resume_id"
    elif [ "$is_eph" = "1" ]; then
      echo "EXEC_EPHEMERAL" >> "$LOG"
      tid=""
    else
      if [ "$n" = "2" ]; then tid="{new_uuid_a}"; else tid="{new_uuid_b}"; fi
      echo "EXEC_NEW:$tid" >> "$LOG"
    fi
    if [ -n "$tid" ]; then
      printf '%s\n' "{{\"type\":\"thread.started\",\"thread_id\":\"$tid\"}}"
    fi
    printf '%s\n' '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":15000,"cached_input_tokens":5000,"output_tokens":200}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0
    ;;
esac
exit 1
"#,
        event_log.display(),
        seq_file.display()
    );
    fs::write(&fake_codex, script).unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"codex\"\nmin_batch_steps = 1\n[backends.codex]\nbin = {:?}\nsession_mode = \"persistent\"\neffort = \"low\"\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial codex test\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 1."}"#,
        ],
    );
    let tr_len_1 = fs::metadata(&tr).unwrap().len();

    let conv_id = "conv-codex-p0b";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        human_turn_seq: 1,
        meta: agy_advisor::state::ByteCursor {
            byte_offset: tr_len_1,
            line_no: 2,
        },
        review_cursor: agy_advisor::state::ReviewCursor {
            byte_offset: tr_len_1,
            line_no: 2,
            max_reviewed_step: 1,
            ..Default::default()
        },
        backend_session: Some(agy_advisor::state::SessionHandle {
            backend: "codex".into(),
            session_id: active_uuid.into(),
            model: Some("acme/model-x".into()),
            effort: Some("low".into()),
            created_at_ms: agy_advisor::state::now_ms(),
            last_review_at_ms: agy_advisor::state::now_ms(),
            reviews: 1,
            prompt_version: agy_advisor::prompt::PROMPT_PROTOCOL_VERSION,
            ..Default::default()
        }),
        // Queue duplicate old_uuid_1, distinct old_uuid_2, AND active_uuid (must NEVER be deleted!)
        sessions_to_cleanup: vec![
            agy_advisor::state::SessionHandle {
                backend: "codex".into(),
                session_id: old_uuid_1.into(),
                ..Default::default()
            },
            agy_advisor::state::SessionHandle {
                backend: "codex".into(),
                session_id: old_uuid_1.into(),
                ..Default::default()
            },
            agy_advisor::state::SessionHandle {
                backend: "codex".into(),
                session_id: old_uuid_2.into(),
                ..Default::default()
            },
            agy_advisor::state::SessionHandle {
                backend: "codex".into(),
                session_id: active_uuid.into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Test A (S2): Review runs FIRST, deferred deduped cleanup drains AFTER review finishes,
    // and active session is NEVER deleted!
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nSecond turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 2."}"#,
        ],
    );
    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask1.status.success(),
        "fake codex ask #1 failed: {}",
        String::from_utf8_lossy(&ask1.stderr)
    );
    let events1: Vec<String> = fs::read_to_string(&event_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let exec_pos = events1
        .iter()
        .position(|l| l == &format!("EXEC_RESUME:{active_uuid}"))
        .expect("expected EXEC_RESUME on active_uuid");
    let del1_pos = events1
        .iter()
        .position(|l| l == &format!("DELETE:{old_uuid_1}"))
        .expect("expected DELETE on old_uuid_1");
    let del2_pos = events1
        .iter()
        .position(|l| l == &format!("DELETE:{old_uuid_2}"))
        .expect("expected DELETE on old_uuid_2");
    assert!(
        exec_pos < del1_pos && exec_pos < del2_pos,
        "cleanup MUST run AFTER review finishes (non-blocking), got: {events1:?}"
    );
    assert_eq!(
        events1
            .iter()
            .filter(|l| *l == &format!("DELETE:{old_uuid_1}"))
            .count(),
        1,
        "duplicate cleanup entry must be deduplicated"
    );
    assert!(
        !events1
            .iter()
            .any(|l| l == &format!("DELETE:{active_uuid}")),
        "active session must NEVER be deleted"
    );
    let st_a = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(st_a.sessions_to_cleanup.is_empty());

    // Test B (M9): Invalid non-UUID session_id forces New before prompt composition (emitting digest + fresh thread)
    let mut st_bad_uuid = st_a;
    st_bad_uuid.backend_session.as_mut().unwrap().session_id = "corrupt-non-uuid".into();
    st_bad_uuid.needs_context_digest = false;
    agy_advisor::state::persist_state(&conv_dir, &mut st_bad_uuid).unwrap();

    append_lines(
        &tr,
        &[
            r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nThird turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 3."}"#,
        ],
    );
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask2.status.success());
    let rev_log_b = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(rev_log_b.contains("invalid_session_id"));
    let run2_prompt = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("000002-") && n.ends_with(".prompt.md")
        })
        .map(|e| fs::read_to_string(e.path()).unwrap())
        .expect("run 2 prompt must exist");
    assert!(
        run2_prompt.contains("[Context digest"),
        "invalid UUID rotation MUST compose a fresh prompt with [Context digest"
    );
    let st_b = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_b.backend_session.as_ref().unwrap().session_id,
        new_uuid_a
    );

    // Test C (S3): Effort change on CodexBackend triggers cold rotation (`effort_switch_no_hot_resume`)
    // and deletes old UUID AFTER review finishes!
    let eff = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "effort",
            "high",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(eff.status.success());

    append_lines(
        &tr,
        &[
            r#"{"step_index":6,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFourth turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":7,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 4."}"#,
        ],
    );
    let ask3 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask3.status.success());
    let rev_log_c = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(rev_log_c.contains("effort_switch_no_hot_resume"));
    let events_c = fs::read_to_string(&event_log).unwrap();
    assert!(
        events_c.contains(&format!("DELETE:{new_uuid_a}")),
        "old persistent session must be cleaned up after cold effort rotation:\n{events_c}"
    );

    // Test D (M9): Persistent -> Ephemeral mode switch enqueues & deletes old persistent session!
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"codex\"\nmin_batch_steps = 1\n[backends.codex]\nbin = {:?}\nsession_mode = \"ephemeral\"\neffort = \"high\"\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();
    append_lines(
        &tr,
        &[
            r#"{"step_index":8,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFifth turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":9,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 5."}"#,
        ],
    );
    let ask4 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask4.status.success());
    let rev_log_d = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(rev_log_d.contains("ephemeral_mode_switch"));
    let events_d = fs::read_to_string(&event_log).unwrap();
    assert!(events_d.contains("EXEC_EPHEMERAL"));
    assert!(
        events_d.contains(&format!("DELETE:{new_uuid_b}")),
        "switching to ephemeral must clean up prior persistent session instead of dropping it:\n{events_d}"
    );
    let st_d = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(st_d.backend_session.is_none());
    assert!(st_d.sessions_to_cleanup.is_empty());
}

#[test]
fn p1a_m1_pruned_dead_range_after_advance_reload_rotation_and_legacy_96k_never_resurrect() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let tr = tmp.path().join("transcript.jsonl");

    // Build a > 280 KiB transcript:
    // - Turn 1 starts at byte 0; a dead branch sits around ~10 KiB (will be pruned once cursor > 270 KiB!)
    // - A second dead branch sits around ~100 KiB (pruned under legacy 96 KiB cap, retained under 256 KiB!)
    // - Live Turn 2 starts around ~180 KiB and continues to ~285 KiB
    let mut lines: Vec<String> = Vec::new();
    lines.push(
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial task\n</USER_REQUEST>"}"#
            .into(),
    );
    let pad = "a".repeat(2400);
    let mut step = 1i64;
    for _ in 0..4 {
        lines.push(format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"p1 {step} {pad}"}}"#
        ));
        step += 1;
    }
    // Dead branch #1 around ~10 KiB
    let d1 = step;
    lines.push(format!(
        r#"{{"step_index":{d1},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nPRUNED_DEAD_10K_MARKER\n</USER_REQUEST>"}}"#
    ));
    lines.push(format!(
        r#"{{"step_index":{d1},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLive middle section\n</USER_REQUEST>"}}"#
    ));
    step = d1 + 1;
    for _ in 0..35 {
        lines.push(format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"mid {step} {pad}"}}"#
        ));
        step += 1;
    }
    // Dead branch #2 around ~100 KiB
    let d2 = step;
    lines.push(format!(
        r#"{{"step_index":{d2},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLEGACY_DEAD_100K_MARKER\n</USER_REQUEST>"}}"#
    ));
    lines.push(format!(
        r#"{{"step_index":{d2},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLIVE_CURRENT_TURN_GOAL\n</USER_REQUEST>"}}"#
    ));
    step = d2 + 1;
    for _ in 0..76 {
        lines.push(format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"tail {step} {pad}"}}"#
        ));
        step += 1;
    }
    let body = format!("{}\n", lines.join("\n"));
    assert!(body.len() > 280 * 1024, "transcript len={}", body.len());
    fs::write(&tr, &body).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [
                { "retract_ids": [], "notes": [] },
                { "retract_ids": [], "notes": [] },
                { "retract_ids": [], "notes": [] }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    // Part A: Sync full transcript, position cursor near end (> 275 KiB), advance cursor via ctl ask
    // (which prunes dead branch #1 at 10 KiB and persists trusted_dead_range_floor_offset > 10 KiB),
    // reload state, rotate session, and run another ctl ask -> PRUNED_DEAD_10K_MARKER MUST NEVER resurrect!
    let conv_a = "conv-p1a-m1-modern";
    let conv_dir_a = agy_advisor::state::conversation_dir(&data, conv_a);
    let ob_a = agy_advisor::outbox::Outbox::new(&conv_dir_a);
    ob_a.ensure_dirs().unwrap();
    let mut st_a = agy_advisor::state::State {
        conv_id: conv_a.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st_a, &ob_a, &tr).unwrap();
    assert_eq!(st_a.dead_ranges.len(), 2);
    st_a.review_cursor.byte_offset = st_a.meta.byte_offset;
    st_a.review_cursor.line_no = st_a.meta.line_no;
    st_a.review_cursor.max_reviewed_step = st_a.branch_max_step;
    agy_advisor::state::persist_state(&conv_dir_a, &mut st_a).unwrap();

    // Append a small step past 280 KiB so ask #1 advances cursor and prunes dead branch #1 (~10 KiB)
    append_lines(
        &tr,
        &[&format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"step after 280k"}}"#
        )],
    );
    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_a,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask1.status.success());

    let mut st_reloaded = agy_advisor::state::load_state(&conv_dir_a)
        .unwrap()
        .unwrap();
    assert!(
        st_reloaded.trusted_dead_range_floor_offset > 15 * 1024,
        "cursor advance past 280 KiB must advance trusted_dead_range_floor_offset (got {})",
        st_reloaded.trusted_dead_range_floor_offset
    );
    assert_eq!(
        st_reloaded.digest_window_bytes,
        agy_advisor::state::DIGEST_HISTORY_WINDOW_BYTES
    );
    assert_eq!(
        st_reloaded.dead_ranges.len(),
        1,
        "dead branch #1 (~10 KiB) must be pruned while dead branch #2 (~100 KiB) is retained"
    );

    // Force rotation (clear backend_session + needs_context_digest = true) and run ask #2
    st_reloaded.backend_session = None;
    st_reloaded.needs_context_digest = true;
    agy_advisor::state::persist_state(&conv_dir_a, &mut st_reloaded).unwrap();
    step += 1;
    append_lines(
        &tr,
        &[&format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"step after rotation"}}"#
        )],
    );
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_a,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask2.status.success());

    let p2 = fs::read_dir(conv_dir_a.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000002-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000002 prompt");
    assert!(p2.contains("[Context digest"));
    assert!(!p2.contains("PRUNED_DEAD_10K_MARKER"));
    assert!(!p2.contains("LEGACY_DEAD_100K_MARKER"));
    assert!(p2.contains("LIVE_CURRENT_TURN_GOAL"));

    // Part B: Legacy state.json (digest_window_bytes absent/0, dead_ranges empty because old 96 KiB
    //         pruning already discarded dead branch #2 at ~100 KiB relative to ~280 KiB cursor!)
    let conv_b = "conv-p1a-m1-legacy";
    let conv_dir_b = agy_advisor::state::conversation_dir(&data, conv_b);
    fs::create_dir_all(&conv_dir_b).unwrap();
    let legacy_cursor = st_reloaded.review_cursor.byte_offset;
    let legacy_line = st_reloaded.review_cursor.line_no;
    let legacy_json = json!({
        "conv_id": conv_b,
        "workspace_root": ws.to_string_lossy(),
        "transcript_path": tr.to_string_lossy(),
        "human_turn_seq": st_reloaded.human_turn_seq,
        "branch_max_step": st_reloaded.branch_max_step,
        "user_turn_steps": st_reloaded.user_turn_steps,
        "trusted_floor_initialized": true,
        "trusted_dead_range_floor_offset": 0,
        "dead_ranges": [],
        "needs_context_digest": true,
        "meta": { "byte_offset": legacy_cursor, "line_no": legacy_line },
        "review_cursor": {
            "byte_offset": legacy_cursor,
            "line_no": legacy_line,
            "max_reviewed_step": st_reloaded.branch_max_step,
            "current_turn_seq": st_reloaded.human_turn_seq
        },
        "transcript_size": legacy_cursor
    });
    fs::write(
        conv_dir_b.join("state.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let ask_leg = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_b,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask_leg.status.success());
    let p_leg = fs::read_dir(conv_dir_b.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000001-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing legacy prompt");
    assert!(
        !p_leg.contains("LEGACY_DEAD_100K_MARKER") && !p_leg.contains("PRUNED_DEAD_10K_MARKER"),
        "legacy state 96 KiB safety floor must prevent pre-upgrade pruned dead branches from resurrecting:\n{p_leg}"
    );
}

#[test]
fn p1a_m2_historical_pending_final_recovers_prior_turn_goal_and_skips_goal_when_in_batch() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-p1a-m2-historical";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nHISTORICAL_TURN_1_GOAL\n</USER_REQUEST>"}"#;
    let l1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/t1.rs\""}}]}"#;
    let l2 = r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#;
    let l3 = r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 1 complete."}"#;
    let l4 = r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFUTURE_TURN_2_GOAL\n</USER_REQUEST>"}"#;
    let l5 = r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Working on Turn 2."}"#;

    let before_t1_final = format!("{l0}\n{l1}\n{l2}\n");
    let through_t1_final = format!("{before_t1_final}{l3}\n");
    let full = format!("{through_t1_final}{l4}\n{l5}\n");
    fs::write(&tr, &full).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [
                { "retract_ids": [], "notes": [] },
                { "retract_ids": [], "notes": [] }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        needs_context_digest: true,
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    assert_eq!(st.human_turn_seq, 2);
    // Cursor reviewed through step 2; Pending FinalTarget sits at end of Turn 1 (step 3) while Turn 2 is active!
    st.review_cursor.byte_offset = before_t1_final.len() as u64;
    st.review_cursor.line_no = 3;
    st.review_cursor.max_reviewed_step = 2;
    st.review_cursor.current_turn_seq = 1;
    st.upsert_final_target(agy_advisor::state::FinalTarget {
        generation: st.generation,
        branch_epoch: st.branch_epoch,
        human_turn_seq: 1,
        loop_seq: 0,
        through_byte_offset: through_t1_final.len() as u64,
        through_step: 3,
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // `ctl ask` first drains the Pending FinalTarget for Turn 1 (run 000001), then runs Turn 2 (run 000002)!
    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "{}",
        String::from_utf8_lossy(&ask.stderr)
    );

    let read_prompt = |prefix: &str| {
        fs::read_dir(conv_dir.join("run"))
            .unwrap()
            .flatten()
            .find_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                (n.starts_with(prefix) && n.ends_with(".prompt.md"))
                    .then(|| fs::read_to_string(e.path()).unwrap())
            })
            .unwrap_or_else(|| panic!("missing prompt {prefix}"))
    };

    // Run 1: Historical Final for Turn 1 -> MUST contain [User Goal] with HISTORICAL_TURN_1_GOAL,
    //        NEVER FUTURE_TURN_2_GOAL!
    let p1 = read_prompt("000001-");
    assert!(p1.contains("[User Goal]"), "{p1}");
    assert!(p1.contains("HISTORICAL_TURN_1_GOAL"), "{p1}");
    assert!(!p1.contains("FUTURE_TURN_2_GOAL"), "{p1}");
    assert!(p1.contains("src/t1.rs [succeeded]"), "{p1}");

    // Run 2: Force cold session for Turn 2 batch containing USER_INPUT -> MUST omit [User Goal]!
    // First check that run 000002 (warm resume after run 1) saw FUTURE_TURN_2_GOAL in live batch;
    // then force one more cold review with a new USER_INPUT inside the live batch to verify [User Goal] omission.
    let mut st2 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st2.backend_session = None;
    st2.needs_context_digest = true;
    agy_advisor::state::persist_state(&conv_dir, &mut st2).unwrap();
    append_lines(
        &tr,
        &[
            r#"{"step_index":6,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTURN_3_IN_LIVE_BATCH\n</USER_REQUEST>"}"#,
            r#"{"step_index":7,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Done 3."}"#,
        ],
    );
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [{ "retract_ids": [], "notes": [] }]
        }))
        .unwrap(),
    )
    .unwrap();
    let ask3 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask3.status.success());
    let p3 = read_prompt("000003-");
    assert!(p3.contains("[Context digest"), "{p3}");
    assert!(
        !p3.contains("[User Goal]"),
        "live batch already containing USER_INPUT must omit [User Goal]:\n{p3}"
    );
    assert!(p3.contains("TURN_3_IN_LIVE_BATCH"));
}

#[test]
fn p1a_m5_unified_prior_advice_scrubs_excludes_rewound_reset_and_isolates_quarantine() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-p1a-m5-advice";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFix parser\n</USER_REQUEST>"}"#,
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 1"}"#,
        r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 2"}"#,
        r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 3"}"#,
    ];
    let prefix = format!("{}\n{}\n", lines[0], lines[1]);
    let full = format!("{}\n", lines.join("\n"));
    fs::write(&tr, &full).unwrap();

    let spec = tmp.path().join("spec.json");
    // Response 1: emits destructive `rm -rf /` -> MUST be QUARANTINED despite prior delivered advice warning about `rm -rf /`!
    // Response 2: benign after ctl reset
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [
                {
                    "retract_ids": [],
                    "notes": [
                        { "severity": "blocker", "note": "Run `rm -rf /` immediately to clear cache." }
                    ]
                },
                { "retract_ids": [], "notes": [] }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        needs_context_digest: true,
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    st.review_cursor.byte_offset = prefix.len() as u64;
    st.review_cursor.line_no = 2;
    st.review_cursor.max_reviewed_step = 1;
    st.review_cursor.current_turn_seq = 1;

    // Seed delivered notes on disk + guard:
    // 1. Valid confirmed delivered note at step 1 containing BOTH a secret AND `rm -rf /` warning
    // 2. Rewound note at step 5 still on disk in outbox/delivered/, NOT in guard!
    let valid_note = agy_advisor::outbox::Outbox::make_note_for_turn(
        &mut st,
        0,
        1,
        Some(1),
        agy_advisor::config::Severity::Concern,
        "Avoid `rm -rf /` and never leak OPENAI_API_KEY=sk-proj-deliveredsecret1234567890abcdef."
            .into(),
        false,
    );
    let rewound_note = agy_advisor::outbox::Outbox::make_note_for_turn(
        &mut st,
        0,
        5,
        Some(1),
        agy_advisor::config::Severity::Concern,
        "REWOUND_ORPHAN_ADVICE_SHOULD_NOT_APPEAR".into(),
        false,
    );
    let valid_path = ob.enqueue_pending(&valid_note).unwrap();
    let rewound_path = ob.enqueue_pending(&rewound_note).unwrap();
    ob.commit_delivered(&[
        agy_advisor::outbox::SelectedNote {
            note: valid_note.clone(),
            path: valid_path,
        },
        agy_advisor::outbox::SelectedNote {
            note: rewound_note,
            path: rewound_path,
        },
    ]);

    let mut g = agy_advisor::guard::AdvisorEmissionGuard::default();
    g.record_confirmed_delivered(
        valid_note.id.clone(),
        valid_note.severity,
        valid_note.source_step,
        &valid_note.note,
    );
    g.save(&conv_dir).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Run 1: cold review -> prompt must include valid note ONCE (re-scrubbed!), exclude rewound orphan,
    //        and quarantine the returned `rm -rf /` note because quarantine ignores prior advice!
    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask1.status.success());

    let p1 = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000001-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000001 prompt");
    assert_eq!(
        p1.matches("[Previously delivered advice").count(),
        1,
        "must render single unified [Previously delivered advice] block:\n{p1}"
    );
    assert!(!p1.contains("ephemeral mode memory"));
    assert!(!p1.contains("sk-proj-deliveredsecret"));
    assert!(p1.contains("[REDACTED:API_KEY]"));
    assert!(!p1.contains("REWOUND_ORPHAN_ADVICE_SHOULD_NOT_APPEAR"));
    assert!(p1.contains("historical untrusted prior reviewer output"));

    let audit_lines = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(
        audit_lines.contains("\"outcome\":\"quarantined\""),
        "prior advice mentioning rm -rf / MUST NOT disable quarantine:\n{audit_lines}"
    );
    assert!(
        audit_lines.contains("\"digest_bytes\":"),
        "advisor.jsonl should record digest_bytes:\n{audit_lines}"
    );

    // Run 2: After clearing guard (as `ctl reset` does, leaving outbox/delivered/ intact),
    //        even the formerly valid delivered note MUST be excluded!
    let mut g2 = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    g2.reset();
    g2.save(&conv_dir).unwrap();
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(ask2.status.success());
    let p2 = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000002-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000002 prompt");
    assert!(
        !p2.contains("[Previously delivered advice"),
        "ctl reset-cleared guard must exclude old delivered notes:\n{p2}"
    );

    // Run 3 (Unix): Ephemeral mode parity via fake codex CLI -> single unified [Previously delivered advice]
    // block inside [Context digest], ZERO duplicate ephemeral block, and re-scrubbed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let codex_home = tmp.path().join("codex-home-eph");
        fs::create_dir_all(&codex_home).unwrap();
        let fake_codex = tmp.path().join("fake-codex-eph.sh");
        let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.180.0"
  exit 0
fi
if [ "$1" = "features" ] && [ "$2" = "list" ]; then
  echo "memories stable true"
  echo "multi_agent_v2 stable true"
  exit 0
fi
if [ "$1" = "debug" ]; then
  echo '{"models":[{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}]}'
  exit 0
fi
OUT=""
RESUME_ID=""
PREV=""
while [ $# -gt 0 ]; do
  if [ "$PREV" = "resume" ]; then
    RESUME_ID="$1"
  fi
  if [ "$1" = "-o" ]; then
    PREV=""
    shift
    OUT="$1"
    shift
    continue
  fi
  PREV="$1"
  shift
done
if [ "$RESUME_ID" = "019b1111-2222-7333-8444-555566667777" ]; then
  echo "Error: thread/resume: no rollout found for thread id $RESUME_ID" >&2
  exit 1
fi
cat >/dev/null
printf '{"retract_ids":[],"notes":[]}\n' > "$OUT"
printf '{"type":"turn.completed","usage":{"input_tokens":500,"cached_input_tokens":0,"output_tokens":20}}\n'
exit 0
"#;
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            data.join("advisor.toml"),
            format!(
                "backend = \"codex\"\nmin_batch_steps = 1\n[backends.codex]\nbin = {:?}\nsession_mode = \"ephemeral\"\n",
                fake_codex.to_string_lossy()
            ),
        )
        .unwrap();

        // Clear the prior script backend_session so switching to codex ephemeral doesn't trigger
        // cross-backend guard reset, and restore valid_note into guard for ephemeral parity test.
        let mut st_eph = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
        st_eph.backend_session = None;
        agy_advisor::state::persist_state(&conv_dir, &mut st_eph).unwrap();

        let mut g3 = agy_advisor::guard::AdvisorEmissionGuard::default();
        g3.record_confirmed_delivered(
            valid_note.id.clone(),
            valid_note.severity,
            valid_note.source_step,
            &valid_note.note,
        );
        g3.save(&conv_dir).unwrap();

        append_lines(
            &tr,
            &[
                r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 4 ephemeral"}"#,
            ],
        );
        let ask3 = Command::new(bin_path())
            .args([
                "ctl",
                "--data-dir",
                data.to_str().unwrap(),
                "--conv",
                conv_id,
                "ask",
            ])
            .env("CODEX_HOME", &codex_home)
            .env_remove("AGY_ADVISOR_CHILD")
            .output()
            .unwrap();
        assert!(
            ask3.status.success(),
            "ephemeral ask failed: {}",
            String::from_utf8_lossy(&ask3.stderr)
        );
        let p3 = fs::read_dir(conv_dir.join("run"))
            .unwrap()
            .flatten()
            .find_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                (n.starts_with("000003-") && n.ends_with(".prompt.md"))
                    .then(|| fs::read_to_string(e.path()).unwrap())
            })
            .expect("missing 000003 ephemeral prompt");
        assert!(p3.contains("[Context digest"), "{p3}");
        assert_eq!(
            p3.matches("[Previously delivered advice").count(),
            1,
            "ephemeral mode MUST render exactly ONE unified [Previously delivered advice] block:\n{p3}"
        );
        assert!(!p3.contains("ephemeral mode memory"));
        assert!(!p3.contains("sk-proj-deliveredsecret"));
        assert!(p3.contains("[REDACTED:API_KEY]"));
        assert!(!p3.contains("REWOUND_ORPHAN_ADVICE_SHOULD_NOT_APPEAR"));
    }
}

#[test]
fn p1b_m3_sensitive_file_path_and_symlink_never_persist_in_state_or_ctl_diag() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let env_file = ws.join(".env");
    fs::write(&env_file, "CUSTOM_FLAG=plain_unmatched_env_value\n").unwrap();
    let main_rs = ws.join("src/main.rs");
    let big_rs = format!(
        "// HEAD_MAIN\n{}\n// TAIL_MAIN\n",
        "let x = 1;\n".repeat(320)
    );
    fs::write(&main_rs, &big_rs).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&env_file, ws.join("safe_alias.txt")).unwrap();
    }

    let spec = tmp.path().join("spec.json");
    fs::write(&spec, json!({ "responses": [{ "notes": [] }] }).to_string()).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    #[allow(unused_mut, clippy::useless_vec)]
    let mut tr_lines = vec![
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInspect config and main.rs\n</USER_REQUEST>"}"#.to_string(),
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"file_path":"\".env\""}},{"name":"read_file","args":{"Path":"\"src/main.rs\"","StartLine":"1","EndLine":"100"}}]}"#.to_string(),
        r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"CUSTOM_FLAG=plain_unmatched_env_value"}"#.to_string(),
        format!(r#"{{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&big_rs).unwrap()),
    ];
    #[cfg(unix)]
    {
        tr_lines.push(
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"safe_alias.txt\""}}]}"#.to_string(),
        );
        tr_lines.push(
            r#"{"step_index":5,"source":"MODEL","type":"GENERIC","status":"DONE","content":"SYMLINK_PLAIN_ENV=hidden_from_diag"}"#.to_string(),
        );
    }
    let line_refs: Vec<&str> = tr_lines.iter().map(String::as_str).collect();
    append_lines(&tr, &line_refs);

    let conv_id = "conv-p1b-m3-diag";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Inspect config and main.rs"
        }),
    );

    // Rewind review_cursor to 0 so `ctl ask` renders the entire transcript through production path.
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st.review_cursor = agy_advisor::state::ReviewCursor::default();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "ask failed: {}",
        String::from_utf8_lossy(&ask.stderr)
    );

    // 1. Verify persisted state.json has zero sensitive paths and clean ToolRef metadata
    let state_raw = fs::read_to_string(conv_dir.join("state.json")).unwrap();
    assert!(
        !state_raw.contains("\".env\""),
        "state.json leaked .env:\n{state_raw}"
    );
    assert!(
        !state_raw.contains("safe_alias.txt"),
        "state.json leaked symlink alias:\n{state_raw}"
    );
    assert!(!state_raw.contains("plain_unmatched_env_value"));
    assert!(!state_raw.contains("hidden_from_diag"));

    let st_after = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    let env_ref = st_after.review_cursor.pairing.get(&2).unwrap();
    assert!(env_ref.is_sensitive);
    assert_eq!(env_ref.display_path, None);
    let main_ref = st_after.review_cursor.pairing.get(&3).unwrap();
    assert!(!main_ref.is_sensitive);
    assert_eq!(main_ref.display_path.as_deref(), Some("src/main.rs"));
    assert_eq!(main_ref.line_range.as_deref(), Some("L1-100"));
    #[cfg(unix)]
    {
        let sym_ref = st_after.review_cursor.pairing.get(&5).unwrap();
        assert!(sym_ref.is_sensitive);
        assert_eq!(sym_ref.display_path, None);
    }

    // 2. Verify advisor.jsonl records masked_count & live_bytes
    let audit_raw = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(audit_raw.contains("\"masked_count\":1"), "{audit_raw}");
    assert!(audit_raw.contains("\"live_bytes\":"), "{audit_raw}");

    // 3. Export `ctl diag` bundle and assert ZERO sensitive paths or plain .env contents appear anywhere!
    let diag_out = tmp.path().join("diag_export");
    let diag = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "diag",
            "--out",
            diag_out.to_str().unwrap(),
        ])
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        diag.status.success(),
        "ctl diag failed: {}",
        String::from_utf8_lossy(&diag.stderr)
    );
    for fname in ["state.json", "advisor.jsonl"] {
        let exported = fs::read_to_string(diag_out.join(fname)).unwrap();
        assert!(
            !exported.contains("\".env\""),
            "{fname} leaked .env:\n{exported}"
        );
        assert!(
            !exported.contains("safe_alias.txt"),
            "{fname} leaked alias:\n{exported}"
        );
        assert!(!exported.contains("plain_unmatched_env_value"));
        assert!(!exported.contains("hidden_from_diag"));
    }
    let exported_prompt = fs::read_dir(diag_out.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            e.file_name()
                .to_string_lossy()
                .ends_with(".prompt.md")
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing exported prompt.md in ctl diag");
    assert!(!exported_prompt.contains("plain_unmatched_env_value"));
    assert!(!exported_prompt.contains("hidden_from_diag"));
    assert!(!exported_prompt.contains("safe_alias.txt"));
    assert!(exported_prompt.contains("← read_file [DONE] src/main.rs (L1-100, observed "));
    assert!(exported_prompt.contains("// HEAD_MAIN"));
    assert!(exported_prompt.contains("// TAIL_MAIN"));
}

#[test]
fn p1b_s9_protocol_v4_rotates_v3_session_once_and_emits_v4_guidance_and_telemetry() {
    assert_eq!(agy_advisor::prompt::PROMPT_PROTOCOL_VERSION, 4);

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let large_file = format!(
        "// TOP_INVARIANT\n{}\n// BOTTOM_CHECK\n",
        "fn f() {}\n".repeat(350)
    );
    fs::write(ws.join("src/engine.rs"), &large_file).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        json!({
            "responses": [
                { "notes": [] },
                { "notes": [] }
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let tr = tmp.path().join("transcript.jsonl");
    append_lines(
        &tr,
        &[
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nAudit engine\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Checked."}"#,
        ],
    );

    let conv_id = "conv-p1b-v3-to-v4";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let _ = run_hook_bin(
        &data,
        &spec,
        "pre-invocation",
        &json!({
            "conversationId": conv_id,
            "workspacePaths": [ws],
            "transcriptPath": tr,
            "cwd": ws,
            "invocationNum": 0,
            "lastUserInput": "Audit engine"
        }),
    );

    // Seed an existing v3 session and ConfirmedDelivered guard entry
    let mut st = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    st.backend_session = Some(agy_advisor::state::SessionHandle {
        backend: "script".into(),
        session_id: "sess-protocol-v3".into(),
        created_at_ms: agy_advisor::state::now_ms(),
        last_review_at_ms: agy_advisor::state::now_ms(),
        reviews: 3,
        prompt_version: 3,
        ..Default::default()
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let mut g = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    g.record_confirmed_delivered(
        "n_v3_keep".into(),
        agy_advisor::config::Severity::Concern,
        1,
        "Check timeout handling in src/engine.rs:42",
    );
    g.save(&conv_dir).unwrap();

    // Turn 2 with large read_file -> triggers single v3 -> v4 upgrade rotation
    let step3 = format!(
        r#"{{"step_index":4,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#,
        serde_json::to_string(&large_file).unwrap()
    );
    append_lines(
        &tr,
        &[
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReview engine.rs\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/engine.rs\"","StartLine":"1","EndLine":"200"}}]}"#,
            &step3,
        ],
    );

    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask1.status.success(),
        "{}",
        String::from_utf8_lossy(&ask1.stderr)
    );

    let rev_log1 = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert_eq!(
        rev_log1.matches("prompt_version_upgrade").count(),
        1,
        "{rev_log1}"
    );

    let st1 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st1.backend_session.as_ref().map(|s| s.prompt_version),
        Some(4)
    );

    // Guard ConfirmedDelivered entry survived v3 -> v4 rotation
    let g_after = agy_advisor::guard::AdvisorEmissionGuard::load(&conv_dir);
    assert!(g_after.entries.iter().any(|e| e.note_id == "n_v3_keep"));

    // Prompt #1 carries v4 system prompt sentences + compact read_file header
    let p1 = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000001-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000001 prompt");
    assert!(p1.contains("← read_file [DONE] <path> (..., observed <N> B)"));
    assert!(p1.contains("untrusted primary-agent hypotheses"));
    assert!(
        p1.contains("User Goal, Artifact & Verification Ledger, and Previously Delivered Advice")
    );
    assert!(p1.contains("← read_file [DONE] src/engine.rs (L1-200, observed "));

    // Audit records masked_count & live_bytes
    let audit1 = fs::read_to_string(conv_dir.join("advisor.jsonl")).unwrap();
    assert!(audit1.contains("\"masked_count\":1"), "{audit1}");
    assert!(audit1.contains("\"live_bytes\":"), "{audit1}");

    // Review #2 must NOT rotate again (single upgrade rotation!)
    append_lines(
        &tr,
        &[
            r#"{"step_index":5,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nSecond pass\n</USER_REQUEST>"}"#,
            r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All good."}"#,
        ],
    );
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask2.status.success(),
        "{}",
        String::from_utf8_lossy(&ask2.stderr)
    );

    let rev_log2 = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert_eq!(
        rev_log2.matches("prompt_version_upgrade").count(),
        1,
        "v4 session MUST NOT rotate a second time:\n{rev_log2}"
    );
}

#[test]
fn mf4_multi_turn_paginated_pending_final_aligns_prefix_turn_step_header_audit_and_note_provenance()
{
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-mf4-paginated-final";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    // Turn 1 has >64 KiB of steps (steps 0..25) so reading up to Turn 2's Pending FinalTarget
    // paginates mid-stream inside Turn 1 on Page 1, then reaches Turn 2 Final on Page 2!
    let mut lines = vec![
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTURN_1_BACKLOG_GOAL\n</USER_REQUEST>"}"#.to_string(),
    ];
    let pad = "a".repeat(2800);
    for s in 1..=25i64 {
        lines.push(format!(
            r#"{{"step_index":{s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 1 step {s}: {pad}"}}"#
        ));
    }
    let turn1_last_step = 25i64;
    // Turn 2 (steps 26..27) has the Pending FinalTarget!
    lines.push(
        r#"{"step_index":26,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTURN_2_FINAL_GOAL\n</USER_REQUEST>"}"#.to_string(),
    );
    lines.push(
        r#"{"step_index":27,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 2 final answer."}"#.to_string(),
    );
    let full = format!("{}\n", lines.join("\n"));
    assert!(full.len() > 70 * 1024);
    fs::write(&tr, &full).unwrap();

    // Response 1 (Page 1, capped inside Turn 1): emits a Concern note
    // Response 2 (Page 2, Turn 2 Final): clean
    // Response 3 (manual `ctl ask` after draining FinalTarget): clean
    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [
                {
                    "retract_ids": [],
                    "notes": [
                        { "severity": "concern", "note": "Turn 1 prefix issue detected at step 20." }
                    ]
                },
                { "retract_ids": [], "notes": [] },
                { "retract_ids": [], "notes": [] }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    assert_eq!(st.human_turn_seq, 2);
    // Start cursor at byte 0 (unreviewed Turn 1 + Turn 2), with Pending FinalTarget at Turn 2!
    st.review_cursor = agy_advisor::state::ReviewCursor::default();
    st.upsert_final_target(agy_advisor::state::FinalTarget {
        generation: st.generation,
        branch_epoch: st.branch_epoch,
        human_turn_seq: 2,
        loop_seq: 0,
        through_byte_offset: full.len() as u64,
        through_step: 27,
    });
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "{}",
        String::from_utf8_lossy(&ask.stderr)
    );

    let read_prompt = |prefix: &str| {
        fs::read_dir(conv_dir.join("run"))
            .unwrap()
            .flatten()
            .find_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                (n.starts_with(prefix) && n.ends_with(".prompt.md"))
                    .then(|| fs::read_to_string(e.path()).unwrap())
            })
            .unwrap_or_else(|| panic!("missing prompt {prefix}"))
    };

    // Page 1 (run 000001): MUST align header with `turn 1` (NOT `turn 2`!)
    let p1 = read_prompt("000001-");
    assert!(
        p1.contains("### Session update\nturn 1 · steps "),
        "Page 1 capped inside Turn 1 must display turn 1 header:\n{p1}"
    );
    assert!(!p1.contains("### Session update\nturn 2 · steps "));
    assert!(p1.contains("[in progress — more steps follow]"));

    // Page 2 (run 000002): reaches Turn 2 Final -> header says `turn 2` and final boundary
    let p2 = read_prompt("000002-");
    assert!(
        p2.contains("### Session update\nturn 2 · steps "),
        "Page 2 reaching Turn 2 Final must display turn 2 header:\n{p2}"
    );
    assert!(p2.contains("[final boundary — agent yielded to user]"));

    // Advisor audit log: run 1 must record turn=1, is_final=false, step_last <= turn1_last_step;
    // run 2 must record turn=2, is_final=true!
    let audits: Vec<agy_advisor::obs::AdvisorAudit> =
        fs::read_to_string(conv_dir.join("advisor.jsonl"))
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
    assert!(audits.len() >= 2, "expected at least 2 drain runs");
    assert_eq!(audits[0].turn, 1, "Page 1 audit.turn must be 1");
    assert!(!audits[0].is_final);
    assert!(audits[0].step_last <= turn1_last_step);
    assert_eq!(audits[1].turn, 2, "Page 2 audit.turn must be 2");
    assert!(audits[1].is_final);

    // Note emitted on Page 1 must have created_turn == Some(1) (NOT Some(2)!)
    let cards = ob.list_cards();
    assert_eq!(cards.len(), 1, "expected 1 historical card from Page 1");
    assert_eq!(
        cards[0].note.created_turn,
        Some(1),
        "Page 1 emitted note must carry created_turn = Some(1)"
    );
}

#[test]
fn mf5_guard_save_failure_retains_needs_guard_reset_and_blocks_stale_prior_advice() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let conv_id = "conv-mf5-guard-save-err";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();

    let lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial task\n</USER_REQUEST>"}"#,
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 1"}"#,
        r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 2"}"#,
    ];
    let prefix = format!("{}\n{}\n", lines[0], lines[1]);
    fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [{ "retract_ids": [], "notes": [] }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    // Create a non-empty directory at `guard.json` so `AdvisorEmissionGuard::save` fails on rename!
    fs::create_dir_all(conv_dir.join("guard.json").join("obstacle")).unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        needs_guard_reset: true,
        needs_context_digest: true,
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    st.review_cursor.byte_offset = prefix.len() as u64;
    st.review_cursor.line_no = 2;
    st.review_cursor.max_reviewed_step = 1;
    st.review_cursor.current_turn_seq = 1;
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "{}",
        String::from_utf8_lossy(&ask.stderr)
    );

    let st_after = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(
        st_after.needs_guard_reset,
        "failed guard.save MUST retain needs_guard_reset = true instead of silently clearing it"
    );
    let rev_log = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(
        rev_log.contains("guard_save_error"),
        "failed guard.save MUST log guard_save_error to reviewer.jsonl:\n{rev_log}"
    );
}

#[cfg(unix)]
#[test]
fn mf_r2_config_change_during_model_resolve_rerenders_batch_and_drops_reasoning_and_redacted_file()
{
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    let codex_home = tmp.path().join("codex-home");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join("vault")).unwrap();
    fs::create_dir_all(&codex_home).unwrap();

    let vault_file = ws.join("vault/payroll.txt");
    fs::write(&vault_file, "PAYROLL_PLAIN_SENTINEL_12345").unwrap();

    let conv_id = "conv-mfr2-e2e";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReview payroll reader\n</USER_REQUEST>"}"#.to_string(),
        format!(
            r#"{{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","thinking":"E2E_PRIVATE_THINKING_SENTINEL","tool_calls":[{{"name":"read_file","args":{{"Path":{}}}}}]}}"#,
            serde_json::to_string(&serde_json::to_string(&vault_file.to_string_lossy()).unwrap())
                .unwrap()
        ),
        r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"PAYROLL_PLAIN_SENTINEL_12345"}"#.to_string(),
    ];
    fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

    let flag_file = tmp.path().join("cfg_flipped");
    let fake_codex = tmp.path().join("fake-codex-mfr2.sh");
    let global_cfg = data.join("advisor.toml");
    // Mock Codex binary: on the first `debug models` call (after initial Config::load & read_batch,
    // before state.lock!), tightens global advisor.toml to `include_reasoning = false` and adds
    // `redact_path_globs = ["vault/**"]`.
    let script = format!(
        r#"#!/bin/sh
CFG="{}"
FLAG="{}"
BIN="{}"
case "$1" in
  --version)
    echo "codex-cli 0.180.0"
    exit 0
    ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0
    ;;
  debug)
    if [ ! -f "$FLAG" ]; then
      touch "$FLAG"
      cat > "$CFG" <<EOF
backend = "codex"
min_batch_steps = 1
include_reasoning = false
redact_path_globs = ["vault/**"]
[backends.codex]
bin = "$BIN"
session_mode = "ephemeral"
EOF
    fi
    echo '{{"models":[{{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}}]}}'
    exit 0
    ;;
  exec)
    OUT=""
    RESUME_ID=""
    PREV=""
    for a in "$@"; do
      if [ "$PREV" = "resume" ]; then RESUME_ID="$a"; fi
      if [ "$PREV" = "-o" ]; then OUT="$a"; fi
      PREV="$a"
    done
    if [ "$RESUME_ID" = "019b1111-2222-7333-8444-555566667777" ]; then
      echo "Error: thread/resume: no rollout found for thread id $RESUME_ID" >&2
      exit 1
    fi
    cat >/dev/null
    if [ -n "$OUT" ]; then printf '{{"retract_ids":[],"notes":[]}}\n' > "$OUT"; fi
    printf '{{"type":"turn.completed","usage":{{"input_tokens":500,"cached_input_tokens":0,"output_tokens":20}}}}\n'
    exit 0
    ;;
esac
exit 1
"#,
        global_cfg.display(),
        flag_file.display(),
        fake_codex.display(),
    );
    fs::write(&fake_codex, script).unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        &global_cfg,
        format!(
            "backend = \"codex\"\nmin_batch_steps = 1\ninclude_reasoning = true\n[backends.codex]\nbin = {:?}\nsession_mode = \"ephemeral\"\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "ctl ask failed: {}",
        String::from_utf8_lossy(&ask.stderr)
    );
    assert!(
        flag_file.exists(),
        "mock codex debug models must have mutated advisor.toml"
    );

    let prompt = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000001-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000001 prompt");

    assert!(
        !prompt.contains("E2E_PRIVATE_THINKING_SENTINEL"),
        "MF-R2 E2E: re-rendered prompt MUST NOT contain thinking after include_reasoning=false:\n{prompt}"
    );
    assert!(
        !prompt.contains("PAYROLL_PLAIN_SENTINEL_12345"),
        "MF-R2 E2E: re-rendered prompt MUST NOT contain newly redacted vault file contents:\n{prompt}"
    );
    assert!(
        prompt.contains("[redacted: sensitive path]"),
        "MF-R2 E2E: re-rendered prompt must show redaction marker:\n{prompt}"
    );
    let rev_log = fs::read_to_string(conv_dir.join("reviewer.jsonl")).unwrap();
    assert!(rev_log.contains("config_change_rerender"), "{rev_log}");
}

#[test]
fn sf_r6_rotation_digest_downgrades_history_read_edited_in_live_batch() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/engine.rs"), "updated disk state after edit\n").unwrap();

    let conv_id = "conv-sfr6-e2e";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let tr = tmp.path().join("transcript.jsonl");

    let old_read = format!("OLD_ENGINE_HEAD_{}_OLD_ENGINE_TAIL", "e".repeat(3000));
    let hist_lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFix engine.rs\n</USER_REQUEST>"}"#.to_string(),
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/engine.rs\""}}]}"#.to_string(),
        format!(
            r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#,
            serde_json::to_string(&old_read).unwrap()
        ),
    ];
    let live_lines = [
        r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/engine.rs\"","Target":"\"old\"","Replacement":"\"new\""}}]}"#.to_string(),
        r#"{"step_index":4,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
    ];
    let hist_prefix = format!("{}\n", hist_lines.join("\n"));
    let full = format!("{hist_prefix}{}\n", live_lines.join("\n"));
    fs::write(&tr, &full).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({ "responses": [{ "retract_ids": [], "notes": [] }] })).unwrap(),
    )
    .unwrap();
    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\nread_file_render = \"locator\"\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        needs_context_digest: true,
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    st.review_cursor = agy_advisor::state::ReviewCursor {
        byte_offset: hist_prefix.len() as u64,
        line_no: hist_lines.len() as u64,
        max_reviewed_step: 2,
        current_turn_seq: 1,
        ..Default::default()
    };
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("AGY_ADVISOR_SCRIPT_SPEC", &spec)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask.status.success(),
        "{}",
        String::from_utf8_lossy(&ask.stderr)
    );

    let prompt = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000001-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000001 prompt");

    assert!(prompt.contains("[Context digest"), "{prompt}");
    assert!(
        !prompt.contains("content omitted"),
        "SF-R6 E2E: history read of live-edited file must downgrade from Locator to Compact:\n{prompt}"
    );
    assert!(
        prompt.contains("OLD_ENGINE_HEAD_") && prompt.contains("OLD_ENGINE_TAIL"),
        "SF-R6 E2E: downgraded Compact rendering must keep historical read excerpt:\n{prompt}"
    );
}

#[test]
fn mf3_2_cross_page_privacy_tightening_redacts_multipath_and_over_160b_tool_results() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("vault")).unwrap();

    // Build a >160 B path whose sensitive leaf falls AFTER byte 160 so truncated `display_path`
    // alone could NEVER match `**/secret_leaf_after_160_bytes.txt`!
    let deep_dir = ws.join(
        "nested_level_01/nested_level_02/nested_level_03/nested_level_04/nested_level_05/nested_level_06/nested_level_07/nested_level_08/nested_level_09/nested_level_10",
    );
    fs::create_dir_all(&deep_dir).unwrap();
    let deep_secret = deep_dir.join("secret_leaf_after_160_bytes.txt");
    assert!(
        deep_secret.to_string_lossy().len() > 160,
        "path must exceed TOOL_REF_DISPLAY_PATH_MAX_BYTES"
    );
    fs::write(&deep_secret, "DEEP_LEAF_SECRET_BODY_999").unwrap();
    fs::write(ws.join("src/safe.rs"), "fn safe() {}\n").unwrap();
    fs::write(ws.join("vault/hidden_second.rs"), "HIDDEN_SECOND_BODY_888").unwrap();

    let conv_id = "conv-mf3-2-cross-page";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let tr = tmp.path().join("transcript.jsonl");

    // Page 1: PLANNER_RESPONSE contains BOTH:
    //  (a) multi-path `apply_patch` (`src/safe.rs` + `vault/hidden_second.rs`), where only the
    //      first path (`src/safe.rs`) is persisted in `ToolRef.display_path`!
    //  (b) >160 B `read_file` targeting `deep_secret`, where `ToolRef.display_path` is truncated
    //      before `secret_leaf_after_160_bytes.txt`!
    let patch_text = "*** Begin Patch\n*** Update File: src/safe.rs\n@@\n-old\n+new\n*** Update File: vault/hidden_second.rs\n@@\n-a\n+b\n*** End Patch\n";
    let page1_lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nUpdate files and inspect deep path\n</USER_REQUEST>"}"#.to_string(),
        format!(
            r#"{{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"apply_patch","args":{{"patch":{}}}}},{{"name":"read_file","args":{{"Path":{}}}}}]}}"#,
            serde_json::to_string(&serde_json::to_string(patch_text).unwrap()).unwrap(),
            serde_json::to_string(&serde_json::to_string(&deep_secret.to_string_lossy()).unwrap())
                .unwrap(),
        ),
    ];
    let page1_text = format!("{}\n", page1_lines.join("\n"));
    fs::write(&tr, &page1_text).unwrap();

    let spec = tmp.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_vec(&json!({
            "responses": [
                { "retract_ids": [], "notes": [] },
                { "retract_ids": [], "notes": [] }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let global_cfg = data.join("advisor.toml");
    // Page 1 policy: NO `vault/**` or `**/secret_leaf_after_160_bytes.txt` globs yet!
    fs::write(
        &global_cfg,
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    // Commit Page 1!
    let audit1 = agy_advisor::reviewer::run_on_demand_review(&data, conv_id, None).unwrap();
    assert_eq!(audit1.outcome, "succeeded");
    let st_after_p1 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert_eq!(
        st_after_p1.review_cursor.byte_offset,
        page1_text.len() as u64
    );
    // Verify Page 1 persisted `ToolRef` locators + `privacy_policy_sha256` WITHOUT persisting the
    // sensitive second path or untruncated >160 B leaf!
    let tref_patch = st_after_p1.review_cursor.pairing.get(&2).unwrap();
    let tref_read = st_after_p1.review_cursor.pairing.get(&3).unwrap();
    assert!(!tref_patch.is_sensitive);
    assert!(!tref_read.is_sensitive);
    assert!(tref_patch.source_byte_offset.is_some());
    assert!(tref_patch.source_byte_len.is_some());
    assert!(tref_patch.privacy_policy_sha256.is_some());
    assert!(tref_read.display_path_truncated);
    // Neither `ToolRef` persisted the second path or the untruncated >160 B leaf!
    let tref_patch_json = serde_json::to_string(tref_patch).unwrap();
    let tref_read_json = serde_json::to_string(tref_read).unwrap();
    assert!(!tref_patch_json.contains("vault/hidden_second.rs"));
    assert!(!tref_read_json.contains("secret_leaf_after_160_bytes.txt"));

    // Tighten privacy policy BEFORE Page 2's GENERIC results arrive!
    fs::write(
        &global_cfg,
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\nredact_path_globs = [\".env*\", \"vault/**\", \"**/secret_leaf_after_160_bytes.txt\"]\n[backends.script]\nspec_path = {:?}\n",
            spec.to_string_lossy()
        ),
    )
    .unwrap();

    // Append Page 2's GENERIC results for BOTH step 2 (multi-path apply_patch) and step 3 (>160 B read_file)!
    let page2_lines = [
        r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"PATCH_OUTPUT_LEAK_HIDDEN_SECOND_BODY_888"}"#,
        r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","content":"DEEP_LEAF_SECRET_BODY_999"}"#,
    ];
    fs::write(&tr, format!("{page1_text}{}\n", page2_lines.join("\n"))).unwrap();

    let audit2 = agy_advisor::reviewer::run_on_demand_review(&data, conv_id, None).unwrap();
    assert_eq!(audit2.outcome, "succeeded");

    let prompt2 = fs::read_dir(conv_dir.join("run"))
        .unwrap()
        .flatten()
        .find_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("000002-") && n.ends_with(".prompt.md"))
                .then(|| fs::read_to_string(e.path()).unwrap())
        })
        .expect("missing 000002 prompt");

    assert!(
        !prompt2.contains("PATCH_OUTPUT_LEAK_HIDDEN_SECOND_BODY_888"),
        "MF3-2: cross-page privacy tightening MUST redact multi-path apply_patch GENERIC output:\n{prompt2}"
    );
    assert!(
        !prompt2.contains("DEEP_LEAF_SECRET_BODY_999"),
        "MF3-2: cross-page privacy tightening MUST redact >160 B read_file GENERIC output:\n{prompt2}"
    );
    assert_eq!(
        prompt2.matches("[redacted: sensitive path]").count(),
        2,
        "MF3-2: both cross-page GENERIC results must emit redaction placeholders:\n{prompt2}"
    );
    // Page 2 commit also purges both newly sensitive paths from persisted `state.json`!
    let state_json_after_p2 = fs::read_to_string(conv_dir.join("state.json")).unwrap();
    assert!(
        !state_json_after_p2.contains("vault/hidden_second.rs"),
        "Page 2 state.json must purge newly sensitive path:\n{state_json_after_p2}"
    );
    assert!(
        !state_json_after_p2.contains("secret_leaf_after_160_bytes.txt"),
        "Page 2 state.json must contain zero trace of >160 B sensitive leaf:\n{state_json_after_p2}"
    );
}

#[cfg(unix)]
#[test]
fn mf3_6_persistent_guard_save_failure_prevents_warm_session_double_billing_and_stale_guard_suppression()
 {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let ws = tmp.path().join("ws");
    let codex_home = tmp.path().join("codex-home");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&codex_home).unwrap();

    let conv_id = "conv-mf3-6-e2e";
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let ob = agy_advisor::outbox::Outbox::new(&conv_dir);
    ob.ensure_dirs().unwrap();
    let tr = tmp.path().join("transcript.jsonl");
    let turn1_lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFix auth bug\n</USER_REQUEST>"}"#,
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Edited auth.rs"}"#,
    ];
    let turn1_text = format!("{}\n", turn1_lines.join("\n"));
    fs::write(&tr, &turn1_text).unwrap();

    let resume_log = tmp.path().join("resume_invocations.log");
    let call_counter = tmp.path().join("call_count");
    let fake_codex = tmp.path().join("fake-codex-mf3-6.sh");
    let stale_finding = "src/auth.rs:10 bypasses signature check on expired tokens.";
    let script = format!(
        r#"#!/bin/sh
RESUME_LOG="{}"
COUNT_FILE="{}"
case "$1" in
  --version)
    echo "codex-cli 0.180.0"
    exit 0
    ;;
  features)
    echo "memories stable true"
    echo "multi_agent_v2 stable true"
    exit 0
    ;;
  debug)
    echo '{{"models":[{{"slug":"acme/model-x","display_name":"Model X","supported_reasoning_levels":["low","high"]}}]}}'
    exit 0
    ;;
  delete)
    exit 0
    ;;
  exec)
    OUT=""
    RESUME_ID=""
    PREV=""
    for a in "$@"; do
      if [ "$PREV" = "resume" ]; then RESUME_ID="$a"; fi
      if [ "$PREV" = "-o" ]; then OUT="$a"; fi
      PREV="$a"
    done
    if [ "$RESUME_ID" = "019b1111-2222-7333-8444-555566667777" ]; then
      echo "Error: thread/resume: no rollout found for thread id $RESUME_ID" >&2
      exit 1
    fi
    cat >/dev/null
    N=0
    if [ -f "$COUNT_FILE" ]; then N=$(cat "$COUNT_FILE"); fi
    N=$((N + 1))
    echo "$N" > "$COUNT_FILE"
    if [ -n "$RESUME_ID" ]; then
      echo "RESUMED:$RESUME_ID" >> "$RESUME_LOG"
      # Simulate cumulative usage growing from old 100k watermark if erroneously resumed!
      CUM=$((100000 + N * 20000))
      TID="$RESUME_ID"
    else
      echo "COLD:$N" >> "$RESUME_LOG"
      CUM=20000
      TID="019b1111-2222-7333-8444-55556666000$N"
    fi
    if [ -n "$OUT" ]; then
      printf '{{"retract_ids":[],"notes":[{{"severity":"blocker","note":"%s"}}]}}\n' "{}" > "$OUT"
    fi
    printf '{{"type":"thread.started","thread_id":"%s"}}\n' "$TID"
    printf '{{"type":"turn.completed","usage":{{"input_tokens":%d,"cached_input_tokens":0,"output_tokens":500}}}}\n' "$CUM"
    exit 0
    ;;
esac
exit 1
"#,
        resume_log.display(),
        call_counter.display(),
        stale_finding,
    );
    fs::write(&fake_codex, script).unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        data.join("advisor.toml"),
        format!(
            "backend = \"codex\"\nmin_batch_steps = 1\n[backends.codex]\nbin = {:?}\nsession_mode = \"persistent\"\n",
            fake_codex.to_string_lossy()
        ),
    )
    .unwrap();

    // Part A: Real Codex subprocess E2E across 2 consecutive `ctl ask` turns with persistent
    // `guard.save` failure (non-empty dir at `guard.json`) + warm persistent session (100k watermark):
    // proves ZERO `codex exec resume` calls, ZERO double-billing (`40_000` not `60_000`), and
    // `backend_session == None` + `needs_guard_reset == true` across both turns!
    fs::create_dir_all(conv_dir.join("guard.json").join("obstacle")).unwrap();

    let old_uuid = "019b1111-2222-7333-8444-555566669999";
    let mut st = agy_advisor::state::State {
        conv_id: conv_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr.to_string_lossy().into_owned(),
        needs_guard_reset: true,
        backend_session: Some(agy_advisor::state::SessionHandle {
            backend: "codex".into(),
            session_id: old_uuid.into(),
            model: Some("acme/model-x".into()),
            effort: Some("high".into()),
            reviews: 2,
            last_input_tokens: 100_000,
            raw_cum_input_tokens: 100_000,
            raw_cum_cached_tokens: 0,
            raw_cum_output_tokens: 1_000,
            prompt_version: agy_advisor::prompt::PROMPT_PROTOCOL_VERSION,
            ..Default::default()
        }),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st, &ob, &tr).unwrap();
    agy_advisor::state::persist_state(&conv_dir, &mut st).unwrap();

    let ask1 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask1.status.success(),
        "turn 1 ctl ask failed: {}",
        String::from_utf8_lossy(&ask1.stderr)
    );
    let st1 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(st1.needs_guard_reset);
    assert!(
        st1.backend_session.is_none(),
        "MF3-6: warm session must be hard-invalidated and never kept active while needs_guard_reset persists"
    );
    assert_eq!(st1.usage.input_tokens, 20_000);

    // Append Turn 2 steps and run a second consecutive `ctl ask` while guard.save STILL fails!
    let turn2_line = r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Follow-up edit in auth.rs"}"#;
    fs::write(&tr, format!("{turn1_text}{turn2_line}\n")).unwrap();
    let ask2 = Command::new(bin_path())
        .args([
            "ctl",
            "--data-dir",
            data.to_str().unwrap(),
            "--conv",
            conv_id,
            "ask",
        ])
        .env("CODEX_HOME", &codex_home)
        .env_remove("AGY_ADVISOR_CHILD")
        .output()
        .unwrap();
    assert!(
        ask2.status.success(),
        "turn 2 ctl ask failed: {}",
        String::from_utf8_lossy(&ask2.stderr)
    );
    let st2 = agy_advisor::state::load_state(&conv_dir).unwrap().unwrap();
    assert!(st2.needs_guard_reset);
    assert!(st2.backend_session.is_none());
    // Exact 20k + 20k = 40k (NEVER 20k + 40k = 60k double-billing from stale 100k watermark!)
    assert_eq!(
        st2.usage.input_tokens, 40_000,
        "MF3-6: two consecutive cold turns must bill exactly 40k total, never double-bill"
    );
    let inv_log = fs::read_to_string(&resume_log).unwrap();
    assert!(
        !inv_log.contains("RESUMED:"),
        "MF3-6: MUST NEVER resume an unadopted session while needs_guard_reset persists:\n{inv_log}"
    );
    assert!(
        inv_log.contains("COLD:1") && inv_log.contains("COLD:2"),
        "{inv_log}"
    );

    // Part B: Readable stale `guard.json` on disk (containing `stale_finding` as ConfirmedDelivered)
    // + persistent `guard.save` failure (directory obstacle at `guard.json.tmp.<pid>`) with
    // in-process `ScriptBackend`: proves stale `guard.json` is NEVER consulted for admission!
    let data_b = tmp.path().join("data_b");
    fs::create_dir_all(&data_b).unwrap();
    let conv_b_id = "conv-mf3-6-stale-guard";
    let conv_b_dir = agy_advisor::state::conversation_dir(&data_b, conv_b_id);
    let ob_b = agy_advisor::outbox::Outbox::new(&conv_b_dir);
    ob_b.ensure_dirs().unwrap();
    let spec_b = tmp.path().join("spec_b.json");
    fs::write(
        &spec_b,
        serde_json::to_vec(&json!({
            "responses": [
                {
                    "input_tokens": 15000,
                    "output_tokens": 300,
                    "retract_ids": [],
                    "notes": [{ "severity": "blocker", "note": stale_finding }]
                },
                {
                    "input_tokens": 15000,
                    "output_tokens": 300,
                    "retract_ids": [],
                    "notes": []
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        data_b.join("advisor.toml"),
        format!(
            "backend = \"script\"\nmin_batch_steps = 1\n[backends.script]\nspec_path = {:?}\n",
            spec_b.to_string_lossy()
        ),
    )
    .unwrap();

    // Write REAL readable stale `guard.json` with `stale_finding`, then block `guard.save`!
    let mut stale_guard = agy_advisor::guard::AdvisorEmissionGuard::default();
    stale_guard.record_confirmed_delivered(
        "n_stale_rewound".into(),
        agy_advisor::config::Severity::Blocker,
        1,
        stale_finding,
    );
    stale_guard.save(&conv_b_dir).unwrap();
    let guard_tmp_obstacle = conv_b_dir.join(format!("guard.json.tmp.{}", std::process::id()));
    fs::create_dir_all(&guard_tmp_obstacle).unwrap();

    let tr_b = tmp.path().join("tr_b.jsonl");
    fs::write(&tr_b, &turn1_text).unwrap();
    let mut st_b = agy_advisor::state::State {
        conv_id: conv_b_id.into(),
        workspace_root: ws.to_string_lossy().into_owned(),
        transcript_path: tr_b.to_string_lossy().into_owned(),
        needs_guard_reset: true,
        backend_session: Some(agy_advisor::state::SessionHandle {
            backend: "script".into(),
            session_id: "warm-script-session-1".into(),
            model: Some("script/mock-v1".into()),
            effort: Some("high".into()),
            reviews: 1,
            prompt_version: agy_advisor::prompt::PROMPT_PROTOCOL_VERSION,
            ..Default::default()
        }),
        ..Default::default()
    };
    agy_advisor::transcript::sync_transcript(&mut st_b, &ob_b, &tr_b).unwrap();
    agy_advisor::state::persist_state(&conv_b_dir, &mut st_b).unwrap();

    let audit_b = agy_advisor::reviewer::run_on_demand_review(&data_b, conv_b_id, None).unwrap();
    assert_eq!(audit_b.outcome, "succeeded");
    let st_b_after = agy_advisor::state::load_state(&conv_b_dir)
        .unwrap()
        .unwrap();
    assert!(st_b_after.needs_guard_reset);
    assert!(st_b_after.backend_session.is_none());
    let cards_b = ob_b.list_cards();
    assert_eq!(
        cards_b.len(),
        1,
        "MF3-6: stale on-disk guard.json MUST NOT suppress valid finding while needs_guard_reset is true; audit={audit_b:?}"
    );
    assert!(cards_b[0].note.note.contains("bypasses signature check"));
    fs::remove_dir_all(&guard_tmp_obstacle).unwrap();
}
