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

fn run_hook_bin(
    data_dir: &Path,
    script_spec: &Path,
    stage: &str,
    payload: &Value,
) -> (Value, Duration) {
    let t0 = Instant::now();
    let mut child = Command::new(bin_path())
        .args(["hook", stage])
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
    let parsed: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid JSON from hook {stage}: '{stdout}' ({e})"));
    (parsed, t0.elapsed())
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
    while Instant::now() < dl {
        if !agy_advisor::state::is_reviewer_running(&conv_dir) {
            return;
        }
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
    let (pre_out, _) = run_hook_bin(&data, &spec, "pre-invocation", &pre);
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
    let (post_out, _) = run_hook_bin(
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
    let (stop_out, elapsed) = run_hook_bin(&data, &spec, "stop", &stop);
    assert_eq!(stop_out, json!({}));
    assert!(
        elapsed < Duration::from_millis(500),
        "pure chat Stop took too long: {elapsed:?}"
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let hook_log = fs::read_to_string(conv_dir.join("hook.jsonl")).unwrap();
    assert!(hook_log.contains("pure_chat_skipped"));
    assert!(hook_log.contains("pure_chat_zero_wait"));
    assert!(!conv_dir.join("advisor.jsonl").exists());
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
    let (stop_out, _) = run_hook_bin(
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
    let (cont_pre, _) = run_hook_bin(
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

    // Verify timeline logs contain both reviewer audit and Stop continuation reason
    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let timeline =
        agy_advisor::obs::render_timeline(&conv_dir, &data.join("global-error.jsonl"), 50);
    assert!(timeline.contains("continued_on_notes"));
    assert!(timeline.contains("QueuedPending"));

    wait_until_reviewer_idle(&data, conv_id, Duration::from_secs(4));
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
    let (stop_out, _) = run_hook_bin(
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
    let (next_pre, _) = run_hook_bin(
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
    let (pre_out, _) = run_hook_bin(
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
    // stop_wait = "off" guarantees final review is NOT done (!done) at Stop decision
    fs::write(
        data.join("advisor.toml"),
        "backend = \"script\"\nstop_wait = \"off\"\nreview_pure_chat = false\n",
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

    let (stop_out, _) = run_hook_bin(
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
    let (pre_out, _) = run_hook_bin(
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
    let (post_out, _) = run_hook_bin(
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

    // Stop MUST return {} with zero wait (<500ms, NOT 3s/10s!) in Plan Mode
    let (stop_out, elapsed) = run_hook_bin(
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
    assert!(
        elapsed < Duration::from_millis(500),
        "plan-mode Stop should not block UI, took {elapsed:?}"
    );

    let conv_dir = agy_advisor::state::conversation_dir(&data, conv_id);
    let hook_log = fs::read_to_string(conv_dir.join("hook.jsonl")).unwrap();
    assert!(hook_log.contains("in_plan_mode"));
    assert!(hook_log.contains("plan_mode_zero_wait"));
    assert!(!conv_dir.join("advisor.jsonl").exists());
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
    let (pre_hidden, _) = run_hook_bin(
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
    let (pre_visible, _) = run_hook_bin(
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
    let (pre_rewound, _) = run_hook_bin(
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
