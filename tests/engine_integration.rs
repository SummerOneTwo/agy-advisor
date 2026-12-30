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
    let (pre2, _) = run_hook_bin(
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
    let (pre2_edit, _) = run_hook_bin(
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
    let (retry_out, _) = run_hook_bin(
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
    let (pre2, _) = run_hook_bin(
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
    let (pre3, _) = run_hook_bin(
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
    let (pre4, _) = run_hook_bin(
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

    let (pre5, _) = run_hook_bin(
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
    let (pre6, _) = run_hook_bin(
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
    let (pre7, _) = run_hook_bin(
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
    use agy_advisor::guard::{
        AdvisorEmissionGuard, GuardDecision, RawAdvisorNote, UndeliveredCandidate,
    };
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
    let undelivered: Vec<UndeliveredCandidate> = Vec::new();
    let inflight: Vec<UndeliveredCandidate> = Vec::new();
    let candidates: Vec<RawAdvisorNote> = (0..8)
        .map(|k| RawAdvisorNote {
            severity: Severity::Concern,
            note: format!("Distinct new regression in src/extra_{k}.rs:99 missing lock release."),
        })
        .collect();
    let t0 = Instant::now();
    let decisions = big_guard.admit_for_review(candidates, &undelivered, &inflight, 4);
    let elapsed = t0.elapsed();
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
        "4096-entry guard admission took too long: {elapsed:?}"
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
    let (pre_mid, _) = run_hook_bin(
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
    let (stop_corrupt, _) = run_hook_bin(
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

    let (stop_cont, _) = run_hook_bin(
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
    let (dup_stop, _) = run_hook_bin(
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
    let (stop1, _) = run_hook_bin(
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
    let (wake_pre, _) = run_hook_bin(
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
    let (stop_edit, _) = run_hook_bin(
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
    let (stop_cmd, _) = run_hook_bin(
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
