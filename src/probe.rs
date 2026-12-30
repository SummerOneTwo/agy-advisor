use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use uuid::Uuid;

use crate::backend::{
    AdvisorBackend, HostEnv, ReviewOutcome, ReviewRequest,
    codex::{CodexBackend, observed_thread_id_in_run},
};
use crate::config::{Config, SessionMode, ensure_private_dir, resolve_data_dir, user_home_dir};
use crate::safety;
use crate::state::proc_start_time_secs;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Discover all local Antigravity `transcript.jsonl` files under `~/.gemini/antigravity/brain/`.
pub fn discover_local_transcripts() -> Vec<PathBuf> {
    let brain_dir = user_home_dir()
        .join(".gemini")
        .join("antigravity")
        .join("brain");
    let Ok(entries) = fs::read_dir(&brain_dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry
            .path()
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        if candidate.is_file() {
            paths.push(candidate);
        }
    }
    paths.sort();
    paths
}

/// Probe: Verify a detached child process survives parent handle drop on this OS.
fn probe_detached_setsid_survival() -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::Instant;
        let marker = env::temp_dir().join(format!("agy-probe-setsid-{}", Uuid::new_v4().simple()));
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "sleep 0.6; echo alive > \"$1\"",
            "_",
            &marker.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn setsid probe: {e}"))?;
        let pid = child.id();
        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
        drop(child);

        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            if marker.is_file() {
                let _ = fs::remove_file(&marker);
                return Ok(format!(
                    "detached setsid child (pid={pid}, pgid={pgid}) survived & wrote marker"
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = fs::remove_file(&marker);
        Err("detached setsid probe timed out waiting for marker".to_string())
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::Instant;

        use crate::config::strip_windows_verbatim_prefix;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

        let ps_exe = env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(|root| {
                PathBuf::from(root)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe")
            })
            .unwrap_or_else(|| PathBuf::from("powershell.exe"));

        let marker = strip_windows_verbatim_prefix(&env::temp_dir())
            .join(format!("agy-probe-detached-{}", Uuid::new_v4().simple()));

        let build_cmd = |flags: u32| {
            let mut cmd = Command::new(&ps_exe);
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[System.Threading.Thread]::Sleep(600); [System.IO.File]::WriteAllText($env:AGY_PROBE_MARKER, 'alive')",
            ])
            .env("AGY_PROBE_MARKER", &marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags);
            cmd
        };

        let (child, mode) = match build_cmd(
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        )
        .spawn()
        {
            Ok(c) => (c, "breakaway"),
            Err(_) => {
                let c = build_cmd(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                    .spawn()
                    .map_err(|e| format!("spawn detached Windows probe: {e}"))?;
                (c, "new-process-group")
            }
        };
        let pid = child.id();
        drop(child);

        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl {
            if marker.is_file() {
                let _ = fs::remove_file(&marker);
                return Ok(format!(
                    "detached Windows child (pid={pid}, mode={mode}) survived & wrote marker"
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = fs::remove_file(&marker);
        Err("detached Windows probe timed out waiting for marker".to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok("detached child probe unsupported on this target".into())
    }
}

/// Probe: Live Codex persistent-session roundtrip (`exec` -> `resume` -> `delete --force`)
/// in an isolated RAII TempDir, respecting user `advisor.toml` settings (`backends.codex.bin`),
/// verifying real UUID continuity and reporting `usage_mode` + `cached_tokens`.
fn probe_codex_persistent_roundtrip(data_dir: &Path) -> Result<String, String> {
    let mut cfg = Config::load(data_dir, None).config;
    cfg.backends.codex.session_mode = SessionMode::Persistent;
    probe_codex_persistent_roundtrip_with_cfg(data_dir, cfg)
}

fn probe_codex_persistent_roundtrip_with_cfg(
    data_dir: &Path,
    mut cfg: Config,
) -> Result<String, String> {
    let probe_root =
        TempDirGuard(env::temp_dir().join(format!("agy-probe-codex-{}", Uuid::new_v4().simple())));
    let ws = probe_root.0.join("ws");
    let conv_dir = probe_root.0.join("conv");
    ensure_private_dir(&ws).map_err(|e| format!("create ws: {e}"))?;
    ensure_private_dir(&conv_dir).map_err(|e| format!("create conv: {e}"))?;
    let _ = fs::write(ws.join("hello.txt"), "hello world\n");

    cfg.backends.codex.session_mode = SessionMode::Persistent;
    let host_env = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws.clone(),
        cfg,
    };
    let codex = CodexBackend;
    let noop_spawn = |_| {};

    let prompt1 = "You are running a quick advisor smoke test. Reply ONLY with valid JSON: {\"retract_ids\":[],\"notes\":[]}";
    let res1 = codex.review(ReviewRequest {
        env: &host_env,
        conv_dir: &conv_dir,
        run_seq: 1,
        session: None,
        model: None,
        effort: None,
        prompt: prompt1,
        timeout: Duration::from_secs(45),
        expected_generation: 0,
        on_spawn: &noop_spawn,
    });

    let (sess1, ms1, mode1) = match res1 {
        ReviewOutcome::Succeeded(r) => match r.session {
            Some(s) => {
                if !codex.is_valid_session_id(&s.session_id) {
                    return Err(format!(
                        "Turn 1 returned non-UUID thread id '{}'",
                        safety::truncate_utf8(&s.session_id, 32)
                    ));
                }
                let obs1 = observed_thread_id_in_run(&conv_dir, &r.run_id).ok_or_else(|| {
                    "Turn 1 omitted thread.started / observed thread_id in stdout JSONL".to_string()
                })?;
                if obs1 != s.session_id {
                    return Err(format!(
                        "Turn 1 observed thread_id ({}...) != session handle ({}...)",
                        safety::truncate_utf8(&obs1, 8),
                        safety::truncate_utf8(&s.session_id, 8)
                    ));
                }
                let m = r
                    .metrology
                    .as_ref()
                    .and_then(|m| m.usage_mode)
                    .map(|u| u.as_str())
                    .unwrap_or("unknown");
                (s, r.elapsed_ms, m)
            }
            None => return Err("Codex exec succeeded but returned no thread UUID".into()),
        },
        ReviewOutcome::Failed(e) => {
            return Err(format!("Turn 1 failed ({:?}): {}", e.kind, e.message));
        }
        ReviewOutcome::Preempted { .. } => return Err("Turn 1 unexpectedly preempted".into()),
    };

    let prompt2 = "Follow-up turn on same thread. Reply ONLY with valid JSON: {\"retract_ids\":[],\"notes\":[]}";
    let res2 = codex.review(ReviewRequest {
        env: &host_env,
        conv_dir: &conv_dir,
        run_seq: 2,
        session: Some(sess1.clone()),
        model: None,
        effort: None,
        prompt: prompt2,
        timeout: Duration::from_secs(45),
        expected_generation: 0,
        on_spawn: &noop_spawn,
    });

    // Always delete temporary thread(s) via `codex delete --force <uuid>` and inspect the actual
    // result rather than blindly printing `delete --force OK` (SF1).
    let del1 = codex.end_session_checked(&host_env, &sess1);

    match res2 {
        ReviewOutcome::Succeeded(r2) => {
            let obs2 = match observed_thread_id_in_run(&conv_dir, &r2.run_id) {
                Some(id) => id,
                None => {
                    if let Some(ref s2) = r2.session
                        && s2.session_id != sess1.session_id
                    {
                        let _ = codex.end_session_checked(&host_env, s2);
                    }
                    return Err(
                        "Turn 2 resume omitted thread.started / observed thread_id; cannot verify thread continuity without fallback"
                            .into(),
                    );
                }
            };
            if obs2 != sess1.session_id {
                if let Some(ref s2) = r2.session
                    && s2.session_id != sess1.session_id
                {
                    let _ = codex.end_session_checked(&host_env, s2);
                }
                return Err(format!(
                    "Turn 2 observed unexpected thread_id ({}... != {}...)",
                    safety::truncate_utf8(&obs2, 8),
                    safety::truncate_utf8(&sess1.session_id, 8)
                ));
            }
            let sess2 = match r2.session {
                Some(s2) => {
                    if s2.session_id != sess1.session_id {
                        let _ = codex.end_session_checked(&host_env, &s2);
                        return Err(format!(
                            "Turn 2 resumed unexpected thread id ({}... != {}...)",
                            safety::truncate_utf8(&s2.session_id, 8),
                            safety::truncate_utf8(&sess1.session_id, 8)
                        ));
                    }
                    s2
                }
                None => {
                    return Err("Turn 2 resume succeeded but returned no session handle".into());
                }
            };
            let usage_mode = r2
                .metrology
                .as_ref()
                .and_then(|m| m.usage_mode)
                .map(|u| u.as_str())
                .unwrap_or("unknown");
            if let Err(del_err) = del1 {
                return Err(format!(
                    "exec ({ms1}ms, usage_mode={mode1}) -> resume ({}ms, usage_mode={usage_mode}) succeeded on thread={}..., but delete --force failed: {del_err}",
                    r2.elapsed_ms,
                    safety::truncate_utf8(&sess2.session_id, 8)
                ));
            }
            Ok(format!(
                "exec ({ms1}ms, usage_mode={mode1}) -> resume ({}ms, usage_mode={usage_mode}, cached_tokens={}, input_tokens={}) -> delete --force OK (thread={}...)",
                r2.elapsed_ms,
                r2.usage.cached_tokens,
                r2.usage.input_tokens,
                safety::truncate_utf8(&sess2.session_id, 8)
            ))
        }
        ReviewOutcome::Failed(e) => {
            let del_note = match del1 {
                Ok(()) => String::new(),
                Err(de) => format!("; cleanup delete --force also failed: {de}"),
            };
            Err(format!(
                "Turn 2 resume failed ({:?}): {}{del_note}",
                e.kind, e.message
            ))
        }
        ReviewOutcome::Preempted { .. } => Err("Turn 2 resume unexpectedly preempted".into()),
    }
}

pub fn run_probe(data_dir_opt: Option<&Path>) -> Result<(), String> {
    let data_dir = resolve_data_dir(data_dir_opt);
    ensure_private_dir(&data_dir).map_err(|e| format!("create {}: {e}", data_dir.display()))?;

    println!("=== agy-advisor host & backend probes ===\n");
    let mut all_ok = true;

    let self_pid = std::process::id();
    let start_ok = proc_start_time_secs(self_pid).is_some();
    println!(
        "[{}] proc_start_time_secs(self={self_pid}): {:?}",
        if start_ok { "OK  " } else { "FAIL" },
        proc_start_time_secs(self_pid)
    );
    all_ok &= start_ok;

    match probe_detached_setsid_survival() {
        Ok(msg) => println!("[OK  ] detached reviewer survival: {msg}"),
        Err(e) => {
            println!("[FAIL] detached reviewer survival: {e}");
            all_ok = false;
        }
    }

    let local_trs = discover_local_transcripts();
    println!(
        "[OK  ] local transcript inventory: {} sessions found under ~/.gemini/antigravity/brain/",
        local_trs.len()
    );

    match probe_codex_persistent_roundtrip(&data_dir) {
        Ok(msg) => println!("[OK  ] Codex exec -> resume -> delete: {msg}"),
        Err(e) => {
            println!("[FAIL] Codex exec -> resume -> delete: {e}");
            all_ok = false;
        }
    }

    if all_ok {
        println!("\nAll probes PASSED.");
        Ok(())
    } else {
        Err("one or more probes failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_child_survival_probe_writes_marker() {
        let msg = probe_detached_setsid_survival().expect("detached survival probe should pass");
        assert!(msg.contains("survived & wrote marker"), "got: {msg}");
    }

    #[cfg(unix)]
    #[test]
    fn probe_codex_persistent_roundtrip_verifies_uuid_and_reports_usage_mode_and_cached_tokens() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        fs::create_dir_all(&data).unwrap();
        let fake_codex = tmp.path().join("fake-codex-probe");
        let delete_marker = tmp.path().join("deleted.log");
        let tid = "019b9999-aaaa-7bbb-8ccc-dddddddddddd";
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.180.0"
  exit 0
fi
if [ "$1" = "features" ]; then
  echo "memories stable true"
  echo "multi_agent_v2 stable true"
  exit 0
fi
if [ "$1" = "delete" ]; then
  echo "$*" >> "{}"
  exit 0
fi
if [ "$1" = "exec" ]; then
  is_resume=0
  out_file=""
  prev=""
  for a in "$@"; do
    if [ "$a" = "resume" ]; then is_resume=1; fi
    if [ "$prev" = "-o" ]; then out_file="$a"; fi
    prev="$a"
  done
  if [ "$is_resume" = "1" ]; then
    # Capability probe passes dummy UUID without real rollout unless matching our thread
    if echo "$*" | grep -q "{tid}"; then
      printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
      printf '%s\n' '{{"type":"item.completed","item":{{"id":"m2","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
      printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":32000,"cached_input_tokens":18000,"output_tokens":400}}}}'
      if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
      exit 0
    else
      echo "Error: thread/resume: no rollout found for thread id" >&2
      exit 1
    fi
  else
    printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
    printf '%s\n' '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":12000,"cached_input_tokens":1000,"output_tokens":200}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0
  fi
fi
exit 1
"#,
            delete_marker.display()
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = Config::default();
        cfg.backends.codex.bin = fake_codex.to_string_lossy().into_owned();
        let summary = probe_codex_persistent_roundtrip_with_cfg(&data, cfg)
            .expect("persistent roundtrip probe should pass on fake codex");
        assert!(
            summary.contains("usage_mode=cumulative_delta"),
            "expected cumulative_delta usage_mode in summary: {summary}"
        );
        assert!(
            summary.contains("cached_tokens=17000"),
            "expected cached_tokens delta (18000 - 1000 = 17000) in summary: {summary}"
        );
        assert!(summary.contains("019b9999"));
        let del = fs::read_to_string(&delete_marker).unwrap();
        assert!(
            del.contains(tid),
            "expected delete --force for {tid}: {del}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_codex_persistent_roundtrip_rejects_missing_resume_thread_started_and_delete_errors() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        fs::create_dir_all(&data).unwrap();
        let tid = "019b9999-aaaa-7bbb-8ccc-dddddddddddd";

        // Case 1: Turn 2 omits `thread.started` -> MUST FAIL instead of silently falling back to sess1!
        let fake_omit_tid = tmp.path().join("fake-codex-omit-tid");
        let script1 = format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.180.0"; exit 0; fi
if [ "$1" = "features" ]; then echo "memories stable true"; exit 0; fi
if [ "$1" = "delete" ]; then exit 0; fi
if [ "$1" = "exec" ]; then
  is_resume=0
  out_file=""
  prev=""
  for a in "$@"; do
    if [ "$a" = "resume" ]; then is_resume=1; fi
    if [ "$prev" = "-o" ]; then out_file="$a"; fi
    prev="$a"
  done
  if [ "$is_resume" = "1" ]; then
    if echo "$*" | grep -q "{tid}"; then
      # Deliberately omit thread.started!
      printf '%s\n' '{{"type":"item.completed","item":{{"id":"m2","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
      printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":32000,"cached_input_tokens":18000,"output_tokens":400}}}}'
      if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
      exit 0
    else
      echo "Error: thread/resume: no rollout found for thread id" >&2
      exit 1
    fi
  else
    printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
    printf '%s\n' '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":12000,"cached_input_tokens":1000,"output_tokens":200}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0
  fi
fi
exit 1
"#
        );
        fs::write(&fake_omit_tid, script1).unwrap();
        fs::set_permissions(&fake_omit_tid, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg1 = Config::default();
        cfg1.backends.codex.bin = fake_omit_tid.to_string_lossy().into_owned();
        let err1 = probe_codex_persistent_roundtrip_with_cfg(&data, cfg1)
            .expect_err("resume omitting thread.started must fail verification");
        assert!(
            err1.contains("omitted thread.started"),
            "unexpected error: {err1}"
        );

        // Case 2: `codex delete --force` fails -> MUST report actual delete error (never print delete --force OK!)
        let fake_del_fail = tmp.path().join("fake-codex-del-fail");
        let script2 = format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.180.0"; exit 0; fi
if [ "$1" = "features" ]; then echo "memories stable true"; exit 0; fi
if [ "$1" = "delete" ]; then
  echo "database locked while deleting thread" >&2
  exit 1
fi
if [ "$1" = "exec" ]; then
  is_resume=0
  out_file=""
  prev=""
  for a in "$@"; do
    if [ "$a" = "resume" ]; then is_resume=1; fi
    if [ "$prev" = "-o" ]; then out_file="$a"; fi
    prev="$a"
  done
  if [ "$is_resume" = "1" ]; then
    if echo "$*" | grep -q "{tid}"; then
      printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
      printf '%s\n' '{{"type":"item.completed","item":{{"id":"m2","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
      printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":32000,"cached_input_tokens":18000,"output_tokens":400}}}}'
      if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
      exit 0
    else
      echo "Error: thread/resume: no rollout found for thread id" >&2
      exit 1
    fi
  else
    printf '%s\n' '{{"type":"thread.started","thread_id":"{tid}"}}'
    printf '%s\n' '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"{{\"retract_ids\":[],\"notes\":[]}}"}}}}'
    printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":12000,"cached_input_tokens":1000,"output_tokens":200}}}}'
    if [ -n "$out_file" ]; then printf '%s' '{{"retract_ids":[],"notes":[]}}' > "$out_file"; fi
    exit 0
  fi
fi
exit 1
"#
        );
        fs::write(&fake_del_fail, script2).unwrap();
        fs::set_permissions(&fake_del_fail, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg2 = Config::default();
        cfg2.backends.codex.bin = fake_del_fail.to_string_lossy().into_owned();
        let err2 = probe_codex_persistent_roundtrip_with_cfg(&data, cfg2)
            .expect_err("failing delete --force must be reported as error");
        assert!(
            err2.contains("delete --force failed") && err2.contains("database locked"),
            "unexpected delete error: {err2}"
        );
        assert!(!err2.contains("delete --force OK"));
    }
}
