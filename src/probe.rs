use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use uuid::Uuid;

use crate::backend::{AdvisorBackend, HostEnv, ReviewOutcome, ReviewRequest, codex::CodexBackend};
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
/// in an isolated RAII TempDir, respecting user `advisor.toml` settings (`backends.codex.bin`).
fn probe_codex_persistent_roundtrip(data_dir: &Path) -> Result<String, String> {
    let probe_root =
        TempDirGuard(env::temp_dir().join(format!("agy-probe-codex-{}", Uuid::new_v4().simple())));
    let ws = probe_root.0.join("ws");
    let conv_dir = probe_root.0.join("conv");
    ensure_private_dir(&ws).map_err(|e| format!("create ws: {e}"))?;
    ensure_private_dir(&conv_dir).map_err(|e| format!("create conv: {e}"))?;
    let _ = fs::write(ws.join("hello.txt"), "hello world\n");

    let mut cfg = Config::load(data_dir, None).config;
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

    let (sess1, ms1) = match res1 {
        ReviewOutcome::Succeeded(r) => match r.session {
            Some(s) => (s, r.elapsed_ms),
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

    // Always delete temporary thread via `codex delete --force <uuid>` before returning!
    codex.end_session(&host_env, &sess1);

    match res2 {
        ReviewOutcome::Succeeded(r2) => Ok(format!(
            "exec ({ms1}ms) -> resume ({}ms) -> delete --force OK (thread={}...)",
            r2.elapsed_ms,
            safety::truncate_utf8(&sess1.session_id, 8)
        )),
        ReviewOutcome::Failed(e) => Err(format!(
            "Turn 2 resume failed ({:?}): {}",
            e.kind, e.message
        )),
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
}
