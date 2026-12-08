use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;

static LAST_PANIC: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn default_data_dir() -> PathBuf {
    if let Ok(v) = env::var("PLUGIN_DATA")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".gemini").join("agy-advisor")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn append_global_fallback_error(subcommand: &str, phase: &str, message: &str) {
    let data_dir = default_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let path = data_dir.join("global-error.jsonl");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let entry = serde_json::json!({
            "ts_ms": now_ms(),
            "pid": std::process::id(),
            "subcommand": subcommand,
            "phase": phase,
            "error": message,
        });
        if let Ok(mut line) = serde_json::to_vec(&entry) {
            line.push(b'\n');
            let _ = f.write_all(&line);
        }
    }
}

fn install_silent_panic_hook() {
    let slot = LAST_PANIC.get_or_init(|| Mutex::new(None));
    panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(format!("panic at {loc}: {payload}"));
        }
    }));
}

fn is_hook_invocation() -> bool {
    env::args().nth(1).as_deref() == Some("hook")
}

fn main() -> ExitCode {
    install_silent_panic_hook();

    let hook_mode = is_hook_invocation();
    if hook_mode && env::var_os("AGY_ADVISOR_CHILD").is_some() {
        println!("{{}}");
        return ExitCode::SUCCESS;
    }

    let subcmd_label = env::args().nth(1).unwrap_or_else(|| "unknown".to_string());

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let cli = match agy_advisor::Cli::try_parse() {
            Ok(c) => c,
            Err(e) => {
                if hook_mode {
                    append_global_fallback_error("hook", "cli_parse", &e.to_string());
                    println!("{{}}");
                    return Ok(());
                }
                let _ = e.print();
                return Err(String::new());
            }
        };
        agy_advisor::run(cli)
    }));

    match result {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(err)) => {
            if hook_mode {
                append_global_fallback_error("hook", "run_error", &err);
                println!("{{}}");
                ExitCode::SUCCESS
            } else {
                if !err.is_empty() {
                    eprintln!("error: {err}");
                }
                ExitCode::FAILURE
            }
        }
        Err(_) => {
            let msg = LAST_PANIC
                .get()
                .and_then(|m| m.lock().ok().and_then(|mut g| g.take()))
                .unwrap_or_else(|| "unknown panic".to_string());
            append_global_fallback_error(&subcmd_label, "panic_caught", &msg);
            if hook_mode {
                println!("{{}}");
                ExitCode::SUCCESS
            } else {
                eprintln!("fatal: {msg}");
                ExitCode::FAILURE
            }
        }
    }
}
