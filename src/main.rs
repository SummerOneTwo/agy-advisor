use std::env;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Mutex, OnceLock};

use clap::Parser;
use serde_json::json;

use agy_advisor::{config, obs, state};

static LAST_PANIC: OnceLock<Mutex<Option<String>>> = OnceLock::new();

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

fn find_arg_value(args: &[String], flag: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

fn main() -> ExitCode {
    install_silent_panic_hook();

    let raw_args: Vec<String> = env::args().collect();
    let subcmd_label = raw_args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let hook_mode = subcmd_label == "hook";
    let review_mode = subcmd_label == "review";

    // Invariant 2: backend child processes receive AGY_ADVISOR_CHILD=1 to block recursive hooks.
    // Never short-circuit `review` or `ctl` commands.
    if hook_mode && env::var_os("AGY_ADVISOR_CHILD").is_some() {
        println!("{{}}");
        return ExitCode::SUCCESS;
    }

    let data_dir_override = find_arg_value(&raw_args, "--data-dir").map(PathBuf::from);
    let conv_id_arg = find_arg_value(&raw_args, "--conv-id");
    let data_dir = config::resolve_data_dir(data_dir_override.as_deref());

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let cli = match agy_advisor::Cli::try_parse() {
            Ok(c) => c,
            Err(e) => {
                if hook_mode {
                    obs::log_global_error(
                        &data_dir,
                        "hook",
                        "cli_parse",
                        None,
                        &e.to_string(),
                        Vec::new(),
                    );
                    println!("{{}}");
                    return Ok(());
                }
                let _ = e.print();
                if e.exit_code() == 0 {
                    return Ok(());
                }
                return Err(String::new());
            }
        };
        agy_advisor::run(cli)
    }));

    match result {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(err)) => {
            if hook_mode {
                obs::log_global_error(&data_dir, "hook", "run_error", None, &err, Vec::new());
                println!("{{}}");
                ExitCode::SUCCESS
            } else {
                if review_mode
                    && let Some(cid) = conv_id_arg.as_deref()
                {
                    let conv_dir = state::conversation_dir(&data_dir, cid);
                    obs::log_reviewer(
                        &conv_dir,
                        "reviewer_error",
                        "fatal_error",
                        json!({ "error": agy_advisor::safety::scrub(&err) }),
                    );
                    obs::log_global_error(
                        &data_dir,
                        "review",
                        "run_error",
                        Some(cid),
                        &err,
                        Vec::new(),
                    );
                }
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
            obs::log_global_error(
                &data_dir,
                &subcmd_label,
                "panic_caught",
                conv_id_arg.as_deref(),
                &msg,
                Vec::new(),
            );
            if review_mode
                && let Some(cid) = conv_id_arg.as_deref()
            {
                let conv_dir = state::conversation_dir(&data_dir, cid);
                obs::log_reviewer(
                    &conv_dir,
                    "panic_caught",
                    "unhandled_panic",
                    json!({ "error": agy_advisor::safety::scrub(&msg) }),
                );
            }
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
