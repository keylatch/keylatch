mod approval_watcher;
mod bundled;
mod csp;
mod desktop_http;
mod desktop_runtime;
mod ipc;
mod notify;
mod redaction;
mod session;
mod sidecar;
mod tray;
mod webview;

use std::sync::{Arc, Mutex};
use tauri::{Manager, RunEvent};

use redaction::redact;

pub fn run() {
    // Step 1: Register panic hook with redaction.
    // This MUST be the very first statement.
    register_panic_hook();

    let app = tauri::Builder::default()
        // Step 3: single-instance plugin.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if is_llm_session() {
                return;
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
            log::info!("single-instance: second launch argv={:?}", argv);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_process::init())
        // Wrap every log message through redact().
        .plugin(
            tauri_plugin_log::Builder::new()
                .level(log::LevelFilter::Info)
                .format(|out, message, record| {
                    out.finish(format_args!(
                        "[{}] {}",
                        record.level(),
                        redact(&message.to_string())
                    ))
                })
                .build(),
        )
        .setup(|app| {
            // IsLLMSession() MUST be the absolute first statement in setup.
            if is_llm_session() {
                eprintln!("keylatch-app: LLM session detected — use the keylatch CLI instead");
                std::process::exit(0);
            }

            log::info!(
                "keylatch-app: cold-start (version={})",
                env!("CARGO_PKG_VERSION")
            );

            // Step 5: SidecarSupervisor::start().
            let app_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&app_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let sidecar_path = bundled::sidecar(&tauri::utils::platform::current_exe()?)?;
            let ipc_socket = app_dir.join("ipc.sock");

            let (mut supervisor, _status_rx) = sidecar::SidecarSupervisorImpl::new(
                sidecar_path
                    .to_str()
                    .ok_or("sidecar path is not UTF-8")?
                    .to_string(),
                ipc_socket
                    .to_str()
                    .ok_or("IPC path is not UTF-8")?
                    .to_string(),
            );

            let localhost_url = match supervisor.start() {
                Ok(url) => {
                    if let Err(error) = csp::verify_sidecar(&url) {
                        supervisor.stop();
                        return Err(error.into());
                    }
                    url
                }
                Err(e) => {
                    log::error!("keylatch-app: sidecar failed to start: {}", redact(&e));
                    "tauri://localhost/error.html".to_string()
                }
            };

            // Step 6a-ext: Wire TrayController and NotifierImpl.
            let tray_ctrl_opt = tray::TrayController::new(app.handle().clone())
                .map(Arc::new)
                .map_err(|e| {
                    log::warn!("keylatch-app: tray init failed (badge disabled): {e}");
                })
                .ok();
            let notifier = Arc::new(notify::NotifierImpl::new(app.handle().clone()));

            // Step 6b: Wire WebView host and NavigationGuard.
            let port: u16 = localhost_url
                .split(':')
                .last()
                .and_then(|p| p.split('/').next())
                .and_then(|p| p.parse().ok())
                .unwrap_or(0);
            let webview_host = Arc::new(webview::WebViewHost::new(port));
            let nav_guard = Arc::new(webview::NavigationGuard::new(webview_host.clone()));

            // Step 6c: Wire DesktopSession.
            let bootstrap_target = session::bootstrap_url(&localhost_url).ok();
            let initial_url = match &bootstrap_target {
                Some(url) => tauri::WebviewUrl::External(url.clone()),
                None => tauri::WebviewUrl::App("error.html".into()),
            };
            let active: desktop_runtime::ActiveConnection =
                Arc::new(Mutex::new(bootstrap_target.as_ref().map(|_| {
                    Arc::new(desktop_runtime::Connection {
                        base: localhost_url.clone(),
                        session: Arc::new(session::DesktopSession::new(supervisor.ipc_client())),
                    })
                })));
            let active_for_load = active.clone();

            // Build the main window with the navigation hook wired.
            let guard_for_nav = nav_guard.clone();
            let _window = tauri::WebviewWindowBuilder::new(app, "main", initial_url)
                .title("Keylatch")
                .inner_size(1200.0, 800.0)
                .resizable(true)
                .visible(false)
                .on_navigation(move |url| guard_for_nav.on_navigate(url.as_str()))
                .on_page_load(move |window, payload| {
                    if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                        let current = active_for_load.lock().unwrap().clone();
                        if let Some(current) = current {
                            if session::bootstrap_url(&current.base).ok().as_ref()
                                == Some(payload.url())
                            {
                                if let Err(e) =
                                    current.session.complete_bootstrap(&window, &current.base)
                                {
                                    log::error!(
                                        "keylatch-app: bootstrap exchange failed: {}",
                                        redact(&e)
                                    );
                                }
                            }
                        }
                        let _ = window.show();
                    }
                })
                .build()
                .map_err(|e| format!("build main window: {e}"))?;

            let runtime = desktop_runtime::start(
                app.handle().clone(),
                supervisor,
                active,
                webview_host,
                tray_ctrl_opt,
                notifier,
            )?;
            app.manage(Mutex::new(runtime));

            log::info!("keylatch-app: startup complete, URL={localhost_url}");
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { .. } = event {
            log::info!("keylatch-app: exit requested — stopping sidecar");
            if let Some(runtime) = app_handle.try_state::<Mutex<desktop_runtime::DesktopRuntime>>()
            {
                runtime.lock().unwrap().stop();
            }
        }
    });
}

fn register_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("{info}");
        let redacted = redact(&msg);
        eprintln!("keylatch-app: PANIC (redacted): {redacted}");
    }));
}

/// Env names from internal/harness/registry.go: each harness's current
/// signals, the legacy aliases, then the manual labels.
const SIGNALS: &[(&str, Match)] = &[
    ("CLAUDECODE", Match::NonEmpty),
    ("CLAUDE_CODE_ENTRYPOINT", Match::NonEmpty),
    ("CODEX_SANDBOX", Match::NonEmpty),
    ("CODEX_SANDBOX_NETWORK_DISABLED", Match::NonEmpty),
    ("CURSOR_AGENT", Match::NonEmpty),
    ("CURSOR_TRACE_ID", Match::NonEmpty),
    ("GEMINI_CLI", Match::NonEmpty),
    ("OPENCODE", Match::NonEmpty),
    ("CLAUDE_CODE", Match::NonEmpty),
    ("CODEX_ENV", Match::NonEmpty),
    ("CURSOR_SESSION", Match::NonEmpty),
    ("GEMINI_SESSION", Match::NonEmpty),
    ("OPENCODE_SESSION", Match::NonEmpty),
    ("AIDER_SESSION", Match::NonEmpty),
    ("KEYLATCH_AGENT_SESSION", Match::NotZero),
    ("CREDENTIALS_LLM_SESSION", Match::NotZero),
];

#[derive(Clone, Copy)]
enum Match {
    NonEmpty,
    NotZero,
}

fn is_llm_session() -> bool {
    llm_session_in(|name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned()))
}

fn llm_session_in(get: impl Fn(&str) -> Option<String>) -> bool {
    SIGNALS.iter().any(|(name, rule)| {
        let value = get(name).unwrap_or_default();
        match rule {
            Match::NonEmpty => !value.is_empty(),
            Match::NotZero => !value.is_empty() && value != "0",
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(name: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |n| (n == name).then(|| value.to_string())
    }

    fn only_owned(name: &'static str, value: String) -> impl Fn(&str) -> Option<String> {
        move |n| (n == name).then(|| value.clone())
    }

    macro_rules! signal_test {
        ($test:ident, $name:literal) => {
            #[test]
            fn $test() {
                assert!(llm_session_in(only($name, "1")));
                assert!(llm_session_in(only($name, "0")));
                assert!(!llm_session_in(only($name, "")));
            }
        };
    }

    signal_test!(claudecode, "CLAUDECODE");
    signal_test!(claude_code_entrypoint, "CLAUDE_CODE_ENTRYPOINT");
    signal_test!(codex_sandbox, "CODEX_SANDBOX");
    signal_test!(
        codex_sandbox_network_disabled,
        "CODEX_SANDBOX_NETWORK_DISABLED"
    );
    signal_test!(cursor_agent, "CURSOR_AGENT");
    signal_test!(cursor_trace_id, "CURSOR_TRACE_ID");
    signal_test!(gemini_cli, "GEMINI_CLI");
    signal_test!(opencode, "OPENCODE");
    signal_test!(legacy_claude_code, "CLAUDE_CODE");
    signal_test!(legacy_codex_env, "CODEX_ENV");
    signal_test!(legacy_cursor_session, "CURSOR_SESSION");
    signal_test!(legacy_gemini_session, "GEMINI_SESSION");
    signal_test!(legacy_opencode_session, "OPENCODE_SESSION");
    signal_test!(legacy_aider_session, "AIDER_SESSION");

    #[test]
    fn keylatch_agent_session() {
        assert!(llm_session_in(only("KEYLATCH_AGENT_SESSION", "1")));
        assert!(!llm_session_in(only("KEYLATCH_AGENT_SESSION", "0")));
        assert!(!llm_session_in(only("KEYLATCH_AGENT_SESSION", "")));
    }

    #[test]
    fn legacy_credentials_llm_session() {
        assert!(llm_session_in(only("CREDENTIALS_LLM_SESSION", "1")));
        assert!(!llm_session_in(only("CREDENTIALS_LLM_SESSION", "0")));
        assert!(!llm_session_in(only("CREDENTIALS_LLM_SESSION", "")));
    }

    /// The Rust list must name the same signals, with the same rules, as the
    /// Go harness registry.
    #[test]
    fn signals_match_go_registry() {
        let go = include_str!("../../internal/harness/registry.go");
        let consts: std::collections::HashMap<&str, &str> = go
            .lines()
            .filter_map(|l| {
                let (id, val) = l.trim().split_once('=')?;
                let val = val.trim().strip_prefix('"')?.strip_suffix('"')?;
                Some((id.trim(), val))
            })
            .collect();
        let mut from_go: Vec<(String, bool)> = Vec::new();
        for line in go.lines() {
            let Some(rest) = line.split("{Name: ").nth(1) else {
                continue;
            };
            let Some((name, tail)) = rest.split_once(", Match: ") else {
                continue;
            };
            let name = match name.strip_prefix('"') {
                Some(lit) => lit.trim_end_matches('"'),
                None => consts[name],
            };
            let not_zero = tail.starts_with("NotZero");
            assert!(
                not_zero || tail.starts_with("NonEmpty"),
                "unknown rule for {name}"
            );
            from_go.push((name.to_string(), not_zero));
        }
        let mut from_rust: Vec<(String, bool)> = SIGNALS
            .iter()
            .map(|(n, m)| (n.to_string(), matches!(m, Match::NotZero)))
            .collect();
        from_go.sort();
        from_rust.sort();
        assert!(!from_go.is_empty());
        assert_eq!(from_rust, from_go);
    }

    #[test]
    fn non_utf8_value_counts_as_set() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            let value = raw.to_string_lossy().into_owned();
            assert!(llm_session_in(only_owned("CLAUDECODE", value)));
        }
    }

    #[test]
    fn no_signals_means_human_session() {
        assert!(!llm_session_in(|_| None));
    }
}
