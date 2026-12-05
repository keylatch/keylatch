mod approval_watcher;
mod bundled;
mod cli_install;
mod csp;
mod desktop_http;
mod desktop_runtime;
mod ipc;
mod notify;
mod redaction;
mod session;
mod sidecar;
mod status;
mod sysext;
mod tray;
mod webview;

use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, RunEvent};

use redaction::redact;

/// The sidecar's latest status, for the bundled start page that opens before the sidecar is up.
#[tauri::command]
fn sidecar_status(status: tauri::State<'_, sidecar::StatusCell>) -> sidecar::StatusPayload {
    status.get()
}

/// Starts the daemon again after a final failure, with a fresh recovery budget. It does nothing
/// unless the status is "failed", so a stray call cannot disturb a start in progress.
#[tauri::command]
fn sidecar_retry(
    app: tauri::AppHandle,
    status: tauri::State<'_, sidecar::StatusCell>,
) -> Result<(), String> {
    if status.get().state != "failed" {
        return Ok(());
    }
    let runtime = app
        .try_state::<Mutex<desktop_runtime::DesktopRuntime>>()
        .ok_or("the keylatch daemon cannot be started from this window")?;
    runtime.lock().unwrap().retry();
    Ok(())
}

/// Installs the bundled `keylatch` command line tool for the person using the app. The result
/// says what happened and what to do next; a refusal is an answer, not an error. Only the
/// main window showing the connected sidecar's own page may call it.
#[tauri::command]
async fn cli_install(
    webview: tauri::Webview,
    host: tauri::State<'_, Arc<webview::WebViewHost>>,
    active: tauri::State<'_, desktop_runtime::ActiveConnection>,
) -> Result<cli_install::Outcome, String> {
    webview::require_sidecar_origin(&webview, &host)?;
    if active.lock().unwrap().is_none() {
        return Err("the keylatch daemon is not connected".to_string());
    }
    let run =
        tauri::async_runtime::spawn_blocking(|| match tauri::utils::platform::current_exe() {
            Ok(exe) => cli_install::install(&exe),
            Err(_) => cli_install::Outcome::unavailable(
                "The location of the app could not be determined.",
            ),
        });
    Ok(run
        .await
        .unwrap_or_else(|_| cli_install::Outcome::failed("The install stopped unexpectedly.")))
}

/// The Windows uninstaller runs the app with this flag to take its folder out of the user PATH.
fn remove_cli_path_and_exit() {
    let result = tauri::utils::platform::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|exe| cli_install::remove_from_user_path(&exe));
    if let Err(error) = &result {
        eprintln!("keylatch-app: {error}");
    }
    std::process::exit(i32::from(result.is_err()));
}

/// Where the Endpoint Security extension stands. A build without the extension answers
/// `unavailable`, which the page treats as nothing to offer. Only the main window showing the
/// connected sidecar's own page may call it.
#[tauri::command]
async fn sysext_status(
    webview: tauri::Webview,
    host: tauri::State<'_, Arc<webview::WebViewHost>>,
) -> Result<sysext::Status, String> {
    webview::require_sidecar_origin(&webview, &host)?;
    Ok(tauri::async_runtime::spawn_blocking(sysext::status)
        .await
        .unwrap_or(sysext::Status::Failed))
}

/// Asks the system to install the Endpoint Security extension; the system shows its own approval
/// prompt, and the status follows as the person answers it. A request already in flight is not
/// repeated. Same caller rule as `sysext_status`.
#[tauri::command]
async fn sysext_activate(
    webview: tauri::Webview,
    host: tauri::State<'_, Arc<webview::WebViewHost>>,
) -> Result<sysext::Status, String> {
    webview::require_sidecar_origin(&webview, &host)?;
    Ok(tauri::async_runtime::spawn_blocking(sysext::activate)
        .await
        .unwrap_or(sysext::Status::Failed))
}

/// The plugins the app registers, in order. Each is a `TauriPlugin<R>`, whose configuration type
/// is `()`: Tauri reads `plugins.<name>` from tauri.conf.json as a unit, so the entry must be
/// null or absent. A plugin with a configuration of its own does not fit this list's type, so
/// adding one means deciding how it is configured and tested.
/// The web view arguments of the desktop end-to-end test build: wry's own defaults, which
/// passing arguments replaces, and the DevTools port the test attaches its WebDriver to.
/// tests/e2e/desktop/wizard.mjs connects to the same port.
#[cfg(all(windows, feature = "e2e-devtools"))]
const E2E_BROWSER_ARGS: &str =
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port=9222";

fn plugins<R: tauri::Runtime>() -> Vec<tauri::plugin::TauriPlugin<R>> {
    vec![
        tauri_plugin_single_instance::init(|app: &tauri::AppHandle<R>, argv, _cwd| {
            if is_llm_session() {
                return;
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
            log::info!("single-instance: second launch argv={:?}", argv);
        }),
        tauri_plugin_notification::init(),
        tauri_plugin_process::init(),
        // Wrap every log message through redact().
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
    ]
}

pub fn run() {
    if std::env::args().any(|arg| arg == "--remove-cli-path") {
        remove_cli_path_and_exit();
    }
    // Register the panic hook with redaction.
    // This MUST be the very first statement.
    register_panic_hook();

    let mut builder = tauri::Builder::default();
    for plugin in plugins() {
        builder = builder.plugin(plugin);
    }
    let app = builder
        .invoke_handler(tauri::generate_handler![
            sidecar_status,
            sidecar_retry,
            cli_install,
            sysext_status,
            sysext_activate
        ])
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

            // Prepare the private app directory the sidecar's IPC socket lives in.
            let app_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("application data directory: {e}"))
                .and_then(|dir| {
                    std::fs::create_dir_all(&dir)
                        .map_err(|e| format!("application data directory: {e}"))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| format!("application data directory: {e}"))?;
                    }
                    Ok(dir)
                });

            // The window opens on the bundled status page right away and the sidecar starts
            // behind it, so a slow or failing start is visible instead of a blank window. A
            // problem found before the process can be launched is published the same way.
            let status = sidecar::StatusCell::default();
            app.manage(status.clone());
            let launch = tauri::utils::platform::current_exe()
                .map_err(|e| format!("application executable: {e}"))
                .and_then(|exe| bundled::sidecar(&exe).map_err(str::to_string))
                .and_then(|path| {
                    let dir = app_dir?;
                    let path = path.to_str().ok_or("bundled sidecar path is not UTF-8")?;
                    let socket = dir.join("ipc.sock");
                    let socket = socket.to_str().ok_or("IPC path is not UTF-8")?;
                    Ok((path.to_string(), socket.to_string()))
                });
            let supervisor = match launch {
                Ok((sidecar_path, socket)) => {
                    let (supervisor, status_rx) =
                        sidecar::SidecarSupervisorImpl::new(sidecar_path, socket);
                    let handle = app.handle().clone();
                    sidecar::forward_status(status_rx, status.clone(), move |payload| {
                        let _ = handle.emit("sidecar-status", payload);
                    });
                    Some(supervisor)
                }
                Err(reason) => {
                    log::error!(
                        "keylatch-app: cannot launch the sidecar: {}",
                        redact(&reason)
                    );
                    status.set(sidecar::StatusPayload::failed(&reason));
                    None
                }
            };

            // Wire the tray controller and the notifier.
            let tray_ctrl_opt = tray::TrayController::new(app.handle().clone())
                .map(Arc::new)
                .map_err(|e| {
                    log::warn!("keylatch-app: tray init failed (badge disabled): {e}");
                })
                .ok();
            let notifier = Arc::new(notify::NotifierImpl::new(app.handle().clone()));

            // Wire the WebView host and the navigation guard. No sidecar origin is allowed
            // until the supervisor has one.
            let webview_host = Arc::new(webview::WebViewHost::new(0));
            let nav_guard = Arc::new(webview::NavigationGuard::new(webview_host.clone()));

            // The active connection exists once the sidecar is ready.
            let active: desktop_runtime::ActiveConnection = Arc::new(Mutex::new(None));
            let active_for_load = active.clone();
            app.manage(webview_host.clone());
            app.manage(active.clone());

            // Build the main window with the navigation hook wired.
            let guard_for_nav = nav_guard.clone();
            let window = tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::App("index.html".into()),
            )
            .title("Keylatch")
            .inner_size(1200.0, 800.0)
            .resizable(true)
            .visible(true)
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
            });
            // The desktop end-to-end test attaches its WebDriver to the window through the
            // WebView2 DevTools port. Only that test's build has the feature; WebView2 does not
            // take the port from its environment once the app passes arguments of its own.
            #[cfg(all(windows, feature = "e2e-devtools"))]
            let window = window.additional_browser_args(E2E_BROWSER_ARGS);
            window
                .build()
                .map_err(|e| format!("build main window: {e}"))?;

            if let Some(supervisor) = supervisor {
                let runtime = desktop_runtime::start(
                    app.handle().clone(),
                    supervisor,
                    active,
                    webview_host,
                    tray_ctrl_opt,
                    notifier,
                )?;
                app.manage(Mutex::new(runtime));
            }

            log::info!("keylatch-app: startup complete");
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

fn read_env(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
}

fn is_llm_session() -> bool {
    llm_session_in(read_env)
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
mod plugin_config_tests {
    use tauri::plugin::Plugin;

    /// Tauri hands each registered plugin its `plugins.<name>` entry from tauri.conf.json (null
    /// when absent) and deserializes it into the plugin's configuration type, which is `()` for
    /// every plugin in `plugins()`. A map or any other value there stops the app at start-up, so
    /// it fails here first. The plugins are built over the mock runtime: it needs no display, and
    /// a test program that uses the real one cannot start on Windows, where it needs the
    /// common-controls manifest that only the application executable carries.
    #[test]
    fn every_registered_plugin_accepts_its_configuration() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json is valid JSON");
        let section = conf.get("plugins").cloned().unwrap_or_default();
        let plugins = super::plugins::<tauri::test::MockRuntime>();
        assert!(!plugins.is_empty(), "the app registers its plugins");
        for plugin in &plugins {
            let name = plugin.name();
            let entry = section.get(name).cloned().unwrap_or_default();
            if let Err(err) = serde_json::from_value::<()>(entry.clone()) {
                panic!("plugins.{name} in tauri.conf.json is {entry}, which the plugin cannot read: {err}");
            }
        }
    }

    #[test]
    fn a_map_for_a_plugin_without_configuration_is_refused() {
        let entry = serde_json::json!({ "permissions": [] });
        assert!(serde_json::from_value::<()>(entry).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(name: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |n| (n == name).then(|| value.to_string())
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

    #[cfg(unix)]
    #[test]
    fn read_env_keeps_non_utf8_values_as_set() {
        use std::os::unix::ffi::OsStringExt;
        let name = "KEYLATCH_TEST_NON_UTF8_SIGNAL";
        std::env::set_var(name, std::ffi::OsString::from_vec(vec![0xff, 0xfe]));
        let value = read_env(name);
        std::env::remove_var(name);
        assert!(value.is_some_and(|v| !v.is_empty()));
    }

    #[test]
    fn no_signals_means_human_session() {
        assert!(!llm_session_in(|_| None));
    }
}
