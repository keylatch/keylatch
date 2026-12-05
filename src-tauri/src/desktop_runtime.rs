use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, Runtime};

use crate::{
    approval_watcher,
    notify::NotifierImpl,
    session::DesktopSession,
    sidecar::{user_reason, SidecarSupervisorImpl},
    tray::{TrayController, TrayIconState},
    webview::{self, WebViewHost},
};

pub struct Connection {
    pub base: String,
    pub session: Arc<DesktopSession>,
}

pub type ActiveConnection = Arc<Mutex<Option<Arc<Connection>>>>;

/// What wakes the supervisor thread early.
#[derive(Debug, PartialEq, Eq)]
pub enum Signal {
    /// The app is quitting.
    Stop,
    /// The person asked to try again after a final failure.
    Retry,
}

/// What a wait on the supervisor's channel ended with.
#[derive(Debug, PartialEq, Eq)]
enum Wake {
    Elapsed,
    Retry,
    Stop,
}

fn wait(receiver: &mpsc::Receiver<Signal>, timeout: Duration) -> Wake {
    match receiver.recv_timeout(timeout) {
        Err(mpsc::RecvTimeoutError::Timeout) => Wake::Elapsed,
        Ok(Signal::Retry) => Wake::Retry,
        Ok(Signal::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => Wake::Stop,
    }
}

pub struct DesktopRuntime {
    stopped: Arc<AtomicBool>,
    /// Tells a start in progress, and a stop waiting on the daemon, to give up.
    cancel: Arc<AtomicBool>,
    wake: mpsc::Sender<Signal>,
    thread: Option<JoinHandle<()>>,
}

impl DesktopRuntime {
    /// Quits. The cancel flag is set before the join, so a daemon that is still starting or
    /// being replaced cannot hold the quit for its 15-second deadline.
    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.cancel.store(true, Ordering::Release);
        let _ = self.wake.send(Signal::Stop);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                log::error!("desktop supervisor stopped unexpectedly");
            }
        }
    }
}

impl DesktopRuntime {
    /// Starts again from a clean recovery budget. It is for a daemon that has failed for good.
    pub fn retry(&self) {
        let _ = self.wake.send(Signal::Retry);
    }
}

impl Drop for DesktopRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
struct RecoveryBudget {
    attempts: u32,
    healthy_since: Option<Instant>,
}

/// The supervisor's recovery plan: the first start, then up to five replacements.
struct Recovery {
    budget: RecoveryBudget,
    /// True until the first attempt has been made, and again after a retry.
    first_start: bool,
}

impl Recovery {
    fn new() -> Self {
        Self {
            budget: RecoveryBudget::default(),
            first_start: true,
        }
    }

    /// A retry after a final failure: the budget is whole again and the next attempt is a
    /// first start, with no delay.
    fn reset(&mut self) {
        *self = Self::new();
    }

    /// Prepares the next attempt and returns how long to wait before it, or None when the
    /// attempts are used up.
    ///
    /// The new state is published before the old process is stopped, so the window never keeps
    /// showing "running" for a daemon that is being taken down. When the attempts are used up
    /// the process is stopped and the final failure is published.
    fn begin(&mut self, supervisor: &mut SidecarSupervisorImpl) -> Option<Duration> {
        if self.first_start {
            self.first_start = false;
            supervisor.announce_start();
            supervisor.stop_process();
            return Some(Duration::ZERO);
        }
        let Some(delay) = self.budget.next_delay() else {
            supervisor.stop_process();
            supervisor.crash();
            return None;
        };
        supervisor.announce_restart(self.budget.attempts);
        supervisor.stop_process();
        Some(delay)
    }
}

impl RecoveryBudget {
    fn healthy(&mut self, now: Instant) {
        let since = *self.healthy_since.get_or_insert(now);
        if now.duration_since(since) >= Duration::from_secs(60) {
            self.attempts = 0;
        }
    }

    fn next_delay(&mut self) -> Option<Duration> {
        self.healthy_since = None;
        if self.attempts >= 5 {
            return None;
        }
        let delay = Duration::from_secs(1 << self.attempts);
        self.attempts += 1;
        Some(delay)
    }
}

pub fn start<R: Runtime + 'static>(
    app: AppHandle<R>,
    mut supervisor: SidecarSupervisorImpl,
    active: ActiveConnection,
    host: Arc<WebViewHost>,
    tray: Option<Arc<TrayController<R>>>,
    notifier: Arc<NotifierImpl<R>>,
) -> Result<DesktopRuntime, std::io::Error> {
    let stopped = Arc::new(AtomicBool::new(false));
    let stopping = stopped.clone();
    let cancel = supervisor.cancel_handle();
    let (wake, receiver) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("desktop-supervisor".into())
        .spawn(move || {
            let mut watcher = None;
            let mut failures = 0;
            // The window opens on the status page before the sidecar exists, so the first start
            // is this loop's first pass: no delay, no error page, no error icon.
            let mut recovery = Recovery::new();
            loop {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let current = active.lock().unwrap().clone();
                if let Some(connection) = current {
                    if supervisor.healthy() {
                        failures = 0;
                        recovery.budget.healthy(Instant::now());
                        if watcher.is_none() {
                            match approval_watcher::start(
                                app.clone(),
                                connection.base.clone(),
                                connection.session.clone(),
                                tray.clone(),
                                notifier.clone(),
                            ) {
                                Ok(started) => watcher = Some(started),
                                Err(_) => {
                                    log::error!("could not start approval watcher");
                                    break;
                                }
                            }
                        }
                        if wait(&receiver, Duration::from_secs(5)) == Wake::Stop {
                            break;
                        }
                        continue;
                    }
                    recovery.budget.healthy_since = None;
                    failures += 1;
                    if failures < 3 {
                        if wait(&receiver, Duration::from_secs(5)) == Wake::Stop {
                            break;
                        }
                        continue;
                    }
                }

                // Revoke callbacks and the old origin before starting another process.
                if let Some(mut old) = watcher.take() {
                    old.stop();
                }
                *active.lock().unwrap() = None;
                host.set_port(0);
                let first_start = recovery.first_start;
                if !first_start {
                    let error_app = app.clone();
                    let error_active = active.clone();
                    let error_stopping = stopping.clone();
                    let error_tray = tray.clone();
                    let _ = app.run_on_main_thread(move || {
                        if error_stopping.load(Ordering::Acquire)
                            || error_active.lock().unwrap().is_some()
                        {
                            return;
                        }
                        if let Some(tray) = error_tray {
                            tray.set_state(TrayIconState::IconError);
                        }
                        if let Some(window) = error_app.get_webview_window("main") {
                            // Show the status page, which says what is happening and why. Reloading
                            // it when it is already showing would only flash it.
                            if window.url().is_ok_and(|url| webview::is_status_page(&url)) {
                                return;
                            }
                            if let Ok(url) = webview::status_page_url(cfg!(windows)).parse() {
                                let _ = window.navigate(url);
                            }
                        }
                    });
                }
                let Some(delay) = recovery.begin(&mut supervisor) else {
                    log::error!("sidecar recovery exhausted; waiting for a retry");
                    // The final failure is published. Wait for the person to try again or quit.
                    match receiver.recv() {
                        Ok(Signal::Retry) => {
                            recovery.reset();
                            continue;
                        }
                        Ok(Signal::Stop) | Err(_) => break,
                    }
                };
                match wait(&receiver, delay) {
                    Wake::Stop => break,
                    Wake::Retry => recovery.reset(),
                    Wake::Elapsed => {}
                }
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let result = supervisor.start_once().and_then(|base| {
                    crate::csp::verify_sidecar(&base).map_err(str::to_string)?;
                    let session = Arc::new(DesktopSession::new(supervisor.ipc_client()));
                    session.native_http(&base)?;
                    // Only now has the origin passed every check the window relies on.
                    supervisor.mark_running(&base);
                    Ok(Arc::new(Connection { base, session }))
                });
                match result {
                    Ok(connection) => {
                        if stopping.load(Ordering::Acquire) {
                            break;
                        }
                        let target = crate::session::bootstrap_url(&connection.base).unwrap();
                        let port = target.port().unwrap();
                        host.set_port(port);
                        crate::webview::grant_sidecar_origin(
                            &app,
                            "keylatch-cli-install",
                            port,
                            "allow-cli-install",
                        );
                        crate::webview::grant_sidecar_origin(
                            &app,
                            "keylatch-sysext-status",
                            port,
                            "allow-sysext-status",
                        );
                        crate::webview::grant_sidecar_origin(
                            &app,
                            "keylatch-sysext-activate",
                            port,
                            "allow-sysext-activate",
                        );
                        *active.lock().unwrap() = Some(connection.clone());
                        failures = 0;
                        let navigate_app = app.clone();
                        let navigate_active = active.clone();
                        let navigate_stopping = stopping.clone();
                        let _ = app.run_on_main_thread(move || {
                            if navigate_stopping.load(Ordering::Acquire) {
                                return;
                            }
                            let current = navigate_active.lock().unwrap();
                            if !current
                                .as_ref()
                                .is_some_and(|current| Arc::ptr_eq(current, &connection))
                            {
                                return;
                            }
                            if let Some(window) = navigate_app.get_webview_window("main") {
                                if window.navigate(target).is_err() {
                                    log::error!("could not load recovered desktop session");
                                }
                            }
                        });
                    }
                    Err(error) => {
                        supervisor.report_failure(&error);
                        log::error!("sidecar start failed: {}", user_reason(&error));
                    }
                }
            }
            if let Some(mut watcher) = watcher {
                watcher.stop();
            }
            *active.lock().unwrap() = None;
            host.set_port(0);
            supervisor.stop();
        })?;
    Ok(DesktopRuntime {
        stopped,
        cancel,
        wake,
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_crashes_exhaust_budget_until_sustained_health() {
        let mut budget = RecoveryBudget::default();
        let now = Instant::now();
        for seconds in [1, 2, 4, 8, 16] {
            budget.healthy(now);
            assert_eq!(budget.next_delay(), Some(Duration::from_secs(seconds)));
        }
        assert_eq!(budget.next_delay(), None);
        budget.healthy(now);
        budget.healthy(now + Duration::from_secs(59));
        assert_eq!(budget.attempts, 5);
        budget.healthy(now + Duration::from_secs(60));
        assert_eq!(budget.next_delay(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn shutdown_interrupts_backoff_and_joins_worker() {
        let stopped = Arc::new(AtomicBool::new(false));
        let observed = stopped.clone();
        let (wake, receiver) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            assert!(receiver.recv_timeout(Duration::from_secs(60)).is_ok());
            assert!(observed.load(Ordering::Acquire));
        });
        let mut runtime = DesktopRuntime {
            stopped,
            cancel: Arc::new(AtomicBool::new(false)),
            wake,
            thread: Some(thread),
        };
        runtime.stop();
        assert!(runtime.thread.is_none());
        runtime.stop();
    }

    #[test]
    fn quitting_cancels_a_start_in_progress_before_it_joins() {
        let stopped = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let watched = cancel.clone();
        let (wake, _receiver) = mpsc::channel();
        // A worker stuck in a long start: it only ends when the cancel flag is set.
        let thread = std::thread::spawn(move || {
            while !watched.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let mut runtime = DesktopRuntime {
            stopped,
            cancel: cancel.clone(),
            wake,
            thread: Some(thread),
        };
        let started = Instant::now();
        runtime.stop();
        assert!(cancel.load(Ordering::Acquire));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(runtime.thread.is_none());
    }

    #[test]
    fn a_retry_wakes_a_waiting_supervisor_and_a_stop_ends_it() {
        let (wake, receiver) = mpsc::channel();
        let runtime = DesktopRuntime {
            stopped: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
            wake,
            thread: None,
        };
        assert_eq!(wait(&receiver, Duration::from_millis(10)), Wake::Elapsed);
        runtime.retry();
        assert_eq!(wait(&receiver, Duration::from_secs(1)), Wake::Retry);
        runtime.wake.send(Signal::Stop).unwrap();
        assert_eq!(wait(&receiver, Duration::from_secs(1)), Wake::Stop);
        drop(runtime);
        assert_eq!(wait(&receiver, Duration::from_secs(1)), Wake::Stop);
    }

    fn supervisor() -> (
        SidecarSupervisorImpl,
        tokio::sync::broadcast::Receiver<crate::sidecar::SidecarStatus>,
    ) {
        SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        )
    }

    fn states(
        rx: &mut tokio::sync::broadcast::Receiver<crate::sidecar::SidecarStatus>,
    ) -> Vec<String> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|status| {
                crate::sidecar::StatusPayload::from(&status.state)
                    .state
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn the_first_start_has_no_delay_and_each_replacement_is_announced_before_it_waits() {
        let (mut sup, mut rx) = supervisor();
        let mut recovery = Recovery::new();
        assert_eq!(recovery.begin(&mut sup), Some(Duration::ZERO));
        assert_eq!(states(&mut rx), ["starting"]);

        // A daemon that was running is replaced: the window hears "restarting" at once, and never
        // keeps "running" or sees a plain "stopped" in between.
        sup.mark_running("http://127.0.0.1:41234");
        states(&mut rx);
        for (attempt, seconds) in [1u64, 2, 4, 8, 16].into_iter().enumerate() {
            assert_eq!(recovery.begin(&mut sup), Some(Duration::from_secs(seconds)));
            assert_eq!(states(&mut rx), ["restarting"], "attempt {}", attempt + 1);
        }
        assert_eq!(recovery.begin(&mut sup), None);
        assert_eq!(states(&mut rx), ["failed"]);
    }

    #[test]
    fn a_retry_makes_the_budget_whole_and_the_next_start_immediate() {
        let (mut sup, mut rx) = supervisor();
        let mut recovery = Recovery::new();
        recovery.begin(&mut sup);
        while recovery.begin(&mut sup).is_some() {}
        assert_eq!(recovery.budget.attempts, 5);
        assert_eq!(states(&mut rx).last().map(String::as_str), Some("failed"));

        recovery.reset();
        assert_eq!(recovery.budget.attempts, 0);
        assert_eq!(recovery.begin(&mut sup), Some(Duration::ZERO));
        assert_eq!(states(&mut rx), ["starting"]);
        // And the budget really is whole: five more replacements fit.
        for _ in 0..5 {
            assert!(recovery.begin(&mut sup).is_some());
        }
        assert_eq!(recovery.begin(&mut sup), None);
    }
}
