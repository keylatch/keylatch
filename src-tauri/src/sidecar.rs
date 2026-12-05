// src/sidecar.rs — SidecarSupervisor implementation.
//
// Manages the lifecycle of the keylatchd Go sidecar process:
//   - Generates a 32-byte HMAC key using OsRng
//   - Passes the key via an inherited pipe FD
//   - Spawns keylatchd with --from-desktop-shell --ipc-socket <path>
//   - Parses a bounded JSON `ready` line from keylatchd stdout (15 s timeout)
//   - Crash-restart with exponential backoff (1→2→4→8→max 30 s)
//   - After 5 consecutive failures → Crashed state
//   - Health-check polling every 5 s
//   - Every state change is published as a StatusPayload, with a reason a person can read
//     and that never carries a path, an OS error text, a URL or key material

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// SidecarState represents the supervisor state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarState {
    Starting,
    Running {
        localhost_url: String,
    },
    Degraded {
        localhost_url: String,
    },
    /// A new attempt is queued. `reason` is the raw error that ended the last one, if any.
    Restarting {
        attempt: u32,
        reason: Option<String>,
    },
    Crashed {
        reason: String,
    },
    Stopped,
}

/// SidecarStatus is broadcast to subscribers on state change.
#[derive(Debug, Clone)]
pub struct SidecarStatus {
    pub state: SidecarState,
    pub timestamp: std::time::SystemTime,
}

/// ReadyLine is the JSON object emitted by keylatchd on stdout when it is
/// ready to accept connections.
#[derive(Debug, Deserialize)]
struct ReadyLine {
    event: String,
    url: String,
    #[allow(dead_code)]
    build: Option<String>,
}

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const ERR_NO_STDOUT: &str = "missing sidecar stdout";
const ERR_EXITED: &str = "child exited without emitting 'ready'";
const ERR_OUTPUT_LIMIT: &str = "sidecar startup output exceeded limit";
const ERR_TIMEOUT: &str = "sidecar readiness timed out";
const ERR_CANCELLED: &str = "sidecar start cancelled";
const ERR_UNRESPONSIVE: &str = "sidecar stopped responding";
/// How long a stop still waits for a graceful exit once the app is quitting.
const CANCELLED_GRACE: Duration = Duration::from_secs(2);
const MAX_RESTART_ATTEMPTS: u32 = 5;
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// SidecarSupervisorImpl manages the keylatchd child process.
pub struct SidecarSupervisorImpl {
    sidecar_path: String,
    ipc_socket_path: String,
    state: Arc<Mutex<SidecarState>>,
    tx: broadcast::Sender<SidecarStatus>,
    hmac_key: Arc<Mutex<Vec<u8>>>,
    child: Arc<Mutex<Option<Child>>>,
    /// The raw error that ended the latest failed attempt; it is never shown as is.
    last_error: Arc<Mutex<Option<String>>>,
    /// Set when the app quits: a start in progress gives up and a stop stops waiting.
    cancel: Arc<AtomicBool>,
    #[cfg(test)]
    test_config_dir: Option<std::path::PathBuf>,
}

impl SidecarSupervisorImpl {
    /// Create a new supervisor. `sidecar_path` is the path to the keylatchd binary.
    pub fn new(
        sidecar_path: String,
        ipc_socket_path: String,
    ) -> (Self, broadcast::Receiver<SidecarStatus>) {
        let (tx, rx) = broadcast::channel(16);
        let sup = Self {
            sidecar_path,
            ipc_socket_path,
            state: Arc::new(Mutex::new(SidecarState::Stopped)),
            tx,
            hmac_key: Arc::new(Mutex::new(vec![0u8; 32])),
            child: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
            cancel: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_config_dir: None,
        };
        (sup, rx)
    }

    /// Subscribe to state-change events.
    pub fn subscribe(&self) -> broadcast::Receiver<SidecarStatus> {
        self.tx.subscribe()
    }

    /// Returns the HMAC key used for the current sidecar process.
    /// The caller must not retain this beyond the current IPC session.
    pub fn hmac_key(&self) -> Vec<u8> {
        self.hmac_key.lock().unwrap().clone()
    }

    pub fn ipc_client(&self) -> crate::ipc::IpcClient {
        crate::ipc::IpcClient::new(self.ipc_socket_path.clone(), self.hmac_key())
    }

    pub fn healthy(&self) -> bool {
        let alive = self
            .child
            .lock()
            .unwrap()
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        alive && self.ipc_client().health()
    }

    /// The flag that cancels a start in progress and shortens a stop. Setting it is how the app
    /// quits promptly while the daemon is still starting or being replaced.
    pub fn cancel_handle(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    /// Starts the process once and waits for its ready message. It does not publish Running: the
    /// caller does that with `mark_running` once the origin has passed every check, so the window
    /// never says "running" for a daemon it has not accepted.
    pub fn start_once(&mut self) -> Result<String, String> {
        self.set_state(SidecarState::Starting);
        match self.spawn_once() {
            Ok(url) => {
                *self.last_error.lock().unwrap() = None;
                Ok(url)
            }
            Err(error) => {
                self.report_failure(&error);
                Err(error)
            }
        }
    }

    /// Publishes that a first start is about to run.
    pub fn announce_start(&self) {
        self.set_state(SidecarState::Starting);
    }

    /// Publishes Running for an origin that has passed the security checks.
    pub fn mark_running(&self, url: &str) {
        self.set_state(SidecarState::Running {
            localhost_url: url.to_string(),
        });
    }

    /// Records why the latest attempt failed, for the status the window shows.
    pub fn report_failure(&self, error: &str) {
        *self.last_error.lock().unwrap() = Some(error.to_string());
    }

    /// Publishes that attempt `attempt` of a recovery is about to run, with the last failure's reason.
    pub fn announce_restart(&self, attempt: u32) {
        let reason = self.last_error.lock().unwrap().clone();
        self.set_state(SidecarState::Restarting { attempt, reason });
    }

    /// Gives up: publishes the last failure as final. A later `stop` keeps this state.
    pub fn crash(&self) {
        let reason = self
            .last_error
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| ERR_UNRESPONSIVE.to_string());
        self.set_state(SidecarState::Crashed { reason });
    }

    /// Returns the localhost URL if the sidecar is running.
    pub fn localhost_url(&self) -> Option<String> {
        match &*self.state.lock().unwrap() {
            SidecarState::Running { localhost_url } => Some(localhost_url.clone()),
            SidecarState::Degraded { localhost_url } => Some(localhost_url.clone()),
            _ => None,
        }
    }

    /// Start the sidecar, retrying with exponential backoff on failure.
    /// Returns Ok(()) once the sidecar signals `ready`.
    pub fn start(&mut self) -> Result<String, String> {
        let mut attempt = 0u32;
        let mut backoff = Duration::from_secs(1);

        loop {
            self.set_state(SidecarState::Starting);

            match self.spawn_once() {
                Ok(url) => {
                    self.set_state(SidecarState::Running {
                        localhost_url: url.clone(),
                    });
                    return Ok(url);
                }
                Err(e) => {
                    attempt += 1;
                    self.report_failure(&e);
                    if attempt >= MAX_RESTART_ATTEMPTS {
                        let reason = format!("sidecar failed after {} attempts: {}", attempt, e);
                        self.set_state(SidecarState::Crashed {
                            reason: reason.clone(),
                        });
                        return Err(reason);
                    }
                    self.announce_restart(attempt);
                    std::thread::sleep(backoff);
                    backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
                }
            }
        }
    }

    /// Spawn the sidecar once. Returns the localhost URL on success.
    /// On Unix, the HMAC key is passed via an inherited pipe FD.
    /// On Windows, the key is written to the child's inherited stdin pipe.
    fn spawn_once(&mut self) -> Result<String, String> {
        let mut key = vec![0u8; 32];
        OsRng.fill_bytes(&mut key);

        let spawned = (|| -> Result<Child, String> {
            #[cfg(unix)]
            {
                let (read_fd, write_fd) = create_pipe().map_err(|e| format!("pipe: {e}"))?;
                let read_pipe = unsafe { std::fs::File::from_raw_fd(read_fd) };
                let mut write_pipe = unsafe { std::fs::File::from_raw_fd(write_fd) };

                let mut child = self
                    .command()
                    .env("KEYLATCH_IPC_KEY_FD", read_pipe.as_raw_fd().to_string())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(|e| format!("spawn keylatchd: {e}"))?;

                drop(read_pipe);
                if let Err(error) = write_pipe.write_all(&key) {
                    kill_and_reap(&mut child);
                    return Err(format!("write IPC key pipe: {error}"));
                }
                Ok(child)
            }

            #[cfg(windows)]
            {
                let mut child = self
                    .command()
                    .env_remove("KEYLATCH_IPC_KEY")
                    .env_remove("KEYLATCH_IPC_KEY_FD")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(|e| format!("spawn keylatchd: {e}"))?;
                let Some(mut input) = child.stdin.take() else {
                    kill_and_reap(&mut child);
                    return Err("missing IPC key pipe".into());
                };
                if let Err(e) = input.write_all(&key) {
                    kill_and_reap(&mut child);
                    return Err(format!("write IPC key pipe: {e}"));
                }
                drop(input);
                Ok(child)
            }
        })();

        if spawned.is_ok() {
            let mut k = self.hmac_key.lock().unwrap();
            k.copy_from_slice(&key);
        }
        key.iter_mut().for_each(|b| *b = 0);

        let child = spawned?;
        let url = self.wait_for_ready(child)?;
        Ok(url)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.sidecar_path);
        command
            .arg("--from-desktop-shell")
            .arg("--ipc-socket")
            .arg(&self.ipc_socket_path)
            .args(["--port", "0"]);
        #[cfg(test)]
        if let Some(directory) = &self.test_config_dir {
            command.env("KEYLATCH_CONFIG_DIR", directory);
        }
        command
    }

    /// Read stdout of the child until a JSON `ready` line is found,
    /// or until READY_TIMEOUT elapses.
    fn wait_for_ready(&mut self, mut child: Child) -> Result<String, String> {
        let result = await_ready(&mut child, READY_TIMEOUT, &self.cancel);
        match result {
            Ok(url) => {
                *self.child.lock().unwrap() = Some(child);
                Ok(url)
            }
            Err(error) => {
                self.hmac_key.lock().unwrap().fill(0);
                Err(error)
            }
        }
    }

    /// Stop the sidecar gracefully: send Shutdown IPC → wait 5s → SIGTERM → SIGKILL.
    /// A final failure stays published: stopping after it does not turn it into a plain stop.
    pub fn stop(&mut self) {
        self.stop_process();
        if !matches!(*self.state.lock().unwrap(), SidecarState::Crashed { .. }) {
            self.set_state(SidecarState::Stopped);
        }
    }

    /// Stops the process and clears the key without publishing a state, for a recovery that
    /// publishes its own.
    pub fn stop_process(&mut self) {
        let child = self.child.lock().unwrap().take();
        if let Some(mut child) = child {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let ipc = crate::ipc::IpcClient::new(self.ipc_socket_path.clone(), self.hmac_key());
                let _ = ipc.shutdown();
                stop_child(&mut child, Duration::from_secs(5), &self.cancel);
            }
        }
        self.hmac_key.lock().unwrap().fill(0);
    }

    /// Restart: stop then start with a fresh HMAC key.
    pub fn restart(&mut self) -> Result<String, String> {
        self.stop();
        self.start()
    }

    fn set_state(&self, state: SidecarState) {
        *self.state.lock().unwrap() = state.clone();
        let status = SidecarStatus {
            state,
            timestamp: std::time::SystemTime::now(),
        };
        // Ignore send errors (no subscribers is fine).
        let _ = self.tx.send(status);
    }
}

impl Drop for SidecarSupervisorImpl {
    fn drop(&mut self) {
        self.stop();
    }
}

fn kill_and_reap(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn await_ready(
    child: &mut Child,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let result = child
        .stdout
        .take()
        .ok_or_else(|| ERR_NO_STDOUT.to_string())
        .and_then(|mut stdout| read_ready(&mut stdout, timeout, cancel));
    if result.is_err() {
        kill_and_reap(child);
    }
    result
}

fn stop_child(child: &mut Child, grace: Duration, cancel: &AtomicBool) {
    if matches!(child.wait_cancellable(grace, cancel), Ok(Some(_))) {
        return;
    }
    #[cfg(unix)]
    {
        // An unreaped child retains its PID until this owner observes its exit.
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        if matches!(child.wait_cancellable(grace, cancel), Ok(Some(_))) {
            return;
        }
    }
    kill_and_reap(child);
}

fn read_ready(
    stdout: &mut ChildStdout,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut line = Vec::new();
    let mut total = 0usize;
    let mut buffer = [0u8; 4096];
    while Instant::now() < deadline {
        if cancel.load(Ordering::Acquire) {
            return Err(ERR_CANCELLED.into());
        }
        let size = match read_available(stdout, &mut buffer) {
            Ok(Some(0)) => return Err(ERR_EXITED.into()),
            Ok(Some(size)) => size,
            Ok(None) => continue,
            Err(error) => return Err(format!("reading sidecar stdout: {error}")),
        };
        total += size;
        if total > 65_536 {
            return Err(ERR_OUTPUT_LIMIT.into());
        }
        for byte in &buffer[..size] {
            if *byte == b'\n' {
                if let Ok(ready) = serde_json::from_slice::<ReadyLine>(&line) {
                    if ready.event == "ready" {
                        crate::session::bootstrap_url(&ready.url)?;
                        return Ok(ready.url);
                    }
                }
                line.clear();
            } else {
                line.push(*byte);
            }
        }
    }
    Err(ERR_TIMEOUT.into())
}

#[cfg(unix)]
fn read_available(stdout: &mut ChildStdout, buffer: &mut [u8]) -> std::io::Result<Option<usize>> {
    let mut fd = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut fd, 1, 10) };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::Interrupted {
            Ok(None)
        } else {
            Err(error)
        };
    }
    if result == 0 {
        return Ok(None);
    }
    stdout.read(buffer).map(Some)
}

#[cfg(windows)]
fn read_available(stdout: &mut ChildStdout, buffer: &mut [u8]) -> std::io::Result<Option<usize>> {
    use std::os::windows::io::AsRawHandle;
    let mut available = 0u32;
    let result = unsafe {
        windows_sys::Win32::System::Pipes::PeekNamedPipe(
            stdout.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::BrokenPipe {
            Ok(Some(0))
        } else {
            Err(error)
        };
    }
    if available == 0 {
        std::thread::sleep(Duration::from_millis(10));
        return Ok(None);
    }
    let size = buffer.len().min(available as usize);
    stdout.read(&mut buffer[..size]).map(Some)
}

/// Create a Unix pipe and return (read_fd, write_fd).
/// The read_fd intentionally does NOT have O_CLOEXEC set so the child inherits it.
fn create_pipe() -> std::io::Result<(i32, i32)> {
    #[cfg(unix)]
    {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // N3: check return values of both fcntl calls.
        let flags = unsafe { libc::fcntl(fds[1], libc::F_GETFD) };
        if flags == -1 {
            // Close the pipe FDs before returning the error.
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(std::io::Error::last_os_error());
        }
        let ret = unsafe { libc::fcntl(fds[1], libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if ret == -1 {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(std::io::Error::last_os_error());
        }
        Ok((fds[0], fds[1]))
    }
    #[cfg(not(unix))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "pipe not implemented on this platform",
        ))
    }
}

/// Extension trait to add wait_timeout to std::process::Child.
trait ChildExt {
    /// Like `wait_timeout`, but once `cancel` is set the wait ends within `CANCELLED_GRACE`.
    fn wait_cancellable(
        &mut self,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> std::io::Result<Option<std::process::ExitStatus>>;
}

impl ChildExt for Child {
    fn wait_cancellable(
        &mut self,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        let mut deadline = Instant::now() + timeout;
        let mut cancelled = false;
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            if !cancelled && cancel.load(Ordering::Acquire) {
                cancelled = true;
                deadline = deadline.min(Instant::now() + CANCELLED_GRACE);
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// What the window shows about the sidecar. It is built from a state and carries no path, no
/// URL, no OS error text and no key material: `reason` is always one of the fixed sentences
/// from `user_reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusPayload {
    /// One of "starting", "running", "restarting", "failed" or "stopped".
    pub state: &'static str,
    /// The attempt number while restarting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// Why it failed or is restarting, in words a person can act on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl StatusPayload {
    fn new(state: &'static str) -> Self {
        Self {
            state,
            attempt: None,
            reason: None,
        }
    }

    /// A start that never got as far as launching the process, from its raw error.
    pub fn failed(raw: &str) -> Self {
        Self {
            reason: Some(user_reason(raw)),
            ..Self::new("failed")
        }
    }
}

impl From<&SidecarState> for StatusPayload {
    fn from(state: &SidecarState) -> Self {
        match state {
            SidecarState::Starting => Self::new("starting"),
            SidecarState::Running { .. } | SidecarState::Degraded { .. } => Self::new("running"),
            SidecarState::Restarting { attempt, reason } => Self {
                attempt: Some(*attempt),
                reason: reason.as_deref().map(user_reason),
                ..Self::new("restarting")
            },
            SidecarState::Crashed { reason } => Self::failed(reason),
            SidecarState::Stopped => Self::new("stopped"),
        }
    }
}

/// The latest status, kept so a window that opens after a change can still read it.
#[derive(Clone)]
pub struct StatusCell(Arc<Mutex<StatusPayload>>);

impl Default for StatusCell {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(StatusPayload::new("starting"))))
    }
}

impl StatusCell {
    pub fn get(&self) -> StatusPayload {
        self.0.lock().unwrap().clone()
    }

    pub fn set(&self, payload: StatusPayload) {
        *self.0.lock().unwrap() = payload;
    }
}

/// Publishes every state change from `rx` to `cell` and to `emit`, on its own thread. It ends
/// when the supervisor, which owns the sending side, is dropped.
pub fn forward_status<F>(
    mut rx: broadcast::Receiver<SidecarStatus>,
    cell: StatusCell,
    emit: F,
) -> std::thread::JoinHandle<()>
where
    F: Fn(&StatusPayload) + Send + 'static,
{
    std::thread::spawn(move || loop {
        match rx.blocking_recv() {
            Ok(status) => {
                let payload = StatusPayload::from(&status.state);
                cell.set(payload.clone());
                emit(&payload);
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    })
}

/// Turns a raw startup error into a fixed sentence that is safe to show: it never repeats the
/// error, which can hold file paths, OS error text or addresses. An error this does not
/// recognise gets the general sentence.
pub fn user_reason(raw: &str) -> &'static str {
    let has = |needle: &str| raw.contains(needle);
    if has(ERR_TIMEOUT) {
        "The keylatch daemon did not report ready within 15 seconds."
    } else if has(ERR_EXITED) {
        "The keylatch daemon exited before it was ready."
    } else if has(ERR_OUTPUT_LIMIT) || has("reading sidecar stdout") {
        "The keylatch daemon wrote unexpected output while starting."
    } else if has("bundled sidecar")
        || has("application executable")
        || has("application directory")
    {
        "The keylatch daemon that ships with this app is missing or cannot be run. Reinstall Keylatch."
    } else if has("application data directory") {
        "Keylatch could not prepare its data folder. Check that your user account can write to it."
    } else if has("spawn keylatchd") || has(ERR_NO_STDOUT) {
        "Keylatch could not start its daemon. It may be damaged or blocked by security software."
    } else if has("IPC path") {
        "Keylatch could not use its data folder for the daemon's private channel, because the folder's path is not valid text."
    } else if has(ERR_UNRESPONSIVE) {
        "The keylatch daemon stopped responding."
    } else if has("IPC key pipe") || has("pipe:") {
        "Keylatch could not set up a private channel to its daemon."
    } else if has("loopback origin") || has("invalid sidecar") {
        "The keylatch daemon reported an address that is not on this computer, so Keylatch did not open it."
    } else if has("CSP") {
        "The keylatch daemon did not pass the startup security check, so Keylatch did not open it."
    } else if has("bootstrap") || has("MintBootstrapToken") || has("session") {
        "Keylatch could not open a session with its daemon."
    } else {
        "The keylatch daemon stopped unexpectedly."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_fixture() {
        let Ok(mode) = std::env::var("KEYLATCH_TEST_SIDECAR_MODE") else {
            return;
        };
        match mode.as_str() {
            "ready" => println!("\n{{\"event\":\"ready\",\"url\":\"http://127.0.0.1:7890\"}}"),
            "invalid" => println!("\n{{\"event\":\"ready\",\"url\":\"http://example.test:7890\"}}"),
            "oversized" => println!("{}", "x".repeat(65_537)),
            "partial" => {
                print!("\n{{\"event\":\"ready\"");
                std::io::stdout().flush().unwrap();
                std::thread::sleep(Duration::from_secs(60));
            }
            "silent" => std::thread::sleep(Duration::from_secs(60)),
            "eof" => (),
            _ => panic!("unknown fixture mode"),
        }
    }

    fn fixture(mode: &str) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sidecar::tests::lifecycle_fixture",
                "--nocapture",
            ])
            .env("KEYLATCH_TEST_SIDECAR_MODE", mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn silent_and_partial_startup_obey_deadline() {
        for mode in ["silent", "partial"] {
            let mut child = fixture(mode);
            let started = Instant::now();
            let result = await_ready(
                &mut child,
                Duration::from_millis(150),
                &AtomicBool::new(false),
            );
            let elapsed = started.elapsed();
            assert_eq!(result.unwrap_err(), "sidecar readiness timed out");
            assert!(
                elapsed < Duration::from_secs(2),
                "startup read blocked: {elapsed:?}"
            );
            assert!(child.try_wait().unwrap().is_some());
        }
    }

    #[test]
    fn startup_accepts_only_bounded_loopback_ready_output() {
        for (mode, expected) in [
            ("ready", None),
            (
                "invalid",
                Some("sidecar URL must be its exact HTTP loopback origin"),
            ),
            ("oversized", Some("sidecar startup output exceeded limit")),
            ("eof", Some("child exited without emitting 'ready'")),
        ] {
            let mut child = fixture(mode);
            let result = read_ready(
                child.stdout.as_mut().unwrap(),
                Duration::from_secs(5),
                &AtomicBool::new(false),
            );
            kill_and_reap(&mut child);
            if let Some(expected) = expected {
                assert_eq!(result.unwrap_err(), expected);
            } else {
                assert_eq!(result.unwrap(), "http://127.0.0.1:7890");
            }
        }
    }

    #[test]
    fn shutdown_reaps_live_child_and_preserves_observed_exit() {
        let mut live = fixture("silent");
        stop_child(
            &mut live,
            Duration::from_millis(10),
            &AtomicBool::new(false),
        );
        assert!(live.try_wait().unwrap().is_some());
        let mut exited = fixture("eof");
        let status = exited.wait().unwrap();
        let started = Instant::now();
        stop_child(&mut exited, Duration::from_secs(5), &AtomicBool::new(false));
        assert_eq!(exited.try_wait().unwrap(), Some(status));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn test_ready_line_parse_valid() {
        let json = r#"{"event":"ready","url":"http://127.0.0.1:7890","build":"dev"}"#;
        let rl: ReadyLine = serde_json::from_str(json).expect("parse");
        assert_eq!(rl.event, "ready");
        assert_eq!(rl.url, "http://127.0.0.1:7890");
    }

    #[test]
    fn test_ready_line_missing_url() {
        let json = r#"{"event":"ready","url":"","build":"dev"}"#;
        let rl: ReadyLine = serde_json::from_str(json).expect("parse");
        assert!(rl.url.is_empty(), "url should be empty");
    }

    #[test]
    fn test_ready_line_malformed() {
        let json = r#"not json"#;
        assert!(serde_json::from_str::<ReadyLine>(json).is_err());
    }

    #[test]
    fn test_sidecar_state_transitions() {
        let (sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        sup.set_state(SidecarState::Starting);
        let status = rx.try_recv().expect("state broadcast");
        assert_eq!(status.state, SidecarState::Starting);
    }

    /// Every raw error this module and the code it calls can produce, as the supervisor stores it.
    const RAW_ERRORS: &[&str] = &[
        "pipe: Too many open files (os error 24)",
        "spawn keylatchd: No such file or directory (os error 2)",
        "write IPC key pipe: Broken pipe (os error 32)",
        "missing IPC key pipe",
        "missing sidecar stdout",
        "reading sidecar stdout: Input/output error (os error 5)",
        "child exited without emitting 'ready'",
        "sidecar readiness timed out",
        "sidecar startup output exceeded limit",
        "sidecar URL must be its exact HTTP loopback origin",
        "invalid sidecar URL",
        "invalid sidecar origin",
        "missing or ambiguous sidecar CSP",
        "unsafe sidecar CSP source",
        "MintBootstrapToken IPC: connection refused",
        "sidecar returned empty bootstrap token",
        "bundled sidecar is missing",
        "bundled sidecar must be a regular file",
        "bundled sidecar is not executable",
        "application data directory: Permission denied (os error 13)",
        "application executable path is not absolute",
        "sidecar failed after 5 attempts: sidecar readiness timed out",
        "IPC path is not UTF-8",
        "bundled sidecar path is not UTF-8",
        "sidecar stopped responding",
        "sidecar start cancelled",
        "something nobody has seen before",
    ];

    #[test]
    fn every_raw_error_maps_to_a_fixed_sentence_without_the_error_text() {
        for raw in RAW_ERRORS {
            let reason = user_reason(raw);
            assert!(reason.ends_with('.'), "{raw:?} -> {reason:?}");
            for fragment in ["os error", "No such file", "Broken pipe", "/", "=", "pipe:"] {
                assert!(
                    !reason.contains(fragment),
                    "{raw:?} leaked {fragment:?} into {reason:?}"
                );
            }
        }
    }

    #[test]
    fn reasons_say_what_went_wrong() {
        assert_eq!(
            user_reason("sidecar failed after 5 attempts: sidecar readiness timed out"),
            "The keylatch daemon did not report ready within 15 seconds."
        );
        assert_eq!(
            user_reason("child exited without emitting 'ready'"),
            "The keylatch daemon exited before it was ready."
        );
        assert!(user_reason("bundled sidecar is missing").contains("Reinstall Keylatch"));
        assert!(user_reason("spawn keylatchd: denied").contains("could not start its daemon"));
        assert!(user_reason("application data directory: denied").contains("data folder"));
        assert!(user_reason("unsafe sidecar CSP source").contains("security check"));
        assert_eq!(
            user_reason("anything else"),
            "The keylatch daemon stopped unexpectedly."
        );
    }

    #[test]
    fn a_path_or_key_in_an_error_never_reaches_the_reason() {
        let raw =
            "spawn keylatchd: /home/alice/.config/keylatch/KEYLATCH_IPC_KEY=00ff00ff (os error 13)";
        let reason = user_reason(raw);
        for secret in ["alice", ".config", "KEYLATCH_IPC_KEY", "00ff00ff", "13"] {
            assert!(!reason.contains(secret), "{secret:?} in {reason:?}");
        }
        let json = serde_json::to_string(&StatusPayload::failed(raw)).unwrap();
        for secret in ["alice", ".config", "KEYLATCH_IPC_KEY", "00ff00ff"] {
            assert!(!json.contains(secret), "{secret:?} in {json}");
        }
    }

    #[test]
    fn states_become_payloads_with_no_address_in_them() {
        let running = SidecarState::Running {
            localhost_url: "http://127.0.0.1:41234".into(),
        };
        let json =
            |state: &SidecarState| serde_json::to_string(&StatusPayload::from(state)).unwrap();
        assert_eq!(json(&SidecarState::Starting), r#"{"state":"starting"}"#);
        assert_eq!(json(&running), r#"{"state":"running"}"#);
        assert_eq!(
            json(&SidecarState::Degraded {
                localhost_url: "http://127.0.0.1:41234".into()
            }),
            r#"{"state":"running"}"#
        );
        assert_eq!(json(&SidecarState::Stopped), r#"{"state":"stopped"}"#);
        assert_eq!(
            json(&SidecarState::Restarting {
                attempt: 2,
                reason: None
            }),
            r#"{"state":"restarting","attempt":2}"#
        );
        assert_eq!(
            json(&SidecarState::Restarting {
                attempt: 3,
                reason: Some("sidecar readiness timed out".into())
            }),
            r#"{"state":"restarting","attempt":3,"reason":"The keylatch daemon did not report ready within 15 seconds."}"#
        );
        assert_eq!(
            json(&SidecarState::Crashed {
                reason: "child exited without emitting 'ready'".into()
            }),
            r#"{"state":"failed","reason":"The keylatch daemon exited before it was ready."}"#
        );
    }

    fn drain(rx: &mut broadcast::Receiver<SidecarStatus>) -> Vec<StatusPayload> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|status| StatusPayload::from(&status.state))
            .collect()
    }

    #[test]
    fn a_failed_start_is_published_with_its_reason_and_the_final_failure_survives_stop() {
        let (mut sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        assert!(sup.start_once().is_err());
        sup.announce_restart(1);
        sup.stop_process();
        sup.announce_restart(2);
        sup.crash();
        sup.stop();

        let seen = drain(&mut rx);
        let states: Vec<_> = seen.iter().map(|p| p.state).collect();
        assert_eq!(
            states,
            ["starting", "restarting", "restarting", "failed"],
            "stop_process must not publish, and stop must not replace a final failure"
        );
        assert_eq!(seen[1].attempt, Some(1));
        assert_eq!(seen[2].attempt, Some(2));
        let reason = seen[3].reason.expect("a final failure names its reason");
        assert_eq!(seen[1].reason, Some(reason));
        assert!(reason.contains("could not start its daemon"), "{reason}");
    }

    #[test]
    fn a_plain_stop_is_published_as_stopped() {
        let (mut sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        sup.set_state(SidecarState::Running {
            localhost_url: "http://127.0.0.1:1".into(),
        });
        sup.stop();
        let states: Vec<_> = drain(&mut rx).iter().map(|p| p.state).collect();
        assert_eq!(states, ["running", "stopped"]);
    }

    #[test]
    fn a_crash_without_a_recorded_error_still_has_a_reason() {
        let (sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        sup.crash();
        let seen = drain(&mut rx);
        assert_eq!(seen[0].state, "failed");
        assert!(seen[0].reason.is_some());
    }

    #[test]
    fn status_is_forwarded_to_the_cell_and_the_emitter_until_the_supervisor_is_dropped() {
        let (sup, rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        let cell = StatusCell::default();
        assert_eq!(cell.get().state, "starting");
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let sink = emitted.clone();
        let handle = forward_status(rx, cell.clone(), move |p| {
            sink.lock().unwrap().push(p.clone())
        });

        sup.set_state(SidecarState::Starting);
        sup.set_state(SidecarState::Crashed {
            reason: "sidecar readiness timed out".into(),
        });
        drop(sup);
        handle.join().unwrap();

        let emitted = emitted.lock().unwrap();
        assert_eq!(emitted.first().unwrap().state, "starting");
        let last_failure = emitted.iter().find(|p| p.state == "failed").unwrap();
        assert!(last_failure.reason.unwrap().contains("15 seconds"));
        // Dropping the supervisor stops it, but a final failure is not overwritten.
        assert_eq!(cell.get().state, "failed");
    }

    #[test]
    fn a_start_in_progress_gives_up_promptly_when_the_app_quits() {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let quitter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            flag.store(true, Ordering::Release);
        });
        let mut child = fixture("silent");
        let started = Instant::now();
        // The daemon says nothing, and the deadline is a minute away.
        let result = await_ready(&mut child, Duration::from_secs(60), &cancel);
        quitter.join().unwrap();
        assert_eq!(result.unwrap_err(), ERR_CANCELLED);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(child.try_wait().unwrap().is_some(), "the child is reaped");
    }

    #[test]
    fn a_stop_stops_waiting_for_a_daemon_that_ignores_it_once_the_app_quits() {
        let cancel = AtomicBool::new(true);
        let mut child = fixture("silent");
        let started = Instant::now();
        // Without the flag this waits the full grace twice before it kills.
        stop_child(&mut child, Duration::from_secs(30), &cancel);
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "{:?}",
            started.elapsed()
        );
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn the_supervisor_hands_out_the_flag_its_start_obeys() {
        let (sup, _rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        let handle = sup.cancel_handle();
        assert!(!sup.cancel.load(Ordering::Acquire));
        handle.store(true, Ordering::Release);
        assert!(sup.cancel.load(Ordering::Acquire));
    }

    #[test]
    fn running_is_published_only_by_mark_running() {
        let (mut sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        assert!(sup.start_once().is_err());
        let states: Vec<_> = drain(&mut rx).iter().map(|p| p.state).collect();
        assert!(!states.contains(&"running"), "{states:?}");
        sup.mark_running("http://127.0.0.1:41234");
        let seen = drain(&mut rx);
        assert_eq!(seen.last().unwrap().state, "running");
        assert_eq!(
            sup.localhost_url().as_deref(),
            Some("http://127.0.0.1:41234")
        );
    }

    #[test]
    fn a_data_folder_path_error_and_a_silent_crash_each_get_their_own_sentence() {
        assert!(user_reason("IPC path is not UTF-8").contains("data folder"));
        assert_eq!(
            user_reason(ERR_UNRESPONSIVE),
            "The keylatch daemon stopped responding."
        );
        let (sup, mut rx) = SidecarSupervisorImpl::new(
            "/nonexistent/keylatchd".to_string(),
            "/tmp/keylatch-test.sock".to_string(),
        );
        sup.crash();
        assert_eq!(
            drain(&mut rx)[0].reason,
            Some("The keylatch daemon stopped responding.")
        );
    }

    #[test]
    #[ignore = "requires the real Go sidecar produced by the native CI build"]
    fn bundled_go_sidecar_bootstraps_and_rejects_old_ipc_after_restart() {
        // Cargo's build-dir layout nests test binaries at varying depths, so find
        // the release directory that `cargo tauri build` copied the sidecar into.
        let test_binary = std::env::current_exe().unwrap();
        let sidecar_name = if cfg!(windows) {
            "keylatchd.exe"
        } else {
            "keylatchd"
        };
        let release_dir = test_binary
            .ancestors()
            .skip(1)
            .find(|dir| dir.join(sidecar_name).is_file())
            .expect("no keylatchd sidecar above the test binary; run `cargo tauri build` first");
        let binary = crate::bundled::sidecar(&release_dir.join("keylatch-app")).unwrap();
        #[cfg(unix)]
        let root = tempfile::Builder::new()
            .prefix("kl-")
            .tempdir_in("/tmp")
            .unwrap();
        #[cfg(windows)]
        let root = tempfile::Builder::new().prefix("kl-").tempdir().unwrap();
        let socket = root.path().join("i.sock");
        let (mut supervisor, _) = SidecarSupervisorImpl::new(
            binary.to_str().unwrap().to_string(),
            socket.to_str().unwrap().to_string(),
        );
        supervisor.test_config_dir = Some(root.path().join("config"));
        let base = supervisor.start().unwrap();
        crate::csp::verify_sidecar(&base).unwrap();
        let old_key = supervisor.hmac_key();
        let ipc = crate::ipc::IpcClient::new(socket.to_str().unwrap().into(), old_key.clone());
        assert!(ipc.health());
        let (token, _) = ipc.mint_bootstrap_token().unwrap();
        let client = crate::desktop_http::DesktopHttp::connect(&base, &token).unwrap();
        assert!(crate::desktop_http::DesktopHttp::connect(&base, &token).is_err());
        drop(client);
        assert!(supervisor.healthy());
        {
            let mut child = supervisor.child.lock().unwrap();
            kill_and_reap(child.as_mut().unwrap());
        }
        assert!(!supervisor.healthy());
        supervisor.stop();
        let new_base = supervisor.start_once().unwrap();
        assert!(supervisor.healthy());
        assert_ne!(supervisor.hmac_key(), old_key);
        assert!(!ipc.health());
        crate::csp::verify_sidecar(&new_base).unwrap();
        let new_ipc =
            crate::ipc::IpcClient::new(socket.to_str().unwrap().into(), supervisor.hmac_key());
        assert!(new_ipc.health());
        let (token, _) = new_ipc.mint_bootstrap_token().unwrap();
        crate::desktop_http::DesktopHttp::connect(&new_base, &token).unwrap();
        supervisor.stop();
        assert!(supervisor.child.lock().unwrap().is_none());
        assert!(supervisor.hmac_key().iter().all(|byte| *byte == 0));
        assert!(!new_ipc.health());
    }
}

#[cfg(unix)]
extern crate libc;
