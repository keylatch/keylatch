//! Installs the `keylatch` command line tool that the desktop app bundles beside its own
//! executable. This module has no dependency on Tauri: the shell exposes `install` as a command.
//!
//! What it does on each system:
//! - macOS: a symlink at `~/.local/bin/keylatch`. When the whole path of the app is owned by
//!   root and not writable by anyone else, it is a symlink at `/usr/local/bin/keylatch` made
//!   through the system authorization prompt instead, because a root-owned link into a folder
//!   a user can change would let that user run code as root.
//! - Windows: the folder that holds the bundled tool is added to the user `PATH` in the
//!   registry (the value keeps its type and every other entry), then the change is broadcast.
//!   `remove_from_user_path` takes it out again when the app is uninstalled.
//! - Linux: the .deb and .rpm already install `/usr/bin/keylatch`. An AppImage mounts at a new
//!   path on every launch, so the tool is copied to a stable place under the user's data
//!   directory and `~/.local/bin/keylatch` links to that copy.
//!
//! On every system an existing `keylatch` on PATH is read with `--version`, and the install
//! refuses to replace a newer one or one that another installer manages. Only the bundled
//! `keylatch` is ever copied or linked, never the app's own executable, and no shell startup
//! file is touched.

use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use serde::Serialize;

/// An installed command answers at once; the bundled one may wait for the first-run check
/// of the operating system.
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const BUNDLED_VERSION_TIMEOUT: Duration = Duration::from_secs(20);

/// Only one install runs at a time.
static RUNNING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Macos,
    Windows,
    Linux,
}

impl Os {
    pub const fn current() -> Os {
        if cfg!(target_os = "macos") {
            Os::Macos
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }

    fn binary(self) -> &'static str {
        if self == Os::Windows {
            "keylatch.exe"
        } else {
            "keylatch"
        }
    }
}

// ── Versions ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum Identifier {
    Numeric(u64),
    Text(String),
}

/// A semantic version. Build metadata is ignored, as semver orders it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<Identifier>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim().trim_start_matches('v');
        let text = text.split('+').next()?;
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let mut numbers = core.split('.').map(|part| {
            let valid = !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'));
            valid.then(|| part.parse::<u64>().ok()).flatten()
        });
        let core = [numbers.next()??, numbers.next()??, numbers.next()??];
        if numbers.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre
                .split('.')
                .map(|part| match part {
                    "" => None,
                    _ if part.bytes().all(|b| b.is_ascii_digit()) => {
                        part.parse().ok().map(Identifier::Numeric)
                    }
                    _ if part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') => {
                        Some(Identifier::Text(part.to_string()))
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Version { core, pre })
    }

    /// Reads the version out of `keylatch --version`: `keylatch <version> (<commit>) built <date>`.
    pub fn from_output(output: &str) -> Option<Version> {
        let mut words = output.lines().next()?.split_whitespace();
        if words.next()? != "keylatch" {
            return None;
        }
        Version::parse(words.next()?)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let order = match (a, b) {
                            (Identifier::Numeric(a), Identifier::Numeric(b)) => a.cmp(b),
                            (Identifier::Numeric(_), Identifier::Text(_)) => Ordering::Less,
                            (Identifier::Text(_), Identifier::Numeric(_)) => Ordering::Greater,
                            (Identifier::Text(a), Identifier::Text(b)) => a.cmp(b),
                        };
                        if order != Ordering::Equal {
                            return order;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.core[0], self.core[1], self.core[2])?;
        for (i, part) in self.pre.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match part {
                Identifier::Numeric(n) => write!(f, "{n}")?,
                Identifier::Text(t) => f.write_str(t)?,
            }
        }
        Ok(())
    }
}

// ── What the UI receives ────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The command is now available.
    Installed,
    /// Nothing to do: this version, or the package that provides it, is already there.
    AlreadyInstalled,
    /// An existing command was left alone on purpose.
    Refused,
    /// This build or layout cannot install the command.
    Unavailable,
    /// The install was attempted and failed.
    Failed,
    /// Another install is still running.
    Busy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub status: Status,
    /// One or two sentences for the person.
    pub message: String,
    /// Where the command is, when it is.
    pub path: Option<String>,
    /// The version of the command at `path`.
    pub version: Option<String>,
    /// What to do next, when the install alone is not enough.
    pub next: Option<String>,
}

impl Outcome {
    fn new(status: Status, message: impl Into<String>) -> Outcome {
        Outcome {
            status,
            message: message.into(),
            path: None,
            version: None,
            next: None,
        }
    }

    pub fn unavailable(message: &str) -> Outcome {
        Outcome::new(Status::Unavailable, message)
    }

    pub fn failed(message: &str) -> Outcome {
        Outcome::new(Status::Failed, message)
    }

    fn at(mut self, path: &Path, version: Option<&Version>) -> Outcome {
        self.path = Some(path.display().to_string());
        self.version = version.map(Version::to_string);
        self
    }

    fn then(mut self, next: impl Into<String>) -> Outcome {
        self.next = Some(next.into());
        self
    }
}

// ── Planning (pure) ─────────────────────────────────────────────────────────

/// The places the install reads, all resolved by the caller so planning does no I/O.
#[derive(Clone, Debug)]
pub struct Layout {
    /// The `keylatch` beside the application executable.
    pub bundled: PathBuf,
    pub home: Option<PathBuf>,
    /// `$XDG_DATA_HOME`, or `~/.local/share` when it is unset.
    pub data_home: Option<PathBuf>,
    /// Linux: the app runs from an AppImage mount.
    pub appimage: bool,
    /// macOS: every folder from `/` to the bundled file is owned by root and cannot be
    /// changed by other users (see `chain_is_root_owned`).
    pub root_owned_bundle: bool,
}

/// One folder or file on the path to the bundled tool.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct Owner {
    pub path: PathBuf,
    pub uid: u32,
    pub mode: u32,
}

/// Whether root alone controls every step of the path: each entry, the app and its
/// folders included, is owned by root and cannot be written by its group or by anyone
/// else. A folder that the `admin` group can write to (`/Applications` is `root:admin`,
/// mode 775) fails: a program running as an administrator could swap the app there
/// without a password.
#[cfg(unix)]
pub fn chain_is_root_owned(chain: &[Owner]) -> bool {
    !chain.is_empty()
        && chain
            .iter()
            .all(|entry| entry.uid == 0 && entry.mode & 0o022 == 0)
}

/// Whether the access list that `ls -led` prints for a folder lets anyone write to it or
/// change what is in it (macOS prints one `N: user:name allow <rights>` line per entry).
#[cfg(unix)]
pub fn acl_grants_write(listing: &str) -> bool {
    const WRITE: [&str; 11] = [
        "write",
        "append",
        "delete",
        "add_file",
        "add_subdirectory",
        "delete_child",
        "writeattr",
        "writeextattr",
        "writesecurity",
        "chown",
        "all",
    ];
    listing.lines().any(|line| {
        let Some((_, rest)) = line.trim().split_once(": ") else {
            return false;
        };
        let Some((_, rights)) = rest.split_once(" allow ") else {
            return false;
        };
        rights.split(',').any(|right| WRITE.contains(&right.trim()))
    })
}

/// A `keylatch` found on PATH.
#[derive(Clone, Debug)]
pub struct Existing {
    pub path: PathBuf,
    pub version: Option<Version>,
    /// It is this app's own install (a link or copy this module makes, or the bundled file).
    pub ours: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// The package already put the command at this path.
    Packaged { path: PathBuf },
    /// `link` points at `target`. On macOS the system `link` needs authorization, and
    /// `fallback` is used when it is not given. `note` is added to the answer.
    Symlink {
        link: PathBuf,
        target: PathBuf,
        elevated: bool,
        fallback: Option<PathBuf>,
        note: Option<&'static str>,
    },
    /// `copy` is a stable copy of `source`, and `link` points at it.
    StableCopy {
        source: PathBuf,
        copy: PathBuf,
        link: PathBuf,
    },
    /// The folder is added to the user PATH.
    UserPath { dir: String },
}

const SYSTEM_BIN_MACOS: &str = "/usr/local/bin";
const PACKAGE_BIN_LINUX: &str = "/usr/bin";

fn user_bin(home: &Path) -> PathBuf {
    home.join(".local").join("bin")
}

fn stable_copy(data_home: &Path) -> PathBuf {
    data_home.join("keylatch").join("bin").join("keylatch")
}

/// Chooses how to install on `os`.
pub fn select_method(os: Os, layout: &Layout) -> Result<Method, Outcome> {
    let no_home = || {
        Outcome::new(
            Status::Unavailable,
            "The home directory could not be found, so there is no place to put the command.",
        )
    };
    match os {
        Os::Macos => {
            let moved = layout.bundled.starts_with("/Volumes")
                || layout
                    .bundled
                    .components()
                    .any(|c| c.as_os_str() == "AppTranslocation");
            if moved {
                return Err(Outcome::new(
                    Status::Unavailable,
                    "Keylatch is running from a disk image or a quarantined location, so a link to it would break.",
                )
                .then("Drag Keylatch to Applications, open it from there, and install the command line tool again."));
            }
            let home = layout.home.as_deref().ok_or_else(no_home)?;
            let user_link = user_bin(home).join("keylatch");
            if layout.root_owned_bundle {
                Ok(Method::Symlink {
                    link: Path::new(SYSTEM_BIN_MACOS).join("keylatch"),
                    target: layout.bundled.clone(),
                    elevated: true,
                    fallback: Some(user_link),
                    note: None,
                })
            } else {
                Ok(Method::Symlink {
                    link: user_link,
                    target: layout.bundled.clone(),
                    elevated: false,
                    fallback: None,
                    note: Some(" It is in your own bin folder because the app is not in a place only an administrator can change, and a link in /usr/local/bin made with administrator rights could then be used to run other code as root."),
                })
            }
        }
        Os::Windows => {
            let dir = layout
                .bundled
                .parent()
                .and_then(Path::to_str)
                .ok_or_else(|| {
                    Outcome::new(
                        Status::Unavailable,
                        "The folder of the command line tool is not a valid path.",
                    )
                })?;
            Ok(Method::UserPath {
                dir: dir.to_string(),
            })
        }
        Os::Linux => {
            if !layout.appimage && layout.bundled.parent() == Some(Path::new(PACKAGE_BIN_LINUX)) {
                return Ok(Method::Packaged {
                    path: layout.bundled.clone(),
                });
            }
            let home = layout.home.as_deref().ok_or_else(no_home)?;
            let link = user_bin(home).join("keylatch");
            if layout.appimage {
                let data_home = layout.data_home.as_deref().ok_or_else(no_home)?;
                Ok(Method::StableCopy {
                    source: layout.bundled.clone(),
                    copy: stable_copy(data_home),
                    link,
                })
            } else {
                Ok(Method::Symlink {
                    link,
                    target: layout.bundled.clone(),
                    elevated: false,
                    fallback: None,
                    note: None,
                })
            }
        }
    }
}

const APP_TOOL: &str = "Applications/Keylatch.app/Contents/MacOS/keylatch";

/// Whether a link's target is one this app makes: the bundled file, the tool inside
/// `Keylatch.app` in `/Applications` or `~/Applications`, or the stable copy.
pub fn is_managed_target(target: &Path, layout: &Layout) -> bool {
    target == layout.bundled
        || target == Path::new("/").join(APP_TOOL)
        || layout
            .home
            .as_deref()
            .is_some_and(|h| target == h.join(APP_TOOL))
        || layout
            .data_home
            .as_deref()
            .is_some_and(|d| target == stable_copy(d))
}

/// Decides whether to go on, given the bundled version and what is on PATH.
/// `Ok(())` means install; `Err` is the answer to show instead.
pub fn check_existing(
    bundled: Option<&Version>,
    existing: Option<&Existing>,
) -> Result<(), Outcome> {
    let Some(existing) = existing else {
        return Ok(());
    };
    let path = existing.path.as_path();
    let Some(bundled) = bundled else {
        return Err(Outcome::new(
            Status::Refused,
            "The version of the bundled command line tool is unknown, so replacing the one already installed could be a downgrade.",
        )
        .at(path, existing.version.as_ref()));
    };
    match &existing.version {
        None if existing.ours => Ok(()),
        None => Err(Outcome::new(
            Status::Refused,
            format!(
                "A keylatch is already installed at {}, but its version could not be read, so it was left alone.",
                path.display()
            ),
        )
        .at(path, None)),
        Some(found) => match found.cmp(bundled) {
            Ordering::Greater => Err(Outcome::new(
                Status::Refused,
                format!(
                    "keylatch {found} is already installed at {}. This app bundles the older {bundled}, so it was left alone.",
                    path.display()
                ),
            )
            .at(path, Some(found))),
            Ordering::Equal => Err(Outcome::new(
                Status::AlreadyInstalled,
                format!("keylatch {found} is already installed at {}.", path.display()),
            )
            .at(path, Some(found))),
            Ordering::Less if existing.ours => Ok(()),
            Ordering::Less => Err(Outcome::new(
                Status::Refused,
                format!(
                    "keylatch {found} is installed at {} by another installer, so it was left alone.",
                    path.display()
                ),
            )
            .at(path, Some(found))
            .then("Update it with the tool that installed it (for example brew upgrade keylatch or scoop update keylatch).")),
        },
    }
}

/// The whole decision before anything is written.
pub fn plan(
    os: Os,
    layout: &Layout,
    bundled: Option<&Version>,
    existing: Option<&Existing>,
) -> Result<Method, Outcome> {
    let method = select_method(os, layout)?;
    if let Method::Packaged { path } = &method {
        return Err(Outcome::new(
            Status::AlreadyInstalled,
            format!("The package installed keylatch at {}.", path.display()),
        )
        .at(path, bundled));
    }
    check_existing(bundled, existing)?;
    Ok(method)
}

/// Looks for `name` in `dirs`, in order, as the system does.
pub fn find_in(dirs: &[PathBuf], name: &str, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    dirs.iter()
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_file(candidate))
}

/// Expands `%NAME%` references with `get`; an unknown name stays as written.
pub fn expand_vars(text: &str, get: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => match get(&after[..end]) {
                Some(value) => {
                    out.push_str(&value);
                    rest = &after[end + 1..];
                }
                None => {
                    out.push('%');
                    rest = after;
                }
            },
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Windows folder names compare after expanding variables, without case and without a
/// trailing separator.
fn same_entry(a: &str, b: &str, get: &dyn Fn(&str) -> Option<String>) -> bool {
    let key = |s: &str| {
        expand_vars(s.trim(), get)
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_lowercase()
    };
    key(a) == key(b)
}

/// The user PATH with `dir` added, or `None` when it already lists it.
pub fn add_path_entry(
    current: &str,
    dir: &str,
    get: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if current.split(';').any(|entry| same_entry(entry, dir, get)) {
        return None;
    }
    let current = current.trim_end_matches(';');
    Some(if current.is_empty() {
        dir.to_string()
    } else {
        format!("{current};{dir}")
    })
}

/// The user PATH without `dir`, or `None` when it does not list it.
pub fn remove_path_entry(
    current: &str,
    dir: &str,
    get: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let entries: Vec<&str> = current.split(';').collect();
    if !entries.iter().any(|entry| same_entry(entry, dir, get)) {
        return None;
    }
    let kept: Vec<&str> = entries
        .into_iter()
        .filter(|entry| !same_entry(entry, dir, get))
        .collect();
    Some(kept.join(";"))
}

/// Two Windows paths name the same place when they match after the `\\?\` prefix is
/// dropped, ignoring case and a trailing separator.
pub fn same_windows_path(a: &Path, b: &Path) -> bool {
    let key = |p: &Path| {
        let text = p.to_string_lossy();
        text.strip_prefix(r"\\?\")
            .unwrap_or(&text)
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_lowercase()
    };
    key(a) == key(b)
}

/// Where a program started from the dock, the Finder or a launcher looks for `keylatch`: the
/// PATH it was given, which is short there, then the folders a person's installs use. No
/// login shell is run to learn more.
pub fn search_dirs(os: Os, path_var: Option<&OsStr>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = path_var
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    if os != Os::Windows {
        let mut extra: Vec<PathBuf> = vec!["/opt/homebrew/bin".into(), "/usr/local/bin".into()];
        if let Some(home) = home {
            extra.push(user_bin(home));
            extra.push(home.join("bin"));
            extra.push(home.join("go").join("bin"));
        }
        extra.push("/usr/bin".into());
        for dir in extra {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    dirs
}

/// Whether `dir` is one of the directories of a PATH value.
pub fn dir_on_path(path_var: &OsString, dir: &Path) -> bool {
    std::env::split_paths(path_var).any(|entry| entry == dir)
}

// ── Running ─────────────────────────────────────────────────────────────────

/// The PATH `keylatch --version` runs with: the system folders only.
fn version_path(os: Os) -> OsString {
    if os == Os::Windows {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        format!(r"{root}\System32;{root}").into()
    } else {
        "/usr/bin:/bin".into()
    }
}

/// Runs `<program> --version` and reads the version. The program gets a small fixed
/// environment and a neutral working folder, runs in its own process group on Unix and is
/// killed with that group when it overruns `timeout`.
fn version_of(program: &Path, timeout: Duration) -> Option<Version> {
    let os = Os::current();
    let mut command = Command::new(program);
    command
        .arg("--version")
        .env_clear()
        .env("PATH", version_path(os))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in ["HOME", "USERPROFILE", "SystemRoot", "TEMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.current_dir(if os == Os::Windows {
        std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())
    } else {
        "/".into()
    });
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // no console window
    }
    // A file written a moment ago can be busy for an instant while another thread forks.
    let mut child = None;
    for _ in 0..5 {
        match command.spawn() {
            Ok(spawned) => {
                child = Some(spawned);
                break;
            }
            Err(error) if error.raw_os_error() == Some(26) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(_) => return None,
        }
    }
    let mut child = child?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) if started.elapsed() > timeout => {
                kill_group(&mut child);
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let mut text = String::new();
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_string(&mut text)
        .ok()?;
    Version::from_output(&text)
}

fn kill_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    // SAFETY: the child leads its own process group, so the negated id names that group only.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn find_existing(os: Os, layout: &Layout) -> Option<Existing> {
    let path_var = std::env::var_os("PATH");
    let dirs = search_dirs(os, path_var.as_deref(), layout.home.as_deref());
    let path = find_in(&dirs, os.binary(), is_executable_file)?;
    let resolved = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let ours = if os == Os::Windows {
        match (resolved.parent(), layout.bundled.parent()) {
            (Some(a), Some(b)) => same_windows_path(a, b),
            _ => false,
        }
    } else {
        resolved == layout.bundled || is_managed_target(&resolved, layout)
    };
    Some(Existing {
        version: version_of(&path, VERSION_TIMEOUT),
        path,
        ours,
    })
}

/// Holds the single-flight flag for as long as an install runs.
struct Running;

impl Running {
    fn begin() -> Option<Running> {
        RUNNING
            .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
            .is_ok()
            .then_some(Running)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, AtomicOrdering::Release);
    }
}

/// Installs the command line tool bundled beside `application` (the running app executable).
pub fn install(application: &Path) -> Outcome {
    let Some(_running) = Running::begin() else {
        return Outcome::new(
            Status::Busy,
            "The command line tool is already being installed.",
        );
    };
    let os = Os::current();
    let Some(directory) = application.parent().filter(|_| application.is_absolute()) else {
        return Outcome::new(
            Status::Unavailable,
            "The location of the app could not be determined.",
        );
    };
    let bundled = directory.join(os.binary());
    let regular = std::fs::symlink_metadata(&bundled).is_ok_and(|m| m.file_type().is_file());
    if !regular || !is_executable_file(&bundled) {
        return Outcome::new(
            Status::Unavailable,
            "This build of the app does not include the command line tool.",
        );
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home.as_ref().map(|h| h.join(".local").join("share")));
    let layout = Layout {
        root_owned_bundle: os == Os::Macos && unix::bundle_is_root_owned(&bundled),
        bundled,
        home,
        data_home,
        appimage: os == Os::Linux && std::env::var_os("APPIMAGE").is_some_and(|v| !v.is_empty()),
    };
    let version = version_of(&layout.bundled, BUNDLED_VERSION_TIMEOUT);
    let existing = find_existing(os, &layout);
    match plan(os, &layout, version.as_ref(), existing.as_ref()) {
        Ok(method) => apply(&method, &layout, version.as_ref()),
        Err(outcome) => outcome,
    }
}

fn apply(method: &Method, layout: &Layout, version: Option<&Version>) -> Outcome {
    let installed_at = |path: &Path, note: &str| {
        let mut outcome = Outcome::new(
            Status::Installed,
            format!(
                "The keylatch command is installed at {}.{note}",
                path.display()
            ),
        )
        .at(path, version);
        if let Some(dir) = path.parent() {
            // /usr/local/bin is on the standard PATH of the system even when the app, started
            // from the Finder, was not given it.
            let standard = dir == Path::new(SYSTEM_BIN_MACOS);
            let on_path = std::env::var_os("PATH").is_some_and(|p| dir_on_path(&p, dir));
            if !standard && !on_path {
                outcome = outcome.then(format!(
                    "Add {} to your PATH, then open a new terminal.",
                    dir.display()
                ));
            }
        }
        outcome
    };
    let failed = |what: &str, error: &dyn fmt::Display| {
        Outcome::new(Status::Failed, format!("{what}: {error}."))
    };
    match method {
        Method::Packaged { path } => Outcome::new(
            Status::AlreadyInstalled,
            format!("The package installed keylatch at {}.", path.display()),
        )
        .at(path, version),
        Method::UserPath { dir } => {
            let command = Path::new(dir).join("keylatch.exe");
            match registry::add_to_user_path(dir) {
                Ok(true) => Outcome::new(
                    Status::Installed,
                    "The keylatch command is added to your PATH.",
                )
                .at(&command, version)
                .then("Open a new terminal window to use it."),
                Ok(false) => Outcome::new(
                    Status::AlreadyInstalled,
                    "The folder of the keylatch command is already on your PATH.",
                )
                .at(&command, version)
                .then("Open a new terminal window if the command is not found."),
                Err(error) => failed("Your PATH could not be updated", &error),
            }
        }
        Method::Symlink {
            link,
            target,
            elevated,
            fallback,
            note,
        } => {
            if let Err(outcome) = unix::check_link_target(link, layout) {
                return outcome;
            }
            if !*elevated {
                return match unix::link(link, target) {
                    Ok(()) => installed_at(link, note.unwrap_or("")),
                    Err(error) => failed("The command could not be linked", &error),
                };
            }
            match unix::link_with_authorization(link, target) {
                Ok(()) => installed_at(link, ""),
                Err(reason) => {
                    let Some(fallback) = fallback else {
                        return failed("The command could not be linked", &reason);
                    };
                    if let Err(outcome) = unix::check_link_target(fallback, layout) {
                        return outcome;
                    }
                    match unix::link(fallback, target) {
                        Ok(()) => installed_at(
                            fallback,
                            " Administrator authorization was not given, so it is in your own bin folder.",
                        ),
                        Err(error) => failed("The command could not be linked", &error),
                    }
                }
            }
        }
        Method::StableCopy { source, copy, link } => {
            if let Err(outcome) = unix::check_link_target(link, layout) {
                return outcome;
            }
            match unix::copy_stable(source, copy).and_then(|()| unix::link(link, copy)) {
                Ok(()) => installed_at(link, ""),
                Err(error) => failed("The command could not be installed", &error),
            }
        }
    }
}

/// The program that makes the system link: it runs as root, so it re-checks everything it
/// relies on. It receives the target and the link as arguments, never as part of its text.
#[cfg(unix)]
const PRIVILEGED_LINK_SH: &str = r#"set -eu
target=$1
link=$2
[ "$link" = /usr/local/bin/keylatch ] || exit 64
[ "$target" = /Applications/Keylatch.app/Contents/MacOS/keylatch ] || exit 64
# Root alone must control every step of the path to the target.
p=$target
while :; do
  [ ! -L "$p" ] || exit 67
  [ "$(/usr/bin/stat -f %u "$p")" = 0 ] || exit 67
  m=$(/usr/bin/stat -f %p "$p")
  [ $((0$m & 022)) -eq 0 ] || exit 67
  [ "$p" != / ] || break
  p=$(/usr/bin/dirname "$p")
done
dir=/usr/local/bin
[ ! -L "$dir" ] || exit 65
/bin/mkdir -p "$dir"
[ "$(/usr/bin/stat -f %u "$dir")" = 0 ] || exit 65
m=$(/usr/bin/stat -f %p "$dir")
[ $((0$m & 022)) -eq 0 ] || exit 65
if [ -e "$link" ] || [ -L "$link" ]; then
  [ -L "$link" ] || exit 66
  [ "$(/usr/bin/readlink "$link")" = "$target" ] || exit 66
fi
# Check the path again right before the link is made.
p=$target
while :; do
  [ ! -L "$p" ] || exit 67
  [ "$(/usr/bin/stat -f %u "$p")" = 0 ] || exit 67
  m=$(/usr/bin/stat -f %p "$p")
  [ $((0$m & 022)) -eq 0 ] || exit 67
  [ "$p" != / ] || break
  p=$(/usr/bin/dirname "$p")
done
/bin/ln -sfn "$target" "$link"
"#;

/// The AppleScript that runs the program above with administrator rights. It has no
/// path in it: the three values come in as arguments and are shell-quoted by AppleScript.
#[cfg(unix)]
const AUTHORIZED_RUN: &str = r#"do shell script "/bin/sh -c " & quoted form of (item 3 of argv) & " sh " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) with administrator privileges"#;

#[cfg(unix)]
const SYSTEM_LINK: &str = "/usr/local/bin/keylatch";

/// The `osascript` arguments that make the system link, or why they cannot be built. The
/// link is always exactly `/usr/local/bin/keylatch` and the target a `Keylatch.app` tool.
#[cfg(unix)]
pub fn authorized_link_args(target: &Path, link: &Path) -> Result<Vec<OsString>, &'static str> {
    if link != Path::new(SYSTEM_LINK) {
        return Err("the link must be /usr/local/bin/keylatch");
    }
    let text = target.to_str().ok_or("the target is not valid text")?;
    let tool = format!("/{APP_TOOL}");
    if text != tool {
        return Err("the target is not the tool inside /Applications/Keylatch.app");
    }
    Ok([
        "-e",
        "on run argv",
        "-e",
        AUTHORIZED_RUN,
        "-e",
        "end run",
        text,
        SYSTEM_LINK,
        PRIVILEGED_LINK_SH,
    ]
    .iter()
    .map(OsString::from)
    .collect())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};

    /// The owner and mode of every entry from `/` to `path`, or none when `path` or any
    /// folder above it is a link (the chain would not be the path it seems to be).
    pub fn owner_chain(path: &Path) -> Vec<Owner> {
        let mut chain = Vec::new();
        for entry in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            match std::fs::symlink_metadata(entry) {
                Ok(m) if !m.file_type().is_symlink() => chain.push(Owner {
                    path: entry.to_path_buf(),
                    uid: m.uid(),
                    mode: m.mode(),
                }),
                _ => return Vec::new(),
            }
        }
        chain
    }

    /// Root controls the whole path, and on macOS no access list on a folder of it lets
    /// anyone write there.
    pub fn bundle_is_root_owned(bundled: &Path) -> bool {
        let chain = owner_chain(bundled);
        chain_is_root_owned(&chain)
            && (!cfg!(target_os = "macos")
                || chain
                    .iter()
                    .filter(|e| e.mode & 0o040000 != 0)
                    .all(|entry| {
                        Command::new("/bin/ls")
                            .arg("-led")
                            .arg(&entry.path)
                            .stdin(Stdio::null())
                            .output()
                            .is_ok_and(|out| {
                                out.status.success()
                                    && !acl_grants_write(&String::from_utf8_lossy(&out.stdout))
                            })
                    }))
    }

    /// Refuses to replace a file or a link this app did not make.
    pub fn check_link_target(link: &Path, layout: &Layout) -> Result<(), Outcome> {
        let Ok(metadata) = std::fs::symlink_metadata(link) else {
            return Ok(());
        };
        let ours = metadata.file_type().is_symlink()
            && std::fs::read_link(link).is_ok_and(|t| is_managed_target(&t, layout));
        if ours {
            return Ok(());
        }
        Err(Outcome::new(
            Status::Refused,
            format!(
                "{} already exists and was not made by this app, so it was left alone.",
                link.display()
            ),
        )
        .at(link, None)
        .then("Remove it yourself, or use the keylatch command that is already there."))
    }

    /// A name nobody can guess, for a file that is renamed into place a moment later.
    fn staged_name(parent: &Path) -> PathBuf {
        let random: u64 = rand::random();
        parent.join(format!(
            ".keylatch.{}.{random:016x}.tmp",
            std::process::id()
        ))
    }

    /// Points `link` at `target`, replacing a link this app made in one step.
    pub fn link(link: &Path, target: &Path) -> std::io::Result<()> {
        let parent = link
            .parent()
            .ok_or_else(|| std::io::Error::other("the link has no folder"))?;
        std::fs::create_dir_all(parent)?;
        let staged = staged_name(parent);
        symlink(target, &staged)?;
        std::fs::rename(&staged, link).inspect_err(|_| {
            let _ = std::fs::remove_file(&staged);
        })
    }

    /// Copies `source` to `copy` through a new file with a random name that nobody else
    /// can have made (`create_new`), flushed to disk before the rename.
    pub fn copy_stable(source: &Path, copy: &Path) -> std::io::Result<()> {
        let parent = copy
            .parent()
            .ok_or_else(|| std::io::Error::other("the copy has no folder"))?;
        std::fs::create_dir_all(parent)?;
        let staged = staged_name(parent);
        let written = (|| {
            let mut input = std::fs::File::open(source)?;
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .open(&staged)?;
            std::io::copy(&mut input, &mut output)?;
            output.flush()?;
            output.sync_all()
        })();
        written
            .and_then(|()| std::fs::rename(&staged, copy))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&staged);
            })
    }

    /// Makes the link in the system folder through the macOS authorization prompt.
    pub fn link_with_authorization(link: &Path, target: &Path) -> Result<(), String> {
        let args = authorized_link_args(target, link).map_err(str::to_string)?;
        let output = Command::new("/usr/bin/osascript")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(())
        } else if String::from_utf8_lossy(&output.stderr).contains("-128") {
            Err("authorization was cancelled".to_string())
        } else {
            Err("authorization failed".to_string())
        }
    }
}

#[cfg(not(unix))]
mod unix {
    use super::*;

    const UNSUPPORTED: &str = "links are not supported on this system";

    pub fn bundle_is_root_owned(_: &Path) -> bool {
        false
    }
    pub fn check_link_target(_: &Path, _: &Layout) -> Result<(), Outcome> {
        Err(Outcome::new(Status::Unavailable, UNSUPPORTED))
    }
    pub fn link(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(UNSUPPORTED))
    }
    pub fn copy_stable(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(UNSUPPORTED))
    }
    pub fn link_with_authorization(_: &Path, _: &Path) -> Result<(), String> {
        Err(UNSUPPORTED.to_string())
    }
}

/// Rewrites a PATH value: `(current, folder, variables)` gives the new value, or `None`.
pub type PathEdit = fn(&str, &str, &dyn Fn(&str) -> Option<String>) -> Option<String>;

/// Takes the folder of the bundled tool out of the user PATH. The Windows uninstaller runs
/// the app with `--remove-cli-path` to do this.
pub fn remove_from_user_path(application: &Path) -> Result<bool, String> {
    let dir = application
        .parent()
        .and_then(Path::to_str)
        .ok_or("the app folder is not valid text")?;
    registry::edit_user_path(dir, remove_path_entry)
}

#[cfg(windows)]
mod registry {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn add_to_user_path(dir: &str) -> Result<bool, String> {
        edit_user_path(dir, super::add_path_entry)
    }

    /// Rewrites the user PATH in `HKCU\Environment` with `edit`, keeping the value's type (a
    /// new value is `REG_EXPAND_SZ`), and tells running programs. `Ok(false)`: no change.
    pub fn edit_user_path(dir: &str, edit: super::PathEdit) -> Result<bool, String> {
        let mut key: HKEY = null_mut();
        let name = wide("Path");
        let environment = wide("Environment");
        // SAFETY: every pointer refers to a live local, and the key is closed on every path.
        unsafe {
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                environment.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut key,
            );
            if status != 0 {
                return Err(format!("the registry key could not be opened ({status})"));
            }
            let result = (|| {
                let mut kind = 0u32;
                let mut size = 0u32;
                let status =
                    RegQueryValueExW(key, name.as_ptr(), null(), &mut kind, null_mut(), &mut size);
                let (current, kind) = if status == ERROR_FILE_NOT_FOUND {
                    (String::new(), REG_EXPAND_SZ)
                } else if status != 0 {
                    return Err(format!("the PATH value could not be read ({status})"));
                } else if kind != REG_SZ && kind != REG_EXPAND_SZ {
                    return Err("the PATH value is not text".to_string());
                } else {
                    let mut buffer = vec![0u16; (size as usize).div_ceil(2) + 1];
                    let mut size = (buffer.len() * 2) as u32;
                    let status = RegQueryValueExW(
                        key,
                        name.as_ptr(),
                        null(),
                        &mut kind,
                        buffer.as_mut_ptr().cast(),
                        &mut size,
                    );
                    if status != 0 {
                        return Err(format!("the PATH value could not be read ({status})"));
                    }
                    buffer.truncate(size as usize / 2);
                    while buffer.last() == Some(&0) {
                        buffer.pop();
                    }
                    (String::from_utf16_lossy(&buffer), kind)
                };
                let get = |name: &str| std::env::var(name).ok();
                let Some(updated) = edit(&current, dir, &get) else {
                    return Ok(false);
                };
                let data = wide(&updated);
                let status = RegSetValueExW(
                    key,
                    name.as_ptr(),
                    0,
                    kind,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                );
                if status != 0 {
                    return Err(format!("the PATH value could not be written ({status})"));
                }
                Ok(true)
            })();
            RegCloseKey(key);
            if matches!(result, Ok(true)) {
                let mut ignored = 0usize;
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    environment.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    5000,
                    &mut ignored,
                );
            }
            result
        }
    }
}

#[cfg(not(windows))]
mod registry {
    const ONLY_WINDOWS: &str = "the user PATH is only edited on Windows";

    pub fn add_to_user_path(_: &str) -> Result<bool, String> {
        Err(ONLY_WINDOWS.to_string())
    }

    pub fn edit_user_path(_: &str, _: super::PathEdit) -> Result<bool, String> {
        Err(ONLY_WINDOWS.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn layout(os: Os) -> Layout {
        let bundled = match os {
            Os::Macos => "/Applications/Keylatch.app/Contents/MacOS/keylatch",
            Os::Windows => "C:/Users/a/AppData/Local/Keylatch/keylatch.exe",
            Os::Linux => "/usr/bin/keylatch",
        };
        Layout {
            bundled: PathBuf::from(bundled),
            home: Some(PathBuf::from("/home/a")),
            data_home: Some(PathBuf::from("/home/a/.local/share")),
            appimage: false,
            root_owned_bundle: false,
        }
    }

    fn appimage() -> Layout {
        Layout {
            bundled: "/tmp/.mount_KeylatXYZ/usr/bin/keylatch".into(),
            appimage: true,
            ..layout(Os::Linux)
        }
    }

    fn existing(path: &str, version: Option<&str>, ours: bool) -> Existing {
        Existing {
            path: PathBuf::from(path),
            version: version.map(v),
            ours,
        }
    }

    fn outcome(result: Result<Method, Outcome>) -> Outcome {
        result.expect_err("an outcome instead of a method")
    }

    #[test]
    fn reads_the_version_line_of_the_command() {
        let read = Version::from_output;
        assert_eq!(
            read("keylatch 0.1.0 (abc123) built 2026-12-01T00:00:00Z\n"),
            Some(v("0.1.0"))
        );
        assert_eq!(
            read("keylatch v1.2.3-rc.1 (abc) built 2026-01-01T00:00:00Z"),
            Some(v("1.2.3-rc.1"))
        );
        assert_eq!(read("keylatch dev (unknown) built unknown"), None);
        assert_eq!(read("something 1.2.3"), None);
        assert_eq!(read(""), None);
    }

    #[test]
    fn orders_versions_as_semver_does() {
        let ordered = [
            "0.1.0-rc.1",
            "0.1.0-rc.2",
            "0.1.0-rc.10",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("1.2.3+build.5"), v("1.2.3"));
        assert!(Version::parse("1.2").is_none());
        assert!(Version::parse("1.02.3").is_none());
        assert!(Version::parse("1.2.3.4").is_none());
        assert!(Version::parse("1.2.3-").is_none());
        assert_eq!(v("v0.1.0-rc.1").to_string(), "0.1.0-rc.1");
    }

    #[test]
    fn picks_the_install_method_for_each_system() {
        // A drag-installed app is not root-owned: the link stays in the user's own folder.
        match select_method(Os::Macos, &layout(Os::Macos)).unwrap() {
            Method::Symlink {
                link,
                target,
                elevated,
                fallback,
                note,
            } => {
                assert_eq!(link, Path::new("/home/a/.local/bin/keylatch"));
                assert_eq!(
                    target,
                    Path::new("/Applications/Keylatch.app/Contents/MacOS/keylatch")
                );
                assert!(!elevated && fallback.is_none());
                assert!(note.unwrap().contains("as root"));
            }
            other => panic!("unexpected method {other:?}"),
        }
        let root_owned = Layout {
            root_owned_bundle: true,
            ..layout(Os::Macos)
        };
        assert_eq!(
            select_method(Os::Macos, &root_owned).unwrap(),
            Method::Symlink {
                link: "/usr/local/bin/keylatch".into(),
                target: "/Applications/Keylatch.app/Contents/MacOS/keylatch".into(),
                elevated: true,
                fallback: Some("/home/a/.local/bin/keylatch".into()),
                note: None,
            }
        );
        assert_eq!(
            select_method(Os::Windows, &layout(Os::Windows)).unwrap(),
            Method::UserPath {
                dir: "C:/Users/a/AppData/Local/Keylatch".into()
            }
        );
        assert_eq!(
            select_method(Os::Linux, &layout(Os::Linux)).unwrap(),
            Method::Packaged {
                path: "/usr/bin/keylatch".into()
            }
        );
        assert_eq!(
            select_method(Os::Linux, &appimage()).unwrap(),
            Method::StableCopy {
                source: "/tmp/.mount_KeylatXYZ/usr/bin/keylatch".into(),
                copy: "/home/a/.local/share/keylatch/bin/keylatch".into(),
                link: "/home/a/.local/bin/keylatch".into(),
            }
        );
        let unpacked = Layout {
            bundled: "/opt/keylatch/keylatch".into(),
            ..layout(Os::Linux)
        };
        assert_eq!(
            select_method(Os::Linux, &unpacked).unwrap(),
            Method::Symlink {
                link: "/home/a/.local/bin/keylatch".into(),
                target: "/opt/keylatch/keylatch".into(),
                elevated: false,
                fallback: None,
                note: None,
            }
        );
    }

    #[test]
    fn an_appimage_never_links_to_its_mount() {
        match select_method(Os::Linux, &appimage()).unwrap() {
            Method::StableCopy { copy, link, .. } => {
                assert!(!copy.starts_with("/tmp"));
                assert!(!link.starts_with("/tmp"));
            }
            other => panic!("unexpected method {other:?}"),
        }
        // An AppImage that reports /usr/bin is still an AppImage.
        let odd = Layout {
            bundled: "/usr/bin/keylatch".into(),
            ..appimage()
        };
        assert!(matches!(
            select_method(Os::Linux, &odd).unwrap(),
            Method::StableCopy { .. }
        ));
    }

    #[test]
    fn needs_a_home_directory_where_one_is_used() {
        let mac = Layout {
            home: None,
            ..layout(Os::Macos)
        };
        assert_eq!(
            select_method(Os::Macos, &mac).unwrap_err().status,
            Status::Unavailable
        );
        let linux = Layout {
            home: None,
            ..appimage()
        };
        assert_eq!(
            select_method(Os::Linux, &linux).unwrap_err().status,
            Status::Unavailable
        );
        let windows = Layout {
            home: None,
            ..layout(Os::Windows)
        };
        assert!(select_method(Os::Windows, &windows).is_ok());
    }

    #[test]
    fn macos_refuses_a_disk_image_and_a_quarantined_copy() {
        for path in [
            "/Volumes/Keylatch/Keylatch.app/Contents/MacOS/keylatch",
            "/private/var/folders/x/AppTranslocation/ABC/d/Keylatch.app/Contents/MacOS/keylatch",
        ] {
            let l = Layout {
                bundled: path.into(),
                ..layout(Os::Macos)
            };
            let refused = select_method(Os::Macos, &l).unwrap_err();
            assert_eq!(refused.status, Status::Unavailable, "{path}");
            assert!(refused.next.unwrap().contains("Applications"));
        }
    }

    #[test]
    fn refuses_a_downgrade_on_every_system() {
        for (os, l) in [
            (Os::Macos, layout(Os::Macos)),
            (Os::Windows, layout(Os::Windows)),
            (Os::Linux, appimage()),
        ] {
            for ours in [true, false] {
                let newer = existing("/opt/homebrew/bin/keylatch", Some("0.2.0"), ours);
                let refused = outcome(plan(os, &l, Some(&v("0.1.0")), Some(&newer)));
                assert_eq!(refused.status, Status::Refused, "{os:?} ours={ours}");
                assert!(refused.message.contains("0.2.0") && refused.message.contains("0.1.0"));
                assert_eq!(refused.version.as_deref(), Some("0.2.0"));
            }
            // A pre-release is older than the release of the same version.
            let release = existing("/usr/local/bin/keylatch", Some("0.1.0"), true);
            let refused = outcome(plan(os, &l, Some(&v("0.1.0-rc.2")), Some(&release)));
            assert_eq!(refused.status, Status::Refused, "{os:?} pre-release");
        }
    }

    #[test]
    fn installs_over_an_older_copy_of_its_own_only() {
        let l = layout(Os::Macos);
        let own = existing("/usr/local/bin/keylatch", Some("0.1.0"), true);
        assert!(plan(Os::Macos, &l, Some(&v("0.2.0")), Some(&own)).is_ok());
        let other = existing("/opt/homebrew/bin/keylatch", Some("0.1.0"), false);
        let refused = outcome(plan(Os::Macos, &l, Some(&v("0.2.0")), Some(&other)));
        assert_eq!(refused.status, Status::Refused);
        assert!(refused.next.unwrap().contains("brew upgrade"));
    }

    #[test]
    fn leaves_the_same_version_alone_and_installs_when_none_exists() {
        for os in [Os::Macos, Os::Windows] {
            let l = layout(os);
            let same = existing("/somewhere/keylatch", Some("0.1.0"), false);
            let done = outcome(plan(os, &l, Some(&v("0.1.0")), Some(&same)));
            assert_eq!(done.status, Status::AlreadyInstalled);
            assert!(plan(os, &l, Some(&v("0.1.0")), None).is_ok());
            assert!(plan(os, &l, None, None).is_ok());
        }
    }

    #[test]
    fn will_not_guess_when_a_version_cannot_be_read() {
        let l = layout(Os::Macos);
        let known = existing("/usr/local/bin/keylatch", Some("0.1.0"), true);
        assert_eq!(
            outcome(plan(Os::Macos, &l, None, Some(&known))).status,
            Status::Refused
        );
        let foreign = existing("/opt/homebrew/bin/keylatch", None, false);
        assert_eq!(
            outcome(plan(Os::Macos, &l, Some(&v("0.1.0")), Some(&foreign))).status,
            Status::Refused
        );
        let own = existing("/usr/local/bin/keylatch", None, true);
        assert!(plan(Os::Macos, &l, Some(&v("0.1.0")), Some(&own)).is_ok());
    }

    #[test]
    fn a_package_install_needs_nothing_more() {
        let done = outcome(plan(Os::Linux, &layout(Os::Linux), Some(&v("0.1.0")), None));
        assert_eq!(done.status, Status::AlreadyInstalled);
        assert_eq!(done.path.as_deref(), Some("/usr/bin/keylatch"));
    }

    #[test]
    fn recognizes_the_links_it_makes() {
        let l = layout(Os::Macos);
        for target in [
            "/Applications/Keylatch.app/Contents/MacOS/keylatch",
            "/home/a/Applications/Keylatch.app/Contents/MacOS/keylatch",
            "/home/a/.local/share/keylatch/bin/keylatch",
        ] {
            assert!(is_managed_target(Path::new(target), &l), "{target}");
        }
        for target in [
            "/usr/local/Cellar/keylatch/0.1.0/bin/keylatch",
            "/Applications/Keylatch.app/Contents/MacOS/keylatch-app",
            "/Applications/Other.app/Contents/MacOS/keylatch",
            "/tmp/evil/Keylatch.app/Contents/MacOS/keylatch",
            "/Volumes/x/Applications/Keylatch.app/Contents/MacOS/keylatch",
            "/Users/b/Applications/Keylatch.app/Contents/MacOS/keylatch",
        ] {
            assert!(!is_managed_target(Path::new(target), &l), "{target}");
        }
    }

    fn env(name: &str) -> Option<String> {
        match name {
            "LOCALAPPDATA" => Some(r"C:\Users\a\AppData\Local".to_string()),
            _ => None,
        }
    }

    #[test]
    fn adds_a_path_entry_once() {
        let dir = r"C:\Users\a\AppData\Local\Keylatch";
        assert_eq!(add_path_entry("", dir, &env).as_deref(), Some(dir));
        assert_eq!(
            add_path_entry(r"C:\tools;%USERPROFILE%\bin;", dir, &env).as_deref(),
            Some(r"C:\tools;%USERPROFILE%\bin;C:\Users\a\AppData\Local\Keylatch")
        );
        for current in [
            r"C:\tools;C:\Users\a\AppData\Local\Keylatch",
            r"C:\Users\A\appdata\local\keylatch\;C:\tools",
            r"C:\tools;C:\Users\a\AppData\Local\Keylatch/",
            r"%LOCALAPPDATA%\Keylatch;C:\tools",
        ] {
            assert_eq!(add_path_entry(current, dir, &env), None, "{current}");
        }
        assert!(add_path_entry(r"C:\Users\a\AppData\Local\Keylatch2", dir, &env).is_some());
    }

    #[test]
    fn removes_only_its_own_path_entry() {
        let dir = r"C:\Users\a\AppData\Local\Keylatch";
        assert_eq!(
            remove_path_entry(
                r"C:\tools;%LOCALAPPDATA%\keylatch\;%USERPROFILE%\bin",
                dir,
                &env
            )
            .as_deref(),
            Some(r"C:\tools;%USERPROFILE%\bin")
        );
        assert_eq!(remove_path_entry(dir, dir, &env).as_deref(), Some(""));
        assert_eq!(remove_path_entry(r"C:\tools;C:\other", dir, &env), None);
        assert_eq!(
            remove_path_entry(r"C:\Users\a\AppData\Local\Keylatch2", dir, &env),
            None
        );
    }

    #[test]
    fn expands_known_variables_and_keeps_the_rest() {
        assert_eq!(
            expand_vars(r"%LOCALAPPDATA%\x;%NOPE%;100%;%%", &env),
            r"C:\Users\a\AppData\Local\x;%NOPE%;100%;%%"
        );
    }

    #[test]
    fn compares_windows_paths_without_prefix_or_case() {
        let same = |a: &str, b: &str| same_windows_path(Path::new(a), Path::new(b));
        assert!(same(
            r"\\?\C:\Users\A\AppData\Local\Keylatch",
            r"c:\users\a\appdata\local\keylatch\"
        ));
        assert!(!same(r"C:\Users\a\Keylatch", r"C:\Users\a\Keylatch2"));
    }

    #[test]
    fn searches_the_folders_a_launcher_does_not_put_on_the_path() {
        // The PATH value is built with the platform's separator, as the system builds it.
        let gui = std::env::join_paths(["/usr/bin", "/bin", "/usr/sbin", "/sbin"]).unwrap();
        let dirs = search_dirs(Os::Macos, Some(&gui), Some(Path::new("/Users/a")));
        let want: Vec<PathBuf> = [
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/Users/a/.local/bin",
            "/Users/a/bin",
            "/Users/a/go/bin",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(dirs, want);
        // `find_in` skips folders that are not absolute, and a path that starts with `/` is
        // absolute only on Unix, so the lookup of a macOS folder is checked there.
        #[cfg(unix)]
        {
            let brew = |p: &Path| p == Path::new("/opt/homebrew/bin/keylatch");
            assert_eq!(
                find_in(&dirs, "keylatch", brew),
                Some("/opt/homebrew/bin/keylatch".into())
            );
        }
        // On Windows only the PATH is searched.
        let path = std::env::join_paths(["/a", "/b"]).unwrap();
        assert_eq!(search_dirs(Os::Windows, Some(&path), None).len(), 2);
        assert!(search_dirs(Os::Linux, None, None).contains(&PathBuf::from("/usr/bin")));
    }

    #[cfg(unix)]
    fn owner(path: &str, uid: u32, mode: u32) -> Owner {
        Owner {
            path: path.into(),
            uid,
            mode,
        }
    }

    #[cfg(unix)]
    #[test]
    fn elevates_only_for_a_root_owned_chain() {
        let good = [
            owner("/", 0, 0o40755),
            owner("/Applications", 0, 0o40755),
            owner("/Applications/Keylatch.app", 0, 0o40755),
            owner(
                "/Applications/Keylatch.app/Contents/MacOS/keylatch",
                0,
                0o100755,
            ),
        ];
        assert!(chain_is_root_owned(&good));
        assert!(!chain_is_root_owned(&[]));
        let with = |index: usize, entry: Owner| {
            let mut chain = good.to_vec();
            chain[index] = entry;
            chain
        };
        // The real /Applications is root:admin with mode 775: an administrator can swap
        // the app there without a password, so it never counts as root-locked.
        assert!(!chain_is_root_owned(&with(
            1,
            owner("/Applications", 0, 0o40775)
        )));
        // A drag-installed app belongs to the person who dragged it.
        assert!(!chain_is_root_owned(&with(
            2,
            owner("/Applications/Keylatch.app", 501, 0o40755)
        )));
        // Any group or world write lets someone else swap a folder.
        for mode in [0o40775, 0o40757, 0o40777, 0o40770] {
            assert!(
                !chain_is_root_owned(&with(2, owner("/Applications/Keylatch.app", 0, mode))),
                "{mode:o}"
            );
        }
        assert!(!chain_is_root_owned(&with(
            3,
            owner(
                "/Applications/Keylatch.app/Contents/MacOS/keylatch",
                0,
                0o100775
            )
        )));
    }

    #[cfg(unix)]
    #[test]
    fn reads_write_rights_out_of_an_access_list() {
        let plain = "drwxr-xr-x  5 root  wheel  160 Dec  5 10:00 /Applications/Keylatch.app\n";
        assert!(!acl_grants_write(plain));
        let read_only = format!(
            "{plain} 0: group:everyone allow list,search,readattr,readextattr,readsecurity\n"
        );
        assert!(!acl_grants_write(&read_only));
        for rights in [
            "add_file",
            "delete_child",
            "write,append",
            "writesecurity",
            "all",
            "list,chown",
        ] {
            let listing = format!("{plain} 0: user:a allow {rights}\n");
            assert!(acl_grants_write(&listing), "{rights}");
        }
        // A deny entry grants nothing.
        let deny = format!("{plain} 0: user:a deny write\n");
        assert!(!acl_grants_write(&deny));
    }

    #[cfg(unix)]
    #[test]
    fn builds_the_authorization_command_without_putting_paths_in_the_script() {
        let target = "/Applications/Keylatch.app/Contents/MacOS/keylatch";
        let args =
            authorized_link_args(Path::new(target), Path::new("/usr/local/bin/keylatch")).unwrap();
        let text: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(&text[0..2], ["-e", "on run argv"]);
        assert_eq!(&text[4..6], ["-e", "end run"]);
        // The target and the link travel as arguments; the scripts name neither.
        assert_eq!(&text[6..8], [target, "/usr/local/bin/keylatch"]);
        assert!(!text[3].contains(target) && !text[3].contains("/usr/local"));
        assert!(text[3].contains("quoted form of (item 1 of argv)"));
        assert!(text[3].contains("quoted form of (item 2 of argv)"));
        assert!(text[3].contains("quoted form of (item 3 of argv)"));
        assert!(text[3].contains("with administrator privileges"));
        // The privileged program re-checks the folder, the existing link and the link name.
        for check in [
            r#"[ ! -L "$dir" ]"#,
            r#"stat -f %u "$dir""#,
            r#"[ "$link" = /usr/local/bin/keylatch ]"#,
            r#"[ -L "$link" ] || exit 66"#,
            r#"[ $((0$m & 022)) -eq 0 ] || exit 65"#,
        ] {
            assert!(text[8].contains(check), "{check}");
        }
        assert!(text[8].contains("/bin/ln -sfn"));
    }

    #[cfg(unix)]
    #[test]
    fn the_authorization_command_refuses_other_links_and_targets() {
        let tool = Path::new("/Applications/Keylatch.app/Contents/MacOS/keylatch");
        let link = Path::new("/usr/local/bin/keylatch");
        assert!(authorized_link_args(tool, Path::new("/usr/local/bin/other")).is_err());
        assert!(authorized_link_args(tool, Path::new("/usr/bin/keylatch")).is_err());
        assert!(authorized_link_args(tool, Path::new("/usr/local/bin/keylatch/")).is_ok());
        for target in [
            "/tmp/Keylatch.app/Contents/MacOS/keylatch",
            "/Applications/Keylatch.app/Contents/MacOS/keylatch-app",
            "/Volumes/x/Applications/Keylatch.app/Contents/MacOS/keylatch",
            "/Users//Applications/Keylatch.app/Contents/MacOS/keylatch",
            "/Applications/Keylatch.app/Contents/MacOS/keylatch\nrm",
        ] {
            assert!(
                authorized_link_args(Path::new(target), link).is_err(),
                "{target}"
            );
        }
        assert!(authorized_link_args(
            Path::new("/Users/a/Applications/Keylatch.app/Contents/MacOS/keylatch"),
            link
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_privileged_program_is_valid_shell() {
        let status = Command::new("/bin/sh")
            .args(["-n", "-c", PRIVILEGED_LINK_SH])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn serializes_the_busy_status() {
        let busy = Outcome::new(Status::Busy, "x");
        assert!(serde_json::to_string(&busy)
            .unwrap()
            .contains(r#""status":"busy""#));
    }

    #[test]
    fn finds_the_first_command_on_the_path() {
        // Absolute folders need a drive on Windows.
        let rooted = |p: &str| {
            if cfg!(windows) {
                PathBuf::from(format!("C:{p}"))
            } else {
                PathBuf::from(p)
            }
        };
        let dirs = vec![
            PathBuf::from("relative/bin"),
            rooted("/usr/local/bin"),
            rooted("/usr/bin"),
        ];
        let want = rooted("/usr/bin").join("keylatch");
        let present = |p: &Path| p == want || p == Path::new("relative/bin").join("keylatch");
        assert_eq!(find_in(&dirs, "keylatch", present), Some(want.clone()));
        assert_eq!(find_in(&dirs, "keylatch.exe", present), None);
    }

    #[test]
    fn serializes_the_outcome_for_the_window() {
        let done = Outcome::new(Status::AlreadyInstalled, "done");
        assert_eq!(
            serde_json::to_string(&done).unwrap(),
            r#"{"status":"already_installed","message":"done","path":null,"version":null,"next":null}"#
        );
    }

    #[cfg(unix)]
    mod files {
        use super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn tool(path: &Path, body: &str) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // Close and flush the file before anything runs it, or a fork in another test
            // thread can hold it open and the run fails with "text file busy".
            let mut file = std::fs::File::create(path).unwrap();
            std::io::Write::write_all(&mut file, body.as_bytes()).unwrap();
            file.sync_all().unwrap();
            drop(file);
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn fixture(root: &Path) -> Layout {
            let bundled = root.join("mount/usr/bin/keylatch");
            tool(
                &bundled,
                "#!/bin/sh\necho 'keylatch 0.1.0 (abc) built 2026-01-01T00:00:00Z'\n",
            );
            Layout {
                bundled,
                home: Some(root.join("home")),
                data_home: Some(root.join("home/.local/share")),
                appimage: true,
                root_owned_bundle: false,
            }
        }

        #[test]
        fn reads_the_version_by_running_the_command() {
            let root = tempfile::tempdir().unwrap();
            let l = fixture(root.path());
            assert_eq!(version_of(&l.bundled, VERSION_TIMEOUT), Some(v("0.1.0")));
            let broken = root.path().join("broken");
            tool(&broken, "#!/bin/sh\nexit 3\n");
            assert_eq!(version_of(&broken, VERSION_TIMEOUT), None);
            assert_eq!(
                version_of(&root.path().join("missing"), VERSION_TIMEOUT),
                None
            );
        }

        #[test]
        fn an_appimage_install_copies_the_command_and_links_it() {
            let root = tempfile::tempdir().unwrap();
            let l = fixture(root.path());
            let method = select_method(Os::Linux, &l).unwrap();
            let done = apply(&method, &l, Some(&v("0.1.0")));
            assert_eq!(done.status, Status::Installed, "{}", done.message);
            let link = root.path().join("home/.local/bin/keylatch");
            let copy = root.path().join("home/.local/share/keylatch/bin/keylatch");
            assert_eq!(std::fs::read_link(&link).unwrap(), copy);
            assert!(!copy.is_symlink());
            assert_eq!(
                std::fs::read(&copy).unwrap(),
                std::fs::read(&l.bundled).unwrap()
            );
            assert_eq!(
                std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
                0o755
            );
            // Installing again replaces its own link.
            let again = apply(&method, &l, Some(&v("0.1.0")));
            assert_eq!(again.status, Status::Installed, "{}", again.message);
            // The mount disappearing leaves the command working.
            std::fs::remove_dir_all(root.path().join("mount")).unwrap();
            assert_eq!(version_of(&link, VERSION_TIMEOUT), Some(v("0.1.0")));
        }

        #[test]
        fn never_replaces_a_file_or_link_it_did_not_make() {
            let root = tempfile::tempdir().unwrap();
            let l = fixture(root.path());
            let method = select_method(Os::Linux, &l).unwrap();
            let link = root.path().join("home/.local/bin/keylatch");
            tool(&link, "#!/bin/sh\n");
            assert_eq!(
                apply(&method, &l, Some(&v("0.1.0"))).status,
                Status::Refused
            );
            assert_eq!(std::fs::read_to_string(&link).unwrap(), "#!/bin/sh\n");

            std::fs::remove_file(&link).unwrap();
            let foreign = "/usr/local/Cellar/keylatch/0.1.0/bin/keylatch";
            symlink(foreign, &link).unwrap();
            assert_eq!(
                apply(&method, &l, Some(&v("0.1.0"))).status,
                Status::Refused
            );
            assert_eq!(std::fs::read_link(&link).unwrap(), Path::new(foreign));
        }

        #[test]
        fn runs_the_version_command_with_a_clean_environment_and_stops_a_hang() {
            let root = tempfile::tempdir().unwrap();
            let probe = root.path().join("probe");
            tool(
                &probe,
                "#!/bin/sh\n[ -z \"${KEYLATCH_PROBE:-}\" ] && [ \"$PWD\" = / ] || exit 9\necho 'keylatch 1.0.0 (a) built b'\n",
            );
            std::env::set_var("KEYLATCH_PROBE", "leak");
            assert_eq!(version_of(&probe, VERSION_TIMEOUT), Some(v("1.0.0")));
            std::env::remove_var("KEYLATCH_PROBE");
            // A hang, and the child it started, are both stopped at the deadline.
            let hang = root.path().join("hang");
            let marker = root.path().join("child-alive");
            tool(
                &hang,
                &format!(
                    "#!/bin/sh\n(sleep 30; echo > '{}') &\nsleep 30\n",
                    marker.display()
                ),
            );
            let started = Instant::now();
            assert_eq!(version_of(&hang, Duration::from_millis(300)), None);
            assert!(started.elapsed() < Duration::from_secs(5));
        }

        #[test]
        fn only_one_install_runs_at_a_time() {
            let first = Running::begin().expect("the first install starts");
            assert!(Running::begin().is_none());
            drop(first);
            assert!(Running::begin().is_some());
        }

        #[test]
        fn reads_the_owners_of_every_folder_of_a_path() {
            let root = tempfile::tempdir().unwrap();
            let file = root.path().join("a/b/keylatch");
            tool(&file, "x");
            let chain = unix::owner_chain(&std::fs::canonicalize(&file).unwrap());
            assert!(chain.len() >= 4);
            assert_eq!(chain.last().unwrap().path, Path::new("/"));
            // A linked path is not the path it seems to be.
            let link = root.path().join("link");
            symlink(root.path().join("a"), &link).unwrap();
            assert!(unix::owner_chain(&link.join("b/keylatch")).is_empty());
            // The temporary folder belongs to this person, so it is never root-owned.
            assert!(!unix::bundle_is_root_owned(
                &std::fs::canonicalize(&file).unwrap()
            ));
        }

        #[test]
        fn leaves_no_staging_file_behind_and_never_reuses_a_name() {
            let root = tempfile::tempdir().unwrap();
            let l = fixture(root.path());
            let method = select_method(Os::Linux, &l).unwrap();
            apply(&method, &l, Some(&v("0.1.0")));
            apply(&method, &l, Some(&v("0.1.0")));
            for dir in ["home/.local/bin", "home/.local/share/keylatch/bin"] {
                let names: Vec<String> = std::fs::read_dir(root.path().join(dir))
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert_eq!(names, ["keylatch"], "{dir}");
            }
        }

        #[test]
        fn says_so_when_the_bin_folder_is_not_on_the_path() {
            let root = tempfile::tempdir().unwrap();
            let l = fixture(root.path());
            let method = select_method(Os::Linux, &l).unwrap();
            let next = apply(&method, &l, Some(&v("0.1.0")))
                .next
                .expect("a hint to add the folder to PATH");
            assert!(next.contains(".local/bin") && next.contains("PATH"));
        }
    }
}
