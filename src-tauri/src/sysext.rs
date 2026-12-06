// src/sysext.rs — activation and status of the Endpoint Security system extension.
//
// A build carries the extension only when it is built with the `endpoint-security` feature on
// macOS, which the release does when the extension is embedded in the bundle. Every other build
// reports `Unavailable` and links nothing from SystemExtensions. The platform part is a small
// Objective-C shim (macos/sysext_shim.m) that submits the requests and keeps what the system
// answered as a set of facts; the mapping from facts to a status is plain Rust and is tested here.

use serde::Serialize;

/// The bundle identifier of the extension, which the activation request names.
#[cfg(all(target_os = "macos", feature = "endpoint-security"))]
pub const EXTENSION_ID: &str = "com.keylatch.app.endpointsecurity";

/// Where the extension stands, for the desktop step that installs it.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpoint-security")),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// This build does not carry the extension.
    Unavailable,
    /// The system has not answered yet.
    Checking,
    NotInstalled,
    /// Installed, and waiting for the person to approve it in System Settings.
    AwaitingApproval,
    /// Approved, and finishing after a restart.
    AwaitingRestart,
    Active,
    /// The app must be in the Applications folder before the system installs the extension.
    NotInApplications,
    /// The last request failed.
    Failed,
}

/// The facts the shim reports. The values are the shim's.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpoint-security")),
    allow(dead_code)
)]
pub mod fact {
    pub const PRESENT: u32 = 1;
    pub const ENABLED: u32 = 2;
    pub const AWAITING_APPROVAL: u32 = 4;
    pub const REMOVING: u32 = 8;
    pub const RESTART: u32 = 16;
    pub const FAILED: u32 = 32;
    pub const NO_ANSWER: u32 = 64;
    pub const WRONG_LOCATION: u32 = 128;
}

/// Maps the facts of the system's last answer to a status. An extension that is known but
/// neither enabled nor being removed is one the person has not approved, or has switched off.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpoint-security")),
    allow(dead_code)
)]
pub fn status_from_facts(facts: u32) -> Status {
    let has = |f: u32| facts & f != 0;
    if has(fact::WRONG_LOCATION) {
        Status::NotInApplications
    } else if has(fact::FAILED) {
        Status::Failed
    } else if has(fact::NO_ANSWER) {
        Status::Checking
    } else if has(fact::RESTART) {
        Status::AwaitingRestart
    } else if has(fact::AWAITING_APPROVAL) {
        Status::AwaitingApproval
    } else if has(fact::ENABLED) && !has(fact::REMOVING) {
        Status::Active
    } else if has(fact::PRESENT) && !has(fact::REMOVING) {
        Status::AwaitingApproval
    } else {
        Status::NotInstalled
    }
}

#[cfg(all(target_os = "macos", feature = "endpoint-security"))]
mod native {
    use super::{status_from_facts, Status, EXTENSION_ID};
    use std::ffi::CString;
    use std::os::raw::c_char;

    extern "C" {
        fn kl_sysext_activate(identifier: *const c_char);
        fn kl_sysext_refresh(identifier: *const c_char);
        fn kl_sysext_facts() -> u32;
    }

    fn identifier() -> CString {
        CString::new(EXTENSION_ID).expect("the extension identifier has no NUL")
    }

    /// Asks the system again and returns what it last said; the answer to this ask arrives on
    /// a later call, so a caller polls.
    pub fn status() -> Status {
        let id = identifier();
        // SAFETY: the shim copies the identifier before it returns.
        unsafe { kl_sysext_refresh(id.as_ptr()) };
        // SAFETY: reads an atomic.
        status_from_facts(unsafe { kl_sysext_facts() })
    }

    /// Submits the activation request. The system shows its own approval prompt; the status
    /// follows as the person answers it.
    pub fn activate() -> Status {
        let id = identifier();
        // SAFETY: the shim copies the identifier before it returns.
        unsafe { kl_sysext_activate(id.as_ptr()) };
        // SAFETY: reads an atomic.
        status_from_facts(unsafe { kl_sysext_facts() })
    }
}

#[cfg(all(target_os = "macos", feature = "endpoint-security"))]
pub use native::{activate, status};

/// Stubs for every build that does not carry the extension.
#[cfg(not(all(target_os = "macos", feature = "endpoint-security")))]
pub fn status() -> Status {
    Status::Unavailable
}

#[cfg(not(all(target_os = "macos", feature = "endpoint-security")))]
pub fn activate() -> Status {
    Status::Unavailable
}

#[cfg(test)]
mod tests {
    use super::fact::*;
    use super::*;

    #[test]
    fn nothing_known_is_not_installed() {
        assert_eq!(status_from_facts(0), Status::NotInstalled);
    }

    #[test]
    fn no_answer_yet_is_checking() {
        assert_eq!(status_from_facts(NO_ANSWER), Status::Checking);
    }

    #[test]
    fn a_pending_approval_is_awaiting_approval() {
        assert_eq!(
            status_from_facts(PRESENT | AWAITING_APPROVAL),
            Status::AwaitingApproval
        );
    }

    #[test]
    fn present_but_not_enabled_is_awaiting_approval() {
        assert_eq!(status_from_facts(PRESENT), Status::AwaitingApproval);
    }

    #[test]
    fn enabled_is_active() {
        assert_eq!(status_from_facts(PRESENT | ENABLED), Status::Active);
    }

    #[test]
    fn an_extension_being_removed_is_not_active() {
        assert_eq!(
            status_from_facts(PRESENT | ENABLED | REMOVING),
            Status::NotInstalled
        );
    }

    #[test]
    fn a_restart_is_awaited() {
        assert_eq!(
            status_from_facts(PRESENT | RESTART),
            Status::AwaitingRestart
        );
    }

    #[test]
    fn a_failure_wins_over_what_was_known() {
        assert_eq!(
            status_from_facts(PRESENT | ENABLED | FAILED),
            Status::Failed
        );
    }

    #[test]
    fn an_app_outside_applications_is_named() {
        assert_eq!(
            status_from_facts(FAILED | WRONG_LOCATION),
            Status::NotInApplications
        );
    }

    #[test]
    fn statuses_serialize_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&Status::AwaitingApproval).unwrap(),
            "\"awaiting_approval\""
        );
        assert_eq!(
            serde_json::to_string(&Status::NotInstalled).unwrap(),
            "\"not_installed\""
        );
    }

    #[cfg(not(all(target_os = "macos", feature = "endpoint-security")))]
    #[test]
    fn a_build_without_the_extension_reports_it_unavailable() {
        assert_eq!(status(), Status::Unavailable);
        assert_eq!(activate(), Status::Unavailable);
    }
}
