// src/status.rs — The sidecar's status as the tray shows it.
//
// The sidecar answers GET /api/status with the broker, the gateway and the last
// error. This module turns that answer into the three lines of the tray menu. It
// has no window or tray dependency, so it is tested on its own.
//
// Every line is value-free: the last error is the catalogue message the sidecar
// sends, scrubbed again here, stripped of control characters and cut short.

use serde::Deserialize;

use crate::redaction::redact;

/// The longest the last error's text gets in a menu item.
const MAX_ERROR_CHARS: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BrokerStatus {
    pub installed: bool,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GatewayStatus {
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LastError {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

/// The body of GET /api/status. A status-only session gets none of the three.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub struct SidecarStatus {
    #[serde(default)]
    pub broker: Option<BrokerStatus>,
    #[serde(default)]
    pub gateway: Option<GatewayStatus>,
    #[serde(default)]
    pub last_error: Option<LastError>,
}

/// The three lines of the tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLines {
    pub broker: String,
    pub gateway: String,
    pub last_error: String,
}

impl StatusLines {
    /// Before the first answer.
    pub fn checking() -> Self {
        Self::all("checking…")
    }

    /// The sidecar did not answer, so nothing about it is known.
    pub fn unreachable() -> Self {
        Self {
            broker: "Broker: unknown".into(),
            gateway: "Gateway: unknown".into(),
            last_error: "Last error: cannot reach the keylatch service".into(),
        }
    }

    fn all(state: &str) -> Self {
        Self {
            broker: format!("Broker: {state}"),
            gateway: format!("Gateway: {state}"),
            last_error: format!("Last error: {state}"),
        }
    }

    pub fn from_status(status: &SidecarStatus) -> Self {
        let broker = match &status.broker {
            Some(b) if b.installed => "running",
            Some(b) if !b.available => "not available here",
            Some(_) => "not installed",
            None => "unknown",
        };
        let gateway = match &status.gateway {
            Some(g) if g.running => "running",
            Some(_) => "stopped",
            None => "unknown",
        };
        let last_error = match &status.last_error {
            Some(e) => error_text(e),
            None => "none".into(),
        };
        Self {
            broker: format!("Broker: {broker}"),
            gateway: format!("Gateway: {gateway}"),
            last_error: format!("Last error: {last_error}"),
        }
    }

    /// Whether the status carries a failure the tray should flag.
    pub fn has_error(&self) -> bool {
        self.last_error != "Last error: none" && !self.last_error.ends_with("checking…")
    }
}

fn error_text(error: &LastError) -> String {
    let text = if error.message.is_empty() {
        &error.code
    } else {
        &error.message
    };
    let clean: String = redact(text)
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_CHARS)
        .collect();
    if clean.is_empty() {
        "unknown".into()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> SidecarStatus {
        serde_json::from_str(body).unwrap()
    }

    #[test]
    fn a_healthy_sidecar_reads_as_running_with_no_error() {
        let lines = StatusLines::from_status(&parse(
            r#"{"ok":true,"scope":"admin","demo":false,
                "broker":{"installed":true,"available":true},
                "gateway":{"running":true}}"#,
        ));
        assert_eq!(lines.broker, "Broker: running");
        assert_eq!(lines.gateway, "Gateway: running");
        assert_eq!(lines.last_error, "Last error: none");
        assert!(!lines.has_error());
    }

    #[test]
    fn broker_states_are_told_apart() {
        let line = |body: &str| StatusLines::from_status(&parse(body)).broker;
        assert_eq!(
            line(r#"{"broker":{"installed":false,"available":true}}"#),
            "Broker: not installed"
        );
        assert_eq!(
            line(r#"{"broker":{"installed":false,"available":false}}"#),
            "Broker: not available here"
        );
        assert_eq!(
            line(r#"{"broker":{"installed":true,"available":false}}"#),
            "Broker: running"
        );
    }

    #[test]
    fn gateway_stopped_is_not_unknown() {
        let lines = StatusLines::from_status(&parse(r#"{"gateway":{"running":false}}"#));
        assert_eq!(lines.gateway, "Gateway: stopped");
    }

    #[test]
    fn a_status_only_answer_says_unknown_not_stopped() {
        let lines = StatusLines::from_status(&parse(r#"{"ok":true,"scope":"status-only"}"#));
        assert_eq!(lines.broker, "Broker: unknown");
        assert_eq!(lines.gateway, "Gateway: unknown");
        assert_eq!(lines.last_error, "Last error: none");
    }

    #[test]
    fn the_last_error_shows_its_message_and_is_flagged() {
        let lines = StatusLines::from_status(&parse(
            r#"{"last_error":{"code":"broker_install_failed","message":"The system broker could not be installed.","at":"2026-12-05T10:00:00Z"}}"#,
        ));
        assert_eq!(
            lines.last_error,
            "Last error: The system broker could not be installed."
        );
        assert!(lines.has_error());
    }

    #[test]
    fn the_last_error_is_bounded_and_free_of_control_characters() {
        let message = format!("line one\n\u{7}{}", "x".repeat(200));
        let body = serde_json::json!({"last_error": {"code": "c", "message": message}});
        let lines = StatusLines::from_status(&serde_json::from_value(body).unwrap());
        let text = lines.last_error.strip_prefix("Last error: ").unwrap();
        assert!(text.chars().count() <= MAX_ERROR_CHARS);
        assert!(!text.chars().any(|c| c.is_control()));
        assert!(text.starts_with("line one"));
    }

    #[test]
    fn an_error_with_no_message_falls_back_to_its_code() {
        let lines = StatusLines::from_status(&parse(r#"{"last_error":{"code":"vault_locked"}}"#));
        assert_eq!(lines.last_error, "Last error: vault_locked");
    }

    #[test]
    fn an_unreachable_sidecar_is_unknown_and_flagged() {
        let lines = StatusLines::unreachable();
        assert_eq!(lines.broker, "Broker: unknown");
        assert!(lines.has_error());
    }

    #[test]
    fn nothing_is_flagged_before_the_first_answer() {
        assert!(!StatusLines::checking().has_error());
    }
}
