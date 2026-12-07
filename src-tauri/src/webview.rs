// src/webview.rs — WebView host configuration.
//
// Implements the navigation policy hook that restricts the WebView to
// ONLY navigate to the active HTTP loopback sidecar or bundled assets.
// All other navigations are blocked and audited.
//
// The server CSP is verified separately before the window is created.

use std::sync::{
    atomic::{AtomicU16, Ordering},
    Arc,
};
use url::Url;

/// The bundled page the window shows while the sidecar starts, restarts or has failed. It is the
/// app's own start page, so it can ask the shell for the sidecar's status.
pub fn status_page_url(windows: bool) -> &'static str {
    if windows {
        "http://tauri.localhost/index.html"
    } else {
        "tauri://localhost/index.html"
    }
}

/// True when `url` is that bundled start page, so a recovery does not reload what is showing.
pub fn is_status_page(url: &Url) -> bool {
    let bundled = match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => url.host_str() == Some("tauri.localhost"),
        _ => false,
    };
    bundled && matches!(url.path(), "" | "/" | "/index.html")
}

/// Whether a command may run for the page that called it: the main window, showing the
/// sidecar's own origin (`http://127.0.0.1:<port>`, no credentials) on the port the shell
/// is connected to. The check is the command's own; a capability only grants the call.
pub fn origin_allowed(label: &str, url: &Url, active_port: u16) -> Result<(), &'static str> {
    if label != "main" {
        return Err("this window cannot run that command");
    }
    if active_port == 0 {
        return Err("the keylatch daemon is not connected");
    }
    let origin = url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(active_port)
        && url.username().is_empty()
        && url.password().is_none();
    if origin {
        Ok(())
    } else {
        Err("this page cannot run that command")
    }
}

/// `origin_allowed` for the webview that called a command. Commands that only the page of
/// the running sidecar may use start with this.
pub fn require_sidecar_origin<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    host: &WebViewHost,
) -> Result<(), String> {
    let url = webview
        .url()
        .map_err(|_| "this page cannot run that command")?;
    origin_allowed(webview.label(), &url, host.active_port()).map_err(str::to_string)
}

/// Lets the page of the sidecar on `port` call `permission` (a command permission of the
/// app). The grant is for that exact origin and the main window; a capability cannot be
/// taken back, so the command still checks the origin with `require_sidecar_origin`.
pub fn grant_sidecar_origin<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    name: &str,
    port: u16,
    permission: &str,
) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use tauri::Manager;
    static GRANTED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    let id = format!("{name}-{port}");
    if !GRANTED
        .lock()
        .unwrap()
        .get_or_insert_with(HashSet::new)
        .insert(id.clone())
    {
        return;
    }
    let capability = tauri::ipc::CapabilityBuilder::new(id)
        .remote(format!("http://127.0.0.1:{port}/*"))
        .window("main")
        .permission(permission.to_string());
    if let Err(error) = app.add_capability(capability) {
        log::warn!("keylatch-app: could not grant {permission} to the sidecar origin: {error}");
    }
}

/// NavigationPolicy decides whether a navigation should proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavigationPolicy {
    Allow,
    Block { reason: &'static str },
}

/// WebViewHost configures navigation policy for the main WebView window.
pub struct WebViewHost {
    active_port: AtomicU16,
}

impl WebViewHost {
    /// Create a new WebViewHost for the given sidecar port.
    pub fn new(active_port: u16) -> Self {
        Self {
            active_port: AtomicU16::new(active_port),
        }
    }

    pub fn set_port(&self, port: u16) {
        self.active_port.store(port, Ordering::Release);
    }

    /// The port of the sidecar the window shows, or 0 while there is none.
    pub fn active_port(&self) -> u16 {
        self.active_port.load(Ordering::Acquire)
    }

    /// Evaluate the navigation policy for a target URL.
    /// Allowed: http://127.0.0.1:<active_port>/* and bundled assets.
    /// Blocked: everything else.
    pub fn evaluate_navigation(&self, url: &str) -> NavigationPolicy {
        self.evaluate_for(url, cfg!(windows))
    }

    /// The policy for a platform. Only Windows serves the bundled pages from
    /// `http://tauri.localhost`, so that origin is allowed there and nowhere else.
    fn evaluate_for(&self, url: &str, windows: bool) -> NavigationPolicy {
        // Allow the bundled pages and assets. The window's first load is `tauri://localhost`
        // with no path at all: Tauri leaves the path off for index.html, and a non-special
        // scheme keeps it that way, so the bare origin is the start page itself.
        if url == "tauri://localhost" || url.starts_with("tauri://localhost/") {
            return NavigationPolicy::Allow;
        }

        match Url::parse(url) {
            Err(_) => NavigationPolicy::Block {
                reason: "malformed URL",
            },
            Ok(parsed) => {
                if windows
                    && parsed.scheme() == "http"
                    && parsed.host_str() == Some("tauri.localhost")
                    && matches!(parsed.path(), "/" | "/index.html" | "/error.html")
                    && parsed.port().is_none()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                {
                    return NavigationPolicy::Allow;
                }
                let scheme_ok = parsed.scheme() == "http";
                let host_ok = matches!(parsed.host_str(), Some("127.0.0.1"));
                let port = self.active_port.load(Ordering::Acquire);
                let port_ok = port != 0 && parsed.port() == Some(port);
                if scheme_ok
                    && host_ok
                    && port_ok
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                {
                    NavigationPolicy::Allow
                } else {
                    NavigationPolicy::Block {
                        reason: "navigation target is not localhost sidecar",
                    }
                }
            }
        }
    }
}

/// NavigationGuard is a helper that wraps the WebViewHost policy and logs
/// blocked navigations to the audit log.
pub struct NavigationGuard {
    host: Arc<WebViewHost>,
}

impl NavigationGuard {
    pub fn new(host: Arc<WebViewHost>) -> Self {
        Self { host }
    }

    /// Called for every navigation attempt. Returns true to allow, false to block.
    pub fn on_navigate(&self, url: &str) -> bool {
        match self.host.evaluate_navigation(url) {
            NavigationPolicy::Allow => true,
            NavigationPolicy::Block { reason } => {
                // Audit: log blocked navigation with HMAC'd target host
                // (never the raw URL which might contain session tokens).
                let hmac_of_host = self.hmac_host(url);
                log::warn!(
                    "webview_redirect_blocked: reason={reason} target_host_hmac={hmac_of_host}"
                );
                false
            }
        }
    }

    /// Compute an HMAC-SHA256 label for the host of url.
    /// Only the host is included — not the full URL (which may contain tokens).
    fn hmac_host(&self, url: &str) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        // Use a fixed label key for audit logging — the security value is
        // that credential material is never logged, not that the label is secret.
        let label_key = b"audit-label-key-v1";
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "<unknown>".to_string());
        let mut mac = Hmac::<Sha256>::new_from_slice(label_key).unwrap();
        mac.update(host.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(port: u16) -> WebViewHost {
        WebViewHost::new(port)
    }

    #[test]
    fn a_command_runs_only_for_the_sidecar_origin_of_the_main_window() {
        let ok = |label: &str, url: &str, port: u16| {
            origin_allowed(label, &Url::parse(url).unwrap(), port)
        };
        assert!(ok("main", "http://127.0.0.1:51842/approvals", 51842).is_ok());
        assert!(ok("main", "http://127.0.0.1:51842", 51842).is_ok());
        for (label, url, port) in [
            ("other", "http://127.0.0.1:51842/", 51842),
            ("main", "http://127.0.0.1:51842/", 0),
            ("main", "http://127.0.0.1:51843/", 51842),
            ("main", "http://127.0.0.1/", 51842),
            ("main", "https://127.0.0.1:51842/", 51842),
            ("main", "http://localhost:51842/", 51842),
            ("main", "http://user@127.0.0.1:51842/", 51842),
            ("main", "http://user:pw@127.0.0.1:51842/", 51842),
            ("main", "http://127.0.0.1.attacker.example:51842/", 51842),
            ("main", "tauri://localhost/index.html", 51842),
            ("main", "http://tauri.localhost/index.html", 51842),
        ] {
            assert!(ok(label, url, port).is_err(), "{label} {url} {port}");
        }
    }

    #[test]
    fn reports_the_active_port() {
        let h = host(0);
        assert_eq!(h.active_port(), 0);
        h.set_port(4000);
        assert_eq!(h.active_port(), 4000);
    }

    #[test]
    fn test_allow_localhost() {
        let h = host(51842);
        assert_eq!(
            h.evaluate_navigation("http://127.0.0.1:51842/"),
            NavigationPolicy::Allow
        );
        assert_eq!(
            h.evaluate_navigation("http://127.0.0.1:51842/approvals/123"),
            NavigationPolicy::Allow
        );
    }

    #[test]
    fn test_block_external() {
        let h = host(51842);
        assert!(matches!(
            h.evaluate_navigation("https://attacker.example/exfil"),
            NavigationPolicy::Block { .. }
        ));
    }

    #[test]
    fn test_block_redirect_to_external() {
        // SC14-17: server-initiated redirect to external host is blocked.
        let h = host(51842);
        assert!(matches!(
            h.evaluate_navigation("https://attacker.example/exfil?token=secret"),
            NavigationPolicy::Block { .. }
        ));
    }

    #[test]
    fn test_allow_error_page() {
        let h = host(51842);
        assert_eq!(
            h.evaluate_navigation("tauri://localhost/error.html"),
            NavigationPolicy::Allow
        );
    }

    const WINDOWS_ONLY: [&str; 3] = [
        "http://tauri.localhost/index.html",
        "http://tauri.localhost/",
        "http://tauri.localhost/error.html",
    ];

    #[test]
    fn the_tauri_localhost_origin_is_allowed_on_windows_only() {
        let h = host(0);
        for url in WINDOWS_ONLY {
            assert_eq!(h.evaluate_for(url, true), NavigationPolicy::Allow, "{url}");
            assert!(
                matches!(h.evaluate_for(url, false), NavigationPolicy::Block { .. }),
                "{url} must be blocked off Windows"
            );
        }
    }

    #[test]
    fn the_bundled_origin_is_allowed_everywhere() {
        let h = host(0);
        for windows in [false, true] {
            assert_eq!(
                h.evaluate_for("tauri://localhost/index.html", windows),
                NavigationPolicy::Allow
            );
        }
    }

    #[test]
    fn only_the_status_and_error_pages_of_tauri_localhost_are_allowed_on_windows() {
        let h = host(0);
        for url in [
            "http://tauri.localhost:8080/index.html",
            "http://tauri.localhost/assets/other.html",
            "http://user@tauri.localhost/index.html",
            "https://tauri.localhost.evil.test/index.html",
        ] {
            for windows in [false, true] {
                assert!(
                    matches!(h.evaluate_for(url, windows), NavigationPolicy::Block { .. }),
                    "{url} (windows: {windows})"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn this_platform_allows_the_windows_origin() {
        assert_eq!(
            host(0).evaluate_navigation("http://tauri.localhost/index.html"),
            NavigationPolicy::Allow
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn this_platform_blocks_the_windows_origin() {
        assert!(matches!(
            host(0).evaluate_navigation("http://tauri.localhost/index.html"),
            NavigationPolicy::Block { .. }
        ));
    }

    #[test]
    fn the_status_page_url_is_recognised_as_the_status_page() {
        for windows in [false, true] {
            let url = Url::parse(status_page_url(windows)).unwrap();
            assert!(is_status_page(&url));
            assert_eq!(
                host(0).evaluate_for(url.as_str(), windows),
                NavigationPolicy::Allow
            );
        }
        for other in [
            "http://127.0.0.1:41234/",
            "tauri://localhost/error.html",
            "tauri://localhost/assets/index.js",
            "http://tauri.localhost.evil.test/",
        ] {
            assert!(!is_status_page(&Url::parse(other).unwrap()), "{other}");
        }
    }

    /// Tauri opens the window on `tauri://localhost` with no path (it leaves index.html off),
    /// and `Url` keeps that form for a scheme that is not special. That first load comes
    /// before any sidecar port is known, so it must pass while the port is still 0.
    #[test]
    fn the_window_first_load_passes_before_the_sidecar_has_a_port() {
        let first = Url::parse("tauri://localhost").unwrap();
        assert_eq!(first.as_str(), "tauri://localhost");
        assert!(is_status_page(&first));
        assert_eq!(
            host(0).evaluate_for(first.as_str(), false),
            NavigationPolicy::Allow
        );
        assert!(NavigationGuard::new(Arc::new(host(0))).on_navigate(first.as_str()));
        // Only that exact origin: no other host, port, user or look-alike gets in with it.
        for other in [
            "tauri://localhost.evil.test",
            "tauri://localhost:8080",
            "tauri://user@localhost",
            "tauri://localhostx/",
            "http://localhost",
            "http://localhost:5173/",
        ] {
            assert!(
                matches!(
                    host(0).evaluate_for(other, false),
                    NavigationPolicy::Block { .. }
                ),
                "{other}"
            );
        }
    }

    #[test]
    fn test_block_wrong_port() {
        let h = host(51842);
        assert!(matches!(
            h.evaluate_navigation("http://127.0.0.1:9999/"),
            NavigationPolicy::Block { .. }
        ));
    }

    #[test]
    fn restart_revokes_old_origin_before_accepting_replacement() {
        let h = host(51842);
        h.set_port(0);
        for url in ["http://127.0.0.1:51842/", "http://127.0.0.1:0/"] {
            assert!(matches!(
                h.evaluate_navigation(url),
                NavigationPolicy::Block { .. }
            ));
        }
        h.set_port(51843);
        assert!(matches!(
            h.evaluate_navigation("http://127.0.0.1:51842/"),
            NavigationPolicy::Block { .. }
        ));
        assert_eq!(
            h.evaluate_navigation("http://127.0.0.1:51843/__bootstrap"),
            NavigationPolicy::Allow
        );
    }

    #[test]
    fn test_block_wrong_scheme_and_embedded_credentials() {
        let h = host(51842);
        for url in [
            "https://127.0.0.1:51842/",
            "http://user@127.0.0.1:51842/",
            "http://127.0.0.1.evil.test:51842/",
        ] {
            assert!(matches!(
                h.evaluate_navigation(url),
                NavigationPolicy::Block { .. }
            ));
        }
    }
}

// Required for HMAC in NavigationGuard.
use hex;
use hmac;
use sha2;
