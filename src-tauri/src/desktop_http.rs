use std::io::Read;
use std::time::Duration;

use serde::de::DeserializeOwned;
use url::Url;

use crate::session::bootstrap_url;

pub const SESSION_EXPIRED: &str = "approval session expired";

/// The header that carries the session proof the bootstrap exchange returns.
pub const PROOF_HEADER: &str = "X-Keylatch-Proof";

/// A separate native session; never reads the WebView cookie jar.
pub struct DesktopHttp {
    agent: ureq::Agent,
    origin: Url,
    cookie: String,
    proof: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    proof: String,
}

impl DesktopHttp {
    pub fn connect(base: &str, token: &str) -> Result<Self, &'static str> {
        let bootstrap = bootstrap_url(base).map_err(|_| "invalid sidecar origin")?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .try_proxy_from_env(false)
            .timeout(Duration::from_secs(5))
            .build();
        let response = agent
            .post(bootstrap.as_str())
            .send_json(serde_json::json!({"token": token}))
            .map_err(|_| "native session exchange failed")?;
        if response.status() != 200 {
            return Err("native session exchange refused");
        }
        let mut cookies = response
            .all("set-cookie")
            .into_iter()
            .filter_map(|header| header.split(';').next())
            .filter(|value| value.starts_with("kl_session="));
        let cookie = cookies
            .next()
            .ok_or("missing native session cookie")?
            .to_string();
        let value = cookie.strip_prefix("kl_session=").unwrap_or("");
        if value.len() != 32
            || !value.bytes().all(|b| b.is_ascii_hexdigit())
            || cookies.next().is_some()
        {
            return Err("invalid native session cookie");
        }
        let mut body = Vec::new();
        response
            .into_reader()
            .take(1025)
            .read_to_end(&mut body)
            .map_err(|_| "native session exchange unreadable")?;
        let exchange: Exchange =
            serde_json::from_slice(&body).map_err(|_| "missing native session proof")?;
        if exchange.proof.len() != 64
            || !exchange
                .proof
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid native session proof");
        }
        let mut origin = bootstrap;
        origin.set_path("/");
        Ok(Self {
            agent,
            origin,
            cookie,
            proof: exchange.proof,
        })
    }

    /// The pending and decided approval requests the broker holds.
    pub fn approvals<T: DeserializeOwned>(&self) -> Result<T, &'static str> {
        self.get_json("/api/approvals", &APPROVAL_MESSAGES)
    }

    /// The sidecar's status: the broker, the gateway and the last error.
    pub fn status<T: DeserializeOwned>(&self) -> Result<T, &'static str> {
        self.get_json("/api/status", &STATUS_MESSAGES)
    }

    fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        messages: &Messages,
    ) -> Result<T, &'static str> {
        let mut url = self.origin.clone();
        url.set_path(path);
        let response = self
            .agent
            .get(url.as_str())
            .set("Cookie", &self.cookie)
            .set(PROOF_HEADER, &self.proof)
            .call()
            .map_err(|error| match error {
                ureq::Error::Status(401, _) => SESSION_EXPIRED,
                _ => messages.failed,
            })?;
        if response.status() != 200 {
            return Err(messages.refused);
        }
        let mut body = Vec::new();
        response
            .into_reader()
            .take(1_048_577)
            .read_to_end(&mut body)
            .map_err(|_| messages.read_failed)?;
        if body.len() > 1_048_576 {
            return Err(messages.too_large);
        }
        serde_json::from_slice(&body).map_err(|_| messages.invalid)
    }
}

/// What a failed read says, so a log line names the call that failed.
struct Messages {
    failed: &'static str,
    refused: &'static str,
    read_failed: &'static str,
    too_large: &'static str,
    invalid: &'static str,
}

const APPROVAL_MESSAGES: Messages = Messages {
    failed: "approval poll failed",
    refused: "approval poll refused",
    read_failed: "approval response read failed",
    too_large: "approval response too large",
    invalid: "invalid approval response",
};

const STATUS_MESSAGES: Messages = Messages {
    failed: "status poll failed",
    refused: "status poll refused",
    read_failed: "status response read failed",
    too_large: "status response too large",
    invalid: "invalid status response",
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    fn serve(responses: Vec<String>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request = String::new();
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        assert_ne!(
                            reader.read_line(&mut line).unwrap(),
                            0,
                            "request ended before headers"
                        );
                        if let Some(value) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = value.trim().parse::<usize>().unwrap();
                        }
                        request.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    request.push_str(std::str::from_utf8(&body).unwrap());
                    stream.write_all(response.as_bytes()).unwrap();
                    request
                })
                .collect()
        });
        (base, thread)
    }

    const PROOF: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The answer the server gives a good exchange: the cookie and the proof.
    fn exchange(cookie: &str) -> String {
        exchange_with(cookie, &format!("{{\"proof\":\"{PROOF}\"}}"))
    }

    fn exchange_with(cookie: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nSet-Cookie: kl_session={cookie}; HttpOnly; SameSite=Strict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn exchanges_body_token_and_authenticates_poll() {
        let cookie = "0123456789abcdef0123456789abcdef";
        let (base, server) = serve(vec![
            exchange(cookie),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]".into(),
        ]);
        let client = DesktopHttp::connect(&base, "one-use-token").unwrap();
        assert!(client
            .approvals::<Vec<serde_json::Value>>()
            .unwrap()
            .is_empty());
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("POST /__bootstrap HTTP/1.1\r\n"));
        assert!(requests[0].ends_with("{\"token\":\"one-use-token\"}"));
        assert!(requests[1].starts_with("GET /api/approvals HTTP/1.1\r\n"));
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains(&format!("cookie: kl_session={cookie}\r\n")));
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains(&format!("x-keylatch-proof: {PROOF}\r\n")));
        assert!(!requests[1].contains("one-use-token"));
    }

    #[test]
    fn rejects_redirects_and_invalid_cookies() {
        let cookie = "0123456789abcdef0123456789abcdef";
        for response in [
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            exchange("invalid"),
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            // A cookie with no proof is not a session this client can use.
            format!("HTTP/1.1 204 No Content\r\nSet-Cookie: kl_session={cookie}\r\nConnection: close\r\n\r\n"),
            exchange_with(cookie, ""),
            exchange_with(cookie, "{\"proof\":\"short\"}"),
            exchange_with(cookie, &format!("{{\"proof\":\"{}\"}}", PROOF.to_uppercase())),
            exchange_with(cookie, &format!("{{\"proof\":\"{PROOF}\",\"extra\":1}}")),
        ] {
            let (base, server) = serve(vec![response]);
            assert!(DesktopHttp::connect(&base, "token").is_err());
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn polling_rejects_redirects_malformed_and_oversized_responses() {
        let oversized = "x".repeat(1_048_577);
        for (response, expected) in [
            ("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(), SESSION_EXPIRED),
            ("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(), "approval poll failed"),
            ("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(), "approval poll refused"),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(), "invalid approval response"),
            (format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}", oversized.len()), "approval response too large"),
        ] {
            let (base, server) = serve(vec![
                exchange("0123456789abcdef0123456789abcdef"), response,
            ]);
            let client = DesktopHttp::connect(&base, "token").unwrap();
            assert_eq!(client.approvals::<Vec<serde_json::Value>>().unwrap_err(), expected);
            assert_eq!(server.join().unwrap().len(), 2);
        }
    }

    #[test]
    fn status_poll_uses_the_native_session_and_reads_its_own_errors() {
        let cookie = "0123456789abcdef0123456789abcdef";
        let (base, server) = serve(vec![
            exchange(cookie),
            "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                .into(),
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .into(),
        ]);
        let client = DesktopHttp::connect(&base, "token").unwrap();
        let ok: serde_json::Value = client.status().unwrap();
        assert_eq!(ok["ok"], true);
        assert_eq!(
            client.status::<serde_json::Value>().unwrap_err(),
            SESSION_EXPIRED
        );
        assert_eq!(
            client.status::<serde_json::Value>().unwrap_err(),
            "status poll failed"
        );
        let requests = server.join().unwrap();
        assert!(requests[1].starts_with("GET /api/status HTTP/1.1\r\n"));
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains(&format!("cookie: kl_session={cookie}\r\n")));
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains(&format!("x-keylatch-proof: {PROOF}\r\n")));
    }
}
