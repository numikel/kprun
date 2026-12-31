//! stdio↔HTTP bridge for hosted MCP servers (`kprun mcp`).
//!
//! Invariants: stdout carries exclusively JSON-RPC frames; message bodies
//! pass through byte-for-byte; secrets never leave process memory.

pub mod legacy_sse;
pub mod sse;
pub mod streamable;

use std::io::{BufRead, Write};
use std::time::Duration;

use clap::ValueEnum;
use kprun_core::{KprunError, Result};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Transport {
    /// Detect per MCP spec: try Streamable HTTP, fall back to HTTP+SSE
    #[value(name = "auto")]
    Auto,
    /// Streamable HTTP (2025-03-26+) only
    #[value(name = "streamable-http")]
    Streamable,
    /// Deprecated HTTP+SSE (2024-11-05) only
    #[value(name = "sse")]
    LegacySse,
}

pub struct BridgeConfig {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub transport: Transport,
    pub timeout: Duration,
}

/// One MCP remote transport: drives the whole bridge lifetime given the
/// first stdin frame (always `initialize`) and the remaining stdin lines.
pub trait McpTransportImpl {
    fn run(
        &self,
        cfg: &BridgeConfig,
        first: String,
        lines: &mut dyn Iterator<Item = std::io::Result<String>>,
    ) -> Result<i32>;
}

/// Streamable HTTP only: 404/405 on initialize is a hard error (no fallback).
struct StreamableHttp;

/// Deprecated HTTP+SSE only.
struct LegacySse;

/// Spec-mandated detection: probe Streamable HTTP, fall back to HTTP+SSE
/// on 404/405 — a decorator around the streamable probe.
struct Auto;

impl McpTransportImpl for StreamableHttp {
    fn run(
        &self,
        cfg: &BridgeConfig,
        first: String,
        lines: &mut dyn Iterator<Item = std::io::Result<String>>,
    ) -> Result<i32> {
        match streamable::probe_and_run(cfg, first, lines)? {
            streamable::ProbeOutcome::Ran(code) => Ok(code),
            streamable::ProbeOutcome::FallbackToLegacy(status) => Err(KprunError::Other(format!(
                "server rejected streamable HTTP (status {status}); try --transport auto"
            ))),
        }
    }
}

impl McpTransportImpl for LegacySse {
    fn run(
        &self,
        cfg: &BridgeConfig,
        first: String,
        lines: &mut dyn Iterator<Item = std::io::Result<String>>,
    ) -> Result<i32> {
        eprintln!(
            "kprun mcp: HTTP+SSE transport is deprecated (MCP 2024-11-05) \
             and validated against mock servers only"
        );
        legacy_sse::run(cfg, first, lines)
    }
}

impl McpTransportImpl for Auto {
    fn run(
        &self,
        cfg: &BridgeConfig,
        first: String,
        lines: &mut dyn Iterator<Item = std::io::Result<String>>,
    ) -> Result<i32> {
        match streamable::probe_and_run(cfg, first.clone(), lines)? {
            streamable::ProbeOutcome::Ran(code) => Ok(code),
            streamable::ProbeOutcome::FallbackToLegacy(status) => {
                // MCP backwards compatibility: 404/405 on the
                // initialize POST → deprecated HTTP+SSE transport.
                eprintln!(
                    "kprun mcp: streamable HTTP rejected (HTTP {status}); \
                     falling back to deprecated HTTP+SSE (validated against mock servers only)"
                );
                legacy_sse::run(cfg, first, lines)
            }
        }
    }
}

/// The single registration point: a new transport adds one enum variant
/// above (with its CLI name) and one arm here.
fn select_transport(transport: Transport) -> &'static dyn McpTransportImpl {
    match transport {
        Transport::Auto => &Auto,
        Transport::Streamable => &StreamableHttp,
        Transport::LegacySse => &LegacySse,
    }
}

pub fn run_bridge(cfg: BridgeConfig) -> Result<i32> {
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    // `initialize` is always the first client message; EOF before it means
    // the client gave up — exit cleanly.
    let Some(first) = lines.next() else {
        return Ok(0);
    };
    let mut first = first?;
    // Dual-era clients (MCP 2026-07-28+) probe a stdio server with
    // `server/discover` before `initialize`. The bridge speaks the
    // initialize era, so it answers the probe locally with -32601 (spec:
    // any non-modern error marks a legacy server) and waits for the
    // `initialize` the client falls back to.
    while is_discover_probe(&first) {
        emit_rpc_error_with_code(&first, -32601, "Method not found");
        let Some(next) = lines.next() else {
            return Ok(0);
        };
        first = next?;
    }
    select_transport(cfg.transport).run(&cfg, first, &mut lines)
}

/// True for a `server/discover` request (it has an `id`; a notification
/// would need no answer and is not a probe).
fn is_discover_probe(frame: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(frame).is_ok_and(|v| {
        v.get("method").and_then(|m| m.as_str()) == Some("server/discover")
            && v.get("id").is_some_and(|id| !id.is_null())
    })
}

/// TLS roots from the OS certificate store, so corporate/internal CAs the
/// machine already trusts are trusted by the bridge's HTTP agents too.
pub(crate) fn platform_tls() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build()
}

/// Write one JSON-RPC frame to stdout, line-atomically (two threads may
/// write concurrently once the server→client GET stream exists).
pub(crate) fn write_frame(frame: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{frame}");
    let _ = lock.flush();
}

/// Emit a JSON-RPC -32603 error for a failed request. The frame copy is
/// parsed only to recover `id`; notifications (no id) get no response.
pub(crate) fn emit_rpc_error(frame: &str, message: &str) {
    emit_rpc_error_with_code(frame, -32603, message);
}

/// Build a JSON-RPC error frame string, returning `None` when the input is
/// malformed, lacks an `id`, or is a notification (`id: null`).
fn build_rpc_error_frame(frame: &str, code: i32, message: &str) -> Option<String> {
    let id = serde_json::from_str::<serde_json::Value>(frame)
        .ok()
        .and_then(|v| v.get("id").cloned())?;
    if id.is_null() {
        return None;
    }
    let error = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    });
    Some(error.to_string())
}

/// Same as `emit_rpc_error` with an explicit JSON-RPC error code.
pub(crate) fn emit_rpc_error_with_code(frame: &str, code: i32, message: &str) {
    if let Some(out) = build_rpc_error_frame(frame, code, message) {
        write_frame(&out);
    }
}

/// Redact a URL down to scheme + host: the resolved query string may carry
/// substituted vault secrets, so no error path may embed the full URL.
pub(crate) fn redact_url(url: &str) -> String {
    match url.find("://") {
        Some(i) => {
            let scheme = &url[..i];
            let rest = &url[i + 3..];
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            format!("{scheme}://{host}/…")
        }
        None => "<invalid-url>".to_string(),
    }
}

pub(crate) fn http_err(e: ureq::Error) -> KprunError {
    match e {
        // BadUri's Display embeds the full URI, which may contain
        // substituted secrets in the query string — never echo it.
        ureq::Error::BadUri(_) => {
            KprunError::Other("invalid request URI (redacted; check the URL template)".into())
        }
        other => KprunError::Other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::Duration;

    use super::{build_rpc_error_frame, http_err, is_discover_probe, platform_tls, redact_url};

    #[test]
    fn discover_probe_detected_only_for_requests() {
        assert!(is_discover_probe(
            r#"{"jsonrpc":"2.0","id":0,"method":"server/discover","params":{}}"#
        ));
        // Notification (no id) and other methods are not probes.
        assert!(!is_discover_probe(
            r#"{"jsonrpc":"2.0","method":"server/discover"}"#
        ));
        assert!(!is_discover_probe(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#
        ));
        assert!(!is_discover_probe("not json"));
    }

    #[test]
    fn build_rpc_error_frame_handles_id_variants_and_escaping() {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-\"1\"\\ł",
            "method": "initialize"
        })
        .to_string();
        let message = "boom \"quoted\" \n line";
        let out = build_rpc_error_frame(&req, -32603, message).expect("expected error frame");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("output must be valid JSON");
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "req-\"1\"\\ł");
        assert_eq!(parsed["error"]["code"], -32603);
        assert_eq!(parsed["error"]["message"], message);

        // id: null, missing id (notification), and malformed JSON return None.
        assert!(build_rpc_error_frame(r#"{"jsonrpc":"2.0","id":null}"#, -32603, "err").is_none());
        assert!(
            build_rpc_error_frame(r#"{"jsonrpc":"2.0","method":"ping"}"#, -32603, "err").is_none()
        );
        assert!(build_rpc_error_frame("{not-json", -32603, "err").is_none());
    }

    #[test]
    fn redact_url_keeps_scheme_and_host_only() {
        assert_eq!(
            redact_url("https://api.example.com/mcp/?key=SECRET_VALUE"),
            "https://api.example.com/…"
        );
        assert_eq!(
            redact_url("http://127.0.0.1:8080/x?token=SECRET"),
            "http://127.0.0.1:8080/…"
        );
    }

    #[test]
    fn redact_url_handles_missing_scheme() {
        assert_eq!(redact_url("no-scheme/path?x=SECRET"), "<invalid-url>");
    }

    #[test]
    fn http_err_redacts_bad_uri_secrets() {
        let err = http_err(ureq::Error::BadUri(
            "https://example.test/mcp?token=SUPER_SECRET".into(),
        ));
        let msg = err.to_string();
        assert!(!msg.contains("SUPER_SECRET"), "secret leaked: {msg}");
        assert!(msg.contains("redacted"), "unexpected message: {msg}");
    }

    /// Characterization test pinning `platform_tls()` across TLS/crypto
    /// provider transitions (`ring` -> `aws-lc-rs`, `rustls-platform-verifier`):
    /// the configured agent must initialize its crypto provider and transmit a
    /// TLS ClientHello record (`0x16 0x03 ...`) without panicking or failing
    /// with a missing-provider error.
    #[test]
    fn platform_tls_initializes_provider_and_sends_client_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut prefix = [0u8; 2];
            let n = stream.read(&mut prefix).unwrap();
            (n, prefix)
        });

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(platform_tls())
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into();
        let err = agent
            .get(&format!("https://{addr}/"))
            .call()
            .expect_err("mock listener closes without TLS ServerHello");
        let msg = err.to_string();
        assert!(
            !msg.to_ascii_lowercase().contains("provider"),
            "TLS crypto provider failed to initialize: {msg}"
        );

        let (n, prefix) = server.join().unwrap();
        assert_eq!(n, 2, "expected TLS ClientHello bytes on wire");
        // TLS record header: 0x16 = Handshake, 0x03 = SSL/TLS major version 3.
        assert_eq!(prefix, [0x16, 0x03], "expected TLS Handshake record");
    }
}
