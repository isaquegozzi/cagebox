use crate::domain::{
    DomainRule, is_blocked_ip, parse_domain_allowlist_with_options, validate_hostname,
};
use crate::error::PolicyError;
use crate::schema::NetworkSection;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADERS: usize = 64;
const MAX_PLAIN_HTTP_BODY_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB cap for opted-in plain HTTP

/// Proxy enforcement outcome logged to the Flight Recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDecision {
    Allow,
    Deny,
}

/// Structured network event emitted by the Egress Proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEvent {
    pub ts: String,
    pub decision: ProxyDecision,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub resolved_ip: Option<String>,
    pub status_code: u16,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub reason: String,
}

/// Callback sink for receiving structured `ProxyEvent` records (e.g. Flight Recorder SQLite).
pub type ProxyEventSink = Arc<dyn Fn(ProxyEvent) + Send + Sync>;

/// Pluggable DNS resolver so tests can deterministically simulate DNS rebinding and SSRF (`EXP-005`/`EXP-006`).
pub trait DnsResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// Default host-side OS DNS resolver.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        Ok(addrs)
    }
}

struct ProxyConfig {
    rules: Vec<DomainRule>,
    allow_ports: Vec<u16>,
    allow_plain_http: bool,
    allow_ip_literals: bool,
    block_private_ips: bool,
    max_connections: usize,
    max_header_bytes: usize,
    header_timeout: Duration,
    connect_timeout: Duration,
    resolver: Arc<dyn DnsResolver>,
    sink: Option<ProxyEventSink>,
}

struct ActiveTracker {
    count: Mutex<usize>,
    cvar: Condvar,
}

impl ActiveTracker {
    fn new() -> Self {
        Self {
            count: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn try_acquire(&self, max: usize) -> bool {
        let mut guard = self.count.lock().unwrap_or_else(|e| e.into_inner());
        if *guard >= max {
            return false;
        }
        *guard += 1;
        true
    }

    fn release(&self) {
        let mut guard = self.count.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            self.cvar.notify_all();
        }
    }

    fn wait_idle(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut guard = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *guard > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (g, res) = self
                .cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
            if res.timed_out() {
                break;
            }
        }
    }
}

struct ActiveGuard(Arc<ActiveTracker>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Pure-Rust fail-closed HTTP `CONNECT` domain-allowlist egress proxy.
pub struct EgressProxy {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    tracker: Arc<ActiveTracker>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Binds a new proxy listener on `127.0.0.1:0` (IPv4 loopback only — avoids `[::1]` collision).
    pub fn bind_loopback(
        network: &NetworkSection,
        sink: Option<ProxyEventSink>,
    ) -> Result<Self, PolicyError> {
        Self::bind_loopback_with_resolver(network, Arc::new(SystemDnsResolver), sink)
    }

    /// Binds on `127.0.0.1:0` with a custom `DnsResolver` (used in Exploit-TDD tests).
    pub fn bind_loopback_with_resolver(
        network: &NetworkSection,
        resolver: Arc<dyn DnsResolver>,
        sink: Option<ProxyEventSink>,
    ) -> Result<Self, PolicyError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| PolicyError::Proxy(format!("bind 127.0.0.1:0: {e}")))?;
        Self::from_listener_with_resolver(listener, network, resolver, sink)
    }

    /// Runs the egress proxy on a pre-bound `TcpListener` (including a listener FD transferred
    /// from Linux Tier 1 `CLONE_NEWNET` via `SCM_RIGHTS`).
    pub fn from_listener(
        listener: TcpListener,
        network: &NetworkSection,
        sink: Option<ProxyEventSink>,
    ) -> Result<Self, PolicyError> {
        Self::from_listener_with_resolver(listener, network, Arc::new(SystemDnsResolver), sink)
    }

    pub fn from_listener_with_resolver(
        listener: TcpListener,
        network: &NetworkSection,
        resolver: Arc<dyn DnsResolver>,
        sink: Option<ProxyEventSink>,
    ) -> Result<Self, PolicyError> {
        let rules =
            parse_domain_allowlist_with_options(&network.allow_domains, network.allow_ip_literals)?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| PolicyError::Proxy(format!("local_addr: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| PolicyError::Proxy(format!("set_nonblocking: {e}")))?;

        let cfg = Arc::new(ProxyConfig {
            rules,
            allow_ports: network.allow_ports.clone(),
            allow_plain_http: network.allow_plain_http,
            allow_ip_literals: network.allow_ip_literals,
            block_private_ips: network.block_private_ips,
            max_connections: network.max_connections.max(1),
            max_header_bytes: network.max_header_bytes.max(256),
            header_timeout: Duration::from_secs(network.header_timeout_secs.max(1)),
            connect_timeout: Duration::from_secs(network.connect_timeout_secs.max(1)),
            resolver,
            sink,
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let tracker = Arc::new(ActiveTracker::new());
        let shutdown_clone = Arc::clone(&shutdown);
        let tracker_clone = Arc::clone(&tracker);

        let handle = thread::Builder::new()
            .name("cagebox-egress-proxy".into())
            .spawn(move || {
                accept_loop(listener, cfg, shutdown_clone, tracker_clone);
            })
            .map_err(|e| PolicyError::Proxy(format!("spawn accept loop: {e}")))?;

        Ok(Self {
            local_addr,
            shutdown,
            tracker,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Gracefully stops accepting new connections and waits briefly for in-flight workers
    /// to finish emitting audit events (`HIGH-02`).
    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.tracker.wait_idle(Duration::from_secs(2));
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(
    listener: TcpListener,
    cfg: Arc<ProxyConfig>,
    shutdown: Arc<AtomicBool>,
    tracker: Arc<ActiveTracker>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                let _ = stream.set_nonblocking(false);
                if !tracker.try_acquire(cfg.max_connections) {
                    let _ = send_http_error(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "CageBox: max concurrent proxy connections reached",
                    );
                    continue;
                }

                let cfg_c = Arc::clone(&cfg);
                let tracker_c = Arc::clone(&tracker);
                let spawn_res = thread::Builder::new()
                    .name("cagebox-proxy-conn".into())
                    .spawn(move || {
                        let _guard = ActiveGuard(tracker_c);
                        handle_client(stream, &cfg_c);
                    });
                if spawn_res.is_err() {
                    tracker.release();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[derive(Debug)]
struct ParsedRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    has_transfer_encoding: bool,
    content_length: Option<u64>,
}

enum ParseError {
    Timeout,
    TooLarge(&'static str),
    BadRequest(&'static str),
    Closed,
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
    max_header_bytes: usize,
    deadline: Instant,
) -> Result<ParsedRequest, ParseError> {
    let mut total_bytes = 0usize;
    let mut lines: Vec<String> = Vec::new();

    loop {
        let mut buf = Vec::new();
        let n = read_line_capped(
            reader,
            &mut buf,
            max_header_bytes.saturating_sub(total_bytes),
            deadline,
        )?;
        if n == 0 {
            if lines.is_empty() {
                return Err(ParseError::Closed);
            }
            return Err(ParseError::BadRequest(
                "unexpected EOF before header terminator",
            ));
        }
        total_bytes += n;
        if total_bytes > max_header_bytes {
            return Err(ParseError::TooLarge("HTTP headers exceed max_header_bytes"));
        }

        // Strict CRLF framing (RFC 9112): reject bare LF without CR and bare CR (anti-smuggling)
        if !buf.ends_with(b"\r\n") {
            if buf.ends_with(b"\n") {
                return Err(ParseError::BadRequest(
                    "bare LF without CRLF is forbidden (anti-smuggling)",
                ));
            }
            return Err(ParseError::TooLarge("header line exceeds cap"));
        }
        let line_bytes = &buf[..buf.len() - 2];
        if line_bytes
            .iter()
            .any(|&b| b == b'\r' || b == 0 || b == 0x7f || (b < 0x20 && b != b'\t'))
        {
            return Err(ParseError::BadRequest(
                "forbidden control byte in HTTP header",
            ));
        }
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| ParseError::BadRequest("non-UTF8 HTTP header"))?
            .to_string();

        if line.is_empty() {
            if lines.is_empty() {
                return Err(ParseError::BadRequest("empty request line"));
            }
            break;
        }
        lines.push(line);
        if lines.len() > MAX_HEADERS + 1 {
            return Err(ParseError::TooLarge("too many HTTP headers"));
        }
    }

    // Request line must not contain tabs or extra spaces
    if lines[0].contains('\t') {
        return Err(ParseError::BadRequest("tab forbidden in request line"));
    }
    let mut req_parts = lines[0].split(' ');
    let method = req_parts
        .next()
        .ok_or(ParseError::BadRequest("missing HTTP method"))?
        .to_string();
    let target = req_parts
        .next()
        .ok_or(ParseError::BadRequest("missing request target"))?
        .to_string();
    let version = req_parts
        .next()
        .ok_or(ParseError::BadRequest("missing HTTP version"))?
        .to_string();
    if req_parts.next().is_some() {
        return Err(ParseError::BadRequest("malformed HTTP request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::BadRequest("unsupported HTTP version"));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ParseError::BadRequest("invalid HTTP method"));
    }

    let mut headers = Vec::with_capacity(lines.len().saturating_sub(1));
    let mut has_te = false;
    let mut cl_count = 0usize;
    let mut parsed_cl: Option<u64> = None;
    let mut host_count = 0usize;

    for raw_hdr in &lines[1..] {
        if raw_hdr.starts_with(' ') || raw_hdr.starts_with('\t') {
            return Err(ParseError::BadRequest(
                "obs-fold header continuation forbidden",
            ));
        }
        let (name, val) = raw_hdr
            .split_once(':')
            .ok_or(ParseError::BadRequest("malformed header missing ':'"))?;
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || !b.is_ascii_graphic())
        {
            return Err(ParseError::BadRequest(
                "invalid header name (whitespace/control)",
            ));
        }
        let val_trimmed = val.trim().to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            has_te = true;
        } else if lower == "content-length" {
            cl_count += 1;
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::BadRequest(
                    "invalid Content-Length (must be non-negative ASCII digits)",
                ));
            }
            parsed_cl = Some(
                val_trimmed
                    .parse::<u64>()
                    .map_err(|_| ParseError::BadRequest("Content-Length overflow"))?,
            );
        } else if lower == "host" {
            host_count += 1;
        }
        headers.push((name.to_string(), val_trimmed));
    }

    if (has_te && cl_count > 0) || cl_count > 1 || host_count > 1 {
        return Err(ParseError::BadRequest(
            "ambiguous Content-Length / Transfer-Encoding / Host headers (anti-smuggling)",
        ));
    }

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
        has_transfer_encoding: has_te,
        content_length: parsed_cl,
    })
}

fn read_line_capped(
    reader: &mut BufReader<TcpStream>,
    out: &mut Vec<u8>,
    cap: usize,
    deadline: Instant,
) -> Result<usize, ParseError> {
    let mut total = 0usize;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ParseError::Timeout);
        };
        let _ = reader.get_ref().set_read_timeout(Some(remaining));

        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(ParseError::Timeout);
            }
            Err(_) => return Err(ParseError::Closed),
        };
        if available.is_empty() {
            return Ok(total);
        }
        let (consume, done) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if total + consume > cap {
            return Err(ParseError::TooLarge("HTTP header size limit exceeded"));
        }
        out.extend_from_slice(&available[..consume]);
        reader.consume(consume);
        total += consume;
        if done {
            return Ok(total);
        }
    }
}

fn handle_client(stream: TcpStream, cfg: &ProxyConfig) {
    let deadline = Instant::now() + cfg.header_timeout;
    let _ = stream.set_read_timeout(Some(cfg.header_timeout));
    let _ = stream.set_write_timeout(Some(cfg.header_timeout));

    let mut reader = BufReader::new(stream);
    let req = match read_http_request(&mut reader, cfg.max_header_bytes, deadline) {
        Ok(r) => r,
        Err(ParseError::Closed) => return,
        Err(ParseError::Timeout) => {
            let mut s = reader.into_inner();
            let _ = send_http_error(
                &mut s,
                408,
                "Request Timeout",
                "CageBox: header read timeout (anti-slowloris)",
            );
            return;
        }
        Err(ParseError::TooLarge(msg)) => {
            let mut s = reader.into_inner();
            let _ = send_http_error(&mut s, 431, "Request Header Fields Too Large", msg);
            return;
        }
        Err(ParseError::BadRequest(msg)) => {
            emit_event(
                cfg,
                ProxyDecision::Deny,
                "INVALID",
                "",
                0,
                None,
                400,
                0,
                0,
                msg,
            );
            let mut s = reader.into_inner();
            let _ = send_http_error(&mut s, 400, "Bad Request", msg);
            return;
        }
    };

    if req.method == "CONNECT" {
        handle_connect(reader, req, cfg);
    } else {
        handle_plain_http(reader, req, cfg);
    }
}

fn handle_connect(reader: BufReader<TcpStream>, req: ParsedRequest, cfg: &ProxyConfig) {
    // Reject CONNECT with Transfer-Encoding, Content-Length, or unexpected pipelined pre-200 bytes (`HIGH-01`)
    if req.has_transfer_encoding || req.content_length.is_some() || !reader.buffer().is_empty() {
        let reason =
            "CONNECT must not include body, Content-Length, Transfer-Encoding, or pipelined bytes";
        emit_event(
            cfg,
            ProxyDecision::Deny,
            "CONNECT",
            &req.target,
            0,
            None,
            400,
            0,
            0,
            reason,
        );
        let mut client = reader.into_inner();
        let _ = send_http_error(&mut client, 400, "Bad Request", reason);
        return;
    }

    let mut client = reader.into_inner();
    let (host, port) = match parse_authority(&req.target, None) {
        Ok(hp) => hp,
        Err(msg) => {
            emit_event(
                cfg,
                ProxyDecision::Deny,
                "CONNECT",
                &req.target,
                0,
                None,
                400,
                0,
                0,
                &msg,
            );
            let _ = send_http_error(&mut client, 400, "Bad Request", &msg);
            return;
        }
    };

    // If Host header is present on CONNECT, it must match the CONNECT target authority (`HIGH-01`)
    if let Some((_, host_hdr)) = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        match parse_authority(host_hdr, Some(port)) {
            Ok((hdr_host, hdr_port))
                if hdr_host.eq_ignore_ascii_case(&host) && hdr_port == port => {}
            _ => {
                let reason = "Host header does not match CONNECT authority";
                emit_event(
                    cfg,
                    ProxyDecision::Deny,
                    "CONNECT",
                    &host,
                    port,
                    None,
                    400,
                    0,
                    0,
                    reason,
                );
                let _ = send_http_error(&mut client, 400, "Bad Request", reason);
                return;
            }
        }
    }

    let target_addr = match authorize_and_resolve(&host, port, cfg) {
        Ok(addr) => addr,
        Err((status, reason)) => {
            emit_event(
                cfg,
                ProxyDecision::Deny,
                "CONNECT",
                &host,
                port,
                None,
                status,
                0,
                0,
                &reason,
            );
            let phrase = status_phrase(status);
            let _ = send_http_error(&mut client, status, phrase, &reason);
            return;
        }
    };

    // Connect directly to the already-validated IP address (eliminates DNS rebinding TOCTOU!)
    let upstream = match TcpStream::connect_timeout(&target_addr, cfg.connect_timeout) {
        Ok(s) => s,
        Err(e) => {
            let reason = format!("upstream connect failed: {e}");
            emit_event(
                cfg,
                ProxyDecision::Deny,
                "CONNECT",
                &host,
                port,
                Some(target_addr.ip().to_string()),
                502,
                0,
                0,
                &reason,
            );
            let _ = send_http_error(&mut client, 502, "Bad Gateway", &reason);
            return;
        }
    };

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.flush();

    let (bytes_tx, bytes_rx) = tunnel_bidirectional(client, upstream);
    emit_event(
        cfg,
        ProxyDecision::Allow,
        "CONNECT",
        &host,
        port,
        Some(target_addr.ip().to_string()),
        200,
        bytes_tx,
        bytes_rx,
        "allowed by domain policy",
    );
}

fn handle_plain_http(mut reader: BufReader<TcpStream>, req: ParsedRequest, cfg: &ProxyConfig) {
    if !cfg.allow_plain_http {
        let reason = "CageBox: plain HTTP disabled by policy (use HTTPS CONNECT)";
        emit_event(
            cfg,
            ProxyDecision::Deny,
            &req.method,
            &req.target,
            0,
            None,
            403,
            0,
            0,
            reason,
        );
        let mut client = reader.into_inner();
        let _ = send_http_error(&mut client, 403, "Forbidden", reason);
        return;
    }

    if req.has_transfer_encoding {
        let reason = "CageBox: Transfer-Encoding is forbidden in plain HTTP proxy mode";
        emit_event(
            cfg,
            ProxyDecision::Deny,
            &req.method,
            &req.target,
            0,
            None,
            400,
            0,
            0,
            reason,
        );
        let mut client = reader.into_inner();
        let _ = send_http_error(&mut client, 400, "Bad Request", reason);
        return;
    }

    if let Some(len) = req.content_length
        && len > MAX_PLAIN_HTTP_BODY_BYTES
    {
        let reason = "CageBox: plain HTTP body exceeds max limit";
        emit_event(
            cfg,
            ProxyDecision::Deny,
            &req.method,
            &req.target,
            0,
            None,
            413,
            0,
            0,
            reason,
        );
        let mut client = reader.into_inner();
        let _ = send_http_error(&mut client, 413, "Payload Too Large", reason);
        return;
    }

    let (host, port, origin_path) = match parse_http_absolute_uri(&req.target) {
        Ok(v) => v,
        Err(msg) => {
            emit_event(
                cfg,
                ProxyDecision::Deny,
                &req.method,
                &req.target,
                0,
                None,
                400,
                0,
                0,
                &msg,
            );
            let mut client = reader.into_inner();
            let _ = send_http_error(&mut client, 400, "Bad Request", &msg);
            return;
        }
    };

    // HTTP/1.1 requires a Host header, and it MUST match the URI authority (`HIGH-01`)
    let host_hdr = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());
    if req.version == "HTTP/1.1" && host_hdr.is_none() {
        let reason = "HTTP/1.1 request missing required Host header";
        emit_event(
            cfg,
            ProxyDecision::Deny,
            &req.method,
            &host,
            port,
            None,
            400,
            0,
            0,
            reason,
        );
        let mut client = reader.into_inner();
        let _ = send_http_error(&mut client, 400, "Bad Request", reason);
        return;
    }
    if let Some(host_hdr) = host_hdr {
        match parse_authority(host_hdr, Some(port)) {
            Ok((hdr_host, hdr_port))
                if hdr_host.eq_ignore_ascii_case(&host) && hdr_port == port => {}
            _ => {
                let reason = "Host header does not match request URI authority";
                emit_event(
                    cfg,
                    ProxyDecision::Deny,
                    &req.method,
                    &host,
                    port,
                    None,
                    400,
                    0,
                    0,
                    reason,
                );
                let mut client = reader.into_inner();
                let _ = send_http_error(&mut client, 400, "Bad Request", reason);
                return;
            }
        }
    }

    let target_addr = match authorize_and_resolve(&host, port, cfg) {
        Ok(addr) => addr,
        Err((status, reason)) => {
            emit_event(
                cfg,
                ProxyDecision::Deny,
                &req.method,
                &host,
                port,
                None,
                status,
                0,
                0,
                &reason,
            );
            let mut client = reader.into_inner();
            let _ = send_http_error(&mut client, status, status_phrase(status), &reason);
            return;
        }
    };

    let mut upstream = match TcpStream::connect_timeout(&target_addr, cfg.connect_timeout) {
        Ok(s) => s,
        Err(e) => {
            let reason = format!("upstream connect failed: {e}");
            emit_event(
                cfg,
                ProxyDecision::Deny,
                &req.method,
                &host,
                port,
                Some(target_addr.ip().to_string()),
                502,
                0,
                0,
                &reason,
            );
            let mut client = reader.into_inner();
            let _ = send_http_error(&mut client, 502, "Bad Gateway", &reason);
            return;
        }
    };
    let io_timeout = cfg.connect_timeout.max(Duration::from_secs(30));
    let _ = upstream.set_read_timeout(Some(io_timeout));
    let _ = upstream.set_write_timeout(Some(io_timeout));

    // RFC 9110 §7.6.1: strip any headers named in `Connection:` as well as standard hop-by-hop headers
    let mut hop_by_hop: BTreeSet<String> = [
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    hop_by_hop.insert(t);
                }
            }
        }
    }

    let mut forward = format!("{} {} {}\r\n", req.method, origin_path, req.version);
    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if hop_by_hop.contains(&lower) {
            continue;
        }
        forward.push_str(&format!("{k}: {v}\r\n"));
    }
    forward.push_str("Connection: close\r\n\r\n");

    let mut bytes_tx = forward.len() as u64;
    if upstream.write_all(forward.as_bytes()).is_err() {
        return;
    }

    if let Some(len) = req.content_length
        && len > 0
    {
        let mut limited = (&mut reader).take(len);
        if let Ok(copied) = io::copy(&mut limited, &mut upstream) {
            bytes_tx += copied;
        }
    }
    let _ = upstream.flush();

    let mut client = reader.into_inner();
    let bytes_rx = io::copy(&mut upstream, &mut client).unwrap_or(0);
    let _ = client.flush();

    emit_event(
        cfg,
        ProxyDecision::Allow,
        &req.method,
        &host,
        port,
        Some(target_addr.ip().to_string()),
        200,
        bytes_tx,
        bytes_rx,
        "allowed plain HTTP (Connection: close)",
    );
}

fn authorize_and_resolve(
    raw_host: &str,
    port: u16,
    cfg: &ProxyConfig,
) -> Result<SocketAddr, (u16, String)> {
    if !cfg.allow_ports.contains(&port) {
        return Err((
            403,
            format!("CageBox: destination port {port} is not in allow_ports"),
        ));
    }

    let normalized = validate_hostname(raw_host, cfg.allow_ip_literals)
        .map_err(|e| (403, format!("CageBox: invalid host '{raw_host}': {e}")))?;

    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if cfg.block_private_ips && is_blocked_ip(ip) {
            return Err((
                403,
                format!("CageBox: SSRF blocked private/reserved IP '{ip}'"),
            ));
        }
        if !cfg.rules.iter().any(|r| r.matches(&normalized)) {
            return Err((
                403,
                format!("CageBox: IP '{normalized}' is not in network.allow_domains"),
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }

    if !cfg.rules.iter().any(|r| r.matches(&normalized)) {
        return Err((
            403,
            format!("CageBox: domain '{normalized}' is not in network.allow_domains"),
        ));
    }

    let resolved = cfg.resolver.resolve(&normalized, port).map_err(|e| {
        (
            502,
            format!("CageBox: DNS resolution failed for '{normalized}': {e}"),
        )
    })?;

    if resolved.is_empty() {
        return Err((
            502,
            format!("CageBox: DNS returned no addresses for '{normalized}'"),
        ));
    }

    if cfg.block_private_ips {
        for addr in &resolved {
            if is_blocked_ip(addr.ip()) {
                return Err((
                    403,
                    format!(
                        "CageBox: SSRF/DNS-rebinding blocked private/reserved resolved IP '{}' for '{normalized}'",
                        addr.ip()
                    ),
                ));
            }
        }
    }

    Ok(resolved[0])
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    if authority.is_empty() || authority.contains('@') || authority.contains('/') {
        return Err("invalid authority (empty, userinfo '@', or path '/')".into());
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_part, after) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed IPv6 bracket".to_string())?;
        if ip_part.contains('%') {
            return Err("IPv6 zone ID '%' is forbidden".into());
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "invalid port in authority".to_string())?
        } else if after.is_empty() {
            default_port.ok_or_else(|| "missing port in CONNECT authority".to_string())?
        } else {
            return Err("unexpected trailing characters after IPv6 literal".into());
        };
        if port == 0 {
            return Err("port 0 is forbidden".into());
        }
        return Ok((format!("[{ip_part}]"), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port number".to_string())?;
            if port == 0 {
                return Err("port 0 is forbidden".into());
            }
            Ok((host.to_string(), port))
        }
        None => {
            let port = default_port
                .ok_or_else(|| "missing explicit port in CONNECT authority".to_string())?;
            Ok((authority.to_string(), port))
        }
        _ => Err("invalid authority format".into()),
    }
}

fn parse_http_absolute_uri(uri: &str) -> Result<(String, u16, String), String> {
    if uri.len() < 7 || !uri[..7].eq_ignore_ascii_case("http://") {
        return Err("plain HTTP proxy requires absolute http:// URI".into());
    }
    let rest = &uri[7..];
    // Strip fragment if any
    let rest = rest.split('#').next().unwrap_or(rest);
    let split_idx = rest.find(['/', '?']);
    let (authority, path) = match split_idx {
        Some(idx) => {
            let tail = &rest[idx..];
            if tail.starts_with('?') {
                (&rest[..idx], format!("/{tail}"))
            } else {
                (&rest[..idx], tail.to_string())
            }
        }
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_authority(authority, Some(80))?;
    Ok((host, port, path))
}

fn tunnel_bidirectional(client: TcpStream, upstream: TcpStream) -> (u64, u64) {
    let Ok(mut c_read) = client.try_clone() else {
        return (0, 0);
    };
    let Ok(mut u_write) = upstream.try_clone() else {
        return (0, 0);
    };
    let mut u_read = upstream;
    let mut c_write = client;

    let t1 = thread::spawn(move || {
        let n = io::copy(&mut c_read, &mut u_write).unwrap_or(0);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
        n
    });
    let bytes_rx = io::copy(&mut u_read, &mut c_write).unwrap_or(0);
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let bytes_tx = t1.join().unwrap_or(0);
    (bytes_tx, bytes_rx)
}

fn send_http_error(stream: &mut TcpStream, code: u16, phrase: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nX-CageBox-Blocked: true\r\n\r\n{body}\n",
        body.len() + 1
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()?;
    // Half-close write side cleanly so Winsock/TCP delivers the response before socket close.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn status_phrase(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_event(
    cfg: &ProxyConfig,
    decision: ProxyDecision,
    method: &str,
    host: &str,
    port: u16,
    resolved_ip: Option<String>,
    status_code: u16,
    bytes_tx: u64,
    bytes_rx: u64,
    reason: &str,
) {
    if let Some(ref sink) = cfg.sink {
        sink(ProxyEvent {
            ts: Utc::now().to_rfc3339(),
            decision,
            method: method.to_string(),
            host: host.to_string(),
            port,
            resolved_ip,
            status_code,
            bytes_tx,
            bytes_rx,
            reason: reason.to_string(),
        });
    }
}
