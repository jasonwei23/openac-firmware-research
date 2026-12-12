//! A small HTTP/1.1 server: one thread per connection, keep-alive, Basic auth,
//! and server-sent events for the live view.
//!
//! Nothing async, nothing pooled: a console with two tabs open uses two threads
//! that spend almost all their time asleep, and the latency of a request is one
//! `read` away from the handler.

use crate::api::{self, Response};
use crate::assets;
use crate::state::now;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// The console's state: what the API can read and change.
pub struct App {
    pub store: std::sync::Mutex<crate::config::Store>,
    pub live: crate::state::Shared,
    pub engine: std::sync::Mutex<crate::wire::EngineHandle>,
    pub started: u64,
}

impl App {
    pub fn new(
        store: crate::config::Store,
        live: crate::state::Shared,
        engine: crate::wire::EngineHandle,
    ) -> App {
        App { store: std::sync::Mutex::new(store), live, engine: std::sync::Mutex::new(engine), started: now() }
    }

    pub fn password(&self) -> (String, String) {
        let store = self.store.lock().unwrap();
        let ac = &store.config().ac;
        (ac.admin_user.clone(), ac.admin_password.clone())
    }
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// One query parameter, used for the event stream: `EventSource` cannot set
    /// an `Authorization` header, so the credentials travel in the URL.
    fn parameter(&self, name: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }
}

const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const IDLE: Duration = Duration::from_secs(60);

pub fn serve(app: Arc<App>, address: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(address)?;
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let app = Arc::clone(&app);
                thread::Builder::new()
                    .name("http".to_string())
                    .spawn(move || {
                        let peer = stream.peer_addr().ok();
                        if let Err(error) = handle(&app, stream) {
                            // A browser closing its tab is not a fault.
                            let quiet = matches!(
                                error.kind(),
                                std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::BrokenPipe
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                            );
                            if !quiet {
                                eprintln!("http {peer:?}: {error}");
                            }
                        }
                    })
                    .expect("spawn http thread");
            }
            Err(error) => eprintln!("accept: {error}"),
        }
    }
    Ok(())
}

fn handle(app: &Arc<App>, mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_nodelay(true)?;
    let mut reader = BufReader::new(stream.try_clone()?);
    loop {
        let request = match read_request(&mut reader)? {
            Some(request) => request,
            None => return Ok(()),
        };
        let keep_alive = !matches!(
            request.header("connection").map(str::to_ascii_lowercase).as_deref(),
            Some("close")
        );
        let wants_events = request.method == "GET" && request.path == "/api/events";
        if wants_events {
            // Server-sent events keep the connection open until the client goes.
            return events(app, stream, &request);
        }
        let response = route(app, &request);
        write_response(&mut stream, response, keep_alive)?;
        if !keep_alive {
            return Ok(());
        }
    }
}

fn route(app: &Arc<App>, request: &Request) -> Response {
    // The console's own files are not secret; the API is. Serving the shell
    // without credentials is what lets the page show its own login card instead
    // of the browser's basic-auth dialog.
    if !request.path.starts_with("/api/") {
        return static_file(&request.path);
    }
    if !authorised(app, request) {
        let mut response = Response::text(401, "需要登录");
        response.headers.push((
            "WWW-Authenticate".to_string(),
            "Basic realm=\"OpenAC\", charset=\"UTF-8\"".to_string(),
        ));
        return response;
    }
    api::handle(app, request).caching("no-store")
}

fn authorised(app: &Arc<App>, request: &Request) -> bool {
    let encoded = match request.header("authorization") {
        Some(header) => header
            .strip_prefix("Basic ")
            .or_else(|| header.strip_prefix("basic "))
            .map(str::to_string),
        None => request.parameter("auth").map(|value| percent_decode(value)),
    };
    let Some(encoded) = encoded else {
        return false;
    };
    let Some(raw) = base64_decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    let (user, password) = app.password();
    text == format!("{user}:{password}")
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' if at + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(value) => {
                        out.push(value);
                        at += 3;
                    }
                    Err(_) => {
                        out.push(bytes[at]);
                        at += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn static_file(path: &str) -> Response {
    let name = if path == "/" || path.is_empty() {
        "index.html"
    } else {
        path.trim_start_matches('/')
    };
    match assets::get(name) {
        Some((body, content_type)) => Response::bytes(200, content_type, body.to_vec())
            .caching("no-cache"),
        None => Response::text(404, "找不到页面"),
    }
}

fn events(app: &Arc<App>, mut stream: TcpStream, request: &Request) -> std::io::Result<()> {
    if !authorised(app, request) {
        let mut response = Response::text(401, "需要登录");
        response.headers.push((
            "WWW-Authenticate".to_string(),
            "Basic realm=\"OpenAC\", charset=\"UTF-8\"".to_string(),
        ));
        return write_response(&mut stream, response, false);
    }
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-store\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n";
    stream.write_all(head.as_bytes())?;
    stream.flush()?;
    let mut last = None;
    loop {
        let snapshot = app.live.snapshot();
        let stored_version=app.store.lock().unwrap().config().version;
        let applied=app.engine.lock().unwrap().applied_version();
        let key = (snapshot.revision,stored_version,applied);
        if last != Some(key) {
            last = Some(key);
            let payload = serde_json::json!({
                "stored_version":stored_version,
                "applied_version":applied,
                "pending_apply":applied!=Some(stored_version),
                "revision": snapshot.revision,
                "uptime": now().saturating_sub(app.started),
                "engine": snapshot.engine,
                "aps": snapshot.aps,
                "clients": snapshot.clients,
                "counters": snapshot.counters,
                "log": snapshot.log.iter().rev().take(60).collect::<Vec<_>>(),
            });
            let frame = format!("data: {payload}\n\n");
            stream.write_all(frame.as_bytes())?;
            stream.flush()?;
        }
        // A comment frame doubles as the keep-alive and as the write that
        // notices the browser has gone away.
        thread::sleep(Duration::from_millis(700));
        stream.write_all(b": ping\n\n")?;
        stream.flush()?;
    }
}

fn read_request(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<Request>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    while line.trim().is_empty() {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut headers = Vec::new();
    let mut total = line.len();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            return Ok(None);
        }
        total += header.len();
        if total > MAX_HEADER {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "请求头太大",
            ));
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            headers.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    let length = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "请求体太大"));
    }
    let mut body = vec![0u8; length];
    if length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok(Some(Request { method, path, query, headers, body }))
}

fn write_response(stream: &mut TcpStream, response: Response, keep_alive: bool) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n",
        response.status,
        reason(response.status),
        response.body.len()
    );
    if let Some(content_type) = response.content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (key, value) in &response.headers {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str(if keep_alive {
        "Connection: keep-alive\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

/// Basic auth sends base64; this is the decoder it needs and nothing else.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        if byte == b'=' || byte == b'\n' || byte == b'\r' {
            continue;
        }
        let digit = value(byte)?;
        accumulator = (accumulator << 6) | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_known_text() {
        assert_eq!(base64_decode("YWRtaW46b3BlbmFj").unwrap(), b"admin:openac");
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        assert!(base64_decode("!!!!").is_none());
    }

    #[test]
    fn unknown_paths_are_not_found() {
        assert_eq!(static_file("/nope.css").status, 404);
    }
}
