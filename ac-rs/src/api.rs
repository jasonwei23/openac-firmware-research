//! The JSON API the console talks to. One route table, no framework: a request
//! is a method and a path, a response is a status plus bytes.

use crate::config::Config;
use crate::http::{App, Request};
use crate::state::now;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, value: Value) -> Response {
        Response {
            status,
            content_type: Some("application/json; charset=utf-8".to_string()),
            headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
            body: value.to_string().into_bytes(),
        }
    }

    pub fn text(status: u16, text: impl Into<String>) -> Response {
        Response {
            status,
            content_type: Some("text/plain; charset=utf-8".to_string()),
            headers: Vec::new(),
            body: text.into().into_bytes(),
        }
    }

    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        Response {
            status,
            content_type: Some(content_type.to_string()),
            headers: Vec::new(),
            body,
        }
    }

    pub fn caching(mut self, value: &str) -> Response {
        self.headers
            .push(("Cache-Control".to_string(), value.to_string()));
        self
    }

    fn error(status: u16, message: impl Into<String>) -> Response {
        Response::json(status, json!({ "error": message.into() }))
    }
}

pub fn handle(app: &Arc<App>, request: &Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/status") => status(app),
        ("GET", "/api/config") => config(app),
        ("PUT", "/api/config") => replace_config(app, request),
        ("POST", "/api/apply") => apply(app),
        ("POST", "/api/engine/restart") => restart_engine(app),
        ("GET", "/api/aps") => {
            let live = app.live.snapshot();
            Response::json(200, json!({ "aps": live.aps }))
        }
        ("GET", "/api/clients") => {
            let live = app.live.snapshot();
            Response::json(200, json!({ "clients": live.clients }))
        }
        ("GET", "/api/log") => {
            let live = app.live.snapshot();
            Response::json(200, json!({ "log": live.log }))
        }
        ("GET", "/api/wire") => {
            // The message kinds the APs actually send, newest first. This is the
            // diagnostic that answers "does this AP ever send private 82?"
            // without a packet capture, since the traffic is inside DTLS.
            let live = app.live.snapshot();
            let mut rows: Vec<_> = live.wire.into_iter().collect();
            rows.sort_by(|a, b| b.1.count.cmp(&a.1.count));
            Response::json(
                200,
                json!({
                    "kinds": rows
                        .into_iter()
                        .map(|(label, tap)| {
                            json!({
                                "label": label,
                                "count": tap.count,
                                "bytes": tap.bytes,
                                "last_len": tap.last_len,
                                "last_hex": tap.last_hex,
                                "last_at": tap.last_at,
                                "from": tap.from,
                            })
                        })
                        .collect::<Vec<_>>(),
                }),
            )
        }
        ("POST", path) if path.starts_with("/api/clients/") && path.ends_with("/kick") => {
            kick(app, path)
        }
        _ => Response::error(404, "没有这个接口"),
    }
}

/// `POST /api/clients/<mac>/kick`: drop one client so it re-associates, which is
/// what band steering and load balancing do on the wire.
fn kick(app: &Arc<App>, path: &str) -> Response {
    let mac = path
        .trim_start_matches("/api/clients/")
        .trim_end_matches("/kick")
        .trim_end_matches('/');
    let live = app.live.snapshot();
    let Some(client) = live.clients.iter().find(|client| client.mac == mac) else {
        return Response::error(404, "没有这台客户端");
    };
    let band = match client.band.as_str() {
        "5G" => 2,
        _ => 1,
    };
    match app.engine.lock().unwrap().kick(mac, &client.ap_mac, band) {
        Ok(()) => Response::json(
            200,
            json!({ "status": "kicked", "mac": mac, "ap": client.ap_mac, "band": band }),
        ),
        Err(error) => Response::error(409, error),
    }
}

fn status(app: &Arc<App>) -> Response {
    let live = app.live.snapshot();
    let (stored, stored_version_value) = {
        let store = app.store.lock().unwrap();
        let config = store.config();
        (
            json!({
                "version": config.version,
                "ac": {
                    "name": config.ac.name,
                    "mac": config.ac.mac,
                    "ipv4": config.ac.ipv4,
                    "port": config.ac.port,
                },
            }),
            config.version,
        )
    };
    let pending = {
        let engine = app.engine.lock().unwrap();
        engine.applied_version() != Some(stored_version_value)
    };
    Response::json(
        200,
        json!({
            "uptime": now().saturating_sub(app.started),
            "config": stored,
            "engine": live.engine,
            "aps": live.aps,
            "clients": live.clients,
            "counters": live.counters,
            "log": live.log.iter().rev().take(80).collect::<Vec<_>>(),
            "pending_apply": pending,
        }),
    )
}

fn config(app: &Arc<App>) -> Response {
    let store = app.store.lock().unwrap();
    match serde_json::to_value(store.config()) {
        Ok(value) => Response::json(200, value),
        Err(error) => Response::error(500, format!("序列化配置失败: {error}")),
    }
}

fn replace_config(app: &Arc<App>, request: &Request) -> Response {
    let incoming: Config = match serde_json::from_slice(&request.body) {
        Ok(config) => config,
        Err(error) => return Response::error(400, format!("配置格式不对: {error}")),
    };
    let saved = {
        let mut store = app.store.lock().unwrap();
        if incoming.version != store.config().version {
            return Response::error(409, "其他页面已更新配置，请先重新加载");
        }
        match store.replace(incoming) {
            Ok(saved) => saved,
            Err(error) => return Response::error(400, error.to_string()),
        }
    };
    app.live
        .lock()
        .note("info", format!("配置已保存，版本 {}", saved.version));
    Response::json(200, json!({ "version": saved.version }))
}

fn apply(app: &Arc<App>) -> Response {
    let config = {
        let store = app.store.lock().unwrap();
        store.config().clone()
    };
    let result = {
        let engine = app.engine.lock().unwrap();
        engine.apply(config)
    };
    match result {
        Ok(()) => {
            app.live.lock().note("info", "配置已排队，等待引擎处理");
            Response::json(200, json!({ "status": "queued" }))
        }
        Err(error) => Response::error(409, error),
    }
}

fn restart_engine(app: &Arc<App>) -> Response {
    let result = {
        let mut live = app.live.lock();
        let engine = app.engine.lock().unwrap();
        let result = engine.restart();
        if result.is_ok() {
            live.note("info", "协议引擎重新启动");
        }
        result
    };
    match result {
        Ok(()) => Response::json(200, json!({ "status": "restarting" })),
        Err(error) => Response::error(409, error),
    }
}
