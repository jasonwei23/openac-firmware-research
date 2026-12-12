//! The JSON API the console talks to. One route table, no framework: a request
//! is a method and a path, a response is a status plus bytes.

use crate::config::{Config, ConfigError};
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
        ("GET", "/api/status") => status(app, request),
        ("GET", "/api/config") => config(app),
        ("PUT", "/api/config") => replace_config(app, request),
        ("POST", "/api/config/apply") => save_and_apply(app, request),
        ("GET", "/api/config/export") => export(app, request),
        ("GET", "/api/config/previous") => {
            let store = app.store.lock().unwrap();
            match store.previous() {
                Ok(previous) => Response::json(
                    200,
                    json!({
                        "current_version":store.config().version, "previous":previous
                    }),
                ),
                Err(e) => Response::error(409, e.to_string()),
            }
        }
        ("POST", "/api/apply") => apply(app, request),
        ("POST", "/api/aps/preview") => {
            let Ok(batch) = serde_json::from_slice::<crate::batch::Batch>(&request.body) else {
                return Response::error(400, "批量配置格式无效");
            };
            if batch.config.version != app.store.lock().unwrap().config().version {
                return Response::error(409, "已保存配置已变化，请先还原再预览");
            }
            match batch.preview() {
                Ok(data) => Response::json(200, data),
                Err(e) => Response::error(400, e),
            }
        }
        ("POST", "/api/aps/retry") => retry(app, request),
        ("POST", "/api/engine/restart") => restart_engine(app),
        ("GET", "/api/aps") => {
            let live = app.live.snapshot();
            Response::json(200, json!({ "aps": live.aps }))
        }
        ("GET", "/api/clients") => {
            let live = app.live.snapshot();
            Response::json(200, json!({ "clients": live.clients }))
        }
        ("POST", "/api/history/query") => {
            let Ok(filter) = serde_json::from_slice(&request.body) else {
                return Response::error(400, "无效的查询条件");
            };
            let history = app.live.lock().history.clone();
            let Some(history) = history else {
                return Response::error(503, "历史服务不可用");
            };
            match history.read(filter) {
                Ok(data) => Response::json(200, data),
                Err(e) => Response::error(503, format!("历史查询失败 · {e}")),
            }
        }
        ("GET", "/api/log") => {
            let limit = request
                .parameter("limit")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 400);
            let (count, last_at) = app.live.log_meta();
            Response::json(
                200,
                json!({
                    "log": app.live.log_tail(limit),
                    "count": count,
                    "last_at": last_at,
                    "volatile": true,
                }),
            )
        }
        ("GET", "/api/wire") => {
            // The message kinds the APs actually send, newest first. This is the
            // diagnostic that answers "does this AP ever send private 82?"
            // without a packet capture, since the traffic is inside DTLS.
            let mut rows = app.live.wire_entries();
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
                                "redacted": tap.redacted,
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

fn build_info() -> Value {
    json!({
        "release": env!("CARGO_PKG_VERSION"),
        "sha": option_env!("OPENAC_BUILD_SHA").unwrap_or("unknown"),
    })
}

fn status(app: &Arc<App>, request: &Request) -> Response {
    let live = app.live.snapshot();
    let (stored, stored_version_value, problems, config_path) = {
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
                    "http_port": config.ac.http_port,
                },
            }),
            config.version,
            config.problems(),
            store.path().display().to_string(),
        )
    };
    let applied = app.engine.lock().unwrap().applied_version();
    let (log_count, log_last) = app.live.log_meta();
    let mut body = json!({
        "uptime": now().saturating_sub(app.started),
        "config": stored,
        "build": build_info(),
        "listen": app.listen,
        "config_path": config_path,
        "engine": live.engine,
        "aps": live.aps,
        "clients": live.clients,
        "counters": live.counters,
        "problems": problems,
        "log_count": log_count,
        "log_last": log_last,
        "pending_apply": applied != Some(stored_version_value),
        "applied_version": applied,
        "stored_version": stored_version_value,
        "revision": live.revision,
    });
    // Kept for older pages and for a deliberate full-log request; the normal
    // console reads the event viewer instead of a dashboard feed.
    if request
        .parameter("log")
        .is_some_and(|value| value == "full" || value == "1")
    {
        body["log"] = json!(app.live.log_tail(80));
    }
    Response::json(200, body)
}

fn config(app: &Arc<App>) -> Response {
    let store = app.store.lock().unwrap();
    match serde_json::to_value(store.config()) {
        Ok(value) => Response::json(200, value),
        Err(error) => Response::error(500, format!("序列化配置失败: {error}")),
    }
}

fn conflict(app: &Arc<App>, error: ConfigError) -> Response {
    if error.0.contains("配置已更新") {
        let current = app.store.lock().unwrap().config().version;
        return Response::json(
            409,
            json!({
                "error": "配置已在其他页面更新，请重新加载后再保存",
                "current_version": current,
                "reload": true,
            }),
        );
    }
    Response::error(400, error.0)
}

fn replace_config(app: &Arc<App>, request: &Request) -> Response {
    let incoming: Config = match serde_json::from_slice(&request.body) {
        Ok(config) => config,
        Err(error) => return Response::error(400, format!("配置格式不对: {error}")),
    };
    let result = {
        let mut store = app.store.lock().unwrap();
        store.commit(incoming)
    };
    let saved = match result {
        Ok(commit) => commit.config,
        Err(error) => return conflict(app, error),
    };
    app.live.lock().note("info", "配置已保存");
    Response::json(200, json!({ "version": saved.version }))
}

/// The normal write path: one validated transaction, then one enqueue of that
/// exact saved revision. A queue failure leaves the save in place and says so,
/// so the operator can retry the apply without saving twice.
fn save_and_apply(app: &Arc<App>, request: &Request) -> Response {
    let incoming: Config = match serde_json::from_slice(&request.body) {
        Ok(config) => config,
        Err(error) => return Response::error(400, format!("配置格式不对: {error}")),
    };
    let result = {
        let mut store = app.store.lock().unwrap();
        let previous_version = store.config().version;
        (store.commit(incoming), previous_version)
    };
    let (commit, previous_version) = match result {
        (Ok(commit), previous) => (commit, previous),
        (Err(error), _) => return conflict(app, error),
    };
    if !commit.changed {
        return Response::json(
            200,
            json!({
                "version": commit.config.version,
                "changed": false,
                "push": false,
                "pending_wire": false,
                "applied": false,
            }),
        );
    }
    let version = commit.config.version;
    let push = commit.wire;
    let engine_behind = app.engine.lock().unwrap().applied_version() != Some(previous_version);
    let result = {
        let engine = app.engine.lock().unwrap();
        engine.apply(commit.config, push)
    };
    match result {
        Ok(()) => {
            app.live.lock().note(
                "info",
                if push {
                    "配置已保存并提交，等待 AP 应答"
                } else if engine_behind {
                    "配置已保存；引擎将补发未完成的无线修改"
                } else {
                    "配置已保存；仅管理页面设置变化，AP 无需重新下发"
                },
            );
            Response::json(
                200,
                json!({
                    "version": version,
                    "changed": true,
                    "push": push,
                    "pending_wire": !push && engine_behind,
                    "applied": true,
                }),
            )
        }
        Err(error) => {
            app.live
                .lock()
                .note("error", format!("配置已保存，应用失败：{error}"));
            Response::json(
                200,
                json!({
                    "version": version,
                    "changed": true,
                    "push": push,
                    "pending_wire": !push && engine_behind,
                    "applied": false,
                    "error": error,
                }),
            )
        }
    }
}

fn export(app: &Arc<App>, request: &Request) -> Response {
    let saved = app.store.lock().unwrap().config().clone();
    let requested = request.parameter("kind").unwrap_or("redacted");
    let (value, name) = if requested == "full" {
        if request.parameter("confirm") != Some("1") {
            return Response::error(
                400,
                "完整备份包含明文密钥，需要在请求中确认（confirm=1）",
            );
        }
        let mut value = serde_json::to_value(&saved).expect("config serialises");
        value["export_kind"] = json!("full");
        (value, "openac-backup-full.json")
    } else {
        (saved.redacted_value(), "openac-config-redacted.json")
    };
    match serde_json::to_vec_pretty(&value) {
        Ok(body) => {
            let mut response = Response::bytes(200, "application/json; charset=utf-8", body);
            response.headers.push((
                "Content-Disposition".to_string(),
                format!("attachment; filename=\"{name}\""),
            ));
            response.caching("no-store")
        }
        Err(error) => Response::error(500, format!("导出失败: {error}")),
    }
}

fn retry(app: &Arc<App>, request: &Request) -> Response {
    #[derive(serde::Deserialize)]
    struct Retry {
        mac: String,
        version: u64,
        retry_id: u64,
    }
    let Ok(task) = serde_json::from_slice::<Retry>(&request.body) else {
        return Response::error(400, "需要 mac、version 和 retry_id");
    };
    let store = app.store.lock().unwrap();
    if task.version != store.config().version {
        return Response::error(409, "已保存配置已变化，请重新下发");
    }
    let result = app
        .engine
        .lock()
        .unwrap()
        .retry(task.mac, task.version, task.retry_id);
    match result {
        Ok(()) => Response::json(200, json!({"status":"retrying"})),
        Err(e) => Response::error(409, e),
    }
}

fn apply(app: &Arc<App>, request: &Request) -> Response {
    let (config, push) = {
        let store = app.store.lock().unwrap();
        let mut push = true;
        if !request.body.is_empty() {
            let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                return Response::error(400, "下发请求格式无效");
            };
            if body["version"].as_u64() != Some(store.config().version) {
                return Response::error(409, "当前配置已变化，请还原后再下发");
            }
            push = body["push"].as_bool().unwrap_or(true);
        }
        (store.config().clone(), push)
    };
    let result = {
        let engine = app.engine.lock().unwrap();
        engine.apply(config, push)
    };
    match result {
        Ok(()) => {
            app.live.lock().note("info", "已请求重新同步，等待 AP 应答");
            Response::json(200, json!({ "status": "queued" }))
        }
        Err(error) => Response::error(409, error),
    }
}

fn restart_engine(app: &Arc<App>) -> Response {
    let result = {
        let result = app.engine.lock().unwrap().restart();
        if result.is_ok() {
            app.live.lock().note("info", "协议引擎重新启动");
        }
        result
    };
    match result {
        Ok(()) => Response::json(200, json!({ "status": "restarting" })),
        Err(error) => Response::error(409, error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Store;
    use crate::state::Shared;
    use crate::wire::{Command, EngineHandle};
    use std::path::PathBuf;

    fn app(label: &str) -> (Arc<App>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "openac-api-{label}-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open(dir.join("config.json")).unwrap();
        let engine = EngineHandle::disabled();
        engine.apply(store.config().clone(), false).unwrap();
        let app = Arc::new(App::new(
            store,
            Shared::default(),
            engine,
            "127.0.0.1:0".to_string(),
        ));
        (app, dir)
    }

    fn request(method: &str, path: &str, query: &str, body: Vec<u8>) -> Request {
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            headers: Vec::new(),
            body,
        }
    }

    fn saved(app: &Arc<App>) -> Config {
        app.store.lock().unwrap().config().clone()
    }

    #[test]
    fn one_save_is_one_revision_and_a_repeat_is_free() {
        let (app, dir) = app("transaction");
        let original = saved(&app);
        let mut next = original.clone();
        next.services[0].ssid = "Synthetic-Transaction-SSID".into();
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&next).unwrap()),
        );
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["changed"], true);
        assert_eq!(body["applied"], true);
        assert_eq!(body["push"], true);
        assert_eq!(saved(&app).version, original.version + 1);

        let repeated = saved(&app);
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&repeated).unwrap()),
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["changed"], false);
        assert_eq!(saved(&app).version, repeated.version);

        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&original).unwrap()),
        );
        assert_eq!(response.status, 409);
        assert_eq!(saved(&app).version, repeated.version);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn console_only_changes_are_saved_without_a_push() {
        let (app, dir) = app("local");
        let mut next = saved(&app);
        next.ac.http_port = 18099;
        next.ac.admin_password = "Synthetic-Admin-Passphrase".into();
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&next).unwrap()),
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["applied"], true);
        assert_eq!(body["push"], false);
        assert_eq!(body["pending_wire"], false);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn export_is_redacted_unless_full_is_confirmed() {
        let (app, dir) = app("export");
        let mut next = saved(&app);
        next.services[0].psk = "Synthetic-Fixture-Key-0001".into();
        next.ac.admin_password = "Synthetic-Admin-Passphrase".into();
        next.services[0].radius.secret = "Synthetic-Radius-Secret".into();
        assert_eq!(save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&next).unwrap()),
        ).status, 200);

        let response = export(&app, &request("GET", "/api/config/export", "kind=redacted", vec![]));
        assert_eq!(response.status, 200);
        let text = String::from_utf8(response.body).unwrap();
        for secret in [
            "Synthetic-Fixture-Key-0001",
            "Synthetic-Admin-Passphrase",
            "Synthetic-Radius-Secret",
        ] {
            assert!(!text.contains(secret));
        }
        assert!(text.contains(crate::config::REDACTED));

        let response = export(&app, &request("GET", "/api/config/export", "kind=full", vec![]));
        assert_eq!(response.status, 400);
        let response = export(
            &app,
            &request("GET", "/api/config/export", "kind=full&confirm=1", vec![]),
        );
        assert_eq!(response.status, 200);
        assert!(String::from_utf8(response.body)
            .unwrap()
            .contains("Synthetic-Fixture-Key-0001"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_is_compact_and_has_no_secrets() {
        let (app, dir) = app("status");
        let response = status(&app, &request("GET", "/api/status", "", vec![]));
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(body.get("log").is_none());
        assert!(body["log_count"].as_u64().is_some());
        assert!(body["build"]["sha"].as_str().is_some());
        assert!(body["problems"].as_array().is_some());
        let text = body.to_string();
        assert!(!text.contains("Change-Me-Admin-Passphrase"));
        assert!(!text.contains("Change-Me-WLAN-Key-0001"));

        let response = status(&app, &request("GET", "/api/status", "log=full", vec![]));
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(body["log"].as_array().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_queue_keeps_the_save_pending_and_a_later_admin_change_keeps_the_wire_work() {
        let dir = std::env::temp_dir().join(format!(
            "openac-api-queue-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open(dir.join("config.json")).unwrap();
        let (handle, rx) = EngineHandle::test_channel(1);
        let app = Arc::new(App::new(
            store,
            Shared::default(),
            handle,
            "127.0.0.1:0".to_string(),
        ));

        // Fill the only slot with the revision the engine already holds.
        let initial = saved(&app);
        app.engine.lock().unwrap().apply(initial.clone(), false).unwrap();

        let mut wireless = initial.clone();
        wireless.services[0].ssid = "Synthetic-Queue-Wireless".into();
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&wireless).unwrap()),
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["changed"], true);
        assert_eq!(body["applied"], false);
        assert_eq!(saved(&app).version, initial.version + 1);
        assert_eq!(app.engine.lock().unwrap().applied_version(), None);
        let body: Value =
            serde_json::from_slice(&status(&app, &request("GET", "/api/status", "", vec![])).body)
                .unwrap();
        assert_eq!(body["pending_apply"], true);
        assert_eq!(body["stored_version"], initial.version + 1);

        // Drain the filler, then save an administrator-only change. Its command
        // must still carry the wireless work relative to the engine's revision.
        assert!(matches!(rx.try_recv().unwrap(), Command::Apply { .. }));
        let mut admin = saved(&app);
        admin.ac.http_port += 1;
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&admin).unwrap()),
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["applied"], true);
        assert_eq!(body["push"], false);
        assert_eq!(body["pending_wire"], true);
        let Command::Apply { config, push } = rx.try_recv().unwrap() else {
            panic!("expected an apply command");
        };
        assert!(!push);
        assert!(!initial.local_only_change(&config));
        assert_eq!(saved(&app).version, initial.version + 2);
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_disconnected_consumer_keeps_the_saved_revision_pending() {
        let dir = std::env::temp_dir().join(format!(
            "openac-api-disconnected-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open(dir.join("config.json")).unwrap();
        let (handle, rx) = EngineHandle::test_channel(8);
        drop(rx);
        let app = Arc::new(App::new(
            store,
            Shared::default(),
            handle,
            "127.0.0.1:0".to_string(),
        ));
        let initial = saved(&app);
        let mut next = initial.clone();
        next.services[0].ssid = "Synthetic-Disconnected-Wireless".into();
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&next).unwrap()),
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["applied"], false);
        assert_eq!(saved(&app).version, initial.version + 1);
        assert_eq!(app.engine.lock().unwrap().applied_version(), None);

        // A stale retry after a lost response is refused, not applied twice.
        let response = save_and_apply(
            &app,
            &request("POST", "/api/config/apply", "", serde_json::to_vec(&initial).unwrap()),
        );
        assert_eq!(response.status, 409);
        assert_eq!(saved(&app).version, initial.version + 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
