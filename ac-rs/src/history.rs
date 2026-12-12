//! One SQLite owner. The wire thread only submits bounded, nonblocking messages.
use crate::state::{now, Client};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc::{self, SyncSender},
    Arc,
};
use std::time::Duration;

#[derive(Clone)]
pub struct History {
    tx: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

enum Message {
    Event(u64, String, String, String, String),
    Read(Filter, mpsc::Sender<Result<Value, String>>),
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Filter {
    kind: String,
    search: String,
    before: i64,
    hours: u32,
}

fn open(path: &PathBuf) -> Result<Connection, String> {
    let mut f = std::fs::OpenOptions::new();
    f.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        f.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    f.open(path).map_err(|e| e.to_string())?;
    let db = Connection::open(path).map_err(|e| e.to_string())?;
    db.busy_timeout(Duration::from_millis(300))
        .map_err(|e| e.to_string())?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
          kind TEXT NOT NULL, client TEXT NOT NULL, ap TEXT NOT NULL, detail TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS event_time ON events(at);",
    )
    .map_err(|e| e.to_string())?;
    prune(&db)?;
    Ok(db)
}

fn prune(db: &Connection) -> Result<(), String> {
    db.execute(
        "DELETE FROM events WHERE at < ?1 OR id <= (SELECT max(id)-100000 FROM events)",
        [now().saturating_sub(30 * 86400)],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn query(db: &Connection, f: Filter) -> rusqlite::Result<Value> {
    let mut stmt = db.prepare(
        "SELECT id,at,kind,client,ap,detail FROM events
        WHERE id < ?1 AND at >= ?2 AND (?3='' OR kind=?3 OR (?3='client' AND client<>''))
        AND (?4='' OR instr(lower(client || ' ' || ap || ' ' || detail),lower(?4))>0)
        ORDER BY id DESC LIMIT 51",
    )?;
    let before = if f.before > 0 { f.before } else { i64::MAX };
    let hours = if f.hours == 0 { 720 } else { f.hours.min(720) };
    let start = now().saturating_sub(hours as u64 * 3600);
    let mut rows=stmt.query_map(params![before,start,f.kind,f.search.trim()],|r|Ok(json!({
        "id":r.get::<_,i64>(0)?, "at":r.get::<_,u64>(1)?, "kind":r.get::<_,String>(2)?,
        "client":r.get::<_,String>(3)?, "ap":r.get::<_,String>(4)?, "detail":r.get::<_,String>(5)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let more = rows.len() > 50;
    rows.truncate(50);
    Ok(json!({"rows":rows,"more":more}))
}

impl History {
    pub fn start(path: PathBuf) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(2048);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = dropped.clone();
        // Open once before returning: an immediate read must not race the
        // thread's first open, which is what made the station test flaky on a
        // loaded machine. A failure still leaves the controller usable and the
        // thread keeps retrying.
        let (initial, initial_error) = match open(&path) {
            Ok(db) => (Some(db), String::new()),
            Err(error) => (None, error),
        };
        std::thread::Builder::new()
            .name("history".into())
            .spawn(move || {
                let mut db = initial;
                let mut last_error = initial_error;
                let mut retry = std::time::Instant::now();
                let mut writes = 0;
                while let Ok(msg) = rx.recv() {
                    if db.is_none() && std::time::Instant::now() >= retry {
                        match open(&path) {
                            Ok(c) => db = Some(c),
                            Err(e) => {
                                last_error = e;
                                retry = std::time::Instant::now() + Duration::from_secs(5);
                            }
                        }
                    }
                    match msg {
                        Message::Read(filter, reply) => {
                            let result = db
                                .as_ref()
                                .ok_or_else(|| last_error.clone())
                                .and_then(|c| query(c, filter).map_err(|e| e.to_string()));
                            let _ = reply.send(result);
                        }
                        Message::Event(at, kind, client, ap, text) => {
                            let Some(c) = db.as_ref() else {
                                lost.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let result = c.execute(
                                "INSERT INTO events(at,kind,client,ap,detail) VALUES(?,?,?,?,?)",
                                params![at, kind, client, ap, text],
                            );
                            if let Err(e) = result {
                                lost.fetch_add(1, Ordering::Relaxed);
                                last_error = e.to_string();
                                db = None;
                                retry = std::time::Instant::now() + Duration::from_secs(5);
                            } else {
                                writes += 1;
                                if writes == 256 {
                                    writes = 0;
                                    if let Err(e) = prune(c) {
                                        last_error = e;
                                        db = None;
                                    }
                                }
                            }
                        }
                    }
                }
            })?;
        Ok(Self { tx, dropped })
    }

    pub fn record(&self, kind: &str, client: &str, ap: &str, detail: String) {
        if self
            .tx
            .try_send(Message::Event(
                now(),
                kind.into(),
                client.into(),
                ap.into(),
                detail,
            ))
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn station(&self, kind: &str, c: &Client, reason: &str) {
        self.record(
            kind,
            &c.mac,
            &c.ap_mac,
            format!(
                "{reason} · {} · {} dBm",
                if c.band.is_empty() {
                    "频段未知"
                } else {
                    &c.band
                },
                c.rssi
            ),
        );
    }

    pub fn read(&self, f: Filter) -> Result<Value, String> {
        if f.search.len() > 256 {
            return Err("关键词过长".into());
        }
        let (tx, rx) = mpsc::channel();
        self.tx
            .try_send(Message::Read(f, tx))
            .map_err(|_| "历史队列繁忙")?;
        let mut value = rx
            .recv_timeout(Duration::from_secs(8))
            .map_err(|_| "读取历史超时")??;
        value["dropped"] = json!(self.dropped.load(Ordering::Relaxed));
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Live;

    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "openac-{label}-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
    #[test]
    fn station_transitions_and_reopen() {
        let p = path("stations");
        let history = History::start(p.clone()).unwrap();
        let mut live = Live {
            history: Some(history.clone()),
            ..Default::default()
        };
        live.client_associated("aa", "ap1", -50, Some(1), &[]);
        live.client_associated("aa", "ap1", -51, Some(1), &[]);
        live.client_associated("aa", "ap2", -42, Some(1), &[]);
        live.departed("aa", "ap1");
        live.departed("aa", "ap2");
        live.client_statistics(&[("bb".into(), 1, -66, 0, String::new())], "ap1");
        live.clients.get_mut("bb").unwrap().last_seen = 0;
        live.expire_clients(60);
        let data = history.read(Filter::default()).unwrap();
        assert_eq!(data["rows"].as_array().unwrap().len(), 5);
        assert_eq!(data["rows"][0]["kind"], "leave");
        let db = open(&p).unwrap();
        let filtered = query(
            &db,
            Filter {
                search: "AA".into(),
                kind: "client".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let kinds: Vec<_> = filtered["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["leave", "roam", "join"]);
        drop(db);
        drop(live);
        drop(history);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn stable_cursor_and_retention() {
        let p = path("paging");
        let db = open(&p).unwrap();
        for i in 0..55 {
            db.execute(
                "INSERT INTO events VALUES(NULL,?,'warn','','','test')",
                [if i == 0 { 0 } else { now() }],
            )
            .unwrap();
        }
        prune(&db).unwrap();
        let data = query(&db, Filter::default()).unwrap();
        assert_eq!(data["more"], true);
        let before = data["rows"][49]["id"].as_i64().unwrap();
        db.execute(
            "INSERT INTO events VALUES(NULL,?,'info','','','new')",
            [now()],
        )
        .unwrap();
        let data = query(
            &db,
            Filter {
                before,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(data["rows"].as_array().unwrap().len(), 4);
        assert_eq!(data["more"], false);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            55
        );
        drop(db);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn unavailable_storage_keeps_live_log() {
        let history = History::start(path("missing").join("history.db")).unwrap();
        let mut live = Live {
            history: Some(history.clone()),
            ..Default::default()
        };
        live.note("warn", "still live");
        assert!(history.read(Filter::default()).is_err());
        assert_eq!(history.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(live.log[0].text, "still live");
    }
}
