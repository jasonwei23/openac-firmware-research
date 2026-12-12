//! OpenAC: a CAPWAP access controller for the TL-AC100 / TL-7AP5100HC pair,
//! with its own console.
//!
//! One process, three threads that matter: the HTTP console, the wire engine,
//! and the supervisor that restarts the engine if it ever falls over. The
//! configuration is a single JSON file replaced atomically, so a crash never
//! leaves a half-written one behind.

mod history;
mod api;
mod batch;
mod assets;
mod config;
mod profiles;
mod http;
mod state;
mod wire;

use config::Store;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

struct Options {
    config: PathBuf,
    listen: Option<SocketAddr>,
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        config: PathBuf::from("/etc/openac/config.json"),
        listen: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let path = args.next().ok_or("--config 需要一个路径")?;
                options.config = PathBuf::from(path);
            }
            "--listen" => {
                let value = args.next().ok_or("--listen 需要地址:端口")?;
                options.listen = Some(value.parse().map_err(|_| format!("{value} 不是合法的监听地址"))?);
            }
            "--help" | "-h" => {
                println!("openac [--config PATH] [--listen ADDR:PORT]");
                println!();
                println!("  --config PATH       配置文件，默认 /etc/openac/config.json");
                println!("  --listen ADDR:PORT  管理页面监听地址，默认 0.0.0.0:<管理页面端口>");
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("openac {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("未知参数 {other}，用 --help 看用法")),
        }
    }
    Ok(options)
}

fn main() -> ExitCode {
    let options = match parse_options() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let store = match Store::open(options.config.clone()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let config = store.config().clone();
    let listen = options
        .listen
        .unwrap_or_else(|| {
            format!("0.0.0.0:{}", config.ac.http_port).parse().expect("默认端口可解析")
        });
    let live = state::Shared::default();
    let mut history_path = options.config.as_os_str().to_owned();
    history_path.push(".history.sqlite3");
    match history::History::start(history_path.into()) {
        Ok(history) => live.lock().history = Some(history),
        Err(e) => live.lock().note("error", format!("无法启动历史记录线程 {e}")),
    }
    live.lock().note("info", format!("OpenAC 启动，配置 {}", options.config.display()));
    let engine = wire::EngineHandle::spawn(live.clone(), config);
    let app = Arc::new(http::App::new(store, live, engine));
    println!(
        "OpenAC: 管理页面 http://{listen} ，配置 {}{}",
        options.config.display(),
        if options.listen.is_some() { "" } else { "（--listen 可改）" }
    );
    match http::serve(app, listen) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("监听 {listen} 失败: {error}");
            ExitCode::from(1)
        }
    }
}
