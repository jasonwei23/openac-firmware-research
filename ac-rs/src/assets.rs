//! The console's static files, compiled into the binary: the appliance has to
//! come up with no filesystem of its own and no network access.

pub const INDEX: &str = include_str!("assets/index.html");
pub const APP_JS: &str = include_str!("assets/app.js");
pub const APP_CSS: &str = include_str!("assets/app.css");
pub const FAVICON: &[u8] = include_bytes!("assets/favicon.svg");

/// One file by request path, with the content type to send it as.
pub fn get(name: &str) -> Option<(&'static [u8], &'static str)> {
    if name.contains("..") || name.starts_with('/') {
        return None;
    }
    match name {
        "index.html" => Some((INDEX.as_bytes(), "text/html; charset=utf-8")),
        "app.js" => Some((APP_JS.as_bytes(), "application/javascript; charset=utf-8")),
        "app.css" => Some((APP_CSS.as_bytes(), "text/css; charset=utf-8")),
        "favicon.svg" => Some((FAVICON, "image/svg+xml")),
        _ => None,
    }
}
