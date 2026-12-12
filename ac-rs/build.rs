//! Stamp the binary with the source revision so a running process can be
//! compared with a checkout without trusting the package number.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OPENAC_BUILD_SHA");
    let from_env = std::env::var("OPENAC_BUILD_SHA")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let sha = from_env
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(std::env::var("CARGO_MANIFEST_DIR").ok()?)
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=OPENAC_BUILD_SHA={sha}");
}
