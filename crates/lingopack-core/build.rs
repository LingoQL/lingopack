//! Build-time metadata that should be correct in every build, including local
//! `cargo build` runs without CI environment variables.

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| {
            text.trim()
                .strip_prefix("rustc ")
                .unwrap_or(text.trim())
                .to_string()
        })
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=LINGOPACK_RUSTC_VERSION={version}");
}
