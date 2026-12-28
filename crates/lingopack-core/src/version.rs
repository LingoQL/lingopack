//! Product and protocol version constants.

pub const PRODUCT_NAME: &str = "LingoPack";
pub const PRODUCT_SLOGAN: &str = "Build anything. Anywhere.";
pub const PRODUCT_DESCRIPTION: &str = "Universal, zero-trust application build infrastructure.";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const LICENSE: &str = "Apache-2.0";
pub const REPOSITORY_URL: &str = "https://github.com/LingoQL/lingopack";
pub const WEBSITE_URL: &str = "https://github.com/LingoQL/lingopack";
/// Version of the `lingopack.toml` schema accepted by this release.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
/// Version of the BuildPlan intermediate representation.
pub const BUILD_PLAN_VERSION: u32 = 1;
/// Version of the artifact/deployment contract metadata schema.
pub const ARTIFACT_METADATA_VERSION: u32 = 1;
/// Version of the local cache format.
pub const CACHE_FORMAT_VERSION: u32 = 1;
/// Version of the provider capability interface.
pub const PROVIDER_API_VERSION: u32 = 1;
/// Version of the authenticated worker protocol.
pub const WORKER_PROTOCOL_VERSION: u32 = 1;
/// Version of the optional internal adapter protocol (not part of the standalone CLI).
pub const INTERNAL_ADAPTER_PROTOCOL_VERSION: &str = "lingopack.adapter/v1";

pub fn build_version() -> &'static str {
    option_env!("LINGOPACK_BUILD_VERSION").unwrap_or(VERSION)
}

pub fn git_commit() -> Option<&'static str> {
    option_env!("LINGOPACK_GIT_COMMIT")
}

pub fn rustc_version() -> &'static str {
    option_env!("LINGOPACK_RUSTC_VERSION").unwrap_or("unknown")
}
