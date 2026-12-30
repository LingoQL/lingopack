//! Security enforcement primitives. Nothing in this crate trusts repository
//! configuration, providers, or build processes to enforce boundaries.

pub mod archive;
pub mod paths;
pub mod secrets;
pub mod snapshot;

pub use archive::{
    extract_tar, extract_tar_gz, extract_tar_gz_with_policy, extract_tar_with_policy,
    ExtractionLimits, ExtractionPolicy, ExtractionReport,
};
pub use paths::{
    canonical_root, ensure_safe_dir, is_within, safe_join_existing, safe_join_for_write,
    safe_open_for_write,
};
pub use secrets::{SecretRedactor, SecretValue};
pub use snapshot::{
    scan_source_tree, snapshot_source_tree, SnapshotEntry, SnapshotEntryKind, SourceManifest,
    SourceSnapshotOptions,
};
