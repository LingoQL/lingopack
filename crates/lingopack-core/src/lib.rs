//! Core domain model shared by every LingoPack crate.
//!
//! This crate deliberately contains no execution, network, or filesystem-mutating
//! logic. It defines the typed request, detection, provider-plan, configuration,
//! and coverage contracts used at every layer of the engine.

pub mod config;
pub mod coverage;
pub mod digest;
pub mod error;
pub mod ids;
pub mod images;
pub mod model;
pub mod path;
pub mod version;

pub use digest::Digest;
pub use error::{LingoPackError, Result};
pub use version::*;
