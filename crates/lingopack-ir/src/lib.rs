//! Versioned, strongly typed BuildPlan intermediate representation.
//!
//! The planner produces this IR without executing commands. The executor only
//! executes a validated plan. Canonical serialization and hashing are stable
//! and covered by golden tests.

pub mod dag;
pub mod plan;
pub mod validate;

pub use dag::{execution_layers, topological_order};
pub use plan::*;
