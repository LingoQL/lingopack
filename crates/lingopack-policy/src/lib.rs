//! Layered security policy with strict precedence: platform > organization >
//! project > repository configuration > provider defaults.

pub mod policy;

pub use policy::*;
