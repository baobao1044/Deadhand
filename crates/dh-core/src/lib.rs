//! Core domain types for Deadhand.

pub mod budget;
pub mod config;
pub mod cvss;
pub mod error;
pub mod flag;
pub mod ids;
pub mod oob;
pub mod scope;
pub mod types;

pub use error::{CoreError, CoreResult};
pub use types::*;
