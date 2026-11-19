//! Native process execution, capability detection, command policy and rate limiting.

pub mod capability;
pub mod command;
pub mod executor;
pub mod ratelimit;

pub use capability::{detect_capabilities, find_on_path, CapabilityReport, ToolCapability};
pub use command::{CommandChecker, CommandDecision, CommandOutcome, CommandSpec};
pub use executor::{ExecError, LocalExecutor};
pub use ratelimit::RateLimiter;
