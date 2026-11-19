//! Deterministic oracles and the embedded out-of-band interaction service.

pub mod access_control;
pub mod browser;
pub mod credentials;
pub mod exposure;
pub mod oob;
pub mod oracle;

pub use access_control::{AccessControlError, AccessControlOracle, IdorResult};
pub use browser::{find_chrome, BrowserError, BrowserOracle, XssExecution};
pub use credentials::{CredentialAttempt, CredentialError, CredentialsOracle};
pub use exposure::{Exposure, ExposureError, ExposureOracle};
pub use oob::{OobError, OobServer};
pub use oracle::{Oracle, Verdict, VerifyError};
