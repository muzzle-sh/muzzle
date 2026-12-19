//! User settings the CLI passes on (CLI-SET-001).

use std::time::Duration;

use sandbox_core::audit::store::Retention;
use sandbox_core::policy::AuditSection;

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub shutdown_grace: Duration,
    pub retention: Retention,
    pub internal_domains: Vec<String>,
}

// @spec CLI-SET-001
pub fn derive(shutdown_grace: Option<u32>, audit: &AuditSection) -> Settings {
    Settings {
        shutdown_grace: sandbox_core::proc::lifecycle::grace_period(shutdown_grace),
        retention: Retention::from_config(
            audit.retention_days,
            audit.retention_sessions,
            audit.retention_max_bytes,
        ),
        internal_domains: audit
            .internal_domains
            .iter()
            .map(|d| d.to_string())
            .collect(),
    }
}
