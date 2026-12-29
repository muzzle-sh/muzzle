//! The egress proxy (EGR): listener and client authentication, strict HTTP/1.1 handling, the
//! allowlist and destination checks, DNS, tunnel vs interception, upstream connections and the
//! corporate proxy, the muzzle CA and trust files, and the agent's proxy environment.

pub mod addr;
pub mod auth;
pub mod ca;
pub mod connect;
pub mod dns;
pub mod env;
pub mod git;
mod h2bridge;
pub mod host;
pub mod http1;
pub mod mode;
pub mod observe;
pub mod proxy;
pub mod selfreq;
pub mod trust;
pub mod trust_cmd;
pub mod upstream;
