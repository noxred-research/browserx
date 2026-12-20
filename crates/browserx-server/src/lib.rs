//! BrowserX HTTP server.
//!
//! * [`api_router`]: the JSON API under `/v1` and the authenticated CDP relay at
//!   `/cdp/{session_id}/{token}`.
//! * [`ops_router`]: `/healthz`, `/readyz` and Prometheus `/metrics`.
//! * [`Config`]: the TOML configuration; [`run`] wires everything and serves.
//!
//! Every relay connection passes the host-protection policy (see [`host_policy`]):
//! no `file:` or internal-page navigation, no per-context proxy overrides, no
//! host file selection, downloads confined to a per-session directory. Dedicated
//! sessions otherwise get a transparent relay to the browser-level DevTools
//! endpoint. Shared-browser sessions get a scoped relay (see [`scope`]) that
//! confines a cooperative client to its own browser context; it is not a
//! boundary against a hostile tenant.
//!
//! The API listener is plaintext HTTP/WebSocket unless `[server] tls_cert_file` and
//! `tls_key_file` name PEM material, in which case it serves HTTPS/WSS itself (see [`TlsServer`]).
//! The operations listener is always plaintext. Without TLS configured, terminate TLS in front of
//! the server for any use beyond a trusted network or loopback.

mod api;
mod auth;
mod config;
mod dto;
mod error;
#[doc(hidden)]
pub mod fuzzing;
pub mod hardening;
pub mod host_policy;
mod limits;
mod listener;
mod ops;
mod relay;
mod run;
pub mod scope;
mod tls;

pub use api::{AppState, Owner, ReadyProbe, TOKEN_HEADER, api_router};
pub use auth::{Authenticator, key_digest};
pub use config::{
    ApiKeyConfig, AuthSection, Config, HealthSection, PoolSection, ServerSection, SessionSection,
    StorageSection,
};
pub use dto::{LeaseView, SnapshotView};
pub use error::{ApiError, status_of};
pub use limits::ServerLimits;
pub use ops::{ops_router, render_metrics};
pub use relay::MAX_MESSAGE_BYTES;
pub use run::{build, ping_lease_registry, run, serve, serve_tls, shutdown_signal};
pub use tls::TlsServer;
