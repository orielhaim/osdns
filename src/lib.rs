#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![warn(clippy::all)]

//! Configure the host resolver on Linux, macOS, Windows, FreeBSD and NetBSD.
//!
//! A [`DnsConfig`] describes a policy. A [`Lease`] keeps that policy installed.
//! The backend chooses session-owned keys, independent registration records, or
//! guarded changes to shared settings. One policy can span several resources.
//!
//! # Install a preferred resolver
//!
//! ```no_run
//! use osdns::{DnsConfig, DnsManager, LeaseStatus};
//!
//! # fn main() -> osdns::Result<()> {
//! let manager = DnsManager::builder().owner("io.example.agent").build()?;
//! let caps = manager.capabilities()?;
//! let policy = DnsConfig::builder(caps.default_scope())
//!     .nameserver("192.0.2.53".parse().unwrap())
//!     .build()?;
//! let lease = manager.apply(&policy)?;
//! if let LeaseStatus::Installed(evidence) = lease.status() {
//!     println!("Verified {evidence:?}");
//! }
//! // Hold the lease for the lifetime of the tunnel or local resolver.
//! lease.restore()?;
//! # Ok(())
//! # }
//! ```
//!
//! [`Capabilities::default_scope`] selects a system-wide policy where available,
//! or follows the default interface. Supply a named interface to follow a
//! particular connection, or an index to pin an incarnation. On macOS use
//! [`DnsScope::Global`] for synthetic resolver services. Explicitly named
//! macOS services have separate, shared DNS settings.
//!
//! # Route a suffix without adding it to the search list
//!
//! ```no_run
//! # use osdns::{DnsConfig, DnsManager};
//! # fn main() -> osdns::Result<()> {
//! # let manager = DnsManager::builder().owner("io.example.agent").build()?;
//! let caps = manager.capabilities()?;
//! if caps.routing_only.available() {
//!     let split = DnsConfig::builder(caps.default_scope())
//!         .nameserver("192.0.2.53".parse().unwrap())
//!         .routing_domain("corp.example")
//!         .build()?;
//!     manager.validate(&split)?;
//!     let lease = manager.apply(&split)?;
//!     lease.restore()?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Use [`DnsConfigBuilder::search_domain`] to request suffix expansion.
//! [`DnsConfigBuilder::default_route`] can combine default and suffix routing
//! on supporting systems. [`DnsManager::apply_all`] installs independent
//! server lists when the native resources can coexist. [`DnsManager::validate`]
//! checks current host capabilities, including Openresolv subscriber support.
//!
//! # Lifetime and recovery
//!
//! [`ConflictPolicy::Cooperative`] leaves external changes alone. Call
//! [`Lease::refresh`] to replan a moving target. [`ConflictPolicy::Enforce`]
//! maintains an internal observer and retries interrupted operations. It may
//! adopt a new base for shared settings. It never takes over a foreign record.
//! Native changes spanning multiple resources can have visible intermediate
//! states. Check [`Lease::status`], [`Lease::pending_durability`], and
//! [`DnsManager::observation_health`] when handling errors.
//!
//! On startup, examine [`DnsManager::recover_stale`] outcomes for durable
//! changes. The writing version must resolve any pre-0.4 journals. macOS
//! synthetic keys close with the owning SystemConfiguration sessions. Explicit
//! [`Lease::restore`] reports errors and returns a retryable [`LeaseFailure`].
//! Dropping a lease attempts cleanup once.
//!
//! # Evidence and security
//!
//! [`Verification`] describes configuration evidence. A resolver may cache
//! older settings, use a scoped or more specific rule, or fall back during an
//! outage. Applications can bypass the OS resolver. Traffic isolation requires
//! separate routing and firewall controls. [`Preference::Exclusive`] applies
//! only to the native resolver inputs on backends that support it.
//!
//! Calls are synchronous and may block on OS services, locks, or disk I/O.
//! Linux D-Bus backends drive their own I/O. No application executor is needed.
//! Mutations generally require elevated privileges. The library never elevates.
//!
//! # Cargo features
//!
//! Defaults enable each target's native backends. With `default-features = false`,
//! select `systemd-resolved`, `network-manager`, `debian-resolvconf`, `openresolv`,
//! `resolv-conf`, `macos`, or `windows`. `tracing` and `test-util` are optional.
//! [`BackendSelection`] controls runtime selection among suitable compiled
//! backends. [`Error::BackendNotCompiled`] indicates an excluded backend.
//! Unsupported operating systems return [`Error::UnsupportedPlatform`].

#[macro_use]
mod macros;

/// Backend capability model: what each platform backend can guarantee.
pub mod capability;
/// Platform-neutral DNS configuration model with validated builders.
pub mod config;
/// The typed error model.
pub mod error;
/// Network interface information.
pub mod interface;
/// Active intents, observable status and retryable release failures.
pub mod lease;
/// The [`DnsManager`] entry point and builder.
pub mod manager;
/// [`DnsSuffix`] normalization and the normalized configuration form.
pub mod normalize;
/// Resource identifiers and inter-process resource locking.
pub mod ownership;
/// Watch events and handles.
pub mod watch;

#[cfg(feature = "test-util")]
pub mod testing;

mod fault;
mod fsutil;
mod journal;
mod platform;
mod reconciliation;
mod recovery;
mod transaction;

pub use capability::{
    BackendKind, BackendSelection, Capabilities, MutationGuard, Ownership, OwnershipIdentity,
    ResourceBinding, Support, Verification,
};
pub use config::{DnsConfig, DnsConfigBuilder, DnsScope, InterfaceSelector, Preference};
pub use error::{ConflictReason, Error, Result};
pub use interface::InterfaceInfo;
pub use lease::{Lease, LeaseFailure, LeaseStatus};
pub use manager::{
    ConflictPolicy, DnsManager, DnsManagerBuilder, ObservationHealth, RecoveryOutcome,
};
pub use normalize::DnsSuffix;
pub use ownership::ResourceId;
pub use watch::{DnsEvent, WatchCallback, WatchHandle};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DnsManager>();
        assert_send_sync::<Lease>();
        assert_send_sync::<Error>();
        assert_send_sync::<DnsConfig>();
        assert_send_sync::<DnsSuffix>();
        assert_send_sync::<ResourceId>();
    }
}
