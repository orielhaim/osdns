use std::fmt;

use serde::{Deserialize, Serialize};

/// Identifies the DNS configuration backend in use.
///
/// The backend is selected by [`DnsManager`](crate::DnsManager) construction
/// from the component that actually owns DNS state on the host. See
/// [`Capabilities`] for what the active backend guarantees.
///
/// [`BackendKind`] is [`#[non_exhaustive]`](https://doc.rust-lang.org/reference/attributes/type_system.html)
/// so new backends can be added without a breaking change; match with a
/// wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    /// `systemd-resolved` via `org.freedesktop.resolve1`.
    SystemdResolved,
    /// NetworkManager via its D-Bus API.
    NetworkManager,
    /// The Openresolv implementation of the `resolvconf(8)` utility.
    Openresolv,
    /// Debian classic resolvconf, with native interface ordering.
    DebianResolvconf,
    /// Direct manipulation of `/etc/resolv.conf`.
    ResolvConfFile,
    /// The Windows IP Helper API (`GetInterfaceDnsSettings` et al.).
    WindowsIpHelper,
    /// Apple SystemConfiguration.
    MacosSystemConfiguration,
    /// In-memory backend used by the `test-util` feature for tests.
    ///
    /// Never selected for real managers; construct it explicitly through
    /// `testing::FakeDns` in tests.
    Fake,
}

impl BackendKind {
    /// Whether the native implementation is available in this build and on this target.
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::SystemdResolved => cfg!(all(target_os = "linux", feature = "systemd-resolved")),
            Self::NetworkManager => cfg!(all(target_os = "linux", feature = "network-manager")),
            Self::DebianResolvconf => cfg!(all(target_os = "linux", feature = "debian-resolvconf")),
            Self::Openresolv => cfg!(all(
                any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "netbsd"
                ),
                feature = "openresolv"
            )),
            Self::ResolvConfFile => cfg!(all(
                any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "netbsd"
                ),
                feature = "resolv-conf"
            )),
            Self::MacosSystemConfiguration => cfg!(all(target_os = "macos", feature = "macos")),
            Self::WindowsIpHelper => cfg!(all(target_os = "windows", feature = "windows")),
            Self::Fake => cfg!(feature = "test-util"),
        }
    }

    /// Returns `true` for real operating-system backends and `false` for the
    /// in-memory test backend.
    pub fn is_real(&self) -> bool {
        *self != BackendKind::Fake
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            BackendKind::SystemdResolved => "systemd-resolved",
            BackendKind::NetworkManager => "network-manager",
            BackendKind::Openresolv => "openresolv",
            BackendKind::DebianResolvconf => "debian-resolvconf",
            BackendKind::ResolvConfFile => "resolv-conf-file",
            BackendKind::WindowsIpHelper => "windows-ip-helper",
            BackendKind::MacosSystemConfiguration => "macos-system-configuration",
            BackendKind::Fake => "fake",
        };
        f.write_str(name)
    }
}

/// How the native DNS resource is released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum Ownership {
    /// Closing the native session releases the configuration, even on process exit.
    Session,
    /// An independent named record. Removing it exposes current system inputs.
    Overlay,
    /// Existing settings. Restoration needs a before image and ownership checks.
    Shared,
}

/// How a capability is supplied on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Support {
    /// This mechanism cannot express the request.
    Unsupported,
    /// Provided by the backend itself.
    Native,
    /// Depends on a verified subscriber or service configuration.
    Conditional {
        /// Whether the dependency was verified at the last probe.
        available: bool,
        /// The relevant host dependency.
        requirement: &'static str,
    },
}

impl Support {
    /// Whether this capability can be used at the time of the probe.
    pub fn available(self) -> bool {
        matches!(
            self,
            Self::Native
                | Self::Conditional {
                    available: true,
                    ..
                }
        )
    }
}

/// Evidence a backend can obtain after writing the DNS settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum Verification {
    /// Only the configured native fields are observable.
    Configuration,
    /// Resolver ordering in the generated configuration can be inspected.
    ResolverOrder,
    /// Resolver selection and a subscriber's generated forwarding rules can be inspected.
    ForwardingRules,
}

/// Policy for selecting a compiled, suitable DNS backend.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum BackendSelection {
    /// Follow the host's active DNS manager.
    #[default]
    Auto,
    /// Use this backend when it can manage the active resolver path, otherwise autodetect.
    Prefer(BackendKind),
    /// Fail if the requested backend is absent or unsuitable.
    Require(BackendKind),
}

/// Current backend guarantees. Reprobe when a service or subscriber changes.
/// DNS configuration does not establish a traffic isolation boundary.
///
/// The struct is `#[non_exhaustive]`: construct with [`Capabilities::new`]
/// plus `with_*` builders, never with a literal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Capabilities {
    /// The backend these capabilities describe.
    pub backend: BackendKind,
    /// Whether current DNS state can be read.
    pub read: bool,
    /// Whether global (system-wide) DNS can be configured.
    pub global_dns: bool,
    /// Whether per-interface DNS can be configured.
    pub per_interface_dns: bool,
    /// Whether search domains can be configured.
    pub search_domains: bool,
    /// Runtime support for domain-specific routing.
    pub split_dns: Support,
    /// Whether a routing suffix may be omitted from the search list.
    /// Some subscribers require every routed domain to be searchable.
    pub routing_only: Support,
    /// Runtime support for excluding competing sources from the backend's output.
    pub exclusive: Support,
    /// Whether explicit numeric resolver priority is supported.
    pub priority: bool,
    /// How the preferred default DNS resource is owned.
    pub ownership: Ownership,
    /// Strongest resolver evidence this backend checks, short of sending a query.
    pub verification: Verification,
    /// Whether explicit default-route semantics (`default_route`) can be
    /// faithfully represented. When `false`, any config with
    /// `default_route.is_some()` is rejected with
    /// [`Error::Unsupported`](crate::Error::Unsupported)
    /// before mutation; backends must never silently ignore it.
    pub default_route: bool,
    /// Whether native change notifications are supported.
    pub watch: bool,
    /// Whether the OS DNS cache can be flushed (best-effort only).
    pub cache_flush: bool,
    /// How strongly this backend can condition a mutation on current state.
    pub mutation_guard: MutationGuard,
    /// Whether a successful mutation can name the resulting state.
    pub ownership_identity: OwnershipIdentity,
    /// How strongly an observed resource incarnation is bound to mutation.
    pub resource_binding: ResourceBinding,
}

impl Capabilities {
    /// Creates capabilities for `backend` with every capability disabled.
    pub fn new(backend: BackendKind) -> Self {
        Self {
            backend,
            read: false,
            global_dns: false,
            per_interface_dns: false,
            search_domains: false,
            split_dns: Support::Unsupported,
            routing_only: Support::Unsupported,
            exclusive: Support::Unsupported,
            priority: false,
            ownership: Ownership::Shared,
            verification: Verification::Configuration,
            default_route: false,
            watch: false,
            cache_flush: false,
            mutation_guard: MutationGuard::Unconditional,
            ownership_identity: OwnershipIdentity::BestEffort,
            resource_binding: ResourceBinding::StableTarget,
        }
    }

    /// Resolves the portable default target without choosing a physical interface.
    pub fn default_scope(&self) -> crate::DnsScope {
        if self.global_dns {
            crate::DnsScope::Global
        } else {
            crate::DnsScope::Interface(crate::InterfaceSelector::Default)
        }
    }

    /// Sets [`Capabilities::read`].
    pub fn with_read(mut self, enabled: bool) -> Self {
        self.read = enabled;
        self
    }

    /// Sets [`Capabilities::global_dns`].
    pub fn with_global_dns(mut self, enabled: bool) -> Self {
        self.global_dns = enabled;
        self
    }

    /// Sets [`Capabilities::per_interface_dns`].
    pub fn with_per_interface_dns(mut self, enabled: bool) -> Self {
        self.per_interface_dns = enabled;
        self
    }

    /// Sets [`Capabilities::search_domains`].
    pub fn with_search_domains(mut self, enabled: bool) -> Self {
        self.search_domains = enabled;
        self
    }

    /// Sets [`Capabilities::split_dns`].
    pub fn with_split_dns(mut self, enabled: bool) -> Self {
        self.split_dns = if enabled {
            Support::Native
        } else {
            Support::Unsupported
        };
        self.routing_only = self.split_dns;
        self
    }

    /// Sets [`Capabilities::default_route`].
    pub fn with_default_route(mut self, enabled: bool) -> Self {
        self.default_route = enabled;
        self
    }

    /// Sets [`Capabilities::watch`].
    pub fn with_watch(mut self, enabled: bool) -> Self {
        self.watch = enabled;
        self
    }

    /// Sets [`Capabilities::cache_flush`].
    pub fn with_cache_flush(mut self, enabled: bool) -> Self {
        self.cache_flush = enabled;
        self
    }

    /// Sets [`Capabilities::mutation_guard`].
    pub fn with_mutation_guard(mut self, guard: MutationGuard) -> Self {
        self.mutation_guard = guard;
        self
    }

    /// Sets [`Capabilities::ownership_identity`].
    pub fn with_ownership_identity(mut self, identity: OwnershipIdentity) -> Self {
        self.ownership_identity = identity;
        self
    }

    /// Sets [`Capabilities::resource_binding`].
    pub fn with_resource_binding(mut self, binding: ResourceBinding) -> Self {
        self.resource_binding = binding;
        self
    }
}

/// Strength of the binding between a captured incarnation and mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum ResourceBinding {
    /// The mutation target itself has stable native identity.
    StableTarget,
    /// A native generation/object guard binds mutation to the observation.
    NativeGuarded,
    /// Identity is rechecked immediately before an unconditional native API;
    /// the platform still permits a final selector-reuse race.
    PreflightOnly,
}

/// How a backend conditions mutations on observed state.
///
/// Independent of [`OwnershipIdentity`]: a backend may refuse a write when
/// the expected generation does not match and still be unable to name the
/// state that write produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum MutationGuard {
    /// Native compare-and-mutate. A rejection means the backend did not
    /// mutate.
    CompareAndMutate,
    /// The platform has no atomic conditional mutation. Applies and restores
    /// are ordinary writes. A compare-then-write sequence can lose a race
    /// with another writer.
    Unconditional,
}

/// Whether a backend can name the state produced by a mutation.
///
/// [`OwnershipIdentity::Durable`] means later ownership checks use that
/// identity. [`OwnershipIdentity::BestEffort`] means they compare DNS values
/// only, which cannot tell an external rewrite of the same values apart from
/// our own write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum OwnershipIdentity {
    /// Generation, version, or file identity issued with the mutation.
    Durable,
    /// No mutation identity. Restoration compares DNS values and then writes.
    BestEffort,
}
