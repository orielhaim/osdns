#[cfg(all(
    any(target_os = "freebsd", target_os = "netbsd"),
    any(feature = "openresolv", feature = "resolv-conf")
))]
pub(crate) mod bsd;
#[cfg(any(
    all(target_os = "linux", feature = "debian-resolvconf"),
    all(
        any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
        feature = "openresolv"
    ),
    all(target_os = "macos", feature = "macos")
))]
mod command;
#[cfg(feature = "test-util")]
pub(crate) mod fake;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(all(target_os = "macos", feature = "macos"))]
pub(crate) mod macos;
// The conversion and effective-table parser have no Core Foundation dependencies.
#[cfg(all(test, not(all(target_os = "macos", feature = "macos"))))]
#[path = "macos/policy.rs"]
mod darwin_policy;
#[cfg(any(
    feature = "test-util",
    target_os = "linux",
    all(
        any(target_os = "freebsd", target_os = "netbsd"),
        any(feature = "openresolv", feature = "resolv-conf")
    )
))]
#[cfg_attr(
    not(all(
        target_os = "linux",
        feature = "systemd-resolved",
        feature = "network-manager",
        feature = "resolv-conf"
    )),
    allow(dead_code)
)]
pub(crate) mod text_config;
#[cfg(any(
    target_os = "linux",
    all(
        any(target_os = "freebsd", target_os = "netbsd"),
        any(feature = "openresolv", feature = "resolv-conf")
    )
))]
pub(crate) mod unix;
#[cfg(all(target_os = "windows", feature = "windows"))]
pub(crate) mod windows;

use crate::capability::{BackendKind, Capabilities, OwnershipIdentity};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::watch::{WatchCallback, WatchHandle};
use serde::{Deserialize, Serialize};

/// An exact, opaque capture of a platform resource's native DNS state.
///
/// Only the backend that produced a snapshot can interpret it. Snapshots are
/// serialized into journals so restoration works after crashes and reboots.
/// They must retain enough native state for lossless restoration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlatformSnapshot {
    pub(crate) backend: BackendKind,
    pub(crate) resource: ResourceId,
    pub(crate) data: SnapshotData,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum SnapshotData {
    #[cfg(feature = "test-util")]
    Fake(fake::FakeSnapshotData),
    #[cfg(all(target_os = "linux", feature = "systemd-resolved"))]
    SystemdResolved(linux::resolve1::ResolvedSnapshot),
    #[cfg(all(target_os = "linux", feature = "network-manager"))]
    NetworkManager(linux::network_manager::NmSnapshotData),
    #[cfg(all(
        any(target_os = "freebsd", target_os = "linux", target_os = "netbsd"),
        any(
            feature = "openresolv",
            all(target_os = "linux", feature = "debian-resolvconf")
        )
    ))]
    Resolvconf(unix::records::RecordSnapshot),
    #[cfg(all(
        any(target_os = "freebsd", target_os = "linux", target_os = "netbsd"),
        feature = "resolv-conf"
    ))]
    ResolvConfFile(unix::direct::DirectSnapshot),
    #[cfg(all(target_os = "macos", feature = "macos"))]
    MacosSystemConfiguration(macos::MacosSnapshot),
    #[cfg(all(target_os = "windows", feature = "windows"))]
    WindowsIpHelper(windows::WindowsSnapshot),
    // Keep the enum inhabited on builds without any native backend. This
    // variant can neither be constructed from a journal nor serialized.
    #[serde(skip)]
    #[allow(dead_code)]
    NoOsBackend,
}

/// Backend-defined evidence naming the native resource incarnation that a
/// journal record was created against.  This is deliberately separate from
/// [`ResourceId`], which is only the current mutation/locking target.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceIdentity {
    pub(crate) backend: BackendKind,
    pub(crate) resource: ResourceId,
    pub(crate) data: IdentityData,
    #[cfg(all(
        target_os = "linux",
        any(feature = "systemd-resolved", feature = "network-manager")
    ))]
    #[serde(skip)]
    pub(crate) live_handle: Option<std::sync::Arc<std::fs::File>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum IdentityData {
    Untracked,
    #[cfg(feature = "test-util")]
    Fake(fake::FakeIdentity),
    #[cfg(all(target_os = "linux", feature = "systemd-resolved"))]
    SystemdResolved(linux::link::Identity),
    #[cfg(all(target_os = "linux", feature = "network-manager"))]
    NetworkManager(linux::network_manager::NmResourceIdentity),
}

impl ResourceIdentity {
    pub(crate) fn new(backend: BackendKind, resource: ResourceId, data: IdentityData) -> Self {
        Self {
            backend,
            resource,
            data,
            #[cfg(all(
                target_os = "linux",
                any(feature = "systemd-resolved", feature = "network-manager")
            ))]
            live_handle: None,
        }
    }
}

/// Result of comparing durable incarnation evidence with the current OS.
///
/// `Gone` / `Replaced` / `Ambiguous` are constructed by backends that track
/// native incarnation identity (Linux, and the `test-util` fake). Platforms
/// that keep the default always-`Same` implementation still match on these
/// variants in shared recovery/reconcile paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum ResourceStatus {
    Same,
    Gone,
    Replaced,
    Ambiguous,
}

/// One backend observation that binds incarnation evidence to the DNS
/// snapshot captured from that same native object.
#[derive(Debug, Clone)]
pub(crate) struct BoundObservation {
    pub(crate) identity: ResourceIdentity,
    pub(crate) snapshot: PlatformSnapshot,
}

impl PlatformSnapshot {
    #[allow(dead_code)]
    pub(crate) fn new(backend: BackendKind, resource: ResourceId, data: SnapshotData) -> Self {
        Self {
            backend,
            resource,
            data,
        }
    }
}

/// What a backend mutation actually did. The engine must not treat every
/// `Err` as the same state: a CAS rejection is not a partial write.
#[derive(Debug)]
pub(crate) enum MutationAttempt {
    /// The mutation completed. `produced` is backend-issued identity of the
    /// resulting state (generation, version, file identity) when the backend
    /// can name it. A later rollback may use it as `expected`; a fresh read
    /// after failure is not a substitute.
    Performed { produced: Option<PlatformSnapshot> },
    /// The backend guarantees it did not mutate (compare-and-mutate rejected
    /// the call). Must never trigger rollback.
    Rejected { error: Error },
    /// The mutation may have occurred. Rollback is allowed only when
    /// `produced` is backend-issued proof of the state we created.
    Indeterminate {
        error: Error,
        produced: Option<PlatformSnapshot>,
    },
}

impl MutationAttempt {
    #[allow(dead_code)]
    pub(crate) fn from_apply_result(result: Result<()>) -> Self {
        match result {
            Ok(_) => Self::Performed { produced: None },
            Err(error) if error.is_external_modification() => Self::Rejected { error },
            Err(error) => Self::Indeterminate {
                error,
                produced: None,
            },
        }
    }
}

/// A native session owns its keys. Dropping it must release only those keys,
/// including when installation or an update fails partway through.
pub(crate) trait NativeSession: Send {
    fn resources(&self) -> &[ResourceId];
    fn update(&mut self, plan: &NormalizedConfig) -> Result<()>;
    fn verify(&mut self) -> Result<crate::Verification>;
    fn reconcile(&mut self) -> Result<()>;
    fn close(&mut self) -> Result<()>;
}

/// An intent can map to a lifetime-bound native session or independently
/// locked resources requiring durable evidence after the process exits.
pub(crate) enum Plan {
    #[allow(dead_code)]
    Session,
    Persistent {
        resources: Vec<ResourceId>,
        // A numeric selector can resolve to a new GUID even if all the
        // current targets are independent namespace overlays.
        pinned_guid: Option<uuid::Uuid>,
    },
}

impl Plan {
    pub(crate) fn single(resource: ResourceId) -> Self {
        Self::Persistent {
            resources: vec![resource],
            pinned_guid: None,
        }
    }
}

/// The boundary between the transaction engine and platform-specific code.
///
/// Implementations are crate-internal; the public API never exposes
/// platform-specific structures. Backends own semantic equality
/// ([`Backend::equivalent`], [`Backend::matches_desired`]) because only they
/// know which parts of native state are meaningful.
pub(crate) trait Backend: Send + Sync {
    fn kind(&self) -> BackendKind;

    fn capabilities(&self) -> Capabilities;

    fn current_capabilities(&self) -> Result<Capabilities> {
        Ok(self.capabilities())
    }

    fn plan(&self, intent: &DnsConfig, _lease: uuid::Uuid) -> Result<Plan> {
        self.primary_resource(intent.scope()).map(Plan::single)
    }

    fn open_session(
        &self,
        _lease: uuid::Uuid,
        _intent: &DnsConfig,
    ) -> Result<Box<dyn NativeSession>> {
        Err(Error::unsupported(
            self.kind(),
            "no native session ownership",
        ))
    }

    /// Returns the public resolver configuration. It may be an aggregate,
    /// or be assembled from multiple fields with different native owners.
    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig>;

    /// Single-resource backends can use the same selector for planning and
    /// read-only snapshots. Aggregates and overlays supply their own plan.
    fn primary_resource(&self, _scope: &DnsScope) -> Result<ResourceId> {
        Err(Error::unsupported(
            self.kind(),
            "no primary shared resource",
        ))
    }

    #[allow(dead_code)]
    fn primary_snapshot(&self, scope: &DnsScope) -> Result<PlatformSnapshot> {
        self.capture(&self.primary_resource(scope)?)
    }

    /// Verify propagation independently of the ownership comparison. `previous`
    /// is the snapshot immediately before the write, or the current snapshot
    /// for a read-only check. A removed route must propagate too.
    fn activation(
        &self,
        _previous: &PlatformSnapshot,
        _plan: &NormalizedConfig,
    ) -> Result<crate::Verification> {
        Ok(crate::Verification::Configuration)
    }

    /// Check that a withdrawn overlay has propagated before discarding its
    /// remaining journal evidence, including retries after partial failures.
    fn confirm_release(
        &self,
        _target: &PlatformSnapshot,
        _previous: Option<&PlatformSnapshot>,
    ) -> Result<()> {
        Ok(())
    }

    /// The same backend may combine independently owned rules and shared settings.
    fn ownership(&self, _resource: &ResourceId) -> crate::Ownership {
        crate::Ownership::Shared
    }

    /// Called strictly on acquisition, never when verifying a live lease.
    fn check_vacant(&self, _snapshot: &PlatformSnapshot) -> Result<()> {
        Ok(())
    }

    /// Can a missing record be registered again? Existing foreign records
    /// never become an overlay's restoration base, even under Enforce.
    fn may_rebase(&self, _snapshot: &PlatformSnapshot) -> bool {
        true
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>>;

    /// Captures the native lifetime identity before a journal is written.
    fn identify(&self, resource: &ResourceId) -> Result<ResourceIdentity> {
        Ok(ResourceIdentity::new(
            self.kind(),
            resource.clone(),
            IdentityData::Untracked,
        ))
    }

    /// Establishes whether `identity` still denotes the same native object.
    /// This must run before any resource-scoped DNS read or mutation.
    fn resource_status(&self, identity: &ResourceIdentity) -> Result<ResourceStatus> {
        if identity.backend != self.kind() || identity.resource.as_str().is_empty() {
            return Err(Error::JournalCorrupt(
                "resource identity backend/resource mismatch".to_string(),
            ));
        }
        Ok(ResourceStatus::Same)
    }

    /// Captures identity and DNS state as one coherent backend observation.
    fn observe(&self, resource: &ResourceId) -> Result<BoundObservation> {
        let identity = self.identify(resource)?;
        let snapshot = self.capture(resource)?;
        if self.resource_status(&identity)? != ResourceStatus::Same {
            return Err(Error::ResourceIdentity {
                backend: self.kind(),
                resource: resource.clone(),
                message: "resource incarnation changed while it was being observed".to_string(),
            });
        }
        Ok(BoundObservation { identity, snapshot })
    }

    /// Applies through the authoritative incarnation-checked operation path.
    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> MutationAttempt;

    /// Restores through the authoritative incarnation-checked operation path.
    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> MutationAttempt;

    /// Reads the authoritative current state of `resource`.
    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot>;

    /// Reads the state back after a mutation for verification.
    fn readback(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        self.capture(resource)
    }

    /// Whether a successful write issues an identity for this resource.
    /// Mixed backends can provide stronger evidence on independent records.
    /// The default is [`Capabilities::ownership_identity`].
    fn ownership_identity(&self, _resource: &ResourceId) -> OwnershipIdentity {
        self.capabilities().ownership_identity
    }

    /// Whether `claimed` still names `current` as a state we produced.
    fn owns_current(&self, claimed: &PlatformSnapshot, current: &PlatformSnapshot) -> bool {
        match self.ownership_identity(&claimed.resource) {
            OwnershipIdentity::Durable => self.proves_current(claimed, current),
            OwnershipIdentity::BestEffort => self.equivalent(claimed, current),
        }
    }

    /// Whether `proof` still names `current` as the same backend-issued
    /// mutation (generation, version, or file identity). Semantic DNS
    /// equality is not enough: an external writer can reproduce the same
    /// nameservers under a new identity.
    fn proves_current(&self, _proof: &PlatformSnapshot, _current: &PlatformSnapshot) -> bool {
        false
    }

    /// Semantic equality of two snapshots of the same resource: `true` when
    /// the managed DNS fields are equivalent.
    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool;

    /// Whether `snapshot` already expresses the semantics of `plan`.
    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool;

    /// Backend-specific semantic validation: reject plans the backend cannot
    /// faithfully represent, even when the generic capability checks pass.
    ///
    /// Runs after [`crate::config::validate_against`] and before any lock,
    /// journal write, or OS mutation. The default is to accept everything.
    fn validate_plan(&self, _intent: &DnsConfig, _caps: &Capabilities) -> Result<()> {
        Ok(())
    }

    /// Starts native change notifications for the backend's resources.
    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let _ = callback;
        Err(Error::unsupported(
            self.kind(),
            "this backend does not support change notifications",
        ))
    }

    /// Flushes the OS DNS cache. Best-effort only; never part of
    /// correctness.
    fn flush_cache(&self) -> Result<()> {
        Err(Error::unsupported(
            self.kind(),
            "this backend does not support cache flushing",
        ))
    }
}

/// Selects a native backend. A preference never bypasses resolver ownership checks.
pub(crate) fn select_backend(
    owner: &str,
    selection: crate::BackendSelection,
) -> Result<std::sync::Arc<dyn Backend>> {
    use crate::BackendSelection;
    let requested = match selection {
        BackendSelection::Auto => None,
        BackendSelection::Prefer(kind) | BackendSelection::Require(kind) => Some(kind),
    };
    if let BackendSelection::Require(kind) = selection
        && !kind.is_compiled()
    {
        return Err(Error::BackendNotCompiled(kind));
    }
    let backend = detect_backend(owner, requested)?;
    if let BackendSelection::Require(kind) = selection
        && backend.kind() != kind
    {
        return Err(Error::BackendUnavailable(format!(
            "required {kind}, but the active DNS manager is {}",
            backend.kind()
        )));
    }
    Ok(backend)
}

fn detect_backend(
    owner: &str,
    preference: Option<BackendKind>,
) -> Result<std::sync::Arc<dyn Backend>> {
    let _ = (owner, preference);
    #[cfg(target_os = "linux")]
    {
        linux::detect::select(owner, preference)
    }
    #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
    {
        #[cfg(any(feature = "resolv-conf", feature = "openresolv"))]
        {
            bsd::select(owner)
        }
        #[cfg(not(any(feature = "resolv-conf", feature = "openresolv")))]
        {
            Err(Error::BackendUnavailable(
                "no BSD DNS backend compiled".into(),
            ))
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[cfg(feature = "macos")]
        {
            Ok(std::sync::Arc::new(macos::MacosBackend::new(owner)))
        }
        #[cfg(not(feature = "macos"))]
        {
            Err(Error::BackendNotCompiled(
                BackendKind::MacosSystemConfiguration,
            ))
        }
    }
    #[cfg(target_os = "windows")]
    {
        #[cfg(feature = "windows")]
        {
            Ok(std::sync::Arc::new(windows::WindowsBackend::new(owner)))
        }
        #[cfg(not(feature = "windows"))]
        {
            Err(Error::BackendNotCompiled(BackendKind::WindowsIpHelper))
        }
    }
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "linux",
        target_os = "netbsd",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        Err(Error::unsupported_platform())
    }
}

/// Explicit construction for isolated platform tests. Never used for runtime selection.
#[cfg(feature = "test-util")]
pub(crate) fn construct_backend(
    kind: BackendKind,
    owner: &str,
) -> Result<std::sync::Arc<dyn Backend>> {
    use std::sync::Arc;
    let _ = owner;
    match kind {
        #[cfg(all(target_os = "linux", feature = "systemd-resolved"))]
        BackendKind::SystemdResolved => Ok(Arc::new(linux::resolved::SystemdResolved::connect()?)),
        #[cfg(all(target_os = "linux", feature = "network-manager"))]
        BackendKind::NetworkManager => {
            Ok(Arc::new(linux::network_manager::NetworkManager::connect()?))
        }
        #[cfg(all(
            target_os = "linux",
            any(feature = "openresolv", feature = "debian-resolvconf")
        ))]
        BackendKind::Openresolv | BackendKind::DebianResolvconf if kind.is_compiled() => {
            unix::records::new(
                kind,
                owner,
                std::env::var_os("OSDNS_TEST_RESOLV_CONF").map(Into::into),
            )
        }
        #[cfg(all(target_os = "linux", feature = "resolv-conf"))]
        BackendKind::ResolvConfFile => Ok(Arc::new(linux::direct::new())),
        #[cfg(all(
            any(target_os = "freebsd", target_os = "netbsd"),
            feature = "openresolv"
        ))]
        BackendKind::Openresolv => unix::records::new(kind, owner, None),
        #[cfg(all(
            any(target_os = "freebsd", target_os = "netbsd"),
            feature = "resolv-conf"
        ))]
        BackendKind::ResolvConfFile => Ok(Arc::new(bsd::direct::new())),
        #[cfg(all(target_os = "windows", feature = "windows"))]
        BackendKind::WindowsIpHelper => Ok(Arc::new(windows::WindowsBackend::new(owner))),
        #[cfg(all(target_os = "macos", feature = "macos"))]
        BackendKind::MacosSystemConfiguration => Ok(Arc::new(macos::MacosBackend::new(owner))),
        BackendKind::Fake => Ok(Arc::new(fake::FakeBackend::new())),
        _ => Err(Error::BackendNotCompiled(kind)),
    }
}
