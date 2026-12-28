use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use uuid::Uuid;

use crate::capability::Capabilities;
use crate::config::{DnsConfig, DnsScope, validate_against};
use crate::error::{Error, Result};
use crate::fault::{CrashSignal, FaultAction, FaultHook, TxPoint};
use crate::interface::InterfaceInfo;
use crate::journal::JournalStore;
use crate::lease::Lease;
use crate::ownership::{ResourceId, ResourceLockManager};
use crate::platform::{Backend, select_backend};
use crate::reconciliation::{ReconcileWorker, Reconciler};
use crate::transaction::transaction_error;
use crate::watch::SuppressionRegistry;
use crate::watch::{WatchCallback, WatchHandle};

/// How the manager responds to topology changes and external writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Leave contested resources alone and let the caller handle conflicts.
    /// Use [`Lease::refresh`] to follow a moving target on demand.
    #[default]
    Cooperative,
    /// Observe active intents and replan them on topology changes.
    ///
    /// Stable external changes to shared settings can become the new base
    /// for a guarded reapplication. Independent records are recreated only
    /// when vacant. A foreign record blocks the operation. Releasing a
    /// rebased lease exposes the new base. Internal observation starts with
    /// the first lease and stops with the last. No public [`DnsManager::watch`]
    /// subscription is required. A backend without observation support
    /// rejects this mode.
    Enforce,
}

/// The result of inspecting one journal record during stale recovery.
///
/// Returned per record by [`DnsManager::recover_stale`]. Terminal lifetime
/// outcomes remove obsolete records without touching a replacement target;
/// conflicts, ambiguity, busy resources, and failures retain the record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryOutcome {
    /// A different application owner must recover or abandon this record.
    ForeignOwner {
        /// Resource still claimed by the journal.
        resource: ResourceId,
        /// Application ownership tag, not an OS authorization identity.
        owner: String,
    },
    /// The recorded transaction was still in effect; the original state was
    /// restored and verified, and the journal record was removed.
    Restored {
        /// The recovered resource.
        resource: ResourceId,
        /// The lease that left the record behind.
        lease_id: Uuid,
    },
    /// The resource already matched the original state. Native propagation
    /// was confirmed or retried where required, then the journal was cleared.
    JournalCleared {
        /// The recovered resource.
        resource: ResourceId,
        /// The lease that left the record behind.
        lease_id: Uuid,
    },
    /// The recorded native resource ceased to exist; its journal was removed.
    Gone {
        /// Historical mutation target.
        resource: ResourceId,
        /// Lease that owned it.
        lease_id: Uuid,
    },
    /// The selector now names a different native incarnation; no DNS access occurred.
    Replaced {
        /// Selector that now names another incarnation.
        resource: ResourceId,
        /// Lease that owned the old incarnation.
        lease_id: Uuid,
    },
    /// Incarnation equality cannot be proved safely; nothing was mutated.
    IdentityMismatch {
        /// Resource whose incarnation is ambiguous.
        resource: ResourceId,
        /// Lease that recorded it.
        lease_id: Uuid,
    },
    /// This record failed, but recovery continued with unrelated records.
    Failed {
        /// Resource whose recovery failed.
        resource: ResourceId,
        /// Lease that recorded it.
        lease_id: Uuid,
        /// Failure detail.
        detail: String,
    },
    /// The current state matches neither the recorded applied state nor the
    /// original state: another actor changed it. Nothing was mutated and the
    /// journal record was kept.
    ExternalConflict {
        /// The contended resource.
        resource: ResourceId,
        /// The lease that left the record behind.
        lease_id: Uuid,
    },
    /// The resource is currently locked by an active lease, so it was not
    /// inspected.
    Busy {
        /// The locked resource.
        resource: ResourceId,
    },
}

/// Operational state of a manager's internal Enforce observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationHealth {
    /// No active lease currently needs internal observation.
    Idle,
    /// Native subscriptions are operational.
    Operational,
    /// Observation was interrupted; scheduled resubscription and rescans continue.
    Degraded {
        /// Most recent subscription failure, when available.
        detail: String,
    },
}

pub(crate) struct Inner {
    pub(crate) owner: String,
    pub(crate) backend: Arc<dyn Backend>,
    pub(crate) locks: ResourceLockManager,
    pub(crate) journal: JournalStore,
    pub(crate) conflict_policy: ConflictPolicy,
    pub(crate) hook: Mutex<Option<Arc<dyn FaultHook>>>,
    pub(crate) suppressions: Arc<SuppressionRegistry>,
    pub(crate) active: Mutex<HashMap<ResourceId, std::sync::Weak<Mutex<crate::lease::LiveLease>>>>,
    #[allow(dead_code)]
    pub(crate) reconciler: Arc<Reconciler>,
    pub(crate) enforce: Mutex<EnforceState>,
}

/// Internal observation state for [`ConflictPolicy::Enforce`].
///
/// Independent of public [`DnsManager::watch`] subscriptions: the first
/// active lease starts one native watch feeding the shared reconciler, and
/// the last active lease ending stops it. `refs` counts live leases.
#[derive(Default)]
pub(crate) struct EnforceState {
    refs: usize,
    handle: Option<WatchHandle>,
    worker: Option<ReconcileWorker>,
    parked: bool,
    recovery: Option<WatchRecovery>,
}

struct WatchRecovery {
    next_retry: std::time::Instant,
    failures: u32,
    error: String,
}

impl std::fmt::Debug for EnforceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnforceState")
            .field("refs", &self.refs)
            .field("watching", &self.handle.is_some())
            .finish()
    }
}

const COALESCE_WINDOW: Duration = Duration::from_millis(50);

impl Inner {
    /// Starts internal Enforce observation when the first lease becomes
    /// active. Fails honestly with [`Error::Unsupported`] when the backend
    /// cannot watch, instead of silently behaving cooperatively.
    pub(crate) fn ensure_enforce_watch(self: &Arc<Self>) -> Result<()> {
        if self.conflict_policy != ConflictPolicy::Enforce {
            return Ok(());
        }
        if !self.backend.capabilities().watch {
            return Err(Error::unsupported(
                self.backend.kind(),
                "ConflictPolicy::Enforce requires change notifications, which this backend does not support",
            ));
        }
        let mut enforce = self.enforce.lock();
        if enforce.refs == 0 {
            debug_assert!(enforce.handle.is_none() && enforce.worker.is_none());
            let worker = ReconcileWorker::start(self)?;
            let callback = worker.feed.callback();
            match self.backend.start_watch(callback) {
                Ok(handle) => {
                    enforce.handle = Some(handle);
                    enforce.worker = Some(worker);
                    enforce.parked = false;
                }
                Err(error) => {
                    drop(enforce);
                    drop(worker);
                    return Err(error);
                }
            }
        }
        enforce.refs += 1;
        Ok(())
    }

    /// Releases one Enforce lease reference, stopping internal observation
    /// when the last active lease ends.
    pub(crate) fn release_enforce_watch(&self) {
        if self.conflict_policy != ConflictPolicy::Enforce {
            return;
        }
        let mut enforce = self.enforce.lock();
        if enforce.refs == 0 {
            return;
        }
        enforce.refs -= 1;
        if enforce.refs == 0 {
            let stopped = std::mem::take(&mut *enforce);
            drop(enforce);
            drop(stopped);
        }
    }

    pub(crate) fn refresh_enforce_watch(&self) {
        let mut enforce = self.enforce.lock();
        if enforce.refs == 0
            || enforce.parked
            || enforce.handle.as_ref().is_some_and(WatchHandle::is_running)
        {
            return;
        }
        let now = std::time::Instant::now();
        if enforce
            .recovery
            .as_ref()
            .is_some_and(|recovery| now < recovery.next_retry)
        {
            return;
        }
        enforce.handle = None;
        let Some(feed) = enforce.worker.as_ref().map(|worker| worker.feed.clone()) else {
            return;
        };
        let callback = feed.callback();
        match self.backend.start_watch(callback) {
            Ok(handle) => {
                enforce.handle = Some(handle);
                enforce.recovery = None;
            }
            Err(error) => {
                let failures = enforce
                    .recovery
                    .as_ref()
                    .map_or(1, |recovery| recovery.failures.saturating_add(1));
                enforce.recovery = Some(WatchRecovery {
                    next_retry: now + Duration::from_secs(1 << failures.saturating_sub(1).min(5)),
                    failures,
                    error: error.to_string(),
                });
            }
        }
        drop(enforce);
        feed.rescan(self);
    }

    /// Number of live leases holding Enforce observation (testing only).
    #[cfg(feature = "test-util")]
    #[allow(dead_code)]
    pub(crate) fn enforce_refs(&self) -> usize {
        self.enforce.lock().refs
    }

    /// Drops the internal Enforce watch/feed without touching the refcount,
    /// so deterministic tests can drive reconciliation via `debug_reconcile`
    /// without racing a background worker. The lease-drop balance is kept:
    /// `release_enforce_watch` still runs once per lease.
    #[cfg(feature = "test-util")]
    #[allow(dead_code)]
    pub(crate) fn suspend_enforce_watch(&self) {
        let stopped = {
            let mut enforce = self.enforce.lock();
            enforce.parked = true;
            (enforce.handle.take(), enforce.worker.take())
        };
        drop(stopped);
        let _reconcile_guard = self.reconciler.lock_gate();
        self.reconciler.clear();
    }

    /// Queues an authoritative reconciliation of every active resource.
    /// Called after native observation is installed so changes that arrived
    /// in the watcher-start window cannot be missed.
    pub(crate) fn rescan_enforce(&self) {
        if let Some(worker) = &self.enforce.lock().worker {
            worker.feed.rescan(self);
        }
    }

    /// Whether the internal Enforce watcher is currently running.
    #[cfg(feature = "test-util")]
    #[allow(dead_code)]
    pub(crate) fn enforce_watching(&self) -> bool {
        self.enforce.lock().handle.is_some()
    }
}

impl Inner {
    pub(crate) fn validate(&self, intent: &DnsConfig) -> Result<()> {
        let caps = self.backend.current_capabilities()?;
        validate_against(intent, &caps)?;
        self.backend.validate_plan(intent, &caps)
    }

    pub(crate) fn fire(&self, point: TxPoint) -> Result<()> {
        let hook = self.hook.lock().clone();
        if let Some(hook) = hook {
            match hook.on_point(point) {
                FaultAction::Continue => {}
                FaultAction::Crash => std::panic::panic_any(CrashSignal),
                FaultAction::Fail(message) => {
                    return Err(Error::platform(
                        self.backend.kind(),
                        format_args!("injected transaction failure: {message}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Entry point for reading, applying, watching, reconciling, and safely
/// restoring host OS DNS configuration.
///
/// The manager selects one DNS backend at construction. Clones share the
/// connection, observation worker, active leases and durable state. All public
/// calls are synchronous. The manager and leases can be shared between threads.
///
/// [`Capabilities`] describes the preferred default mechanism. Check
/// [`Lease::ownership`] for the actual resources of a mixed policy. Native
/// lifetime guarantees avoid the need for a journal on session keys.
/// Persistent changes record recovery evidence before the first write.
///
/// A backend with [`OwnershipIdentity::BestEffort`](crate::OwnershipIdentity)
/// can miss equivalent rewrites. A [`PreflightOnly`](crate::ResourceBinding::PreflightOnly)
/// binding leaves a race between checking an incarnation and calling an OS API.
/// [`DnsManager::recover_stale`] preserves ambiguous claims for inspection.
///
/// ```no_run
/// use osdns::DnsManager;
///
/// # fn main() -> osdns::Result<()> {
/// let manager = DnsManager::builder().owner("io.example.agent").build()?;
/// let current = manager.snapshot(&manager.capabilities()?.default_scope())?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct DnsManager {
    inner: Arc<Inner>,
}

impl DnsManager {
    pub(crate) fn from_inner(inner: Arc<Inner>) -> Self {
        Self { inner }
    }

    /// Returns a builder for constructing a manager.
    ///
    /// See [`DnsManagerBuilder`] for the required `owner` identifier and the
    /// optional state directory, lock timeout, and conflict policy.
    pub fn builder() -> DnsManagerBuilder {
        DnsManagerBuilder::new()
    }

    /// The owner identifier every lease created by this manager carries.
    pub fn owner(&self) -> &str {
        &self.inner.owner
    }

    /// The configured conflict policy.
    pub fn conflict_policy(&self) -> ConflictPolicy {
        self.inner.conflict_policy
    }

    /// Inspects internal Enforce observation without reading or mutating DNS.
    pub fn observation_health(&self) -> ObservationHealth {
        let enforce = self.inner.enforce.lock();
        if enforce.refs == 0 {
            ObservationHealth::Idle
        } else if enforce.handle.as_ref().is_some_and(WatchHandle::is_active) {
            ObservationHealth::Operational
        } else {
            ObservationHealth::Degraded {
                detail: enforce.recovery.as_ref().map_or_else(
                    || {
                        if enforce.handle.as_ref().is_some_and(WatchHandle::is_running) {
                            "native observation is resynchronizing".to_string()
                        } else {
                            "native observation stopped".to_string()
                        }
                    },
                    |recovery| recovery.error.clone(),
                ),
            }
        }
    }

    /// Active resources awaiting an authoritative Enforce pass.
    pub fn pending_reconciliation(&self) -> Vec<ResourceId> {
        self.inner.reconciler.pending_resources()
    }

    /// What the active backend can actually guarantee.
    ///
    /// Never assumes uniformity across platforms: check fields such as
    /// `split_dns`, `per_interface_dns`, or `watch` before using the
    /// corresponding facility. A backend whose selection assumptions no longer
    /// hold can return [`Error::BackendUnavailable`].
    pub fn capabilities(&self) -> Result<Capabilities> {
        self.inner.backend.current_capabilities()
    }

    /// Lists network interfaces known to the backend.
    ///
    /// Read-only; requires no privileges beyond what the platform needs for
    /// enumeration. Names and indexes are selectors only; their lifetime and
    /// reuse semantics are backend-specific.
    pub fn interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        self.inner.backend.list_interfaces()
    }

    /// Reads the current DNS configuration of `scope` from the system.
    ///
    /// Reads configured adapter fields on interface backends. For Debian
    /// resolvconf and Openresolv, `Global` reports the generated libc resolver
    /// file, which can contain a loopback address. A macOS global snapshot
    /// reports the selected unscoped default and the effective search list.
    /// Use [`Lease::status`] to check the managed policy and its activation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BackendUnavailable`] when the scope cannot be resolved
    /// on this backend and [`Error::Platform`] when the OS read fails. Extended DNS
    /// server settings on NetworkManager or systemd-resolved can return
    /// [`Error::Unsupported`] because [`DnsConfig`] only carries IP addresses.
    /// Transactions still preserve the full native settings for restoration.
    pub fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        self.inner.backend.snapshot(scope)
    }

    /// Checks the intent against the current host. May read service and subscriber
    /// state, but never locks, journals, or changes the resolver.
    pub fn validate(&self, config: &DnsConfig) -> Result<()> {
        self.inner.validate(config)
    }

    /// Applies one intent using native lifetime ownership or durable recovery.
    /// Hold the lease as long as the settings are needed.
    pub fn apply(&self, config: &DnsConfig) -> Result<Lease> {
        self.inner.validate(config)?;
        self.inner.fire(TxPoint::AfterValidate)?;
        let id = Uuid::new_v4();
        let plan = self.inner.backend.plan(config, id)?;
        self.inner.fire(TxPoint::AfterResolve)?;
        let lease = Lease::acquire(Arc::clone(&self.inner), id, config, plan)?;
        if let Err(error) = self.inner.ensure_enforce_watch() {
            return Err(match lease.restore() {
                Ok(()) => error,
                Err(failure) => transaction_error(error, vec![failure.error]),
            });
        }
        lease.observing();
        self.inner.rescan_enforce();
        Ok(lease)
    }

    /// Installs independently owned policies with separate server lists. On a
    /// failure, releases earlier policies in reverse order and reports cleanup
    /// failures. Across separate OS resources this is not atomic.
    pub fn apply_all(&self, policies: &[DnsConfig]) -> Result<Vec<Lease>> {
        for policy in policies {
            self.validate(policy)?;
        }
        let mut leases = Vec::with_capacity(policies.len());
        let installed = policies.iter().try_for_each(|policy| {
            leases.push(self.apply(policy)?);
            Ok(())
        });
        // A later source can shadow a previously verified policy, even
        // though each source still has its own valid ownership marker.
        let result = installed.and_then(|()| leases.iter().try_for_each(Lease::check_installed));
        match result {
            Ok(()) => Ok(leases),
            Err(error) => {
                let cleanup = leases
                    .into_iter()
                    .rev()
                    .filter_map(|lease| lease.restore().err().map(|failure| failure.error))
                    .collect();
                Err(transaction_error(error, cleanup))
            }
        }
    }

    /// Registers a callback for native DNS change notifications.
    ///
    /// Events are coalesced per resource within a short window. A recent,
    /// verified mutation can suppress a matching resource event. Topology
    /// and aggregate invalidations can also result from this manager's writes.
    /// [`ConflictPolicy::Enforce`] keeps its own internal observation alive
    /// while leases are active.
    ///
    /// Suppression compares authoritative state with this manager's completed
    /// mutation snapshot on the coalescing worker. A backend that compares state
    /// alone cannot distinguish an equivalent concurrent rewrite. Native
    /// delivery can be incomplete. [`WatchHandle::is_active`] reports
    /// interruptions. Linux D-Bus watches recover automatically, and Enforce
    /// restarts stopped watches and rescans active resources.
    ///
    /// The callback must only publish or coalesce events; it must never
    /// perform expensive or mutating work. The returned [`WatchHandle`]
    /// cancels this subscription's native notification when stopped or
    /// dropped; dropping it never disables Enforce while an active lease
    /// still requires it.
    pub fn watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let inner = Arc::clone(&self.inner);
        let coalescer = crate::watch::spawn_coalescer(
            self.inner.backend.kind(),
            Arc::clone(&inner.suppressions),
            move |event, proof| {
                let current = inner.backend.readback(event.resource()?).ok()?;
                Some(inner.backend.owns_current(proof, &current))
            },
            callback,
            COALESCE_WINDOW,
        )?;
        let coalesced = coalescer.callback();
        let native = self.inner.backend.start_watch(coalesced)?;
        let flag = native.flag();
        let recovering = native.recovering.clone();
        let delivery = Arc::clone(&coalescer.flag);
        let mut handle = WatchHandle::new(flag, move || {
            native.stop();
            coalescer.stop();
        });
        handle.delivery = Some(delivery);
        handle.recovering = recovering;
        Ok(handle)
    }
    /// Flushes the OS DNS cache, when the backend supports it.
    ///
    /// Best-effort only; correctness never depends on cache state. Returns
    /// [`Error::Unsupported`] on backends without a flush facility. Check
    /// [`Capabilities::cache_flush`](crate::Capabilities) first.
    pub fn flush_cache(&self) -> Result<()> {
        self.inner.backend.flush_cache()
    }

    /// Scans the journal for records left behind by crashed or exited
    /// processes and recovers them where it is safe to do so.
    ///
    /// Resources locked by an active lease (in this or another process) are
    /// reported as [`RecoveryOutcome::Busy`] and left untouched. Records whose
    /// current state still matches published ownership evidence are
    /// restored to the original state. Prepared evidence may identify an
    /// incomplete mutation without proving successful application. A record at
    /// its original state can be cleared after any required propagation. Other
    /// unverified states, including matches on desired data alone, are retained
    /// as [`RecoveryOutcome::ExternalConflict`]. Native
    /// resource lifetime is checked before any DNS read. Per-record failures
    /// are returned as [`RecoveryOutcome::Failed`] so unrelated records still
    /// make progress. Enumeration, parse, schema, and integrity failures are
    /// top-level errors and fail closed before recovery begins.
    pub fn recover_stale(&self) -> Result<Vec<RecoveryOutcome>> {
        self.inner.recover_stale()
    }

    /// Explicitly discards our ownership claim over `resource` without
    /// touching the system.
    ///
    /// Removes this manager's journal records for `resource` while holding
    /// the resource lock. Use this after an [`Error::ExternalModification`]
    /// conflict when the external state should win and the record should stop
    /// being reported by [`DnsManager::recover_stale`]. Same primitive as
    /// [`Lease::abandon`](crate::Lease::abandon), but usable without holding
    /// the lease.
    pub fn abandon_journal(&self, resource: &ResourceId) -> Result<()> {
        self.inner.abandon_journal(resource)
    }

    #[cfg(feature = "test-util")]
    /// Installs a fault injector for transaction-level failure and crash
    /// injection (testing only).
    pub fn install_fault_injector(&self, injector: Arc<crate::testing::FaultInjector>) {
        let hook: Arc<dyn FaultHook> = injector;
        *self.inner.hook.lock() = Some(hook);
    }

    /// Toggles injected journal write failures (testing only).
    #[cfg(feature = "test-util")]
    pub fn set_journal_fail_writes(&self, fail: bool) {
        self.inner.journal.set_fail_writes(fail);
    }

    /// Allows `skip` journal writes, then fails subsequent writes (testing
    /// only).
    #[cfg(feature = "test-util")]
    pub fn set_journal_fail_writes_after(&self, skip: u32) {
        self.inner.journal.set_fail_writes_after(skip);
    }

    /// Injects failures after journal publication or removal took effect (testing only).
    #[cfg(feature = "test-util")]
    pub fn set_journal_fail_after_io(&self, fail: bool) {
        self.inner.journal.set_fail_after_io(fail);
    }

    /// Toggles injected journal removal failures (testing only).
    #[cfg(feature = "test-util")]
    pub fn set_journal_fail_removes(&self, fail: bool) {
        self.inner.journal.set_fail_removes(fail);
    }

    /// Number of live leases holding internal Enforce observation (testing
    /// only). Cooperative managers always report zero.
    #[cfg(feature = "test-util")]
    pub fn debug_enforce_refs(&self) -> usize {
        self.inner.enforce_refs()
    }

    /// Whether the internal Enforce watcher is currently running (testing
    /// only).
    #[cfg(feature = "test-util")]
    pub fn debug_enforce_watching(&self) -> bool {
        self.inner.enforce_watching()
    }

    /// Stops the background Enforce worker without releasing the lease
    /// reference (testing only), so `debug_reconcile` drives reconciliation
    /// deterministically.
    #[cfg(feature = "test-util")]
    pub fn suspend_enforce_background(&self) {
        self.inner.suspend_enforce_watch();
    }

    /// Runs one synchronous reconciliation pass for `resource` (testing
    /// only), so Enforce semantics can be exercised deterministically
    /// without timing races against the worker thread.
    #[cfg(feature = "test-util")]
    pub fn debug_reconcile(&self, resource: &str) -> Result<crate::testing::DebugReconcile> {
        use crate::reconciliation::ReconcileOutcome;
        let resource: ResourceId = resource.parse().map_err(|e| {
            Error::invalid_config(format_args!("invalid resource id {resource:?}: {e}"))
        })?;
        let _reconcile_guard = self.inner.reconciler.lock_gate();
        Ok(
            match self
                .inner
                .reconcile_resource(&resource, &self.inner.reconciler)
            {
                ReconcileOutcome::NoActiveLease => crate::testing::DebugReconcile::NotOwned,
                ReconcileOutcome::IdentityAmbiguous => {
                    crate::testing::DebugReconcile::IdentityAmbiguous
                }
                ReconcileOutcome::StillOurs => crate::testing::DebugReconcile::StillOurs,
                ReconcileOutcome::Rebased => crate::testing::DebugReconcile::Rebased,
                ReconcileOutcome::Deferred => crate::testing::DebugReconcile::Deferred,
                ReconcileOutcome::Failed => crate::testing::DebugReconcile::Failed,
            },
        )
    }

    /// Whether Enforce still has `resource` scheduled for reconciliation.
    #[cfg(feature = "test-util")]
    pub fn debug_reconcile_pending(&self, resource: &str) -> Result<bool> {
        let resource: ResourceId = resource.parse().map_err(|e| {
            Error::invalid_config(format_args!("invalid resource id {resource:?}: {e}"))
        })?;
        Ok(self.inner.reconciler.is_pending(&resource))
    }
}

impl std::fmt::Debug for DnsManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsManager")
            .field("owner", &self.inner.owner)
            .field("conflict_policy", &self.inner.conflict_policy)
            .finish_non_exhaustive()
    }
}

/// Builder for [`DnsManager`].
///
/// Choose a stable application `owner` for journal recovery and native markers.
/// The defaults use platform storage, a 30-second lock timeout, automatic
/// backend selection and [`ConflictPolicy::Cooperative`].
///
/// ```no_run
/// # use osdns::DnsManager;
/// # fn main() -> osdns::Result<()> {
/// let manager = DnsManager::builder()
///     .owner("io.example.agent")
///     .conflict_policy(osdns::ConflictPolicy::Cooperative)
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub struct DnsManagerBuilder {
    selection: crate::BackendSelection,
    owner: Option<String>,
    state_dir: Option<PathBuf>,
    lock_timeout: Duration,
    conflict_policy: ConflictPolicy,
}

impl DnsManagerBuilder {
    pub(crate) fn new() -> Self {
        Self {
            selection: crate::BackendSelection::Auto,
            owner: None,
            state_dir: None,
            lock_timeout: Duration::from_secs(30),
            conflict_policy: ConflictPolicy::default(),
        }
    }

    /// Restricts or biases selection while respecting the active resolver's owner.
    pub fn backend(mut self, selection: crate::BackendSelection) -> Self {
        self.selection = selection;
        self
    }

    /// Sets the owner identifier (e.g. `io.example.agent`). Required.
    ///
    /// Use 1–255 ASCII letters, digits, dots, dashes or underscores. A stable
    /// reverse-DNS identifier helps separate application journals and native
    /// record namespaces. It grants no OS privileges. Invalid identifiers fail at
    /// [`DnsManagerBuilder::build`] with [`Error::InvalidConfig`].
    pub fn owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = Some(owner.into());
        self
    }

    /// Overrides the directory used for the durable journal.
    ///
    /// The default is /var/lib/osdns on Linux and BSD, the osdns folder
    /// under the Windows ProgramData known folder, or /Library/Application
    /// Support/osdns on macOS. Storage is opened on first durable use.
    /// Existing insecure directories are refused. Keep the same private
    /// location across restarts to find a previous process's claims.
    /// System-wide locks always use the platform location. Different journal
    /// directories still share live locks but cannot see each other's crash
    /// records. Use the same directory across cooperating processes.
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Sets how long acquiring a contended resource lock may block.
    /// Defaults to 30 seconds. Must be non-zero. When the deadline expires,
    /// lock acquisition fails with [`Error::Timeout`] and nothing is mutated.
    pub fn lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Sets the conflict policy. Defaults to
    /// [`ConflictPolicy::Cooperative`].
    ///
    /// [`ConflictPolicy::Enforce`] is self-contained and fails at build
    /// time when the backend cannot watch; no public
    /// [`DnsManager::watch`] subscription is ever required for it to work.
    pub fn conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }

    /// Builds the manager.
    ///
    /// Fails with [`Error::UnsupportedPlatform`] on targets that have no OS
    /// DNS backend or [`Error::BackendUnavailable`] when this host has no usable
    /// backend. State and lock directories are opened lazily by writable operations;
    /// capabilities, interfaces and snapshots do not initialize writable storage.
    pub fn build(self) -> Result<DnsManager> {
        let owner = self
            .owner
            .ok_or_else(|| Error::invalid_config("an owner identifier is required"))?;
        validate_owner(&owner)?;
        if self.lock_timeout.is_zero() {
            return Err(Error::invalid_config(
                "lock_timeout must be greater than zero",
            ));
        }
        let backend = select_backend(&owner, self.selection)?;
        if self.conflict_policy == ConflictPolicy::Enforce && !backend.capabilities().watch {
            return Err(Error::unsupported(
                backend.kind(),
                "ConflictPolicy::Enforce requires change notifications, which this backend does not support",
            ));
        }
        let state_dir = match self.state_dir {
            Some(dir) => dir,
            None => default_state_dir()?,
        };
        // Locks are globally authoritative per OS resource, independent of
        // journal storage: a custom state_dir must never create a private
        // ownership universe. The directory is created lazily on first
        // lock acquisition so read-only flows never require its
        // privileges.
        let global_lock_dir = global_lock_root()?.join("locks");
        let locks = ResourceLockManager::new(global_lock_dir, self.lock_timeout);
        let journal = JournalStore::new(state_dir.join("journal"));
        Ok(DnsManager::from_inner(Arc::new(Inner {
            owner,
            backend,
            locks,
            journal,
            conflict_policy: self.conflict_policy,
            hook: Mutex::new(None),
            suppressions: Arc::default(),
            active: Mutex::new(HashMap::new()),
            reconciler: Arc::new(Reconciler::default()),
            enforce: Mutex::new(EnforceState::default()),
        })))
    }
}

impl Default for DnsManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn validate_owner(owner: &str) -> Result<()> {
    if owner.is_empty() || owner.len() > 255 {
        return Err(Error::invalid_config(
            "owner identifier must be 1-255 characters",
        ));
    }
    for c in owner.chars() {
        if !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
            return Err(Error::invalid_config(format_args!(
                "owner identifier {owner:?} contains invalid character {c:?}"
            )));
        }
    }
    Ok(())
}

#[cfg(all(target_os = "windows", not(feature = "windows")))]
fn default_state_dir() -> Result<PathBuf> {
    Err(Error::BackendNotCompiled(
        crate::BackendKind::WindowsIpHelper,
    ))
}

#[cfg(all(target_os = "windows", feature = "windows"))]
fn default_state_dir() -> Result<PathBuf> {
    crate::platform::windows::programdata::program_data_dir().map(|dir| dir.join("osdns"))
}

#[cfg(target_os = "macos")]
fn default_state_dir() -> Result<PathBuf> {
    Ok(PathBuf::from("/Library/Application Support/osdns"))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn default_state_dir() -> Result<PathBuf> {
    Ok(PathBuf::from("/var/lib/osdns"))
}

/// Machine-wide lock namespace. Independent of journal `state_dir` and of
/// process environment variables that can alias per-user directories.
pub(crate) fn global_lock_root() -> Result<PathBuf> {
    default_state_dir()
}

#[cfg(all(test, target_os = "windows", feature = "windows"))]
mod windows_lock_dir_tests {
    use super::global_lock_root;

    #[test]
    fn global_lock_root_ignores_programdata_and_localappdata() {
        let original_programdata = std::env::var_os("PROGRAMDATA");
        let original_local = std::env::var_os("LOCALAPPDATA");
        // SAFETY: tests in this process serialize on this function; we restore
        // the previous values before returning.
        unsafe {
            std::env::set_var("PROGRAMDATA", r"C:\osdns-test-programdata-not-real");
            std::env::set_var("LOCALAPPDATA", r"C:\osdns-test-localappdata-not-real");
        }
        let resolved = global_lock_root();
        unsafe {
            match original_programdata {
                Some(value) => std::env::set_var("PROGRAMDATA", value),
                None => std::env::remove_var("PROGRAMDATA"),
            }
            match original_local {
                Some(value) => std::env::set_var("LOCALAPPDATA", value),
                None => std::env::remove_var("LOCALAPPDATA"),
            }
        }
        let path = resolved.expect("machine ProgramData must be resolvable");
        assert!(
            path.ends_with("osdns"),
            "lock root should be under ProgramData\\osdns: {}",
            path.display()
        );
        let text = path.to_string_lossy();
        assert!(
            !text.contains("osdns-test-programdata-not-real"),
            "lock root followed PROGRAMDATA: {text}"
        );
        assert!(
            !text.contains("osdns-test-localappdata-not-real"),
            "lock root followed LOCALAPPDATA: {text}"
        );
    }
}

#[cfg(all(test, feature = "test-util"))]
mod watch_tests {
    use super::*;
    use std::sync::mpsc;

    struct Pause {
        point: TxPoint,
        arrived: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
        fail: bool,
    }

    impl FaultHook for Pause {
        fn on_point(&self, point: TxPoint) -> FaultAction {
            if self.point == point {
                self.arrived.send(()).unwrap();
                self.resume
                    .lock()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
                if self.fail {
                    return FaultAction::Fail("rollback after write".into());
                }
            }
            FaultAction::Continue
        }
    }

    #[test]
    fn a_device_notification_can_rebind_before_the_topology_signal_arrives() {
        use crate::testing::{DebugReconcile, FakeDns, FakeState, manager_for_testing};
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeDns::new();
        let manager = manager_for_testing(
            "rebind",
            &dir.path().join("private"),
            &fake,
            Duration::from_secs(1),
        )
        .unwrap();
        let intent = DnsConfig::builder(DnsScope::Interface(crate::InterfaceSelector::Name(
            "eth0".into(),
        )))
        .nameserver("192.0.2.53".parse().unwrap())
        .build()
        .unwrap();
        let lease = manager.apply(&intent).unwrap();
        let id = lease.resources().remove(0);
        fake.recreate_interface(1, "eth0", FakeState::Empty);
        manager.inner.reconciler.schedule(id.clone(), false);
        assert_eq!(
            manager.debug_reconcile(id.as_str()).unwrap(),
            DebugReconcile::Rebased
        );
        assert_eq!(
            fake.current_state(id.as_str()).unwrap(),
            Some((&intent).into())
        );
        lease.restore().unwrap();
    }

    #[rstest::rstest]
    #[case(true)]
    #[case(false)]
    fn recovery_never_uses_pre_lock_evidence(#[case] withdraw: bool) {
        use crate::testing::{FakeDns, manager_for_testing};
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeDns::new();
        let manager = manager_for_testing(
            "recovery-race",
            &dir.path().join("private"),
            &fake,
            Duration::from_secs(2),
        )
        .unwrap();
        let config = DnsConfig::builder(DnsScope::Interface(crate::InterfaceSelector::Index(1)))
            .nameserver("192.0.2.1".parse().unwrap())
            .build()
            .unwrap();
        let lease = manager.apply(&config).unwrap();
        let resource = lease.resources().remove(0);
        let (arrived, paused) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        *manager.inner.hook.lock() = Some(Arc::new(Pause {
            point: TxPoint::AfterRecoveryScan,
            arrived,
            resume: Mutex::new(gate),
            fail: false,
        }));
        std::thread::scope(|scope| {
            let recovery = scope.spawn(|| manager.recover_stale().unwrap());
            paused.recv_timeout(Duration::from_secs(2)).unwrap();
            if withdraw {
                lease.abandon().unwrap();
            } else {
                let mut updated = manager.inner.journal.records().unwrap().remove(0);
                updated.owner = "other-writer".into();
                manager.inner.journal.write(&updated).unwrap();
                lease.debug_release_locks_keep_journal();
            }
            resume.send(()).unwrap();
            let outcomes = recovery.join().unwrap();
            if withdraw {
                assert!(outcomes.is_empty(), "{outcomes:?}");
            } else {
                assert!(
                    matches!(outcomes.as_slice(), [RecoveryOutcome::ForeignOwner { .. }]),
                    "{outcomes:?}"
                );
            }
            assert_eq!(
                fake.current_state(resource.as_str()).unwrap(),
                Some((&config).into())
            );
        });
    }

    #[rstest::rstest]
    #[case(TxPoint::AfterApply, false, false)]
    #[case(TxPoint::AfterApply, false, true)]
    #[case(TxPoint::AfterUpdateApply, true, false)]
    #[case(TxPoint::AfterRestoreRestore, false, false)]
    fn watch_waits_for_mutation_verification(
        #[case] point: TxPoint,
        #[case] external: bool,
        #[case] fail: bool,
    ) {
        use crate::testing::{FakeDns, FakeState, manager_for_testing};

        let dir = tempfile::tempdir().unwrap();
        let fake = FakeDns::new();
        let manager = manager_for_testing(
            "watch-test",
            &dir.path().join("private"),
            &fake,
            Duration::from_secs(2),
        )
        .unwrap();
        let scope = DnsScope::Interface(crate::InterfaceSelector::Index(1));
        let config = |address: &str| {
            DnsConfig::builder(scope.clone())
                .nameserver(address.parse().unwrap())
                .build()
                .unwrap()
        };
        let initial = config("1.1.1.1");
        let update = config("8.8.8.8");
        let lease = (point != TxPoint::AfterApply).then(|| manager.apply(&initial).unwrap());
        let (sent, events) = mpsc::channel();
        let watch = manager
            .watch(Arc::new(move |event| {
                let _ = sent.send(event.clone());
            }))
            .unwrap();
        let (arrived, paused) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        *manager.inner.hook.lock() = Some(Arc::new(Pause {
            point,
            arrived,
            resume: Mutex::new(gate),
            fail,
        }));
        std::thread::scope(|scope| {
            let operation = scope.spawn(|| match point {
                TxPoint::AfterApply => manager.apply(&initial).map(Some),
                TxPoint::AfterUpdateApply => {
                    lease.as_ref().unwrap().update(&update).map(|()| lease)
                }
                _ => lease
                    .unwrap()
                    .restore()
                    .map(|()| None)
                    .map_err(|failure| failure.error),
            });
            paused.recv_timeout(Duration::from_secs(2)).unwrap();
            if external {
                fake.external_change("fake:interface:1", FakeState::Empty)
                    .unwrap();
            }
            let premature = events.recv_timeout(Duration::from_millis(150));
            *manager.inner.hook.lock() = None;
            resume.send(()).unwrap();
            let result = operation.join().unwrap();
            assert_eq!(premature, Err(mpsc::RecvTimeoutError::Timeout));
            if external {
                assert_eq!(
                    events
                        .recv_timeout(Duration::from_secs(2))
                        .unwrap()
                        .resource()
                        .unwrap()
                        .as_str(),
                    "fake:interface:1"
                );
                assert!(result.is_err());
            } else {
                if fail {
                    assert_eq!(
                        fake.current_state("fake:interface:1").unwrap(),
                        Some(FakeState::Empty)
                    );
                    // Apply and rollback may arrive in separate batches. Only one can use the proof.
                    if let Ok(event) = events.recv_timeout(Duration::from_millis(150)) {
                        assert_eq!(event.resource().unwrap().as_str(), "fake:interface:1");
                    }
                }
                assert!(events.recv_timeout(Duration::from_millis(100)).is_err());
                assert_eq!(result.is_err(), fail);
                drop(result);
            }
        });
        watch.stop();
    }
}
