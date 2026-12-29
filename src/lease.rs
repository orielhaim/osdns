use std::fmt;
use std::sync::Arc;

use parking_lot::Mutex;
use uuid::Uuid;

use crate::config::{DnsConfig, DnsScope, InterfaceSelector};
use crate::error::{ConflictReason, Error, Result};
use crate::manager::Inner;
use crate::ownership::{ResourceId, ResourceLock};
use crate::platform::{NativeSession, Plan, ResourceStatus};
use crate::transaction::{InstallFailure, LiveRecord, LiveState, transaction_error};

/// A point-in-time observation. Even verified resolver configuration does not
/// prove which server received a query or guarantee traffic isolation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaseStatus {
    /// The owned resources still express the intent, with this level of evidence.
    Installed(crate::Verification),
    /// A different actor changed an owned resource.
    Conflict(ResourceId),
    /// The policy is ineffective, the target moved, or cleanup is outstanding.
    Degraded(String),
    /// Ownership, observation or the outcome of a write could not be established.
    Indeterminate(String),
}

pub(crate) enum Binding {
    Session(Box<dyn NativeSession>),
    Journaled(Journaled),
}

#[derive(Default)]
pub(crate) struct Journaled {
    pinned_guid: Option<Uuid>,
    pub(crate) records: Vec<LiveRecord>,
    // Displaced records remain locked until their cleanup can be verified.
    retiring: Vec<LiveRecord>,
    locks: Vec<ResourceLock>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Active,
    Updating,
    Restoring,
    Abandoning,
    Ended,
}

pub(crate) struct LiveLease {
    pub(crate) id: Uuid,
    pub(crate) intent: DnsConfig,
    pub(crate) binding: Binding,
    pub(crate) phase: Phase,
    pub(crate) observing: bool,
}

pub(crate) type SharedLease = Arc<Mutex<LiveLease>>;

fn session_retry_id(id: Uuid) -> ResourceId {
    ResourceId::new(format!("lease:{}", id.simple())).expect("canonical lease ID")
}

impl LiveLease {
    pub(crate) fn resources(&self) -> Vec<ResourceId> {
        match &self.binding {
            Binding::Session(session) => session.resources().to_vec(),
            Binding::Journaled(state) => state
                .records
                .iter()
                .chain(&state.retiring)
                .map(|r| r.record.resource.clone())
                .collect(),
        }
    }

    fn diagnostic_id(&self) -> ResourceId {
        let resource = match &self.binding {
            Binding::Session(session) => session.resources().first(),
            Binding::Journaled(state) => state
                .records
                .first()
                .or(state.retiring.first())
                .map(|entry| &entry.record.resource),
        };
        resource
            .cloned()
            .unwrap_or_else(|| session_retry_id(self.id))
    }

    pub(crate) fn contains(&self, id: &ResourceId) -> bool {
        match &self.binding {
            Binding::Session(session) => session.resources().contains(id),
            Binding::Journaled(state) => state
                .records
                .iter()
                .chain(&state.retiring)
                .any(|entry| &entry.record.resource == id),
        }
    }

    /// A disconnected session may temporarily have no keys. Give Enforce
    /// one internal retry target without claiming a missing DNS resource.
    fn registrations(&self, inner: &Inner) -> Vec<ResourceId> {
        let mut ids = self.resources();
        if matches!(self.binding, Binding::Session(_))
            && ids.is_empty()
            && inner.conflict_policy == crate::ConflictPolicy::Enforce
        {
            ids.push(self.diagnostic_id());
        }
        ids
    }

    pub(crate) fn tracks(&self, resource: &ResourceId) -> bool {
        self.contains(resource)
            || matches!(&self.binding, Binding::Session(s) if s.resources().is_empty()
                && self.diagnostic_id() == *resource)
    }

    /// A native operation can acquire or lose keys even on error. Synchronize
    /// registrations with the worker's response before propagating the result.
    fn session_call<T>(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
        call: impl FnOnce(&mut dyn NativeSession) -> Result<T>,
    ) -> Result<(T, bool)> {
        let old = self.registrations(inner);
        let Binding::Session(session) = &mut self.binding else {
            unreachable!("session operation on a persistent lease");
        };
        let outcome = call(session.as_mut());
        let current = self.registrations(inner);
        if current == old {
            return outcome.map(|value| (value, false));
        }
        // An event queued for a detached key disappears with its registration.
        // Recheck the session through its survivors, even unchanged keys.
        for id in &current {
            inner.track_change(id, shared);
        }
        for id in &old {
            if !current.contains(id) {
                inner.unregister_active(id);
            }
        }
        outcome.map(|value| (value, true))
    }

    fn update_session(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
        intent: &DnsConfig,
    ) -> Result<bool> {
        let (_, changed) =
            self.session_call(inner, shared, |session| session.update(&intent.policy))?;
        self.intent.clone_from(intent);
        Ok(changed)
    }

    pub(crate) fn reconcile_session(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
    ) -> Result<bool> {
        self.session_call(inner, shared, |session| session.reconcile())
            .map(|(_, changed)| changed)
    }

    pub(crate) fn follows_topology(&self) -> bool {
        matches!(
            self.intent.scope(),
            DnsScope::Interface(InterfaceSelector::Default | InterfaceSelector::Name(_))
        )
    }

    pub(crate) fn transition(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
        intent: &DnsConfig,
        automatic: bool,
    ) -> Result<bool> {
        let plan = match inner.backend.plan(intent, self.id) {
            Ok(plan) => plan,
            Err(error) => {
                // Preserve the more precise incarnation error if a formerly
                // pinned numeric selector can no longer be resolved.
                if matches!(
                    intent.scope(),
                    DnsScope::Interface(InterfaceSelector::Index(_))
                ) && intent.scope() == self.intent.scope()
                    && let Binding::Journaled(state) = &self.binding
                {
                    for entry in &state.records {
                        replacement(inner, entry, false)?;
                    }
                }
                return Err(error);
            }
        };
        match (&mut self.binding, plan) {
            (Binding::Session(_), Plan::Session) => {
                if automatic {
                    return self.reconcile_session(inner, shared);
                }
                self.update_session(inner, shared, intent)
            }
            (
                Binding::Journaled(state),
                Plan::Persistent {
                    resources: wanted,
                    pinned_guid,
                },
            ) => {
                validate_targets(&wanted)?;
                if intent.scope() == self.intent.scope() && state.pinned_guid != pinned_guid {
                    return Err(Error::ResourceIdentity {
                        backend: inner.backend.kind(),
                        resource: self.diagnostic_id(),
                        message: "the pinned interface index now resolves to another GUID".into(),
                    });
                }
                let transition =
                    state.transition(inner, shared, self.id, intent, &wanted, automatic)?;
                state.pinned_guid = pinned_guid;
                self.intent.clone_from(intent);
                if transition.changed {
                    inner.rescan_enforce();
                }
                if !transition.pending.is_empty() {
                    return Err(Error::UpdatePending {
                        failures: transition.pending,
                    });
                }
                Ok(transition.changed)
            }
            _ => Err(Error::unsupported(
                inner.backend.kind(),
                "switching between native session and shared settings requires a separate lease",
            )),
        }
    }

    fn inspect(&mut self, inner: &Inner, shared: &SharedLease) -> Result<LeaseStatus> {
        if self.phase != Phase::Active {
            return Ok(LeaseStatus::Indeterminate(
                "lease is ending or interrupted".into(),
            ));
        }
        let mut verification = crate::Verification::Configuration;
        match &self.binding {
            Binding::Session(_) => {
                verification = self
                    .session_call(inner, shared, |session| session.verify())?
                    .0;
            }
            Binding::Journaled(state) => {
                if state.records.iter().any(|e| {
                    matches!(
                        e.state,
                        LiveState::Verified(_)
                            | LiveState::Repair(_)
                            | LiveState::Compensating { .. }
                    )
                }) {
                    return Ok(LeaseStatus::Indeterminate(
                        "publication or compensation is pending".into(),
                    ));
                }
                if !state.retiring.is_empty() {
                    return Ok(LeaseStatus::Degraded(
                        "cleanup of displaced resources is pending".into(),
                    ));
                }
                if (self.follows_topology() || state.pinned_guid.is_some())
                    && let Plan::Persistent {
                        resources,
                        pinned_guid,
                    } = inner.backend.plan(&self.intent, self.id)?
                    && (pinned_guid != state.pinned_guid || resources != self.resources())
                {
                    return Ok(LeaseStatus::Degraded("the logical target moved".into()));
                }
                for entry in &state.records {
                    let record = &entry.record;
                    if matches!(entry.state, LiveState::Expired(_)) {
                        return Ok(LeaseStatus::Degraded(format!(
                            "{} needs a replacement incarnation",
                            record.resource
                        )));
                    }
                    let Some(applied) = entry.applied() else {
                        return Ok(LeaseStatus::Indeterminate(format!(
                            "{} has pending journal or compensation work",
                            record.resource
                        )));
                    };
                    match inner.backend.resource_status(&record.identity)? {
                        ResourceStatus::Same => {}
                        ResourceStatus::Ambiguous => {
                            return Ok(LeaseStatus::Indeterminate(format!(
                                "cannot prove the incarnation of {}",
                                record.resource
                            )));
                        }
                        _ => {
                            return Ok(LeaseStatus::Degraded(format!(
                                "{} changed incarnation",
                                record.resource
                            )));
                        }
                    }
                    let current = inner.backend.readback(&record.resource)?;
                    if !inner.backend.owns_current(applied, &current) {
                        return Ok(LeaseStatus::Conflict(record.resource.clone()));
                    }
                    if !inner.backend.matches_desired(&current, &self.intent.policy) {
                        return Ok(LeaseStatus::Degraded(format!(
                            "{} does not express the current intent",
                            record.resource
                        )));
                    }
                    verification = inner.backend.activation(&current, &self.intent.policy)?;
                }
            }
        }
        Ok(LeaseStatus::Installed(verification))
    }
}

fn validate_targets(resources: &[ResourceId]) -> Result<()> {
    if resources.is_empty()
        || resources
            .iter()
            .enumerate()
            .any(|(i, id)| resources[..i].contains(id))
    {
        return Err(Error::invalid_config(
            "a native plan must have distinct nonempty targets",
        ));
    }
    Ok(())
}

struct Transition {
    changed: bool,
    pending: Vec<Error>,
}

fn replacement(inner: &Inner, entry: &LiveRecord, follow: bool) -> Result<bool> {
    let record = &entry.record;
    let status = if matches!(entry.state, LiveState::Expired(_)) {
        ResourceStatus::Gone
    } else {
        inner.backend.resource_status(&record.identity)?
    };
    match status {
        ResourceStatus::Same => Ok(false),
        ResourceStatus::Gone | ResourceStatus::Replaced if follow => Ok(true),
        ResourceStatus::Gone => Err(Error::ResourceGone {
            backend: inner.backend.kind(),
            resource: record.resource.clone(),
            message: "the leased native incarnation disappeared".into(),
        }),
        status => Err(Error::ResourceIdentity {
            backend: inner.backend.kind(),
            resource: record.resource.clone(),
            message: format!("the leased resource is {status:?}"),
        }),
    }
}

impl Journaled {
    pub(crate) fn is_retiring(&self, resource: &ResourceId) -> bool {
        self.retiring
            .iter()
            .any(|entry| &entry.record.resource == resource)
    }

    fn finish(&mut self, inner: &Inner) -> Result<()> {
        // Do not withdraw previous targets until the replacement has verified
        // and its evidence is safely published.
        for entry in &mut self.records {
            if !matches!(entry.state, LiveState::Committed | LiveState::Expired(_)) {
                inner.resolve_live(entry, None)?;
            }
        }
        self.retire(inner)
    }

    pub(crate) fn retire(&mut self, inner: &Inner) -> Result<()> {
        if self.retiring.is_empty() {
            return Ok(());
        }
        if self
            .records
            .iter()
            .any(|entry| !matches!(entry.state, LiveState::Committed | LiveState::Expired(_)))
        {
            return Err(Error::IndeterminateMutation {
                backend: inner.backend.kind(),
                message: "replacement DNS evidence is pending".into(),
            });
        }
        let mut failures = Vec::new();
        self.retiring
            .retain_mut(|entry| match inner.restore_live_state(entry) {
                Ok(()) => {
                    let resource = &entry.record.resource;
                    inner.unregister_active(resource);
                    self.locks.retain(|lock| lock.resource() != resource);
                    false
                }
                Err(error) => {
                    failures.push(error);
                    true
                }
            });
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::CleanupPending { failures })
        }
    }

    /// A failed change cannot replace the accepted intent. Keep only the
    /// locks for unfinished additions, including their live native handles.
    fn retain_failed_install(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
        failure: InstallFailure,
        acquired: Vec<ResourceLock>,
    ) -> Error {
        for entry in failure.remaining {
            let id = &entry.record.resource;
            inner.track_change(id, shared);
            if let Some(old) = self
                .records
                .iter_mut()
                .find(|old| &old.record.resource == id)
            {
                // The selector was reused. Keep its single lock and registry
                // entry while retaining proof of the *new* incarnation.
                debug_assert!(matches!(old.state, LiveState::Expired(None)));
                old.state = LiveState::Expired(Some(Box::new(entry)));
            } else {
                self.retiring.push(entry);
            }
        }
        self.locks.extend(acquired.into_iter().filter(|lock| {
            self.retiring
                .iter()
                .any(|e| &e.record.resource == lock.resource())
        }));
        failure.error
    }

    /// Make-before-break. Never wait for a second lease's lock while holding
    /// our own, so two applications exchanging default routes cannot deadlock.
    fn transition(
        &mut self,
        inner: &Inner,
        shared: &SharedLease,
        id: Uuid,
        intent: &DnsConfig,
        wanted: &[ResourceId],
        automatic: bool,
    ) -> Result<Transition> {
        if wanted.iter().any(|id| self.is_retiring(id)) {
            // Cleanup here precedes acceptance of the requested plan. Reserve
            // CleanupPending for errors after the new intent is installed.
            self.finish(inner).map_err(|error| match error {
                Error::CleanupPending { mut failures } => {
                    transaction_error(failures.remove(0), failures)
                }
                error => error,
            })?;
        }
        let follow = automatic
            && !matches!(
                intent.scope(),
                DnsScope::Interface(InterfaceSelector::Index(_))
            );
        let mut replaced = Vec::new();
        for entry in &self.records {
            if wanted.contains(&entry.record.resource) && replacement(inner, entry, follow)? {
                replaced.push(entry.record.resource.clone());
            }
        }
        let mut additions = Vec::new();
        let mut acquired = Vec::new();
        for resource in wanted {
            if replaced.contains(resource) {
                // Reuse our existing selector lock for this new incarnation.
                additions.push(resource.clone());
            } else if !self.records.iter().any(|r| &r.record.resource == resource) {
                acquired.push(inner.locks.try_acquire(resource)?.ok_or_else(|| {
                    Error::Conflict {
                        resource: resource.clone(),
                        reason: ConflictReason::ResourceOccupied {
                            detail: "replacement DNS target is already leased".into(),
                        },
                    }
                })?);
                additions.push(resource.clone());
            }
        }
        let changed = !additions.is_empty() || self.records.len() != wanted.len();
        if !changed && automatic {
            return Ok(Transition {
                changed,
                pending: Vec::new(),
            });
        }
        if automatic {
            inner.validate(intent)?;
        }
        // The live kernel handle established that this incarnation is gone.
        // Deserializing a journal would lose that evidence. Retire it once,
        // under the same selector lock, before preparing the next attempt.
        for entry in &mut self.records {
            if !replaced.contains(&entry.record.resource) {
                continue;
            }
            if matches!(entry.state, LiveState::Expired(_)) {
                inner.restore_live_state(entry)?;
            } else {
                inner
                    .journal
                    .remove(&entry.record.lease_id, &entry.record.resource)?;
                entry.state = LiveState::Expired(None);
            }
        }
        let (mut installed, mut pending) = if additions.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            match inner.install(id, &additions, &intent.policy) {
                Ok(prepared) => (prepared.records, prepared.pending),
                Err(failure) => {
                    return Err(self.retain_failed_install(inner, shared, failure, acquired));
                }
            }
        };
        let mut retained = self
            .records
            .iter_mut()
            .filter(|r| {
                wanted.contains(&r.record.resource) && !replaced.contains(&r.record.resource)
            })
            .collect::<Vec<_>>();
        let result = if automatic || retained.is_empty() {
            Ok(Vec::new())
        } else {
            inner.transact_update(&mut retained, &intent.policy)
        };
        match result {
            Ok(retained_pending) => pending.extend(retained_pending),
            Err(error) => {
                let failure = inner.abort_install(error, installed, Vec::new());
                return Err(self.retain_failed_install(inner, shared, failure, acquired));
            }
        }
        if !changed {
            return Ok(Transition { changed, pending });
        }
        self.locks.extend(acquired);
        for entry in self.records.drain(..) {
            if replaced.contains(&entry.record.resource) {
                continue;
            }
            if wanted.contains(&entry.record.resource) {
                installed.push(entry);
            } else {
                self.retiring.push(entry);
            }
        }
        installed.sort_by_key(|e| wanted.iter().position(|r| r == &e.record.resource));
        self.records = installed;
        for resource in &additions {
            inner.register_active(resource, shared);
        }
        Ok(Transition { changed, pending })
    }
}

/// A live DNS intent. Native resources may change as the OS topology changes.
/// Call [`Lease::restore`] to observe cleanup errors. Drop is best effort.
#[must_use = "dropping the lease immediately releases its DNS configuration"]
pub struct Lease {
    inner: Arc<Inner>,
    state: SharedLease,
    lease_id: Uuid,
    is_noop: bool,
}

impl Lease {
    pub(crate) fn acquire(
        inner: Arc<Inner>,
        id: Uuid,
        intent: &DnsConfig,
        plan: Plan,
    ) -> Result<Self> {
        let (binding, is_noop) = match plan {
            Plan::Session => {
                inner.journal.check_existing()?;
                (
                    Binding::Session(inner.backend.open_session(id, intent)?),
                    false,
                )
            }
            Plan::Persistent {
                resources,
                pinned_guid,
            } => {
                validate_targets(&resources)?;
                let locks = inner.locks.acquire_all(&resources)?;
                // There is no live owner on initial failure. Recovery uses
                // only the evidence published under these locks.
                let prepared = inner
                    .install(id, &resources, &intent.policy)
                    .map_err(|failure| failure.error)?;
                (
                    Binding::Journaled(Journaled {
                        pinned_guid,
                        records: prepared.records,
                        locks,
                        retiring: Vec::new(),
                    }),
                    prepared.was_noop,
                )
            }
        };
        let state = Arc::new(Mutex::new(LiveLease {
            id,
            intent: intent.clone(),
            binding,
            phase: Phase::Active,
            observing: false,
        }));
        for resource in state.lock().registrations(&inner) {
            inner.register_active(&resource, &state);
        }
        Ok(Self {
            inner,
            state,
            lease_id: id,
            is_noop,
        })
    }

    pub(crate) fn observing(&self) {
        self.state.lock().observing = true;
    }

    /// Current native targets, including displaced resources awaiting cleanup.
    pub fn resources(&self) -> Vec<ResourceId> {
        self.state.lock().resources()
    }

    /// Current ownership of one of [this lease's resources](Self::resources).
    /// A mixed policy can, for example, own routing rules and share adapter settings.
    pub fn ownership(&self, resource: &ResourceId) -> Option<crate::Ownership> {
        let state = self.state.lock();
        if !state.contains(resource) {
            return None;
        }
        Some(match &state.binding {
            Binding::Session(_) => crate::Ownership::Session,
            Binding::Journaled(_) => self.inner.backend.ownership(resource),
        })
    }

    /// Stable ID that survives updates and changes of native target.
    pub fn lease_id(&self) -> Uuid {
        self.lease_id
    }

    /// Whether initial installation required no native mutation.
    pub fn is_noop(&self) -> bool {
        self.is_noop
    }

    /// The last accepted intent, independent of the current native resources.
    pub fn intent(&self) -> DnsConfig {
        self.state.lock().intent.clone()
    }

    /// Checks ownership, configuration and observable resolver activation now.
    pub fn status(&self) -> LeaseStatus {
        match self.state.lock().inspect(&self.inner, &self.state) {
            Ok(status) => status,
            Err(
                Error::ExternalModification { resource, .. }
                | Error::Conflict {
                    resource,
                    reason: ConflictReason::ResourceOccupied { .. },
                },
            ) => LeaseStatus::Conflict(resource),
            Err(Error::ActivationFailed { detail, .. }) => LeaseStatus::Degraded(detail),
            Err(error) => LeaseStatus::Indeterminate(error.to_string()),
        }
    }

    /// Later registrations can affect precedence without touching an earlier
    /// source. A batch succeeds only if all its policies still coexist.
    pub(crate) fn check_installed(&self) -> Result<()> {
        let mut state = self.state.lock();
        match state.inspect(&self.inner, &self.state)? {
            LeaseStatus::Installed(_) => Ok(()),
            LeaseStatus::Conflict(resource) => Err(Error::ExternalModification {
                resource,
                detail: "a policy changed during batch installation".into(),
            }),
            LeaseStatus::Degraded(detail) => Err(Error::ActivationFailed {
                resource: state.diagnostic_id(),
                detail,
            }),
            LeaseStatus::Indeterminate(message) => Err(Error::IndeterminateMutation {
                backend: self.inner.backend.kind(),
                message,
            }),
        }
    }

    /// Resources awaiting durable publication or compensation.
    pub fn pending_durability(&self) -> Vec<ResourceId> {
        let state = self.state.lock();
        let Binding::Journaled(journaled) = &state.binding else {
            return vec![];
        };
        let mut ids = journaled
            .records
            .iter()
            .chain(&journaled.retiring)
            .filter(|entry| !matches!(entry.state, LiveState::Committed))
            .map(|entry| entry.record.resource.clone())
            .collect::<Vec<_>>();
        ids.sort();
        ids
    }

    /// Moves this lease to another intent. New targets are verified before
    /// old ones are released. On [pending publication](Error::UpdatePending)
    /// or [cleanup](Error::CleanupPending), the new intent is already active.
    /// Retain the lease and call [refresh](Self::refresh) to retry.
    pub fn update(&self, config: &DnsConfig) -> Result<()> {
        self.inner.validate(config)?;
        let mut state = self.state.lock();
        match state.phase {
            Phase::Active => {}
            Phase::Updating | Phase::Ended => {
                return Err(Error::Conflict {
                    resource: state.diagnostic_id(),
                    reason: ConflictReason::LeaseNotActive,
                });
            }
            _ => return Err(Error::LeaseEnding),
        }
        state.phase = Phase::Updating;
        // A panic can interrupt a transaction at any instruction. Invalidate
        // volatile authority and leave only published evidence for recovery.
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state.transition(&self.inner, &self.state, config, false)?;
            if let Binding::Journaled(binding) = &mut state.binding {
                binding.retire(&self.inner)?;
            }
            Ok(())
        })) {
            Ok(result) => result,
            Err(payload) => {
                drop(state);
                let _ = self.end(Phase::Ended);
                std::panic::resume_unwind(payload);
            }
        };
        state.phase = Phase::Active;
        drop(state);
        self.inner.rescan_enforce();
        result
    }

    /// Re-evaluates interface selection and retries outstanding publication
    /// and cleanup. Numeric selectors must still name the original interface.
    /// Enforce follows names and the default route on topology changes.
    pub fn refresh(&self) -> Result<()> {
        let mut state = self.state.lock();
        if state.phase != Phase::Active {
            return Err(Error::LeaseEnding);
        }
        let intent = state.intent.clone();
        self.inner.validate(&intent)?;
        if matches!(intent.scope(), DnsScope::Interface(_))
            || matches!(state.binding, Binding::Session(_))
        {
            state.transition(&self.inner, &self.state, &intent, true)?;
        }
        if let Binding::Journaled(journaled) = &mut state.binding {
            journaled.finish(&self.inner)?;
        }
        Ok(())
    }

    /// Releases this lease. A failed release returns the remaining ownership for retry.
    #[allow(clippy::result_large_err)]
    pub fn restore(self) -> std::result::Result<(), LeaseFailure> {
        self.end(Phase::Restoring)
            .map_err(|error| LeaseFailure { error, lease: self })
    }

    /// Relinquishes durable claims without changing shared DNS. Native sessions
    /// always close on release, so their still-owned temporary keys disappear.
    #[allow(clippy::result_large_err)]
    pub fn abandon(self) -> std::result::Result<(), LeaseFailure> {
        self.end(Phase::Abandoning)
            .map_err(|error| LeaseFailure { error, lease: self })
    }

    fn end(&self, phase: Phase) -> Result<()> {
        let mut state = self.state.lock();
        if state.phase == Phase::Ended {
            return Ok(());
        }
        let abandon = phase == Phase::Abandoning || state.phase == Phase::Abandoning;
        let crash = state.phase == Phase::Updating || phase == Phase::Ended;
        state.phase = if abandon {
            Phase::Abandoning
        } else {
            Phase::Restoring
        };
        let mut errors = Vec::new();
        let inner = &self.inner;
        let observing = std::mem::take(&mut state.observing);
        match &mut state.binding {
            Binding::Session(session) => {
                for resource in session.resources() {
                    inner.unregister_active(resource);
                }
                if session.resources().is_empty()
                    && inner.conflict_policy == crate::ConflictPolicy::Enforce
                {
                    inner.unregister_active(&session_retry_id(self.lease_id));
                }
                if let Err(error) = session.close() {
                    errors.push(error);
                }
            }
            Binding::Journaled(journaled) => {
                for entries in [&mut journaled.records, &mut journaled.retiring] {
                    entries.retain_mut(|entry| {
                        let resource = entry.record.resource.clone();
                        inner.unregister_active(&resource);
                        let result = if crash {
                            Ok(())
                        } else if abandon {
                            inner.journal.remove(&entry.record.lease_id, &resource)
                        } else {
                            inner.restore_live_state(entry)
                        };
                        match result {
                            Ok(()) => {
                                journaled.locks.retain(|lock| lock.resource() != &resource);
                                false
                            }
                            Err(error) => {
                                errors.push(error);
                                true
                            }
                        }
                    });
                }
            }
        }
        if errors.is_empty() {
            state.phase = Phase::Ended;
        }
        drop(state);
        if observing {
            inner.release_enforce_watch();
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(transaction_error(errors.remove(0), errors))
        }
    }

    /// Simulates abrupt process termination for recovery tests.
    #[cfg(feature = "test-util")]
    pub fn debug_release_locks_keep_journal(self) {
        let _ = self.end(Phase::Ended);
    }
}

/// A failed explicit release returns the remaining lease for retry.
///
/// Successfully restored resources have already been unlocked. Keep the
/// failure's lease to retry [`Lease::restore`], or explicitly [`Lease::abandon`]
/// the remaining durable claims if the external state should win. Closing
/// a native session is final even when a detached foreign key is reported.
/// Converting to [`Error`] drops the lease and triggers best-effort cleanup.
pub struct LeaseFailure {
    /// Why restoration or journal abandonment failed.
    pub error: Error,
    /// The lease and any remaining locks or journal claims.
    pub lease: Lease,
}

impl fmt::Display for LeaseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "could not release DNS lease {} ({})",
            self.lease.lease_id(),
            self.error
        )
    }
}

impl std::error::Error for LeaseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<LeaseFailure> for Error {
    fn from(failure: LeaseFailure) -> Self {
        failure.error
    }
}

impl fmt::Debug for LeaseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseFailure")
            .field("error", &self.error)
            .field("lease", &self.lease)
            .finish()
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("owner", &self.inner.owner)
            .field("resources", &self.resources())
            .field("lease_id", &self.lease_id)
            .field("is_noop", &self.is_noop)
            .finish()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Err(_error) = self.end(Phase::Restoring) {
            osdns_warn!(error = %_error, "DNS lease cleanup failed");
        }
    }
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    use super::*;
    use crate::testing::{FakeDns, manager_for_testing};
    use std::time::Duration;

    /// Simulate a two-key session that loses a key, changes which key
    /// survives compensation, then loses its last handle during repair.
    struct InterruptedSession {
        ids: Vec<ResourceId>,
        original: ResourceId,
        replacement: ResourceId,
    }

    impl NativeSession for InterruptedSession {
        fn resources(&self) -> &[ResourceId] {
            &self.ids
        }

        fn update(&mut self, _: &crate::normalize::NormalizedConfig) -> Result<()> {
            self.ids = vec![self.replacement.clone()];
            Err(transaction_error(
                Error::BackendUnavailable("update interrupted".into()),
                vec![Error::BackendUnavailable("rollback interrupted".into())],
            ))
        }

        fn reconcile(&mut self) -> Result<()> {
            if !self.ids.is_empty() {
                self.ids.clear();
                return Err(Error::BackendUnavailable("disconnected".into()));
            }
            self.ids.push(self.original.clone());
            Ok(())
        }

        fn verify(&mut self) -> Result<crate::Verification> {
            if self.ids.len() == 2 {
                return Err(Error::ExternalModification {
                    resource: self.ids.pop().unwrap(),
                    detail: "session key detached".into(),
                });
            }
            Ok(crate::Verification::ResolverOrder)
        }

        fn close(&mut self) -> Result<()> {
            self.ids.clear();
            Ok(())
        }
    }

    #[test]
    fn session_registration_follows_survivors_even_when_update_and_repair_fail() {
        use crate::testing::{DebugReconcile, manager_for_testing_with_policy};
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_for_testing_with_policy(
            "session",
            &dir.path().join("state"),
            &FakeDns::new(),
            Duration::ZERO,
            crate::ConflictPolicy::Enforce,
        )
        .unwrap();
        let policy = |server: &str| {
            DnsConfig::builder(DnsScope::Global)
                .nameserver(server.parse().unwrap())
                .build()
                .unwrap()
        };
        let initial = policy("192.0.2.1");
        let original = ResourceId::new("session:original").unwrap();
        let replacement = ResourceId::new("session:replacement").unwrap();
        let session = InterruptedSession {
            ids: vec![original.clone(), replacement.clone()],
            original: original.clone(),
            replacement: replacement.clone(),
        };
        let bootstrap = manager.apply(&initial).unwrap();
        let inner = Arc::clone(&bootstrap.inner);
        bootstrap.restore().unwrap();
        let id = Uuid::new_v4();
        let state = Arc::new(Mutex::new(LiveLease {
            id,
            intent: initial.clone(),
            binding: Binding::Session(Box::new(session)),
            phase: Phase::Active,
            observing: false,
        }));
        inner.register_active(&original, &state);
        inner.register_active(&replacement, &state);
        let lease = Lease {
            inner: inner.clone(),
            state: state.clone(),
            lease_id: id,
            is_noop: false,
        };
        // Losing the changed key also removes its queued event. The surviving
        // key must carry the next pass even if it did not change itself.
        inner.reconciler.schedule(replacement.clone(), false);
        assert_eq!(lease.status(), LeaseStatus::Conflict(replacement.clone()));
        assert_eq!(lease.resources(), std::slice::from_ref(&original));
        assert_eq!(
            manager.pending_reconciliation(),
            std::slice::from_ref(&original)
        );
        assert!(matches!(
            state
                .lock()
                .update_session(&inner, &state, &policy("192.0.2.2")),
            Err(Error::TransactionFailed { .. })
        ));
        assert_eq!(lease.intent(), initial);
        assert_eq!(lease.resources(), std::slice::from_ref(&replacement));
        assert_eq!(lease.ownership(&original), None);
        assert_eq!(
            lease.ownership(&replacement),
            Some(crate::Ownership::Session)
        );
        assert_eq!(
            manager.debug_reconcile(original.as_str()).unwrap(),
            DebugReconcile::NotOwned
        );
        assert_eq!(
            manager.debug_reconcile(replacement.as_str()).unwrap(),
            DebugReconcile::Failed
        );
        assert!(lease.resources().is_empty());
        let retry = session_retry_id(id);
        assert_eq!(lease.ownership(&retry), None);
        assert_eq!(
            manager.pending_reconciliation(),
            std::slice::from_ref(&retry)
        );
        assert_eq!(
            manager.debug_reconcile(retry.as_str()).unwrap(),
            DebugReconcile::StillOurs
        );
        assert_eq!(lease.resources(), [original]);
        lease.restore().unwrap();
        assert!(inner.active.lock().is_empty());
        assert!(manager.pending_reconciliation().is_empty());
    }

    #[test]
    fn stale_selector_binding_rejects_refresh_and_update_before_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeDns::new();
        let manager =
            manager_for_testing("pinned", &dir.path().join("state"), &fake, Duration::ZERO)
                .unwrap();
        let policy = |index| {
            DnsConfig::builder(DnsScope::Interface(InterfaceSelector::Index(index)))
                .nameserver("192.0.2.53".parse().unwrap())
                .build()
                .unwrap()
        };
        let lease = manager.apply(&policy(1)).unwrap();
        // Model a GUID that the current plan can no longer resolve. The DNS
        // fields themselves can still match (e.g. an independent NRPT rule).
        if let Binding::Journaled(state) = &mut lease.state.lock().binding {
            state.pinned_guid = Some(Uuid::new_v4());
        }
        let generation = fake.generation("fake:interface:1").unwrap();
        assert!(matches!(lease.status(), LeaseStatus::Degraded(_)));
        assert!(matches!(
            lease.update(&policy(1)),
            Err(Error::ResourceIdentity { .. })
        ));
        assert!(matches!(
            lease.refresh(),
            Err(Error::ResourceIdentity { .. })
        ));
        assert_eq!(generation, fake.generation("fake:interface:1").unwrap());
        lease.update(&policy(2)).unwrap();
        assert!(matches!(lease.status(), LeaseStatus::Installed(_)));
        lease.restore().unwrap();
    }
}
