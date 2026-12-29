//! Enforce watches publish invalidations. The worker reads the authoritative
//! state, replans moving selectors on topology changes, and skips unchanged
//! resources. A shared resource can be rebased onto a stable external base.
//! Independent records and session keys require their own ownership checks.
//!
//! Public watch coalescing is separate. An event arriving during a pass
//! survives that pass. Only fresh topology information can shorten an error
//! retry. A circuit breaker bounds repeated writes to one resource.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::error::Error;
use crate::fault::TxPoint;
use crate::journal::Phase;
use crate::manager::Inner;
use crate::ownership::ResourceId;
use crate::platform::PlatformSnapshot;
use crate::platform::ResourceStatus;
use crate::transaction::{LiveRecord, LiveState, MutationResidue, RECONCILE_POINTS};

/// Two read-backs separated by this window must agree before the state is
/// considered stable and actionable.
pub(crate) const STABLE_WINDOW: Duration = Duration::from_millis(100);
/// Retries after an unstable state wait at least this long.
pub(crate) const UNSTABLE_RETRY: Duration = Duration::from_millis(200);
/// Initial retry after a backend error without a new topology signal.
pub(crate) const ERROR_RETRY: Duration = Duration::from_millis(250);
/// Identity ambiguity is retried slowly so a transient native transition can
/// recover without turning an active Enforce lease into a hot retry loop.
pub(crate) const IDENTITY_RETRY: Duration = Duration::from_secs(5);
/// Minimum spacing between two full rebase transactions on one resource.
const BREAKER_WINDOW: Duration = Duration::from_secs(5);
const BREAKER_THRESHOLD: usize = 6;
const BREAKER_COOLDOWN: Duration = Duration::from_secs(2);
const MAX_ERROR_RETRY: Duration = Duration::from_secs(30);
// Give a newly created link a short window to acquire its DNS service.
// Topology can shorten error backoff but never bypass a stability or breaker gate.
const TOPOLOGY_RETRY: Duration = Duration::from_millis(25);

/// What a single reconciliation pass decided. Returned by the testing-only
/// entry point so Enforce semantics can be tested deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileOutcome {
    NoActiveLease,
    IdentityAmbiguous,
    StillOurs,
    Rebased,
    Deferred,
    #[allow(dead_code)]
    Failed,
}

#[derive(Debug, Clone)]
struct Pending {
    ready_at: Instant,
    generation: u64,
    consecutive_errors: u32,
    last_topology: Option<u64>,
}

#[derive(Default)]
struct BreakerState {
    attempts: VecDeque<Instant>,
    open_until: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Reconciler {
    pending: Mutex<HashMap<ResourceId, Pending>>,
    sequence: AtomicU64,
    breaker: Mutex<HashMap<ResourceId, BreakerState>>,
    reconcile_gate: Mutex<()>,
}

impl Reconciler {
    pub(crate) fn pending_resources(&self) -> Vec<ResourceId> {
        let mut resources: Vec<_> = self.pending.lock().keys().cloned().collect();
        resources.sort();
        resources
    }
    #[cfg(feature = "test-util")]
    pub(crate) fn is_pending(&self, resource: &ResourceId) -> bool {
        self.pending.lock().contains_key(resource)
    }
    /// Notifications coalesce. Tokens stay unique even across release and
    /// reacquisition of the same selector while a pass is waiting for a lock.
    pub(crate) fn schedule(&self, resource: ResourceId, replan: bool) {
        let mut pending = self.pending.lock();
        let generation = self
            .sequence
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let now = Instant::now();
        pending
            .entry(resource)
            .and_modify(|p| {
                p.generation = generation;
                if replan {
                    p.last_topology = Some(generation);
                    if p.consecutive_errors != 0 {
                        p.ready_at = p.ready_at.min(now + TOPOLOGY_RETRY);
                    }
                }
            })
            .or_insert(Pending {
                ready_at: now,
                generation,
                consecutive_errors: 0,
                last_topology: replan.then_some(generation),
            });
    }

    fn defer(&self, resource: &ResourceId, delay: Duration, failed: bool) {
        self.defer_at(resource, delay, failed, Instant::now());
    }

    fn defer_at(&self, resource: &ResourceId, delay: Duration, failed: bool, now: Instant) {
        let mut pending = self.pending.lock();
        let entry = pending.entry(resource.clone()).or_insert(Pending {
            ready_at: now + delay,
            generation: 0,
            consecutive_errors: 0,
            last_topology: Some(0),
        });
        if failed {
            entry.consecutive_errors = entry.consecutive_errors.saturating_add(1);
        }
        let delay = if failed {
            delay
                .saturating_mul(1 << entry.consecutive_errors.saturating_sub(1).min(7))
                .min(MAX_ERROR_RETRY)
        } else {
            entry.consecutive_errors = 0;
            delay
        };
        entry.ready_at = entry.ready_at.max(now + delay);
    }

    fn defer_failure(&self, resource: &ResourceId, generation: u64) {
        self.defer(resource, ERROR_RETRY, true);
        // A newly available service can race the failed read itself. A DNS
        // event from our own write must leave the retry deadline intact.
        if let Some(pending) = self.pending.lock().get_mut(resource)
            && pending.last_topology.is_some_and(|last| last > generation)
        {
            pending.ready_at = pending.ready_at.min(Instant::now() + TOPOLOGY_RETRY);
        }
    }

    fn remove(&self, resource: &ResourceId) {
        self.pending.lock().remove(resource);
        self.breaker.lock().remove(resource);
    }

    fn pending_pass(&self, resource: &ResourceId) -> (u64, bool) {
        self.pending
            .lock()
            .get(resource)
            .map(|p| (p.generation, p.last_topology.is_some()))
            .unwrap_or((0, true))
    }

    fn complete_unless_touched(&self, resource: &ResourceId, generation: u64) {
        let mut pending = self.pending.lock();
        match pending.get_mut(resource) {
            Some(p) if p.generation != generation => {
                p.ready_at = Instant::now();
                p.consecutive_errors = 0;
                p.last_topology = p.last_topology.filter(|last| *last > generation);
            }
            _ => {
                pending.remove(resource);
            }
        }
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn clear(&self) {
        self.pending.lock().clear();
        self.breaker.lock().clear();
    }

    pub(crate) fn lock_gate(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.reconcile_gate.lock()
    }

    fn breaker_gate(&self, resource: &ResourceId) -> Option<Duration> {
        let mut breaker = self.breaker.lock();
        let state = breaker.entry(resource.clone()).or_default();
        let now = Instant::now();
        if let Some(open_until) = state.open_until {
            if now < open_until {
                return Some(open_until.saturating_duration_since(now));
            }
            state.open_until = None;
            state.attempts.clear();
        }
        while let Some(oldest) = state.attempts.front() {
            if now.duration_since(*oldest) > BREAKER_WINDOW {
                state.attempts.pop_front();
            } else {
                break;
            }
        }
        if state.attempts.len() >= BREAKER_THRESHOLD {
            state.open_until = Some(now + BREAKER_COOLDOWN);
            state.attempts.clear();
            return Some(BREAKER_COOLDOWN);
        }
        state.attempts.push_back(now);
        None
    }
}

impl Inner {
    // Lookup never holds the registry lock across backend calls or a lease lock.
    pub(crate) fn register_active(&self, resource: &ResourceId, lease: &crate::lease::SharedLease) {
        self.active
            .lock()
            .insert(resource.clone(), Arc::downgrade(lease));
    }

    /// The native event can precede registration or be suppressed as our own
    /// write. Queue a pass whenever the set of resources changes mid-operation.
    pub(crate) fn track_change(&self, resource: &ResourceId, lease: &crate::lease::SharedLease) {
        self.register_active(resource, lease);
        if self.conflict_policy == crate::ConflictPolicy::Enforce {
            self.reconciler.schedule(resource.clone(), false);
        }
    }

    pub(crate) fn unregister_active(&self, resource: &ResourceId) {
        self.active.lock().remove(resource);
        self.reconciler.remove(resource);
    }

    pub(crate) fn reconcile_resource(
        &self,
        resource: &ResourceId,
        reconciler: &Reconciler,
    ) -> ReconcileOutcome {
        let (shared, (generation, replan)) = {
            let active = self.active.lock();
            let Some(shared) = active.get(resource).and_then(std::sync::Weak::upgrade) else {
                reconciler.remove(resource);
                return ReconcileOutcome::NoActiveLease;
            };
            (shared, reconciler.pending_pass(resource))
        };
        let mut state = shared.lock();
        if state.phase != crate::lease::Phase::Active || !state.tracks(resource) {
            reconciler.complete_unless_touched(resource, generation);
            return ReconcileOutcome::NoActiveLease;
        }
        let outcome = self.reconcile_target(resource, &shared, &mut state, reconciler, replan);
        // A pass can replace its own registration, including when a native
        // session failed partway. Retry only the newly registered resources.
        if !state.tracks(resource) {
            return outcome;
        }
        match outcome {
            ReconcileOutcome::NoActiveLease
            | ReconcileOutcome::StillOurs
            | ReconcileOutcome::Rebased => {
                reconciler.complete_unless_touched(resource, generation);
            }
            ReconcileOutcome::Deferred => {
                reconciler.defer(resource, UNSTABLE_RETRY, false);
            }
            ReconcileOutcome::IdentityAmbiguous => {
                // The identity branch already scheduled its deliberately slow
                // retry. Keep the lease registered and the journal intact.
            }
            ReconcileOutcome::Failed => {
                reconciler.defer_failure(resource, generation);
            }
        }
        outcome
    }

    fn reconcile_target(
        &self,
        resource: &ResourceId,
        shared: &crate::lease::SharedLease,
        state: &mut crate::lease::LiveLease,
        reconciler: &Reconciler,
        replan: bool,
    ) -> ReconcileOutcome {
        use crate::lease::Binding;
        if matches!(state.binding, Binding::Session(_)) {
            return match state.reconcile_session(self, shared) {
                Ok(_) => ReconcileOutcome::StillOurs,
                Err(_) => ReconcileOutcome::Failed,
            };
        }
        if let Binding::Journaled(binding) = &mut state.binding
            && binding.is_retiring(resource)
        {
            return if binding.retire(self).is_ok() {
                ReconcileOutcome::NoActiveLease
            } else {
                ReconcileOutcome::Failed
            };
        }
        let follows = state.follows_topology();
        let Binding::Journaled(binding) = &state.binding else {
            unreachable!()
        };
        let Some(index) = binding
            .records
            .iter()
            .position(|r| &r.record.resource == resource)
        else {
            return ReconcileOutcome::NoActiveLease;
        };
        // D-Bus can report a device change before the route notification.
        // A proved replacement is already sufficient reason to replan. The
        // stability timer is for external edits to a still-live target.
        let entry = &binding.records[index];
        // An expired incarnation was already proved gone. A retry must
        // inspect the replacement attempt, even on a DNS-only wakeup.
        let replan = follows && (replan || matches!(entry.state, LiveState::Expired(_)));
        let status = (!replan).then(|| self.backend.resource_status(&entry.record.identity));
        if follows
            && matches!(
                status,
                None | Some(Ok(ResourceStatus::Gone | ResourceStatus::Replaced))
            )
        {
            let intent = state.intent.clone();
            match state.transition(self, shared, &intent, true) {
                Ok(true) => {
                    if let Binding::Journaled(binding) = &mut state.binding {
                        // The displaced resource stays registered for cleanup retries.
                        let _ = binding.retire(self);
                    }
                    return ReconcileOutcome::Rebased;
                }
                Ok(false) => {}
                Err(_) => return ReconcileOutcome::Failed,
            }
        }
        // An unchanged plan leaves the order and identity of all records intact.
        let Binding::Journaled(journaled) = &mut state.binding else {
            unreachable!()
        };
        let entry = &mut journaled.records[index];
        match status.unwrap_or_else(|| self.backend.resource_status(&entry.record.identity)) {
            Ok(ResourceStatus::Gone | ResourceStatus::Replaced) => {
                if follows {
                    // A second replacement raced the fresh plan.
                    return ReconcileOutcome::Failed;
                }
                if self
                    .journal
                    .remove(&entry.record.lease_id, resource)
                    .is_err()
                {
                    return ReconcileOutcome::Failed;
                }
                self.unregister_active(resource);
                return ReconcileOutcome::NoActiveLease;
            }
            Ok(ResourceStatus::Ambiguous) => {
                reconciler.defer(resource, IDENTITY_RETRY, false);
                return ReconcileOutcome::IdentityAmbiguous;
            }
            Ok(ResourceStatus::Same) => {}
            Err(_) => return ReconcileOutcome::Failed,
        }
        self.reconcile_pass(resource, entry, reconciler, &state.intent)
    }

    fn reconcile_pass(
        &self,
        resource: &ResourceId,
        entry: &mut LiveRecord,
        reconciler: &Reconciler,
        intent: &crate::DnsConfig,
    ) -> ReconcileOutcome {
        if let Err(error) = self.resolve_live(entry, None)
            && !matches!(entry.state, LiveState::Prepared)
        {
            return if error.is_external_modification() {
                ReconcileOutcome::Deferred
            } else {
                ReconcileOutcome::Failed
            };
        }
        let Ok(first) = self.backend.readback(resource) else {
            return ReconcileOutcome::Failed;
        };
        if entry
            .applied()
            .is_some_and(|applied| self.backend.owns_current(applied, &first))
            && self.backend.matches_desired(&first, &entry.record.desired)
        {
            // DHCP, another source record or resolver priority may change the
            // effective selection while our own record is completely intact.
            return match self.backend.activation(&first, &entry.record.desired) {
                Ok(_) => ReconcileOutcome::StillOurs,
                Err(_) => ReconcileOutcome::Failed,
            };
        }
        if !self.backend.may_rebase(&first) {
            reconciler.defer(resource, IDENTITY_RETRY, false);
            return ReconcileOutcome::Deferred;
        }
        std::thread::sleep(STABLE_WINDOW);
        let Ok(second) = self.backend.readback(resource) else {
            return ReconcileOutcome::Failed;
        };
        if !self.backend.equivalent(&first, &second) || !self.backend.may_rebase(&second) {
            return ReconcileOutcome::Deferred;
        }
        // A manager, subscriber or administrator policy may have changed
        // since acquisition. Revalidate before publishing any new intent.
        if self.validate(intent).is_err() {
            return ReconcileOutcome::Failed;
        }
        let guard = &*entry;
        if matches!(guard.state, LiveState::Prepared)
            && !self.backend.equivalent(&second, &guard.record.before)
        {
            return ReconcileOutcome::Deferred;
        }

        if let Some(applied) = guard.applied()
            && self.backend.owns_current(applied, &second)
        {
            if self.backend.matches_desired(&second, &guard.record.desired) {
                return ReconcileOutcome::StillOurs;
            }
            let before = guard.record.before.clone();
            return self.apply_overlay(entry, &second, &before);
        }

        if self.backend.matches_desired(&second, &guard.record.desired)
            && guard
                .applied()
                .is_none_or(|applied| !self.backend.owns_current(applied, &second))
        {
            reconciler.defer(resource, IDENTITY_RETRY, false);
            return ReconcileOutcome::Deferred;
        }

        if self.backend.equivalent(&second, &guard.record.before) {
            let before = guard.record.before.clone();
            return self.apply_overlay(entry, &second, &before);
        }

        if let Some(cooldown) = reconciler.breaker_gate(resource) {
            reconciler.defer(resource, cooldown, false);
            osdns_warn!(
                resource = %resource,
                "reconciliation circuit breaker is open; deferring for {:?}",
                cooldown
            );
            return ReconcileOutcome::Deferred;
        }
        self.apply_overlay(entry, &second, &second)
    }

    fn apply_overlay(
        &self,
        entry: &mut LiveRecord,
        expected: &PlatformSnapshot,
        before: &PlatformSnapshot,
    ) -> ReconcileOutcome {
        let resume = {
            let mut candidate = entry.record.clone();
            candidate.before = before.clone();
            candidate.phase = Phase::Prepared;
            candidate.applied = None;
            if self.prepare_live(entry, candidate.clone()).is_err() {
                return ReconcileOutcome::Failed;
            }
            candidate
        };
        if self.fire(TxPoint::AfterPrepared).is_err() {
            return ReconcileOutcome::Deferred;
        }
        // Until the backend reports its outcome, no other path may interpret
        // the durable intent as a demonstrably unmutated attempt.
        entry.state = LiveState::Prepared;
        match self.mutate_and_verify(
            &resume.identity,
            expected,
            &resume.desired,
            RECONCILE_POINTS,
        ) {
            Ok(mutation) => {
                if self.commit_verified(entry, mutation).is_err() {
                    ReconcileOutcome::Failed
                } else {
                    let _ = self.fire(TxPoint::AfterApplied);
                    ReconcileOutcome::Rebased
                }
            }
            Err(failure) => {
                entry.state = match failure.residue {
                    MutationResidue::Unchanged | MutationResidue::Restored(_) => {
                        LiveState::Unmutated
                    }
                    // Keep residue volatile until resolution or teardown. A crash
                    // before evidence publication must remain fail-closed.
                    MutationResidue::Pending(pending, _) => LiveState::Compensating {
                        pending: *pending,
                        resume: Box::new(resume),
                    },
                };
                ReconcileOutcome::Failed
            }
        }
    }
}

/// Subscription callbacks hold only a weak manager reference. A full queue
/// already contains a wakeup, so a native event thread never has to block.
#[derive(Clone)]
pub(crate) struct ReconcileFeed {
    manager: std::sync::Weak<Inner>,
    wake: mpsc::SyncSender<()>,
    stopped: Arc<AtomicBool>,
}

impl ReconcileFeed {
    pub(crate) fn callback(&self) -> crate::WatchCallback {
        let feed = self.clone();
        Arc::new(move |event| {
            if feed.stopped.load(Ordering::Acquire) {
                return;
            }
            let Some(manager) = feed.manager.upgrade() else {
                return;
            };
            let active = manager.active.lock();
            match event.resource() {
                Some(resource) if active.contains_key(resource) => {
                    manager.reconciler.schedule(
                        resource.clone(),
                        matches!(event, crate::DnsEvent::ResourceRemoved { .. }),
                    );
                }
                Some(_) => return,
                None => {
                    let replan = matches!(event, crate::DnsEvent::TopologyChanged);
                    for id in active.keys() {
                        manager.reconciler.schedule(id.clone(), replan);
                    }
                }
            }
            let _ = feed.wake.try_send(());
        })
    }

    pub(crate) fn rescan(&self, manager: &Inner) {
        for resource in manager.active.lock().keys() {
            manager.reconciler.schedule(resource.clone(), true);
        }
        let _ = self.wake.try_send(());
    }

    fn run(&self, rx: mpsc::Receiver<()>) {
        while !self.stopped.load(Ordering::Acquire) {
            let Some(manager) = self.manager.upgrade() else {
                break;
            };
            manager.refresh_enforce_watch();
            let now = Instant::now();
            let mut wait = Duration::from_secs(1); // also inspect subscription liveness
            let mut due = Vec::new();
            for (id, pending) in manager.reconciler.pending.lock().iter() {
                if pending.ready_at <= now {
                    due.push(id.clone());
                } else {
                    wait = wait.min(pending.ready_at.duration_since(now));
                }
            }
            if due.is_empty() {
                drop(manager);
                if let Err(RecvTimeoutError::Disconnected) = rx.recv_timeout(wait) {
                    break;
                }
                continue;
            }
            for resource in due {
                let _guard = manager.reconciler.lock_gate();
                if self.stopped.load(Ordering::Acquire) {
                    return;
                }
                manager.reconcile_resource(&resource, &manager.reconciler);
            }
        }
    }
}

/// Exactly one worker per manager while Enforce has active leases. Always
/// drop outside the manager, registry and lease locks, including startup failure.
pub(crate) struct ReconcileWorker {
    pub(crate) feed: ReconcileFeed,
    worker: Option<thread::JoinHandle<()>>,
}

impl ReconcileWorker {
    pub(crate) fn start(inner: &Arc<Inner>) -> Result<Self, Error> {
        let (wake, rx) = mpsc::sync_channel(1);
        let feed = ReconcileFeed {
            manager: Arc::downgrade(inner),
            wake,
            stopped: Arc::new(AtomicBool::new(false)),
        };
        let runner = feed.clone();
        let worker = thread::Builder::new()
            .name("osdns-reconciler".into())
            .spawn(move || runner.run(rx))
            .map_err(|error| {
                Error::platform(
                    inner.backend.kind(),
                    format_args!("cannot start reconciler: {error}"),
                )
            })?;
        Ok(Self {
            feed,
            worker: Some(worker),
        })
    }
}

impl Drop for ReconcileWorker {
    fn drop(&mut self) {
        self.feed.stopped.store(true, Ordering::Release);
        let _ = self.feed.wake.try_send(());
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid() -> ResourceId {
        ResourceId::new("fake:interface:1").unwrap()
    }

    #[test]
    fn complete_keeps_a_touch_that_arrived_during_the_pass() {
        let reconciler = Reconciler::default();
        let resource = rid();
        reconciler.schedule(resource.clone(), false);
        let generation = reconciler.pending_pass(&resource).0;
        reconciler.schedule(resource.clone(), false);
        reconciler.complete_unless_touched(&resource, generation);
        let pending = reconciler.pending.lock();
        let kept = pending
            .get(&resource)
            .expect("concurrent touch must stay pending");
        assert!(kept.generation > generation);
        assert!(kept.ready_at <= Instant::now());
    }

    #[test]
    fn complete_removes_when_no_touch_arrived() {
        let reconciler = Reconciler::default();
        let resource = rid();
        reconciler.schedule(resource.clone(), false);
        let generation = reconciler.pending_pass(&resource).0;
        reconciler.complete_unless_touched(&resource, generation);
        assert!(!reconciler.pending.lock().contains_key(&resource));
    }
    #[test]
    fn repeated_errors_keep_a_bounded_retry_without_event_reset() {
        let reconciler = Reconciler::default();
        let resource = rid();
        let mut now = Instant::now();
        for _ in 0..64 {
            reconciler.defer_at(&resource, ERROR_RETRY, true, now);
            let ready = reconciler.pending.lock()[&resource].ready_at;
            assert!(ready > now);
            assert!(ready.duration_since(now) <= Duration::from_secs(30));
            reconciler.schedule(resource.clone(), false);
            assert_eq!(reconciler.pending.lock()[&resource].ready_at, ready);
            now = ready;
        }
        reconciler.remove(&resource);
        assert!(reconciler.pending.lock().is_empty());
        assert!(reconciler.breaker.lock().is_empty());
    }
    #[test]
    fn a_late_pass_cannot_consume_another_leases_wakeup() {
        let r = Reconciler::default();
        let id = rid();
        r.schedule(id.clone(), true);
        let prior = r.pending_pass(&id).0;
        r.remove(&id);
        r.schedule(id.clone(), false);
        r.complete_unless_touched(&id, prior);
        assert!(r.pending.lock().contains_key(&id));
    }

    #[test]
    fn only_fresh_topology_can_accelerate_a_failed_pass() {
        let r = Reconciler::default();
        let id = rid();
        r.schedule(id.clone(), true);
        let generation = r.pending_pass(&id).0;
        r.schedule(id.clone(), false);
        let before = Instant::now();
        r.defer_failure(&id, generation);
        assert!(r.pending.lock()[&id].ready_at >= before + ERROR_RETRY);

        let next = r.pending_pass(&id).0;
        r.schedule(id.clone(), true);
        r.defer_failure(&id, next);
        assert!(r.pending.lock()[&id].ready_at <= Instant::now() + TOPOLOGY_RETRY);
        let after = r.pending_pass(&id).0;
        r.schedule(id.clone(), false);
        r.complete_unless_touched(&id, after);
        assert!(!r.pending_pass(&id).1);
    }

    #[test]
    fn topology_can_shorten_backend_backoff_but_never_the_breaker() {
        let r = Reconciler::default();
        let id = rid();
        r.defer(&id, MAX_ERROR_RETRY, true);
        let late = r.pending.lock()[&id].ready_at;
        r.schedule(id.clone(), false);
        assert_eq!(r.pending.lock()[&id].ready_at, late);
        r.schedule(id.clone(), true);
        assert!(r.pending.lock()[&id].ready_at < late);
        r.defer(&id, BREAKER_COOLDOWN, false);
        let protected = r.pending.lock()[&id].ready_at;
        r.schedule(id.clone(), true);
        assert_eq!(r.pending.lock()[&id].ready_at, protected);
    }
}
