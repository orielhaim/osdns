use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Weak};

use parking_lot::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::platform::PlatformSnapshot;

/// An observed change to a DNS resource.
///
/// Variants are `#[non_exhaustive]` so new event kinds can be added without a
/// breaking change. Match with a wildcard arm.
///
/// These notifications invalidate prior observations. They can coalesce and
/// can include the application's own changes. The public watch can suppress
/// a recent, verified resource mutation. [`crate::ConflictPolicy::Enforce`]
/// independently reads authoritative state before taking action.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DnsEvent {
    /// Link, address, route, or service-owner change. Re-evaluate logical targets.
    TopologyChanged,
    /// A resolver input or its aggregate output changed independently of a lease.
    EffectiveConfigurationChanged,
    /// The resource's DNS configuration changed.
    ResourceChanged {
        /// The resource that changed.
        resource: ResourceId,
    },
    /// The resource disappeared (e.g. an interface was removed).
    ResourceRemoved {
        /// The resource that disappeared.
        resource: ResourceId,
    },
}

impl DnsEvent {
    /// The affected native resource, when this event names one.
    pub fn resource(&self) -> Option<&ResourceId> {
        match self {
            Self::ResourceChanged { resource } | Self::ResourceRemoved { resource } => {
                Some(resource)
            }
            Self::TopologyChanged | Self::EffectiveConfigurationChanged => None,
        }
    }
}

/// Callback invoked by a backend's event thread.
///
/// Must be `Send + Sync` because it runs on a native watcher thread. Keep it
/// short: publish the event and return. Never call [`DnsManager::apply`](crate::DnsManager::apply),
/// [`Lease::restore`](crate::Lease::restore), or other mutating APIs from
/// inside the callback; doing so risks deadlock with the coalescer and
/// reconciler threads.
pub type WatchCallback = Arc<dyn Fn(&DnsEvent) + Send + Sync>;

/// A live watch. Cancels the underlying native notification when dropped or
/// explicitly stopped.
///
/// `stop` consumes the handle; dropping has the same effect. Stopping is
/// idempotent and never fails. Stopping a public watch never disables
/// [`ConflictPolicy::Enforce`](crate::ConflictPolicy): Enforce keeps its own
/// internal observation alive while leases are active.
///
/// ```no_run
/// # use osdns::DnsManager;
/// # use std::sync::{Arc, Weak};
/// # fn main() -> osdns::Result<()> {
/// # let manager = DnsManager::builder().owner("io.example.agent").build()?;
/// let watch = manager.watch(Arc::new(|event| println!("{event:?}")))?;
/// // ... observe events ...
/// watch.stop();
/// # Ok(())
/// # }
/// ```
pub struct WatchHandle {
    flag: Arc<AtomicBool>,
    pub(crate) delivery: Option<Arc<AtomicBool>>,
    pub(crate) recovering: Option<Arc<AtomicBool>>,
    cancel: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl WatchHandle {
    #[allow(dead_code)]
    pub(crate) fn new(flag: Arc<AtomicBool>, cancel: impl FnOnce() + Send + 'static) -> Self {
        Self {
            flag,
            delivery: None,
            recovering: None,
            cancel: Mutex::new(Some(Box::new(cancel))),
        }
    }

    /// Whether the watch is running and receiving changes. Returns false
    /// during a known interruption, including a backend's automatic recovery.
    pub fn is_active(&self) -> bool {
        self.is_running()
            && !self
                .recovering
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    pub(crate) fn is_running(&self) -> bool {
        !self.flag.load(Ordering::Acquire)
            && !self
                .delivery
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    /// Stops the watch and releases the underlying native notification.
    ///
    /// Consumes the handle; equivalent to dropping it. After `stop` no
    /// further callbacks will be delivered for this watch.
    pub fn stop(mut self) {
        self.deactivate();
    }

    fn deactivate(&mut self) {
        self.flag.store(true, Ordering::Release);
        if let Some(cancel) = self.cancel.get_mut().take() {
            cancel();
        }
    }
}

pub(crate) struct WatchWorker(pub(crate) Arc<AtomicBool>);

impl Drop for WatchWorker {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        self.deactivate();
    }
}

impl fmt::Debug for WatchHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchHandle")
            .field("active", &self.is_active())
            .finish()
    }
}

const MAX_RECENT_PROOFS: usize = 256;
const PROOF_WINDOW: Duration = Duration::from_millis(500);

type Gates = Mutex<HashMap<ResourceId, Weak<MutationGate>>>;

#[derive(Debug)]
struct MutationGate {
    resource: ResourceId,
    gates: Weak<Gates>,
    lock: Mutex<()>,
    generation: AtomicU64,
}

impl Drop for MutationGate {
    fn drop(&mut self) {
        if let Some(gates) = self.gates.upgrade() {
            let mut gates = gates.lock();
            if gates
                .get(&self.resource)
                .is_some_and(|gate| gate.strong_count() == 0)
            {
                gates.remove(&self.resource);
            }
        }
    }
}

#[derive(Debug)]
struct Proof {
    gate: Arc<MutationGate>,
    generation: u64,
    verified: Mutex<Option<PlatformSnapshot>>,
    delivered: Mutex<HashSet<u64>>,
}

#[derive(Debug)]
struct Candidate {
    proof: Arc<Proof>,
    started: Instant,
    // Expiry limits admission. Notifications already queued retain their proof.
    expires: Option<Instant>,
    watch_limit: u64,
}

#[derive(Debug, Default)]
struct Admissions {
    watches: usize,
    next_watch: u64,
    candidates: HashMap<ResourceId, Candidate>,
}

#[derive(Debug, Default)]
pub(crate) struct SuppressionRegistry {
    gates: Arc<Gates>,
    admissions: Mutex<Admissions>,
}

impl SuppressionRegistry {
    fn gate(&self, resource: &ResourceId) -> Arc<MutationGate> {
        let mut gates = self.gates.lock();
        let entry = gates.entry(resource.clone()).or_default();
        if let Some(gate) = entry.upgrade() {
            return gate;
        }
        let gate = Arc::new(MutationGate {
            resource: resource.clone(),
            gates: Arc::downgrade(&self.gates),
            lock: Mutex::new(()),
            generation: AtomicU64::new(0),
        });
        *entry = Arc::downgrade(&gate);
        gate
    }

    pub(crate) fn mutation<T>(
        &self,
        resource: &ResourceId,
        run: impl FnOnce(&mut Option<PlatformSnapshot>) -> T,
    ) -> T {
        let gate = self.gate(resource);
        let _guard = gate.lock.lock();
        let mut publication = {
            let mut state = self.admissions.lock();
            let generation = gate.generation.fetch_add(1, Ordering::AcqRel) + 1;
            (state.watches != 0).then(|| {
                let proof = Arc::new(Proof {
                    gate: Arc::clone(&gate),
                    generation,
                    verified: Mutex::new(None),
                    delivered: Mutex::new(HashSet::new()),
                });
                let watch_limit = state.next_watch;
                state.candidates.insert(
                    resource.clone(),
                    Candidate {
                        proof: Arc::clone(&proof),
                        started: Instant::now(),
                        expires: None,
                        watch_limit,
                    },
                );
                Publication {
                    registry: self,
                    proof,
                    verified: None,
                }
            })
        };
        let mut verified = None;
        let result = run(&mut verified);
        if let Some(publication) = &mut publication {
            publication.verified = verified;
        }
        result
    }

    fn admit(&self, event: &DnsEvent, watch: u64, now: Instant) -> Option<Arc<Proof>> {
        let resource = event.resource()?;
        if matches!(event, DnsEvent::ResourceRemoved { .. }) {
            // Invalidate pending notifications even when their admission window already closed.
            let gate = self.gates.lock().get(resource).and_then(Weak::upgrade);
            if let Some(gate) = gate {
                let mut state = self.admissions.lock();
                gate.generation.fetch_add(1, Ordering::AcqRel);
                state.candidates.remove(resource);
            }
            return None;
        }
        let state = self.admissions.lock();
        let candidate = state.candidates.get(resource)?;
        (watch < candidate.watch_limit
            && now >= candidate.started
            && candidate.expires.is_none_or(|expires| now < expires)
            && !candidate.proof.delivered.lock().contains(&watch))
        .then(|| Arc::clone(&candidate.proof))
    }

    fn prune(&self, now: Instant) {
        self.admissions
            .lock()
            .candidates
            .retain(|_, candidate| candidate.expires.is_none_or(|expires| now < expires));
    }

    fn register(self: &Arc<Self>) -> WatchRegistration {
        let mut state = self.admissions.lock();
        let id = state.next_watch;
        state.next_watch += 1;
        state.watches += 1;
        WatchRegistration {
            registry: Arc::clone(self),
            id,
        }
    }
}

struct Publication<'a> {
    registry: &'a SuppressionRegistry,
    proof: Arc<Proof>,
    verified: Option<PlatformSnapshot>,
}

impl Drop for Publication<'_> {
    fn drop(&mut self) {
        let mut state = self.registry.admissions.lock();
        let resource = &self.proof.gate.resource;
        let Some(candidate) = state.candidates.get_mut(resource) else {
            return;
        };
        if !Arc::ptr_eq(&candidate.proof, &self.proof) {
            return;
        }
        if let Some(verified) = self.verified.take() {
            *self.proof.verified.lock() = Some(verified);
            candidate.expires = Some(Instant::now() + PROOF_WINDOW);
            if state.candidates.len() > MAX_RECENT_PROOFS
                && let Some(oldest) = state
                    .candidates
                    .iter()
                    .filter_map(|(resource, candidate)| {
                        candidate.expires.map(|expires| (resource, expires))
                    })
                    .min_by_key(|(_, expires)| *expires)
                    .map(|(resource, _)| resource.clone())
            {
                state.candidates.remove(&oldest);
            }
        } else {
            state.candidates.remove(resource);
        }
    }
}

struct WatchRegistration {
    registry: Arc<SuppressionRegistry>,
    id: u64,
}

impl Drop for WatchRegistration {
    fn drop(&mut self) {
        let mut state = self.registry.admissions.lock();
        state.watches -= 1;
        if state.watches == 0 {
            state.candidates.clear();
        }
    }
}

impl Proof {
    fn suppresses(
        &self,
        watch: u64,
        owns_current: impl FnOnce(&PlatformSnapshot) -> Option<bool>,
    ) -> bool {
        let _guard = self.gate.lock.lock();
        if self.gate.generation.load(Ordering::Acquire) != self.generation
            || self.delivered.lock().contains(&watch)
        {
            return false;
        }
        let mut verified = self.verified.lock();
        let Some(snapshot) = verified.as_ref() else {
            return false;
        };
        match owns_current(snapshot) {
            Some(true) if self.gate.generation.load(Ordering::Acquire) == self.generation => {
                self.delivered.lock().insert(watch);
                true
            }
            Some(false) => {
                *verified = None;
                false
            }
            _ => false,
        }
    }
}

struct PendingEvent {
    event: DnsEvent,
    proof: Option<Arc<Proof>>,
    removed: bool,
}

pub(crate) fn spawn_coalescer(
    kind: BackendKind,
    registry: Arc<SuppressionRegistry>,
    owns_current: impl Fn(&DnsEvent, &PlatformSnapshot) -> Option<bool> + Send + 'static,
    callback: WatchCallback,
    window: Duration,
) -> Result<Coalescer> {
    let watch = registry.register();
    let watch_id = watch.id;
    let pending = Arc::new(Mutex::new(HashMap::<
        (Option<ResourceId>, bool),
        PendingEvent,
    >::new()));
    let worker_pending = Arc::clone(&pending);
    let (wake, rx) = mpsc::sync_channel::<()>(1);
    let flag = Arc::new(AtomicBool::new(false));
    let worker_flag = Arc::clone(&flag);
    let worker = thread::Builder::new()
        .name("osdns-watch-coalescer".to_string())
        .spawn(move || {
            let _lifetime = WatchWorker(Arc::clone(&worker_flag));
            let mut prune_at = Instant::now() + PROOF_WINDOW;
            loop {
                if worker_flag.load(Ordering::Acquire) {
                    break;
                }
                let now = Instant::now();
                let remaining = prune_at.saturating_duration_since(now);
                if remaining.is_zero() {
                    watch.registry.prune(now);
                    prune_at = now + PROOF_WINDOW;
                    continue;
                }
                match rx.recv_timeout(remaining) {
                    Ok(()) => {}
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                let deadline = Instant::now() + window;
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match rx.recv_timeout(remaining) {
                        Ok(()) if worker_flag.load(Ordering::Acquire) => return,
                        Ok(()) => {}
                        Err(
                            mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected,
                        ) => break,
                    }
                }
                let pending = std::mem::take(&mut *worker_pending.lock());
                for PendingEvent { event, proof, .. } in pending.into_values() {
                    if worker_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if !proof.is_some_and(|proof| {
                        proof.suppresses(watch.id, |snapshot| owns_current(&event, snapshot))
                    }) {
                        callback(&event);
                    }
                }
            }
        })
        .map_err(|e| Error::Platform {
            backend: kind,
            message: format!("cannot spawn coalescer thread: {e}"),
        })?;
    let callback_flag = Arc::clone(&flag);
    let callback_wake = wake.clone();
    let sender: WatchCallback = Arc::new(move |event| {
        if callback_flag.load(Ordering::Acquire) {
            return;
        }
        let arrived = Instant::now();
        let mut pending = pending.lock();
        let proof = registry.admit(event, watch_id, arrived);
        let queued = pending
            .entry((
                event.resource().cloned(),
                matches!(event, DnsEvent::TopologyChanged),
            ))
            .or_insert_with(|| PendingEvent {
                event: event.clone(),
                proof: None,
                removed: false,
            });
        queued.event.clone_from(event);
        queued.removed |= matches!(event, DnsEvent::ResourceRemoved { .. });
        queued.proof = proof.filter(|_| !queued.removed);
        drop(pending);
        let _ = callback_wake.try_send(());
    });
    Ok(Coalescer {
        flag,
        wake,
        sender: Some(sender),
        worker: Some(worker),
    })
}

pub(crate) struct Coalescer {
    pub(crate) flag: Arc<AtomicBool>,
    wake: mpsc::SyncSender<()>,
    sender: Option<WatchCallback>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Coalescer {
    pub(crate) fn callback(&self) -> WatchCallback {
        self.sender.as_ref().expect("active coalescer").clone()
    }

    pub(crate) fn stop(mut self) {
        self.deactivate();
    }

    fn deactivate(&mut self) {
        self.flag.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
        self.sender.take();
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

impl Drop for Coalescer {
    fn drop(&mut self) {
        self.deactivate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-util")]
    #[test]
    fn pending_proofs_outlive_admission_without_leaving_resource_entries() {
        use crate::platform::{Backend, fake::FakeBackend};

        let registry = Arc::new(SuppressionRegistry::default());
        let watch = registry.register();
        let resource = ResourceId::new("fake:interface:1").unwrap();
        let event = DnsEvent::ResourceChanged {
            resource: resource.clone(),
        };
        let before = Instant::now() - Duration::from_secs(1);
        registry.mutation(&resource, |proof| {
            *proof = Some(FakeBackend::new().capture(&resource).unwrap());
        });
        let now = Instant::now();
        assert!(registry.admit(&event, watch.id, before).is_none());
        let late_watch = registry.register();
        assert!(registry.admit(&event, late_watch.id, now).is_none());
        let pending = registry.admit(&event, watch.id, now).unwrap();
        let expired = now + PROOF_WINDOW;
        assert!(registry.admit(&event, watch.id, expired).is_none());
        registry.prune(expired);
        assert!(registry.admissions.lock().candidates.is_empty());

        let gate = registry.gate(&resource);
        assert!(Arc::ptr_eq(&gate, &pending.gate));
        assert!(pending.suppresses(watch.id, |_| {
            assert!(gate.lock.try_lock().is_none());
            Some(true)
        }));
        registry.admit(
            &DnsEvent::ResourceRemoved {
                resource: resource.clone(),
            },
            watch.id,
            expired,
        );
        assert!(!pending.suppresses(watch.id, |_| panic!("removed proof was consulted")));
        assert!(Arc::ptr_eq(&gate, &registry.gate(&resource)));
        drop((gate, pending));
        assert!(registry.gates.lock().is_empty());
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn a_proof_can_suppress_only_one_notification_per_watcher() {
        use crate::platform::{Backend, fake::FakeBackend};

        let registry = Arc::new(SuppressionRegistry::default());
        let first = registry.register();
        let second = registry.register();
        let resource = ResourceId::new("fake:interface:1").unwrap();
        let event = DnsEvent::ResourceChanged {
            resource: resource.clone(),
        };
        registry.mutation(&resource, |proof| {
            *proof = Some(FakeBackend::unconditional().capture(&resource).unwrap());
        });
        let now = Instant::now();
        let proof = registry.admit(&event, first.id, now).unwrap();
        let queued_duplicate = registry.admit(&event, first.id, now).unwrap();
        let other_watcher = registry.admit(&event, second.id, now).unwrap();
        assert!(proof.suppresses(first.id, |_| Some(true)));
        assert!(!queued_duplicate.suppresses(first.id, |_| panic!("consumed proof was consulted")));
        assert!(registry.admit(&event, first.id, now).is_none());
        assert!(other_watcher.suppresses(second.id, |_| Some(true)));
        assert!(registry.admit(&event, second.id, now).is_none());
    }

    #[test]
    fn unwinding_a_mutation_releases_its_candidate_and_gate() {
        let registry = Arc::new(SuppressionRegistry::default());
        let _watch = registry.register();
        let resource = ResourceId::new("fake:watch-state").unwrap();
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            registry.mutation(&resource, |_| panic!("injected failure"));
        }));
        assert!(failure.is_err());
        assert!(registry.admissions.lock().candidates.is_empty());
        assert!(registry.gates.lock().is_empty());
    }

    #[test]
    fn coalescer_delivers_the_last_event_from_a_burst() {
        let (sent, received) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let blocked = Mutex::new(blocked);
        let coalescer = spawn_coalescer(
            BackendKind::Fake,
            Arc::default(),
            |_, _| None,
            Arc::new(move |event| {
                sent.send(event.clone()).unwrap();
                blocked.lock().recv_timeout(Duration::from_secs(2)).unwrap();
            }),
            Duration::from_millis(5),
        )
        .unwrap();
        let callback = coalescer.callback();
        let resource = ResourceId::new("fake:watch-state").unwrap();
        let changed = DnsEvent::ResourceChanged {
            resource: resource.clone(),
        };
        callback(&changed);
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            changed
        );
        for _ in 0..300 {
            callback(&DnsEvent::ResourceRemoved {
                resource: resource.clone(),
            });
        }
        callback(&changed);
        release.send(()).unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            changed
        );
        release.send(()).unwrap();
        assert!(received.recv_timeout(Duration::from_millis(50)).is_err());
        coalescer.stop();
    }
    #[test]
    fn coalescer_stop_does_not_depend_on_sender_release() {
        let coalescer = spawn_coalescer(
            BackendKind::Fake,
            Arc::default(),
            |_, _| None,
            Arc::new(|_| {}),
            Duration::from_millis(5),
        )
        .unwrap();
        let retained = coalescer.callback();
        coalescer.stop();
        drop(retained);
    }
}
