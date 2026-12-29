//! One serial owner for the lifetime of a synthetic resolver. Core Foundation
//! handles stay on their creating thread. Only Rust values cross this boundary.
use std::sync::mpsc::{self, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};
use system_configuration::sys::dynamic_store::SCDynamicStoreAddTemporaryValue;
use uuid::Uuid;

use super::policy::{Policy, Supplemental, Table};
use super::system_configuration as sc;
use super::{KIND, MacosBackend};
use crate::normalize::NormalizedConfig;
use crate::platform::NativeSession;
use crate::{Error, ResourceId, Result, Verification};

pub(super) fn table() -> Result<Table> {
    // The full resolver table is not a public Dynamic Store key. scutil
    // exposes it without linking to Apple's private, packed dnsinfo ABI.
    let output = crate::platform::command::run(
        KIND,
        std::path::Path::new("/usr/sbin/scutil"),
        &["--dns"],
        None,
    )?;
    Table::parse(std::str::from_utf8(&output).map_err(|e| Error::platform(KIND, e))?)
}

fn dictionary(record: &Supplemental) -> CFDictionary<CFString, CFType> {
    let servers = record
        .servers
        .iter()
        .map(|ip| CFString::new(&ip.to_string()))
        .collect::<Vec<_>>();
    let domains = record
        .domains
        .iter()
        .map(|d| CFString::new(d.as_str()))
        .collect::<Vec<_>>();
    let orders = vec![CFNumber::from(record.order as i32); domains.len()];
    // configd strips SearchOrder and SearchDomains from supplemental-only
    // services. The per-domain orders survive resolver expansion. NoSearch
    // is a CFNumber, not a CFBoolean.
    CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("ServerAddresses"),
            CFArray::from_CFTypes(&servers).into_CFType(),
        ),
        (
            CFString::new("SupplementalMatchDomains"),
            CFArray::from_CFTypes(&domains).into_CFType(),
        ),
        (
            CFString::new("SupplementalMatchOrders"),
            CFArray::from_CFTypes(&orders).into_CFType(),
        ),
        (
            CFString::new("SupplementalMatchDomainsNoSearch"),
            CFNumber::from(i32::from(record.no_search)).into_CFType(),
        ),
    ])
}

struct Key {
    key: CFString,
    session: SCDynamicStore,
    value: Supplemental,
}

impl Key {
    fn add(id: Uuid, value: &Supplemental) -> Result<Self> {
        let session = SCDynamicStoreBuilder::new("osdns-lease")
            .session_keys(true)
            .build()
            .ok_or_else(|| {
                Error::BackendUnavailable("cannot open a session-key Dynamic Store".into())
            })?;
        let key = sc::dns_key(&id.hyphenated().to_string().to_ascii_uppercase());
        let object = dictionary(value);
        // SAFETY: the live store and both typed CF objects are retained by
        // this stack frame. AddTemporaryValue performs an exclusive create.
        let added = unsafe {
            SCDynamicStoreAddTemporaryValue(
                session.as_concrete_TypeRef(),
                key.as_concrete_TypeRef(),
                object.as_CFTypeRef(),
            )
        };
        if added == 0 {
            return Err(sc::write_error(id, "creating synthetic DNS service"));
        }
        let installed = Self {
            key,
            session,
            value: value.clone(),
        };
        installed.check(id)?;
        Ok(installed)
    }

    fn check(&self, id: Uuid) -> Result<()> {
        let resource = MacosBackend::service_resource(&id.to_string())?;
        let Some(current) = self.session.get(self.key.clone()) else {
            sc::missing()?;
            return Err(Error::ResourceGone {
                backend: KIND,
                resource,
                message: "session key is missing".into(),
            });
        };
        if current.as_CFType() != dictionary(&self.value).as_CFType() {
            return Err(Error::ExternalModification {
                resource,
                detail: "the Dynamic Store key was changed by another session".into(),
            });
        }
        Ok(())
    }

    fn release(self, id: Uuid) -> Result<()> {
        // A privileged ordinary writer can detach a temporary key even by
        // publishing an identical dictionary. Never issue RemoveValue.
        let Self {
            key,
            session,
            value,
        } = self;
        drop(session);
        let observer = sc::store()?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let Some(current) = observer.get(key.clone()) else {
                return sc::missing();
            };
            if current.as_CFType() != dictionary(&value).as_CFType() || Instant::now() >= deadline {
                return Err(Error::ExternalModification {
                    resource: MacosBackend::service_resource(&id.to_string())?,
                    detail: "a Dynamic Store value survived session close and was left untouched"
                        .into(),
                });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn set(&mut self, id: Uuid, value: &Supplemental) -> Result<()> {
        self.check(id)?;
        if self.value == *value {
            return Ok(());
        }
        // A session-key store cannot set an existing regular key or a key
        // attached to another session, even if the visible values match.
        if !self
            .session
            .set(self.key.clone(), dictionary(value).to_untyped())
        {
            return Err(sc::write_error(id, "updating synthetic DNS service"));
        }
        self.value.clone_from(value);
        self.check(id)
    }
}

struct Store {
    ids: [Uuid; 2],
    keys: [Option<Key>; 2],
    intent: Policy,
}

impl Store {
    fn install(&mut self, policy: &Policy) -> Result<()> {
        // SetMultiple can acknowledge a batch with failed individual writes.
        // Install/verify replacements first and close obsolete sessions last.
        for (i, record) in policy.0.iter().enumerate() {
            if let Some(record) = record {
                match &mut self.keys[i] {
                    Some(key) => {
                        if let Err(error) = key.set(self.ids[i], record) {
                            // A regular writer can detach even an identical
                            // dictionary. A rejected session write proves loss.
                            if matches!(
                                error,
                                Error::ResourceGone { .. } | Error::ExternalModification { .. }
                            ) {
                                self.keys[i] = None;
                            }
                            return Err(error);
                        }
                    }
                    None => self.keys[i] = Some(Key::add(self.ids[i], record)?),
                }
            }
        }
        for (i, record) in policy.0.iter().enumerate() {
            if record.is_none()
                && let Some(key) = &self.keys[i]
            {
                key.check(self.ids[i])?;
            }
        }
        self.release_except(Some(policy))?;
        self.activated(policy, true)
    }

    fn activated(&self, policy: &Policy, wait: bool) -> Result<()> {
        if self
            .keys
            .iter()
            .zip(&policy.0)
            .any(|(key, wanted)| key.as_ref().map(|k| &k.value) != wanted.as_ref())
        {
            return Err(Error::IndeterminateMutation {
                backend: KIND,
                message: "a synthetic resolver update has incomplete compensation".into(),
            });
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            for (i, key) in self.keys.iter().enumerate() {
                if let Some(key) = key {
                    key.check(self.ids[i])?;
                }
            }
            let observation = table();
            if observation.as_ref().is_ok_and(|table| policy.active(table)) {
                return Ok(());
            }
            if !wait || Instant::now() >= deadline {
                return Err(Error::ActivationFailed {
                    resource: MacosBackend::service_resource(&self.ids[usize::from(policy.0[0].is_none())].to_string())?,
                    detail: observation.err().map_or_else(|| "installed supplemental DNS is not selected at the requested order or search scope".into(), |e| e.to_string()),
                });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn update(&mut self, policy: Policy) -> Result<()> {
        if let Err(primary) = self.install(&policy) {
            // Never remove a key explicitly. Closing its own session lets
            // configd decide whether a foreign writer detached it.
            let old = self.intent.clone();
            return match self.install(&old) {
                Ok(()) => Err(primary),
                Err(cleanup) => {
                    // A failed restoration of one slot must not leave a
                    // newly introduced catch-all active on the other slot.
                    let mut failures = vec![cleanup];
                    if let Err(error) = self.release_except(Some(&old)) {
                        failures.push(error);
                    }
                    Err(crate::transaction::transaction_error(primary, failures))
                }
            };
        }
        self.intent = policy;
        Ok(())
    }

    fn reconcile(&mut self) -> Result<()> {
        let mut missing = false;
        for (i, key) in self.keys.iter_mut().enumerate() {
            if let Some(owned) = key {
                match owned.check(self.ids[i]) {
                    Ok(()) => {}
                    Err(Error::ResourceGone { .. }) => {
                        *key = None;
                        missing = true;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        let intent = self.intent.clone();
        if missing
            || self
                .keys
                .iter()
                .zip(&intent.0)
                .any(|(k, r)| k.as_ref().map(|k| &k.value) != r.as_ref())
        {
            // A configd restart loses the server-side sessions. Recreate
            // missing values with exclusive adds on fresh connections.
            self.install(&intent)
        } else {
            self.activated(&intent, false)
        }
    }

    fn release_except(&mut self, keep: Option<&Policy>) -> Result<()> {
        let mut errors = Vec::new();
        for (i, (id, slot)) in self.ids.iter().zip(&mut self.keys).enumerate() {
            if keep.is_some_and(|policy| policy.0[i].is_some()) {
                continue;
            }
            if let Some(key) = slot.take()
                && let Err(error) = key.release(*id)
            {
                errors.push(error);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(crate::transaction::transaction_error(
                errors.remove(0),
                errors,
            ))
        }
    }

    fn reply(&mut self, result: Result<()>, ids: &[ResourceId; 2]) -> Reply {
        // Never infer the surviving keys from either proposed or accepted
        // policy. Keep handles on transient errors, drop proven losses only.
        let mut resources = Vec::with_capacity(2);
        for (i, slot) in self.keys.iter_mut().enumerate() {
            if let Some(key) = slot {
                if result.is_err()
                    && matches!(
                        key.check(self.ids[i]),
                        Err(Error::ResourceGone { .. } | Error::ExternalModification { .. })
                    )
                {
                    *slot = None;
                } else {
                    resources.push(ids[i].clone());
                }
            }
        }
        Reply { result, resources }
    }
}

enum Request {
    Update(Policy),
    Verify,
    Reconcile,
    Close,
}
struct Reply {
    result: Result<()>,
    resources: Vec<ResourceId>,
}

pub(super) struct Session {
    resources: Vec<ResourceId>,
    tx: SyncSender<(Request, SyncSender<Reply>)>,
    worker: Option<JoinHandle<()>>,
}

fn service_ids(id: Uuid) -> [Uuid; 2] {
    [id, Uuid::new_v5(&id, b"search")]
}

impl Session {
    pub(super) fn start(id: Uuid, intent: Policy) -> Result<Box<dyn NativeSession>> {
        let ids = service_ids(id);
        let resources = [
            MacosBackend::service_resource(&ids[0].to_string())?,
            MacosBackend::service_resource(&ids[1].to_string())?,
        ];
        let (tx, rx) = mpsc::sync_channel::<(Request, SyncSender<Reply>)>(0);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("osdns-configd".into())
            .spawn(move || {
                let mut store = Store {
                    ids,
                    keys: [None, None],
                    intent: intent.clone(),
                };
                let result = store.install(&intent);
                let success = result.is_ok();
                if ready.send(store.reply(result, &resources)).is_err() || !success {
                    return;
                }
                while let Ok((request, reply)) = rx.recv() {
                    let closing = matches!(request, Request::Close);
                    let result = match request {
                        Request::Update(policy) => store.update(policy),
                        Request::Verify => store.activated(&store.intent, false),
                        Request::Reconcile => store.reconcile(),
                        Request::Close => store.release_except(None),
                    };
                    if reply.send(store.reply(result, &resources)).is_err() || closing {
                        return;
                    }
                }
            })?;
        let mut session = Self {
            resources: Vec::new(),
            tx,
            worker: Some(worker),
        };
        session.receive(started)?;
        Ok(Box::new(session))
    }

    fn receive(&mut self, response: mpsc::Receiver<Reply>) -> Result<()> {
        let Ok(reply) = response.recv() else {
            self.resources.clear();
            return Err(stopped());
        };
        self.resources = reply.resources;
        reply.result
    }

    fn request(&mut self, request: Request) -> Result<()> {
        let (reply, response) = mpsc::sync_channel(1);
        if self.tx.send((request, reply)).is_err() {
            self.resources.clear();
            return Err(stopped());
        }
        self.receive(response)
    }
}

fn stopped() -> Error {
    Error::BackendUnavailable("Dynamic Store lease thread stopped".into())
}

impl NativeSession for Session {
    fn resources(&self) -> &[ResourceId] {
        &self.resources
    }
    fn verify(&mut self) -> Result<Verification> {
        self.request(Request::Verify)?;
        Ok(Verification::ResolverOrder)
    }
    fn update(&mut self, plan: &NormalizedConfig) -> Result<()> {
        self.request(Request::Update(Policy::new(plan)?))
    }
    fn reconcile(&mut self) -> Result<()> {
        self.request(Request::Reconcile)
    }
    fn close(&mut self) -> Result<()> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        let outcome = self.request(Request::Close);
        worker.join().map_err(|_| stopped())?;
        outcome
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_disposable_mac() {
        assert_eq!(
            std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
            Ok("1")
        );
        assert_eq!(
            std::env::var("OSDNS_LAB_BACKEND").as_deref(),
            Ok("disposable-macos")
        );
    }

    #[test]
    #[ignore = "requires explicit opt-in on a disposable Mac"]
    fn failed_compensation_tracks_only_surviving_session_keys() {
        use crate::{DnsConfig, DnsManager, DnsScope, Ownership};
        require_disposable_mac();
        let dir = tempfile::tempdir().unwrap();
        let manager = DnsManager::builder()
            .owner("io.osdns.session-test")
            .state_dir(dir.path().join("state"))
            .build()
            .unwrap();
        let regular = sc::store().unwrap();
        let suffix = format!("{}.osdns.test", Uuid::new_v4().simple());
        let policy = |searchable| {
            let mut builder = DnsConfig::builder(DnsScope::Global)
                .nameserver("127.0.0.1".parse().unwrap())
                .routing_domain(&suffix);
            if searchable {
                builder = builder.search_domain(&suffix);
            }
            builder.build().unwrap()
        };
        let initial = policy(true);
        let lease = manager.apply(&initial).unwrap();
        let original = lease.resources().remove(0);
        let [route, search] = service_ids(lease.lease_id())
            .map(|id| sc::dns_key(&id.to_string().to_ascii_uppercase()));

        // The ordinary writer detaches the searchable key. Moving to a
        // routing-only suffix creates the other slot before this is detected.
        let mut foreign = Policy::new(&initial.policy).unwrap().0[1].take().unwrap();
        foreign.order += 1;
        let foreign = dictionary(&foreign);
        assert!(regular.set(search.clone(), foreign.to_untyped()));
        let result = lease.update(&policy(false));
        assert_eq!(
            regular.get(search.clone()).unwrap().as_CFType(),
            foreign.as_CFType()
        );
        assert!(regular.remove(search));
        assert!(matches!(result, Err(Error::TransactionFailed { .. })));
        assert!(regular.get(route).is_none());
        sc::missing().unwrap();
        assert_eq!(lease.intent(), initial);
        assert!(lease.resources().is_empty());
        assert_eq!(lease.ownership(&original), None);
        lease.refresh().unwrap();
        assert_eq!(lease.ownership(&original), Some(Ownership::Session));
        assert_eq!(lease.resources(), [original]);
        lease.restore().unwrap();
    }

    fn unique_route(id: Uuid) -> Supplemental {
        Supplemental {
            servers: vec!["192.0.2.53".parse().unwrap()],
            domains: vec![crate::DnsSuffix::parse(&format!("{}.osdns.test", id.simple())).unwrap()],
            order: 110_000,
            no_search: true,
        }
    }

    #[test]
    #[ignore = "requires explicit opt-in on a disposable Mac"]
    fn session_key_disappears_on_process_exit() {
        require_disposable_mac();
        const CHILD: &str = "OSDNS_MACOS_SESSION_EXIT_ID";
        if let Ok(id) = std::env::var(CHILD) {
            let id = Uuid::parse_str(&id).unwrap();
            let _session = Session::start(id, Policy([Some(unique_route(id)), None])).unwrap();
            std::process::exit(86);
        }
        let id = Uuid::new_v4();
        let exit = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "platform::macos::session::tests::session_key_disappears_on_process_exit",
            ])
            .env(CHILD, id.to_string())
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(86));
        let observer = sc::store().unwrap();
        let key = sc::dns_key(&id.to_string().to_ascii_uppercase());
        let deadline = Instant::now() + Duration::from_secs(5);
        while observer.get(key.clone()).is_some() {
            assert!(
                Instant::now() < deadline,
                "session key outlived its process"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        sc::missing().unwrap();
    }

    #[test]
    #[ignore = "requires explicit opt-in on a disposable Mac"]
    fn session_creation_and_detachment() {
        require_disposable_mac();
        let regular = sc::store().unwrap();
        for identical in [false, true] {
            let id = Uuid::new_v4();
            let plan = unique_route(id);
            let mut owned = Key::add(id, &plan).unwrap();
            assert!(matches!(
                Key::add(id, &plan),
                Err(Error::ExternalModification { .. })
            ));
            let mut changed = plan.clone();
            changed.servers[0] = "198.51.100.53".parse().unwrap();
            owned.set(id, &changed).unwrap();
            let name = owned.key.clone();
            let foreign = dictionary(if identical { &changed } else { &plan });
            assert!(regular.set(name.clone(), foreign.to_untyped()));
            let mut update = changed.clone();
            update.order += 1;
            assert!(matches!(
                owned.set(id, &update),
                Err(Error::ExternalModification { .. })
            ));
            assert!(matches!(
                owned.release(id),
                Err(Error::ExternalModification { .. })
            ));
            // The test's ordinary writer cleans up its own unique value.
            assert_eq!(
                regular.get(name.clone()).unwrap().as_CFType(),
                foreign.as_CFType()
            );
            assert!(regular.remove(name));
        }
    }
}
