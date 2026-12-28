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
                    Some(key) => key.set(self.ids[i], record)?,
                    None => self.keys[i] = Some(Key::add(self.ids[i], record)?),
                }
            }
        }
        for (i, record) in policy.0.iter().enumerate() {
            if record.is_none()
                && let Some(key) = &self.keys[i]
            {
                key.check(self.ids[i])?;
                self.keys[i]
                    .take()
                    .expect("checked key")
                    .release(self.ids[i])?;
            }
        }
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
                Err(cleanup) => Err(crate::transaction::transaction_error(
                    primary,
                    vec![cleanup],
                )),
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

    fn close(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        for (id, slot) in self.ids.iter().zip(&mut self.keys) {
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
}

enum Request {
    Update(Policy),
    Verify,
    Reconcile,
    Close,
}
type Reply = SyncSender<Result<()>>;

pub(super) struct Session {
    id: Uuid,
    resources: Vec<ResourceId>,
    tx: SyncSender<(Request, Reply)>,
    worker: Option<JoinHandle<()>>,
}

fn service_ids(id: Uuid) -> [Uuid; 2] {
    [id, Uuid::new_v5(&id, b"search")]
}

fn resources(id: Uuid, intent: &Policy) -> Result<Vec<ResourceId>> {
    service_ids(id)
        .into_iter()
        .zip(&intent.0)
        .filter(|(_, entry)| entry.is_some())
        .map(|(id, _)| MacosBackend::service_resource(&id.to_string()))
        .collect()
}

impl Session {
    pub(super) fn start(id: Uuid, intent: Policy) -> Result<Box<dyn NativeSession>> {
        let resources = resources(id, &intent)?;
        let (tx, rx) = mpsc::sync_channel::<(Request, Reply)>(0);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("osdns-configd".into())
            .spawn(move || {
                let mut store = Store {
                    ids: service_ids(id),
                    keys: [None, None],
                    intent: intent.clone(),
                };
                let result = store.install(&intent);
                let success = result.is_ok();
                if ready.send(result).is_err() || !success {
                    return;
                }
                while let Ok((request, reply)) = rx.recv() {
                    let result = match request {
                        Request::Update(policy) => store.update(policy),
                        Request::Verify => store.activated(&store.intent, false),
                        Request::Reconcile => store.reconcile(),
                        Request::Close => {
                            let _ = reply.send(store.close());
                            return;
                        }
                    };
                    if reply.send(result).is_err() {
                        return;
                    }
                }
            })?;
        if let Err(error) = started.recv().unwrap_or_else(|_| Err(stopped())) {
            let _ = worker.join();
            return Err(error);
        }
        Ok(Box::new(Self {
            id,
            resources,
            tx,
            worker: Some(worker),
        }))
    }

    fn request(&self, request: Request) -> Result<()> {
        let (reply, response) = mpsc::sync_channel(1);
        self.tx.send((request, reply)).map_err(|_| stopped())?;
        response.recv().map_err(|_| stopped())?
    }
}

fn stopped() -> Error {
    Error::BackendUnavailable("Dynamic Store lease thread stopped".into())
}

impl NativeSession for Session {
    fn resources(&self) -> &[ResourceId] {
        &self.resources
    }
    fn verify(&self) -> Result<Verification> {
        self.request(Request::Verify)?;
        Ok(Verification::ResolverOrder)
    }
    fn update(&mut self, plan: &NormalizedConfig) -> Result<()> {
        let policy = Policy::new(plan)?;
        let wanted = resources(self.id, &policy)?;
        self.request(Request::Update(policy))?;
        self.resources = wanted;
        Ok(())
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

    #[test]
    #[ignore = "requires explicit opt-in on a disposable Mac"]
    fn session_creation_and_detachment() {
        assert_eq!(
            std::env::var("OSDNS_ALLOW_SYSTEM_MUTATION").as_deref(),
            Ok("1")
        );
        assert_eq!(
            std::env::var("OSDNS_LAB_BACKEND").as_deref(),
            Ok("disposable-macos")
        );
        let regular = sc::store().unwrap();
        for identical in [false, true] {
            let id = Uuid::new_v4();
            let plan = Supplemental {
                servers: vec!["192.0.2.53".parse().unwrap()],
                domains: vec![
                    crate::DnsSuffix::parse(&format!("{}.osdns.test", id.simple())).unwrap(),
                ],
                order: 110_000,
                no_search: true,
            };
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
