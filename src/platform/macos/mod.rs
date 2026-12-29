//! Global and split intents own independent supplemental DNS services.
//! Only an explicitly named physical service uses shared-state restoration.
mod policy;
mod session;
mod system_configuration;
mod watch;

use serde::{Deserialize, Serialize};
use std::sync::{Arc, atomic::AtomicBool};
use uuid::Uuid;

use crate::normalize::NormalizedConfig;
use crate::platform::{
    Backend, MutationAttempt, NativeSession, Plan, PlatformSnapshot, ResourceIdentity, SnapshotData,
};
use crate::{
    BackendKind, Capabilities, DnsConfig, DnsScope, DnsSuffix, Error, InterfaceInfo,
    InterfaceSelector, Ownership, ResourceBinding, ResourceId, Result, Verification, WatchCallback,
    WatchHandle,
};
use policy::Policy;
use system_configuration as sc;

const KIND: BackendKind = BackendKind::MacosSystemConfiguration;

pub(crate) struct MacosBackend;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MacosSnapshot {
    #[serde(deserialize_with = "required_dictionary")]
    service_dns: Option<Vec<u8>>,
}

fn required_dictionary<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<Vec<u8>>, D::Error> {
    Option::deserialize(de)
}

fn shared(scope: &DnsScope) -> bool {
    matches!(scope, DnsScope::Interface(InterfaceSelector::Name(_)))
}

impl MacosBackend {
    pub(crate) fn new(_owner: &str) -> Self {
        Self
    }

    fn service_resource(id: &str) -> Result<ResourceId> {
        let id = Uuid::parse_str(id).map_err(Error::invalid_config)?;
        ResourceId::new(format!("macos:service:{id}"))
    }

    fn service(resource: &ResourceId) -> Result<String> {
        let id = resource
            .as_str()
            .strip_prefix("macos:service:")
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| Error::JournalCorrupt("invalid service UUID".into()))?;
        if Self::service_resource(&id.to_string())? != *resource {
            return Err(Error::JournalCorrupt("noncanonical service ID".into()));
        }
        Ok(id.to_string().to_ascii_uppercase())
    }

    fn data(snapshot: &PlatformSnapshot) -> Result<&MacosSnapshot> {
        let SnapshotData::MacosSystemConfiguration(data) = &snapshot.data else {
            return Err(Error::JournalCorrupt("invalid macOS snapshot type".into()));
        };
        Ok(data)
    }

    fn change_service(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        write: impl FnOnce(
            &::system_configuration::dynamic_store::SCDynamicStore,
            &str,
            Option<&[u8]>,
        ) -> Result<()>,
    ) -> MutationAttempt {
        let resource = &identity.resource;
        let preflight = || {
            if expected.resource != *resource
                || expected.backend != KIND
                || identity.backend != KIND
            {
                return Err(Error::JournalCorrupt("wrong service target".into()));
            }
            let store = sc::store()?;
            let id = Self::service(resource)?;
            if !sc::service_ids(&store)?.contains(&id) {
                return Err(Error::ResourceGone {
                    backend: KIND,
                    resource: resource.clone(),
                    message: "network service removed".into(),
                });
            }
            let current = sc::read_service_dns(&store, &id)?;
            if !sc::equivalent(
                current.as_deref(),
                Self::data(expected)?.service_dns.as_deref(),
            ) {
                return Err(Error::ExternalModification {
                    resource: resource.clone(),
                    detail: "the service DNS settings changed before mutation".into(),
                });
            }
            Ok((store, id, current))
        };
        match preflight() {
            Ok((store, id, current)) => {
                MutationAttempt::from_apply_result(write(&store, &id, current.as_deref()))
            }
            Err(error) => MutationAttempt::Rejected { error },
        }
    }

    pub(crate) fn validate_snapshot(snapshot: &PlatformSnapshot, _owner: &str) -> Result<()> {
        Self::service(&snapshot.resource)?;
        if let Some(bytes) = &Self::data(snapshot)?.service_dns {
            sc::decode(bytes)?;
        }
        Ok(())
    }
}

fn servers(plan: &NormalizedConfig) -> Vec<String> {
    plan.nameservers.iter().map(ToString::to_string).collect()
}
fn search(plan: &NormalizedConfig) -> Vec<String> {
    plan.search_domains
        .iter()
        .map(ToString::to_string)
        .collect()
}

impl Backend for MacosBackend {
    fn kind(&self) -> BackendKind {
        KIND
    }

    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::new(KIND)
            .with_read(true)
            .with_watch(true)
            .with_global_dns(true)
            .with_per_interface_dns(true)
            .with_search_domains(true)
            .with_split_dns(true)
            .with_default_route(true)
            .with_resource_binding(ResourceBinding::PreflightOnly);
        caps.ownership = Ownership::Session;
        caps.priority = true;
        caps.verification = Verification::ResolverOrder;
        caps
    }

    fn validate_plan(&self, intent: &DnsConfig, _: &Capabilities) -> Result<()> {
        let scope = intent.scope();
        let plan = &intent.policy;
        if shared(scope) {
            if plan.default_route.is_some()
                || !plan.routing_domains.is_empty()
                || plan.priority.is_some()
            {
                return Err(Error::unsupported(
                    KIND,
                    "supplemental routing and priority require a system DNS policy",
                ));
            }
        } else {
            if matches!(scope, DnsScope::Interface(InterfaceSelector::Index(_))) {
                return Err(Error::unsupported(
                    KIND,
                    "select an explicit macOS service by interface name",
                ));
            }
            Policy::new(plan)?;
        }
        Ok(())
    }

    fn plan(&self, intent: &DnsConfig, _: Uuid) -> Result<Plan> {
        if shared(intent.scope()) {
            self.primary_resource(intent.scope()).map(Plan::single)
        } else {
            Ok(Plan::Session)
        }
    }

    fn open_session(&self, lease: Uuid, intent: &DnsConfig) -> Result<Box<dyn NativeSession>> {
        session::Session::start(lease, Policy::new(&intent.policy)?)
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        if matches!(
            scope,
            DnsScope::Global | DnsScope::Interface(InterfaceSelector::Default)
        ) {
            return session::table()?.global(scope);
        }
        let snapshot = &self.primary_snapshot(scope)?;
        let bytes = Self::data(snapshot)?.service_dns.as_deref();
        let list = |name| {
            bytes
                .and_then(|b| sc::string_list(b, name))
                .unwrap_or_default()
        };
        let servers = list("ServerAddresses")
            .iter()
            .map(|s| s.parse().map_err(Error::invalid_config))
            .collect::<Result<_>>()?;
        let search = list("SearchDomains")
            .iter()
            .map(|s| DnsSuffix::parse(s))
            .collect::<Result<_>>()?;
        Ok(DnsConfig::from_parts(
            scope.clone(),
            servers,
            search,
            Vec::new(),
            None,
        ))
    }

    fn primary_resource(&self, scope: &DnsScope) -> Result<ResourceId> {
        let DnsScope::Interface(InterfaceSelector::Name(name)) = scope else {
            return Err(Error::unsupported(
                KIND,
                "only named services use shared DNS settings",
            ));
        };
        let name = name
            .to_str()
            .ok_or_else(|| Error::invalid_config("invalid interface name"))?;
        let service = sc::service_for_interface_name(&sc::store()?, name)?;
        Self::service_resource(&service)
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        let store = sc::store()?;
        Ok(sc::service_ids(&store)?
            .into_iter()
            .map(|id| {
                let name = sc::service_interface_name(&store, &id);
                InterfaceInfo {
                    index: 0,
                    is_up: name.is_some(),
                    name: name.clone().unwrap_or_else(|| id.clone()).into(),
                    guid: Some(id),
                    friendly_name: name,
                }
            })
            .collect())
    }

    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        let store = sc::store()?;
        let id = Self::service(resource)?;
        if !sc::service_ids(&store)?.contains(&id) {
            return Err(Error::ResourceGone {
                backend: KIND,
                resource: resource.clone(),
                message: "network service removed".into(),
            });
        }
        let service_dns = sc::read_service_dns(&store, &id)?;
        Ok(PlatformSnapshot::new(
            KIND,
            resource.clone(),
            SnapshotData::MacosSystemConfiguration(MacosSnapshot { service_dns }),
        ))
    }

    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> MutationAttempt {
        self.change_service(identity, expected, |store, id, current| {
            sc::write_service_dns(store, id, current, &servers(plan), &search(plan))
        })
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> MutationAttempt {
        if target.resource != identity.resource || target.backend != KIND {
            return MutationAttempt::Rejected {
                error: Error::JournalCorrupt("wrong service target".into()),
            };
        }
        self.change_service(identity, expected, |store, id, current| {
            sc::restore_service_dns(
                store,
                id,
                current,
                Self::data(target)?.service_dns.as_deref(),
            )
        })
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        a.resource == b.resource
            && matches!((Self::data(a), Self::data(b)), (Ok(a), Ok(b))
            if sc::equivalent(a.service_dns.as_deref(), b.service_dns.as_deref()))
    }

    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        Self::data(snapshot)
            .ok()
            .and_then(|s| s.service_dns.as_deref())
            .is_some_and(|bytes| {
                sc::string_list(bytes, "ServerAddresses") == Some(servers(plan))
                    && sc::string_list(bytes, "SearchDomains") == Some(search(plan))
            })
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let flag = Arc::new(AtomicBool::new(false));
        let cancel = watch::start_store_watch(flag.clone(), callback)?;
        Ok(WatchHandle::new(flag, cancel))
    }
}
