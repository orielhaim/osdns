//! Windows IP Helper and the Name Resolution Policy Table.
//!
//! Each adapter field and address family has an independent lock and before
//! image. A private NRPT namespace requires no default server change. A search
//! list can therefore be added to a split policy without replacing either
//! stack's ordinary servers. Group Policy and applications bypassing the
//! system resolver may select different DNS paths. WSL has its own DNS path.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use crate::capability::{BackendKind, Capabilities, OwnershipIdentity};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::{DnsSuffix, NormalizedConfig};
use crate::ownership::ResourceId;
use crate::platform::windows::interface::{
    adapter_for_selector, get_dns_settings, get_ipv6_dns_settings, list_adapters,
    parse_address_list, set_dns_settings,
};
use crate::platform::{
    Backend, MutationAttempt, PlatformSnapshot, ResourceIdentity, ResourceStatus, SnapshotData,
};
use crate::watch::{WatchCallback, WatchHandle};

pub(crate) mod cache;
pub(crate) mod error;
pub(crate) mod ffi;
pub(crate) mod interface;
pub(crate) mod notify;
pub(crate) mod nrpt;
pub(crate) mod programdata;

pub(crate) struct WindowsBackend {
    owner: String,
    caps: Capabilities,
}

const KIND: BackendKind = BackendKind::WindowsIpHelper;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Servers,
    Search,
}

#[derive(Clone, Copy, Debug)]
struct AdapterField {
    id: uuid::Uuid,
    ipv6: bool,
    field: Field,
}

impl AdapterField {
    fn resource(self) -> ResourceId {
        let stack = if self.ipv6 { "ipv6" } else { "ipv4" };
        let field = match self.field {
            Field::Servers => "servers",
            Field::Search => "search",
        };
        ResourceId::new(format!("windows:interface:{}:{stack}:{field}", self.id))
            .expect("canonical GUID")
    }

    fn for_adapter(id: uuid::Uuid) -> impl Iterator<Item = Self> {
        [Field::Servers, Field::Search]
            .into_iter()
            .flat_map(move |field| {
                [false, true]
                    .into_iter()
                    .map(move |ipv6| Self { id, ipv6, field })
            })
    }

    fn managed(self, plan: &NormalizedConfig) -> bool {
        match self.field {
            Field::Servers => !plan.is_split_only(),
            Field::Search => !plan.search_domains.is_empty(),
        }
    }

    fn read(self) -> Result<String> {
        let settings = if self.ipv6 {
            get_ipv6_dns_settings(self.id)?
        } else {
            get_dns_settings(self.id)?
        };
        Ok(match self.field {
            Field::Servers => settings.nameserver,
            Field::Search => settings.searchlist,
        }
        .unwrap_or_default())
    }

    fn desired(self, plan: &NormalizedConfig) -> String {
        match self.field {
            Field::Servers => join_addresses(
                &plan
                    .nameservers
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv6() == self.ipv6)
                    .collect::<Vec<_>>(),
                ',',
            ),
            Field::Search => join_suffixes(&plan.search_domains),
        }
    }

    fn write(self, value: &str) -> Result<()> {
        let (servers, search) = match self.field {
            Field::Servers => (Some(value), None),
            Field::Search => (None, Some(value)),
        };
        set_dns_settings(self.id, self.ipv6, servers, search)
    }

    fn matches(self, value: &str, plan: &NormalizedConfig) -> bool {
        if !self.managed(plan) {
            return false;
        }
        match self.field {
            Field::Servers => parse_address_list(value).is_ok_and(|servers| {
                servers.iter().eq(plan
                    .nameservers
                    .iter()
                    .filter(|ip| ip.is_ipv6() == self.ipv6))
            }),
            Field::Search => {
                parse_suffix_list(value).is_ok_and(|search| search == plan.search_domains)
            }
        }
    }
}

enum ResourceKind<'a> {
    Adapter(AdapterField),
    Nrpt(&'a str),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum WindowsSnapshot {
    // Store the native text for lossless restoration, including formats the
    // public DNS intent cannot represent.
    Adapter(String),
    Nrpt(Option<nrpt::ObservedRule>),
}

impl WindowsBackend {
    pub(crate) fn new(owner: &str) -> Self {
        Self {
            owner: owner.to_string(),
            caps: Capabilities::new(BackendKind::WindowsIpHelper)
                .with_read(true)
                .with_global_dns(false)
                .with_per_interface_dns(true)
                .with_search_domains(true)
                .with_split_dns(true)
                .with_default_route(true)
                .with_watch(true)
                .with_cache_flush(true),
        }
    }

    fn parse_resource(resource: &ResourceId) -> Result<ResourceKind<'_>> {
        let invalid = || Error::JournalCorrupt(format!("invalid Windows resource {resource}"));
        if let Some(text) = resource.as_str().strip_prefix("windows:interface:") {
            let (id, rest) = text.split_once(':').ok_or_else(invalid)?;
            let (stack, field) = rest.split_once(':').ok_or_else(invalid)?;
            let target = AdapterField {
                id: interface::parse_uuid(id)?,
                ipv6: match stack {
                    "ipv4" => false,
                    "ipv6" => true,
                    _ => return Err(invalid()),
                },
                field: match field {
                    "servers" => Field::Servers,
                    "search" => Field::Search,
                    _ => return Err(invalid()),
                },
            };
            if target.resource() == *resource {
                return Ok(ResourceKind::Adapter(target));
            }
        }
        if let Some(key) = resource.as_str().strip_prefix("windows:nrpt:")
            && interface::parse_uuid(key)?
                .hyphenated()
                .encode_lower(&mut uuid::Uuid::encode_buffer())
                == key
        {
            return Ok(ResourceKind::Nrpt(key));
        }
        Err(invalid())
    }

    fn nrpt_resource(rule: &nrpt::NrptRule) -> ResourceId {
        ResourceId::new(format!("windows:nrpt:{}", rule.key)).expect("valid NRPT resource")
    }

    fn adapter(scope: &DnsScope) -> Result<uuid::Uuid> {
        let DnsScope::Interface(selector) = scope else {
            return Err(Error::unsupported(
                KIND,
                "Windows adapter DNS requires an interface selector",
            ));
        };
        Ok(adapter_for_selector(selector)?.id)
    }

    fn targets(&self, id: uuid::Uuid, plan: &NormalizedConfig) -> Vec<ResourceId> {
        AdapterField::for_adapter(id)
            .filter(|target| target.managed(plan))
            .map(AdapterField::resource)
            .chain(
                nrpt::rules_from_plan(plan, &self.owner)
                    .iter()
                    .map(Self::nrpt_resource),
            )
            .collect()
    }

    fn to_platform(resource: &ResourceId, snapshot: WindowsSnapshot) -> PlatformSnapshot {
        PlatformSnapshot::new(
            KIND,
            resource.clone(),
            SnapshotData::WindowsIpHelper(snapshot),
        )
    }

    fn data(snapshot: &PlatformSnapshot) -> Result<&WindowsSnapshot> {
        match &snapshot.data {
            SnapshotData::WindowsIpHelper(data) if snapshot.backend == KIND => Ok(data),
            _ => Err(Error::JournalCorrupt(
                "invalid Windows snapshot type".into(),
            )),
        }
    }

    pub(crate) fn validate_snapshot(
        snapshot: &PlatformSnapshot,
        owner: &str,
        before: bool,
    ) -> Result<()> {
        match (
            Self::parse_resource(&snapshot.resource)?,
            Self::data(snapshot)?,
        ) {
            (ResourceKind::Adapter(_), WindowsSnapshot::Adapter(raw)) if !raw.contains('\0') => {
                Ok(())
            }
            (ResourceKind::Nrpt(_), WindowsSnapshot::Nrpt(None)) => Ok(()),
            (ResourceKind::Nrpt(key), WindowsSnapshot::Nrpt(Some(entry)))
                if !before && entry.written != 0 && entry.rule.key == key =>
            {
                nrpt::validate_rule(&entry.rule, owner)
            }
            _ => Err(Error::JournalCorrupt(
                "Windows snapshot does not match the claimed resource".into(),
            )),
        }
    }

    fn change(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: Change<'_>,
    ) -> MutationAttempt {
        let resource = &identity.resource;
        let perform = || {
            if expected.resource != *resource
                || self.resource_status(identity)? != ResourceStatus::Same
            {
                return Err(Error::ResourceIdentity {
                    backend: KIND,
                    resource: resource.clone(),
                    message: "Windows target changed before mutation".into(),
                });
            }
            let previous = Self::data(expected)?;
            let kind = Self::parse_resource(resource)?;
            match (kind, previous) {
                (ResourceKind::Adapter(slot), WindowsSnapshot::Adapter(before)) => {
                    let value = match target {
                        Change::Apply(plan) if slot.managed(plan) => slot.desired(plan),
                        Change::Restore(WindowsSnapshot::Adapter(value)) => value.clone(),
                        _ => {
                            return Err(Error::JournalCorrupt(
                                "invalid adapter field target".into(),
                            ));
                        }
                    };
                    if slot.read()? != *before {
                        return Err(Error::ExternalModification {
                            resource: resource.clone(),
                            detail: "adapter field changed before mutation".into(),
                        });
                    }
                    slot.write(&value)?;
                    Ok(None)
                }
                (ResourceKind::Nrpt(key), WindowsSnapshot::Nrpt(before)) => {
                    let desired = match target {
                        Change::Apply(plan) => Some(
                            nrpt::rules_from_plan(plan, &self.owner)
                                .into_iter()
                                .find(|rule| rule.key == key)
                                .ok_or_else(|| Error::invalid_config("missing NRPT rule"))?,
                        ),
                        Change::Restore(WindowsSnapshot::Nrpt(target)) => {
                            target.as_ref().map(|entry| entry.rule.clone())
                        }
                        _ => return Err(Error::JournalCorrupt("invalid NRPT target".into())),
                    };
                    let after = nrpt::change(
                        key,
                        &self.owner,
                        resource,
                        before.as_ref(),
                        desired.as_ref(),
                    )?;
                    Ok(Some(Self::to_platform(
                        resource,
                        WindowsSnapshot::Nrpt(after),
                    )))
                }
                _ => Err(Error::JournalCorrupt(
                    "inconsistent Windows resource and snapshot".into(),
                )),
            }
        };
        match perform() {
            Ok(produced) => MutationAttempt::Performed { produced },
            Err(
                error @ (Error::ExternalModification { .. }
                | Error::ResourceIdentity { .. }
                | Error::Conflict { .. }
                | Error::JournalCorrupt(_)),
            ) => MutationAttempt::Rejected { error },
            Err(error) => MutationAttempt::Indeterminate {
                error,
                produced: None,
            },
        }
    }
}

enum Change<'a> {
    Apply(&'a NormalizedConfig),
    Restore(&'a WindowsSnapshot),
}

fn join_addresses(list: &[IpAddr], separator: char) -> String {
    let mut text = String::new();
    if let Some((first, rest)) = list.split_first() {
        write!(text, "{first}").unwrap();
        for ip in rest {
            write!(text, "{separator}{ip}").unwrap();
        }
    }
    text
}

fn join_suffixes(list: &[DnsSuffix]) -> String {
    let mut text = String::new();
    for suffix in list.iter().filter(|suffix| !suffix.is_root()) {
        if !text.is_empty() {
            text.push(',');
        }
        text.push_str(suffix.as_str());
    }
    text
}

fn parse_suffix_list(text: &str) -> Result<Vec<DnsSuffix>> {
    text.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DnsSuffix::parse)
        .collect()
}

impl Backend for WindowsBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::WindowsIpHelper
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn plan(&self, intent: &DnsConfig, _: uuid::Uuid) -> Result<crate::platform::Plan> {
        let id = Self::adapter(intent.scope())?;
        let pinned = matches!(
            intent.scope(),
            DnsScope::Interface(crate::InterfaceSelector::Index(_))
        );
        Ok(crate::platform::Plan::Persistent {
            resources: self.targets(id, &intent.policy),
            pinned_guid: pinned.then_some(id),
        })
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        let id = Self::adapter(scope)?;
        let mut servers = Vec::new();
        let mut search = Vec::new();
        for settings in [get_dns_settings(id)?, get_ipv6_dns_settings(id)?] {
            for ip in parse_address_list(settings.nameserver.as_deref().unwrap_or_default())? {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
            for domain in parse_suffix_list(settings.searchlist.as_deref().unwrap_or_default())? {
                if !search.contains(&domain) {
                    search.push(domain);
                }
            }
        }
        Ok(DnsConfig::from_parts(
            scope.clone(),
            servers,
            search,
            Vec::new(),
            None,
        ))
    }

    fn validate_plan(&self, intent: &DnsConfig, _: &Capabilities) -> Result<()> {
        let plan = &intent.policy;
        if plan.default_route == Some(false) && !plan.is_split_only() {
            return Err(Error::unsupported(
                self.kind(),
                "excluding the default requires an NRPT namespace",
            ));
        }
        Ok(())
    }

    fn ownership(&self, resource: &ResourceId) -> crate::Ownership {
        if matches!(Self::parse_resource(resource), Ok(ResourceKind::Nrpt(_))) {
            crate::Ownership::Overlay
        } else {
            crate::Ownership::Shared
        }
    }

    fn check_vacant(&self, before: &PlatformSnapshot) -> Result<()> {
        if matches!(Self::data(before)?, WindowsSnapshot::Nrpt(Some(_))) {
            return Err(Error::Conflict {
                resource: before.resource.clone(),
                reason: crate::ConflictReason::ResourceOccupied {
                    detail: "pre-existing NRPT record".into(),
                },
            });
        }
        Ok(())
    }

    fn may_rebase(&self, current: &PlatformSnapshot) -> bool {
        !matches!(Self::data(current), Ok(WindowsSnapshot::Nrpt(Some(_))))
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        Ok(list_adapters()?
            .into_iter()
            .map(|a| InterfaceInfo {
                index: a.index,
                name: a.friendly_name.clone().into(),
                friendly_name: Some(a.friendly_name),
                guid: Some(a.id.to_string()),
                is_up: a.is_up,
            })
            .collect())
    }

    fn resource_status(&self, identity: &ResourceIdentity) -> Result<ResourceStatus> {
        if identity.backend != self.kind() || identity.resource.as_str().is_empty() {
            return Err(Error::JournalCorrupt(
                "resource identity backend/resource mismatch".to_string(),
            ));
        }
        match Self::parse_resource(&identity.resource)? {
            ResourceKind::Adapter(slot) => interface::status(slot.id),
            ResourceKind::Nrpt(_) => Ok(ResourceStatus::Same),
        }
    }

    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        let data = match Self::parse_resource(resource)? {
            ResourceKind::Adapter(slot) => match interface::status(slot.id)? {
                ResourceStatus::Same => WindowsSnapshot::Adapter(slot.read()?),
                ResourceStatus::Ambiguous => {
                    return Err(Error::ResourceIdentity {
                        backend: KIND,
                        resource: resource.clone(),
                        message: "adapter is unavailable but its settings persist".into(),
                    });
                }
                ResourceStatus::Gone | ResourceStatus::Replaced => {
                    return Err(Error::ResourceGone {
                        backend: KIND,
                        resource: resource.clone(),
                        message: "adapter GUID no longer exists".into(),
                    });
                }
            },
            ResourceKind::Nrpt(key) => {
                WindowsSnapshot::Nrpt(nrpt::read(key, &self.owner, resource)?)
            }
        };
        Ok(Self::to_platform(resource, data))
    }

    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> MutationAttempt {
        self.change(identity, expected, Change::Apply(plan))
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> MutationAttempt {
        match Self::data(target) {
            Ok(data) if target.resource == identity.resource => {
                self.change(identity, expected, Change::Restore(data))
            }
            _ => MutationAttempt::Rejected {
                error: Error::JournalCorrupt("invalid Windows rollback target".into()),
            },
        }
    }

    fn ownership_identity(&self, resource: &ResourceId) -> OwnershipIdentity {
        if self.ownership(resource) == crate::Ownership::Overlay {
            OwnershipIdentity::Durable
        } else {
            OwnershipIdentity::BestEffort
        }
    }

    fn proves_current(&self, proof: &PlatformSnapshot, current: &PlatformSnapshot) -> bool {
        proof == current
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        if a.resource != b.resource {
            return false;
        }
        match (Self::data(a), Self::data(b)) {
            (Ok(WindowsSnapshot::Nrpt(Some(x))), Ok(WindowsSnapshot::Nrpt(Some(y)))) => {
                x.rule == y.rule
            }
            _ => a == b,
        }
    }

    fn matches_desired(&self, current: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        match (Self::parse_resource(&current.resource), Self::data(current)) {
            (Ok(ResourceKind::Adapter(slot)), Ok(WindowsSnapshot::Adapter(value))) => {
                slot.matches(value, plan)
            }
            (Ok(ResourceKind::Nrpt(key)), Ok(WindowsSnapshot::Nrpt(Some(entry)))) => {
                nrpt::rules_from_plan(plan, &self.owner)
                    .iter()
                    .any(|rule| rule.key == key && rule == &entry.rule)
            }
            _ => false,
        }
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ip_cancel = notify::start_ip_interface_watch(flag.clone(), callback.clone())?;
        let nrpt_cancel = match notify::start_nrpt_registry_watch(flag.clone(), callback) {
            Ok(cancel) => cancel,
            Err(error) => {
                ip_cancel();
                return Err(error);
            }
        };
        Ok(WatchHandle::new(flag, move || {
            ip_cancel();
            nrpt_cancel();
        }))
    }

    fn flush_cache(&self) -> Result<()> {
        cache::flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DnsConfig, InterfaceSelector};

    fn plan(ns: &[&str], routing: &[&str]) -> NormalizedConfig {
        let mut builder = DnsConfig::builder(DnsScope::Interface(InterfaceSelector::Index(1)))
            .nameservers(ns.iter().map(|s| s.parse().unwrap()));
        for domain in routing {
            builder = builder.routing_domain(*domain);
        }
        builder.build().unwrap().policy
    }

    fn rid(value: &str) -> ResourceId {
        ResourceId::new(value).unwrap()
    }

    #[test]
    fn numeric_plans_pin_the_adapter_even_when_only_nrpt_changes() {
        let backend = WindowsBackend::new("io.test");
        let adapter = list_adapters()
            .unwrap()
            .into_iter()
            .find(|a| a.index != 0)
            .unwrap();
        let config =
            DnsConfig::builder(DnsScope::Interface(InterfaceSelector::Index(adapter.index)))
                .nameserver("192.0.2.53".parse().unwrap())
                .routing_domain("corp.example")
                .build()
                .unwrap();
        let crate::platform::Plan::Persistent {
            resources,
            pinned_guid,
        } = backend.plan(&config, uuid::Uuid::new_v4()).unwrap()
        else {
            panic!("expected persistent targets");
        };
        assert_eq!(resources.len(), 1);
        assert_eq!(backend.ownership(&resources[0]), crate::Ownership::Overlay);
        assert_eq!(pinned_guid, Some(adapter.id));
    }

    #[test]
    fn split_and_search_never_write_default_servers() {
        let backend = WindowsBackend::new("io.test");
        let id = uuid::Uuid::new_v4();
        let mut p = plan(&["192.0.2.53"], &["corp.example"]);
        let resources = backend.targets(id, &p);
        assert_eq!(resources.len(), 1);
        assert!(resources[0].as_str().starts_with("windows:nrpt:"));
        p.search_domains = p.routing_domains.clone();
        let mixed = backend.targets(id, &p);
        assert_eq!(mixed.len(), 3);
        assert_eq!(mixed[2], resources[0]);
        assert!(mixed[..2].iter().all(|r| r.as_str().ends_with(":search")));
        p.default_route = Some(true);
        let combined = backend.targets(id, &p);
        assert_eq!(combined.len(), 5);
        for field in AdapterField::for_adapter(id) {
            let snapshot = WindowsBackend::to_platform(
                &field.resource(),
                WindowsSnapshot::Adapter(field.desired(&p)),
            );
            assert_eq!(
                backend.ownership_identity(&field.resource()),
                OwnershipIdentity::BestEffort
            );
            assert!(backend.matches_desired(&snapshot, &p));
            assert!(WindowsBackend::validate_snapshot(&snapshot, "io.test", true).is_ok());
        }
    }

    #[test]
    fn nrpt_ownership_includes_the_native_write_time() {
        let backend = WindowsBackend::new("io.test");
        let p = plan(&["1.1.1.1"], &["corp.example"]);
        let rule = nrpt::rules_from_plan(&p, "io.test").remove(0);
        let id = WindowsBackend::nrpt_resource(&rule);
        let snap = |written| {
            WindowsBackend::to_platform(
                &id,
                WindowsSnapshot::Nrpt(Some(nrpt::ObservedRule {
                    rule: rule.clone(),
                    written,
                })),
            )
        };
        assert_eq!(backend.ownership_identity(&id), OwnershipIdentity::Durable);
        assert!(backend.matches_desired(&snap(1), &p));
        assert!(backend.equivalent(&snap(1), &snap(2)));
        assert!(!backend.owns_current(&snap(1), &snap(2)));
        assert!(backend.check_vacant(&snap(1)).is_err());
        assert!(WindowsBackend::validate_snapshot(&snap(1), "io.test", true).is_err());
        assert!(WindowsBackend::validate_snapshot(&snap(1), "io.test", false).is_ok());
    }

    #[test]
    fn vanished_adapter_guid_is_gone() {
        let backend = WindowsBackend::new("io.test");
        let identity = ResourceIdentity::new(
            KIND,
            rid("windows:interface:00000000-0000-0000-0000-000000000000:ipv4:servers"),
            crate::platform::IdentityData::Untracked,
        );
        assert_eq!(
            backend.resource_status(&identity).unwrap(),
            ResourceStatus::Gone
        );
        assert!(matches!(
            backend.capture(&identity.resource),
            Err(Error::ResourceGone { .. })
        ));
    }
}
