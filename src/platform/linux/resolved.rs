use std::sync::Arc;

use super::bus::block_on;
use super::resolve1::{
    self, DnsServer, RESOLVED_PATH, RESOLVED_SERVICE, Resolve1ManagerProxy, ResolvedDns,
    ResolvedSnapshot, dbus_error, dbus_resource_error,
};
use zbus::Connection;
use zbus::names::OwnedUniqueName;

use crate::capability::{BackendKind, Capabilities};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::linux::{self, bus, link};
use crate::platform::text_config::{
    resolved_dns_from_plan, resolved_dns_to_nameservers, resolved_domains_from_plan,
    resolved_domains_to_public,
};
use crate::platform::{
    Backend, IdentityData, MutationAttempt, PlatformSnapshot, ResourceIdentity, ResourceStatus,
    SnapshotData,
};
use crate::watch::{WatchCallback, WatchHandle};

impl ResolvedDns {
    fn for_service(self, current: &Self) -> Result<Self> {
        match (&self, current) {
            (Self::Extended(_), Self::Extended(_)) | (Self::Legacy(_), Self::Legacy(_)) => {
                return Ok(self);
            }
            (_, Self::Legacy(_)) => self.legacy_addresses().map(Self::Legacy),
            (_, Self::Extended(_)) => self.legacy_addresses().map(Self::extend),
        }
        .ok_or_else(|| {
            Error::unsupported(
                BackendKind::SystemdResolved,
                "cannot establish a lossless DNS server list for this systemd-resolved service",
            )
        })
    }

    fn extend(dns: Vec<DnsServer>) -> Self {
        Self::Extended(
            dns.into_iter()
                .map(|(family, address)| (family, address, 0, String::new()))
                .collect(),
        )
    }
}

impl ResolvedSnapshot {
    fn merged_from_plan(current: &Self, plan: &NormalizedConfig) -> Self {
        let addresses = resolved_dns_from_plan(plan);
        let dns = if matches!(current.dns, ResolvedDns::Extended(_)) {
            ResolvedDns::extend(addresses)
        } else {
            ResolvedDns::Legacy(addresses)
        };
        Self {
            dns,
            domains: resolved_domains_from_plan(plan),
            default_route: plan
                .default_route
                .unwrap_or_else(|| !plan.is_split_only() && current.default_route),
        }
    }

    fn equivalent(&self, other: &Self) -> bool {
        self.domains == other.domains
            && self.default_route == other.default_route
            && (self.dns == other.dns
                || self.dns.legacy_addresses().is_some_and(|dns| {
                    other
                        .dns
                        .legacy_addresses()
                        .is_some_and(|other| dns == other)
                }))
    }
}

pub(crate) struct SystemdResolved {
    bus: bus::SystemBus,
    caps: Capabilities,
    mode: Option<String>,
    file_owner: Option<linux::detect::ResolvConfOwner>,
    delegated: bool,
}

impl SystemdResolved {
    fn link_identity(resource: &ResourceId) -> Result<ResourceIdentity> {
        let (data, _, file) = link::Identity::capture(resource, BackendKind::SystemdResolved)?;
        let mut identity = ResourceIdentity::new(
            BackendKind::SystemdResolved,
            resource.clone(),
            IdentityData::SystemdResolved(data),
        );
        identity.live_handle = Some(Arc::new(file));
        Ok(identity)
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn connect() -> Result<Self> {
        block_on(async {
            Self::from_connection(bus::connect().await.map_err(bus::unavailable)?).await
        })
    }

    pub(super) async fn from_connection(conn: Connection) -> Result<Self> {
        let owner = bus::owner(&conn, RESOLVED_SERVICE)
            .await
            .map_err(dbus_error)?;
        let mode = resolve1::read_mode(&resolve1::manager(&conn, &owner).await?).await?;
        Ok(Self {
            caps: capabilities(),
            bus: bus::SystemBus::new(conn),
            mode,
            file_owner: None,
            delegated: false,
        })
    }

    pub(super) fn selected_for(
        mut self,
        file_owner: linux::detect::ResolvConfOwner,
        delegated: bool,
    ) -> Self {
        self.file_owner = Some(file_owner);
        self.delegated = delegated;
        self
    }

    async fn mutation_manager<'a>(
        &self,
        conn: &Connection,
        owner: &'a OwnedUniqueName,
    ) -> Result<Resolve1ManagerProxy<'a>> {
        let manager = resolve1::manager(conn, owner).await?;
        if resolve1::read_mode(&manager).await? != self.mode {
            return Err(Error::BackendUnavailable(
                "systemd-resolved resolv.conf mode changed; rebuild the DNS manager".into(),
            ));
        }
        #[cfg(feature = "network-manager")]
        if self.delegated {
            let nm_owner = bus::owner(conn, super::network_manager::NM_SERVICE)
                .await
                .map_err(dbus_error)?;
            let (mode, _) =
                super::network_manager::NetworkManager::read_dns_configuration(conn, &nm_owner)
                    .await?;
            if mode != "systemd-resolved" {
                return Err(Error::BackendUnavailable(
                    "NetworkManager no longer delegates DNS to systemd-resolved; rebuild the DNS manager".into(),
                ));
            }
        }
        Ok(manager)
    }

    pub(crate) fn mode_hint(&self) -> Option<&str> {
        self.mode.as_deref()
    }

    async fn apply_snapshot(
        manager: &Resolve1ManagerProxy<'_>,
        resource: &ResourceId,
        ifindex: i32,
        snapshot: &ResolvedSnapshot,
    ) -> MutationAttempt {
        let dns_result = match &snapshot.dns {
            ResolvedDns::Extended(dns) => manager.set_link_dns_ex(ifindex, dns).await,
            ResolvedDns::Legacy(dns) => manager.set_link_dns(ifindex, dns).await,
        };
        if let Err(error) = dns_result {
            return if matches!(&error, zbus::Error::FDO(error) if matches!(**error, zbus::fdo::Error::UnknownMethod(_)))
            {
                MutationAttempt::Rejected {
                    error: dbus_resource_error(resource, error),
                }
            } else {
                MutationAttempt::from_apply_result(Err(dbus_resource_error(resource, error)))
            };
        }
        let result = async {
            manager.set_link_domains(ifindex, &snapshot.domains).await?;
            manager
                .set_link_default_route(ifindex, snapshot.default_route)
                .await
        }
        .await;
        MutationAttempt::from_apply_result(
            result.map_err(|error| dbus_resource_error(resource, error)),
        )
    }

    fn mutate_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: impl FnOnce(&ResolvedSnapshot) -> Result<ResolvedSnapshot>,
    ) -> MutationAttempt {
        let resource = &identity.resource;
        let prepared = (|| {
            let ifindex = link::index(resource)? as i32;
            let expected = from_platform_snapshot(expected)?;
            linux::detect::verify_file_owner(self.file_owner)?;
            let (conn, owner) = self
                .bus
                .verified_connection(RESOLVED_SERVICE, self.kind())?;
            let manager = block_on(self.mutation_manager(&conn, &owner))?;
            let current = block_on(resolve1::snapshot_of(&manager, resource, ifindex))?;
            if !current.equivalent(expected) {
                return Err(Error::ExternalModification {
                    resource: resource.clone(),
                    detail: "systemd-resolved configuration changed before mutation".into(),
                });
            }
            let status = self.resource_status(identity)?;
            if status != ResourceStatus::Same {
                return Err(Error::ResourceIdentity {
                    backend: self.kind(),
                    resource: resource.clone(),
                    message: format!("link incarnation is {status:?}; refusing mutation"),
                });
            }
            let mut target = target(&current)?;
            target.dns = target.dns.for_service(&current.dns)?;
            Ok((conn, owner, ifindex, target))
        })();
        let (conn, owner, ifindex, target) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        block_on(async {
            let prepared = async {
                let manager = resolve1::manager(&conn, &owner).await?;
                if bus::owner(&conn, RESOLVED_SERVICE)
                    .await
                    .map_err(dbus_error)?
                    != owner
                {
                    return Err(Error::ResourceIdentity {
                        backend: self.kind(),
                        resource: resource.clone(),
                        message: "systemd-resolved changed owner before mutation".into(),
                    });
                }
                Ok(manager)
            }
            .await;
            match prepared {
                Ok(manager) => Self::apply_snapshot(&manager, resource, ifindex, &target).await,
                Err(error) => MutationAttempt::Rejected { error },
            }
        })
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(BackendKind::SystemdResolved)
        .with_read(true)
        .with_global_dns(false)
        .with_per_interface_dns(true)
        .with_search_domains(true)
        .with_split_dns(true)
        .with_default_route(true)
        .with_watch(true)
        .with_cache_flush(true)
        .with_resource_binding(crate::capability::ResourceBinding::PreflightOnly)
}

impl Backend for SystemdResolved {
    fn kind(&self) -> BackendKind {
        BackendKind::SystemdResolved
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn current_capabilities(&self) -> Result<Capabilities> {
        linux::detect::verify_file_owner(self.file_owner)?;
        block_on(async {
            let (conn, owner) = self
                .bus
                .service(RESOLVED_SERVICE)
                .await
                .map_err(dbus_error)?;
            self.mutation_manager(&conn, &owner).await?;
            Ok(self.capabilities())
        })
    }

    fn activation(
        &self,
        _: &PlatformSnapshot,
        _: &NormalizedConfig,
    ) -> Result<crate::Verification> {
        // A read-back from a service that has stopped managing DNS must
        // never be reported as an installed configuration.
        self.current_capabilities()?;
        Ok(crate::Verification::Configuration)
    }

    fn primary_resource(&self, scope: &DnsScope) -> Result<ResourceId> {
        linux::link_resource(scope, self.kind())
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        linux::list_interfaces()
    }

    fn identify(&self, resource: &ResourceId) -> Result<ResourceIdentity> {
        let _ = self
            .bus
            .verified_connection(RESOLVED_SERVICE, self.kind())?;
        Self::link_identity(resource)
    }

    fn resource_status(&self, identity: &ResourceIdentity) -> Result<ResourceStatus> {
        let IdentityData::SystemdResolved(link) = &identity.data else {
            return Err(Error::JournalCorrupt(
                "expected a resolved link identity".into(),
            ));
        };
        link.validate(&identity.resource)?;
        let status = link
            .status(identity.live_handle.as_deref())?
            .unwrap_or(ResourceStatus::Ambiguous);
        if status == ResourceStatus::Same {
            let _ = self
                .bus
                .verified_connection(RESOLVED_SERVICE, self.kind())?;
        }
        Ok(status)
    }

    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        let ifindex = link::index(resource)? as i32;
        block_on(async {
            let (conn, owner) = self
                .bus
                .service(RESOLVED_SERVICE)
                .await
                .map_err(dbus_error)?;
            let manager = resolve1::manager(&conn, &owner).await?;
            let snapshot = resolve1::snapshot_of(&manager, resource, ifindex).await?;
            Ok(PlatformSnapshot::new(
                self.kind(),
                resource.clone(),
                SnapshotData::SystemdResolved(snapshot),
            ))
        })
    }

    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> MutationAttempt {
        self.mutate_bound(identity, expected, |current| {
            Ok(ResolvedSnapshot::merged_from_plan(current, plan))
        })
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> MutationAttempt {
        self.mutate_bound(identity, expected, |_| {
            from_platform_snapshot(target).cloned()
        })
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        match (from_platform_snapshot(a), from_platform_snapshot(b)) {
            (Ok(x), Ok(y)) => x.equivalent(y),
            _ => false,
        }
    }

    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        let Ok(state) = from_platform_snapshot(snapshot) else {
            return false;
        };
        *state == ResolvedSnapshot::merged_from_plan(state, plan)
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        let snapshot = &self.primary_snapshot(scope)?;
        let state = from_platform_snapshot(snapshot)?;
        let dns = state.dns.legacy_addresses().ok_or_else(|| {
            Error::unsupported(
                self.kind(),
                "DnsConfig cannot represent systemd-resolved DNS server ports or names",
            )
        })?;
        let nameservers = resolved_dns_to_nameservers(&dns);
        let (search, routing) = resolved_domains_to_public(&state.domains);
        Ok(DnsConfig::from_parts(
            scope.clone(),
            nameservers,
            search,
            routing,
            Some(state.default_route),
        ))
    }

    fn flush_cache(&self) -> Result<()> {
        block_on(async {
            let (conn, owner) = self
                .bus
                .service(RESOLVED_SERVICE)
                .await
                .map_err(dbus_error)?;
            resolve1::manager(&conn, &owner)
                .await?
                .flush_caches()
                .await
                .map_err(dbus_error)
        })
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        bus::watch(
            self.kind(),
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            |message| {
                let Some(signal) = zbus::fdo::PropertiesChanged::from_message(message) else {
                    return Ok(None);
                };
                let header = signal.message().header();
                if header
                    .path()
                    .is_some_and(|path| path.as_str() == RESOLVED_PATH)
                {
                    let args = signal.args().map_err(dbus_error)?;
                    if ["DNS", "DNSEx", "Domains", "DefaultRoute"]
                        .iter()
                        .any(|name| {
                            args.changed_properties().contains_key(*name)
                                || args
                                    .invalidated_properties()
                                    .iter()
                                    .any(|property| property == name)
                        })
                    {
                        return Ok(Some(bus::Change::Effective));
                    }
                }
                let index = signal
                    .message()
                    .header()
                    .path()
                    .and_then(|path| {
                        path.as_str()
                            .strip_prefix("/org/freedesktop/resolve1/link/_3")
                    })
                    .and_then(|suffix| suffix.parse().ok());
                index
                    .map(|index| link::resource(index).map(bus::Change::Resource))
                    .transpose()
            },
            callback,
        )
    }
}

fn from_platform_snapshot(snapshot: &PlatformSnapshot) -> Result<&ResolvedSnapshot> {
    match &snapshot.data {
        SnapshotData::SystemdResolved(data) => Ok(data),
        _ => Err(Error::JournalCorrupt(
            "resolved snapshot has the wrong backend data".to_string(),
        )),
    }
}

#[cfg(test)]
mod resource_identity_tests {
    use super::{SystemdResolved, dbus_resource_error};
    use crate::error::Error;
    use crate::platform::Backend;

    #[test]
    fn native_no_such_link_is_resource_scoped_when_resolved_is_available() {
        let Ok(backend) = SystemdResolved::connect() else {
            return;
        };
        let resource = "linux:link:ifindex:2147483647".parse().unwrap();
        let error = backend.capture(&resource).unwrap_err();
        assert!(matches!(error, Error::ResourceGone { resource: found, .. } if found == resource));
    }

    #[test]
    fn transient_resolved_error_is_not_resource_gone() {
        let resource = "linux:link:ifindex:8".parse().unwrap();
        let error = dbus_resource_error(&resource, zbus::Error::Failure("timeout".to_string()));
        assert!(
            matches!(error, Error::ResourcePlatform { resource: found, .. } if found == resource)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::DnsSuffix;

    fn plan_with(default_route: Option<bool>) -> NormalizedConfig {
        NormalizedConfig {
            nameservers: vec!["1.1.1.1".parse().unwrap()],
            search_domains: vec![],
            routing_domains: vec![DnsSuffix::parse("corp.example").unwrap()],
            default_route,
            ..Default::default()
        }
    }

    fn current_with(default_route: bool) -> ResolvedSnapshot {
        ResolvedSnapshot {
            dns: ResolvedDns::Legacy(vec![(2, vec![1, 1, 1, 1])]),
            domains: vec![("corp.example".to_string(), true)],
            default_route,
        }
    }

    #[test]
    fn journal_dns_servers_preserve_transport_and_reject_lossy_restore() {
        let legacy_json = serde_json::json!({
            "dns": [[2, [192, 0, 2, 53]]],
            "domains": [],
            "default_route": false
        });
        assert!(serde_json::from_value::<ResolvedSnapshot>(legacy_json).is_err());
        let legacy = ResolvedDns::Legacy(vec![(2, vec![192, 0, 2, 53])]);
        let modern = ResolvedDns::extend(vec![]);

        let advanced = ResolvedSnapshot {
            dns: ResolvedDns::Extended(vec![(
                2,
                vec![192, 0, 2, 53],
                8853,
                "resolver.example".into(),
            )]),
            domains: vec![],
            default_route: false,
        };
        let persisted = serde_json::to_vec(&advanced).unwrap();
        let round_trip: ResolvedSnapshot = serde_json::from_slice(&persisted).unwrap();
        round_trip.validate().unwrap();
        assert_eq!(round_trip, advanced);
        assert!(round_trip.dns.clone().for_service(&legacy).is_err());
        assert_eq!(round_trip.dns.for_service(&modern).unwrap(), advanced.dns);
    }

    #[test]
    fn split_only_excludes_default_queries_even_on_a_previous_default_link() {
        let mut plan = plan_with(None);
        assert!(!ResolvedSnapshot::merged_from_plan(&current_with(true), &plan).default_route);
        plan.routing_domains.clear();
        assert!(ResolvedSnapshot::merged_from_plan(&current_with(true), &plan).default_route);
    }

    #[test]
    fn unspecified_default_route_preserves_false() {
        let merged = ResolvedSnapshot::merged_from_plan(&current_with(false), &plan_with(None));
        assert!(!merged.default_route);
    }

    #[test]
    fn explicit_default_route_overrides() {
        assert!(
            ResolvedSnapshot::merged_from_plan(&current_with(false), &plan_with(Some(true)))
                .default_route
        );
        assert!(
            !ResolvedSnapshot::merged_from_plan(&current_with(true), &plan_with(Some(false)))
                .default_route
        );
    }

    #[test]
    fn merged_plan_keeps_dns_and_domains_from_plan() {
        for current in [true, false] {
            let merged =
                ResolvedSnapshot::merged_from_plan(&current_with(current), &plan_with(None));
            let expected = current_with(current);
            assert_eq!(merged.dns, expected.dns);
            assert_eq!(merged.domains, expected.domains);
        }
    }
}

#[cfg(test)]
mod handle_lifetime_tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(false)]
    #[case(true)]
    fn link_handle_belongs_to_identity_not_backend(#[case] retained_clone: bool) {
        let index = linux::list_interfaces().unwrap()[0].index;
        let resource = ResourceId::new(format!("linux:link:ifindex:{index}")).unwrap();
        for _ in 0..128 {
            let identity = SystemdResolved::link_identity(&resource).unwrap();
            let handle = Arc::downgrade(identity.live_handle.as_ref().unwrap());
            let clone = retained_clone.then(|| identity.clone());
            drop(identity);
            assert_eq!(handle.upgrade().is_some(), retained_clone);
            drop(clone);
            assert!(handle.upgrade().is_none());
        }
    }
}
