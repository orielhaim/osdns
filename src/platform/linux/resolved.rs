use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zbus::fdo::PropertiesProxy;
use zbus::names::OwnedUniqueName;
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath, block_on, proxy};

use crate::capability::{BackendKind, Capabilities};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::linux::{self, bus};
use crate::platform::text_config::{
    resolved_dns_from_plan, resolved_dns_to_nameservers, resolved_domains_from_plan,
    resolved_domains_to_public,
};
use crate::platform::{
    Backend, IdentityData, MutationAttempt, PlatformSnapshot, ResourceIdentity, ResourceStatus,
    SnapshotData,
};
use crate::watch::{WatchCallback, WatchHandle};

const RESOLVED_SERVICE: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";

#[proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Resolve1Manager {
    fn get_link(&self, ifindex: i32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: &[DnsServer]) -> zbus::Result<()>;

    #[zbus(name = "SetLinkDNSEx")]
    fn set_link_dns_ex(&self, ifindex: i32, addresses: &[DnsServerEx]) -> zbus::Result<()>;

    fn set_link_domains(&self, ifindex: i32, domains: &[(String, bool)]) -> zbus::Result<()>;

    fn set_link_default_route(&self, ifindex: i32, enabled: bool) -> zbus::Result<()>;

    fn flush_caches(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn resolv_conf_mode(&self) -> zbus::Result<String>;
}

const LINK_INTERFACE: &str = "org.freedesktop.resolve1.Link";

type DnsServer = (i32, Vec<u8>);
type DnsServerEx = (i32, Vec<u8>, u16, String);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum ResolvedDns {
    Legacy(Vec<DnsServer>),
    Extended(Vec<DnsServerEx>),
    // Older journals did not record whether DNS was a lossy projection of DNSEx.
    #[serde(untagged)]
    Unverified(Vec<DnsServer>),
}

impl ResolvedDns {
    fn legacy_addresses(&self) -> Option<Vec<DnsServer>> {
        match self {
            Self::Legacy(dns) => Some(dns.clone()),
            Self::Extended(dns) => dns
                .iter()
                .map(|(family, address, port, name)| {
                    (*port == 0 && name.is_empty()).then(|| (*family, address.clone()))
                })
                .collect(),
            Self::Unverified(dns) => dns.is_empty().then(Vec::new),
        }
    }

    fn for_service(self, current: &Self) -> Result<Self> {
        match (&self, current) {
            (Self::Extended(_), Self::Extended(_)) | (Self::Legacy(_), Self::Legacy(_)) => {
                return Ok(self);
            }
            (_, Self::Legacy(_)) => self.legacy_addresses().map(Self::Legacy),
            (_, Self::Extended(_)) => self.legacy_addresses().map(Self::extend),
            (_, Self::Unverified(_)) => None,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ResolvedSnapshot {
    dns: ResolvedDns,
    domains: Vec<(String, bool)>,
    default_route: bool,
}

impl ResolvedSnapshot {
    pub(crate) fn validate(&self) -> Result<()> {
        let valid_address = |family, length| matches!((family, length), (2, 4) | (10, 16));
        let valid_dns = match &self.dns {
            ResolvedDns::Legacy(dns) | ResolvedDns::Unverified(dns) => dns
                .iter()
                .all(|(family, address)| valid_address(*family, address.len())),
            ResolvedDns::Extended(dns) => dns.iter().all(|(family, address, _, name)| {
                valid_address(*family, address.len()) && !name.contains('\0')
            }),
        };
        if !valid_dns
            || self
                .domains
                .iter()
                .any(|(domain, _)| crate::DnsSuffix::parse(domain).is_err())
        {
            return Err(Error::JournalCorrupt(
                "resolved snapshot contains invalid DNS addresses or domains".to_string(),
            ));
        }
        Ok(())
    }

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
            default_route: plan.default_route.unwrap_or(current.default_route),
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolvedIdentity {
    boot_id: uuid::Uuid,
    netns: String,
    ifindex: u32,
    ifname: String,
    iflink: Option<u32>,
    address: Option<String>,
    uevent: Option<String>,
}

#[derive(Debug, Clone)]
struct ObservationContext {
    boot_id: uuid::Uuid,
    netns: String,
}

impl ObservationContext {
    fn current() -> Result<Self> {
        let context = Self {
            boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .parse()
                .map_err(|error| Error::platform(BackendKind::SystemdResolved, error))?,
            netns: std::fs::read_link("/proc/thread-self/ns/net")?
                .to_string_lossy()
                .into_owned(),
        };
        context.validate()?;
        Ok(context)
    }

    fn validate(&self) -> Result<()> {
        let netns_id = self
            .netns
            .strip_prefix("net:[")
            .and_then(|value| value.strip_suffix(']'));
        if !netns_id
            .is_some_and(|value| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(Error::platform(
                BackendKind::SystemdResolved,
                "cannot establish the current network namespace identity",
            ));
        }
        Ok(())
    }
}

impl ResolvedIdentity {
    fn decode(identity: &ResourceIdentity) -> Result<Self> {
        if identity.backend != BackendKind::SystemdResolved {
            return Err(Error::JournalCorrupt(
                "resolved identity has the wrong backend".to_string(),
            ));
        }
        let IdentityData::SystemdResolved(decoded) = &identity.data else {
            return Err(Error::JournalCorrupt(
                "resolved identity has the wrong backend data".to_string(),
            ));
        };
        let decoded = decoded.clone();
        decoded.validate(&identity.resource)?;
        Ok(decoded)
    }

    fn validate(&self, resource: &ResourceId) -> Result<()> {
        let resource_ifindex = SystemdResolved::ifindex_of(resource).map_err(|_| {
            Error::JournalCorrupt("invalid systemd-resolved resource selector".to_string())
        })?;
        let netns_id = self
            .netns
            .strip_prefix("net:[")
            .and_then(|value| value.strip_suffix(']'));
        if self.ifindex == 0
            || self.ifindex != resource_ifindex
            || self.ifname.is_empty()
            || !netns_id
                .is_some_and(|value| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(Error::JournalCorrupt(
                "invalid systemd-resolved resource identity".to_string(),
            ));
        }
        Ok(())
    }
}

fn classify_identity(
    recorded: &ResolvedIdentity,
    context: &ObservationContext,
    current: Option<&ResolvedIdentity>,
    live_inodes: Option<(u64, u64)>,
) -> ResourceStatus {
    if let Some(status) = classify_observation_context(recorded, context) {
        return status;
    }
    let Some(_current) = current else {
        return ResourceStatus::Gone;
    };
    match live_inodes {
        Some((old, now)) if old == now => ResourceStatus::Same,
        Some(_) => ResourceStatus::Replaced,
        None => ResourceStatus::Ambiguous,
    }
}

fn classify_observation_context(
    recorded: &ResolvedIdentity,
    context: &ObservationContext,
) -> Option<ResourceStatus> {
    if context.boot_id != recorded.boot_id {
        Some(ResourceStatus::Gone)
    } else if context.netns != recorded.netns {
        Some(ResourceStatus::Ambiguous)
    } else {
        None
    }
}

impl SystemdResolved {
    fn link_identity(resource: &ResourceId) -> Result<ResourceIdentity> {
        let ifindex = Self::ifindex_of(resource)?;
        let context = ObservationContext::current()?;
        let Some((data, file)) = Self::identity_data(&context, ifindex)? else {
            return Err(Error::ResourceGone {
                backend: BackendKind::SystemdResolved,
                resource: resource.clone(),
                message: "the kernel link is absent".to_string(),
            });
        };
        data.validate(resource)?;
        let mut identity = ResourceIdentity::new(
            BackendKind::SystemdResolved,
            resource.clone(),
            IdentityData::SystemdResolved(data),
        );
        identity.live_handle = Some(Arc::new(file));
        Ok(identity)
    }

    pub(crate) fn connect() -> Result<Self> {
        block_on(async {
            Self::from_connection(bus::connect().await.map_err(bus::unavailable)?).await
        })
    }

    pub(super) async fn from_connection(conn: Connection) -> Result<Self> {
        let owner = bus::owner(&conn, RESOLVED_SERVICE)
            .await
            .map_err(dbus_error)?;
        let mode = Self::read_mode(&Self::manager(&conn, &owner).await?).await?;
        Ok(Self {
            caps: capabilities(),
            bus: bus::SystemBus::new(conn),
            mode,
            file_owner: None,
            delegated: false,
        })
    }

    async fn read_mode(manager: &Resolve1ManagerProxy<'_>) -> Result<Option<String>> {
        match manager.resolv_conf_mode().await {
            Ok(mode) => Ok(Some(mode)),
            Err(zbus::Error::FDO(error))
                if matches!(*error, zbus::fdo::Error::UnknownProperty(_)) =>
            {
                Ok(None)
            }
            Err(error) => Err(dbus_error(error)),
        }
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
        let manager = Self::manager(conn, owner).await?;
        if Self::read_mode(&manager).await? != self.mode {
            return Err(Error::BackendUnavailable(
                "systemd-resolved resolv.conf mode changed; rebuild the DNS manager".into(),
            ));
        }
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

    async fn manager<'a>(
        conn: &Connection,
        owner: &'a OwnedUniqueName,
    ) -> Result<Resolve1ManagerProxy<'a>> {
        Resolve1ManagerProxy::builder(conn)
            .destination(&**owner)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(dbus_error)
    }

    async fn snapshot_of(
        manager: &Resolve1ManagerProxy<'_>,
        resource: &ResourceId,
        ifindex: i32,
    ) -> Result<ResolvedSnapshot> {
        let path = manager
            .get_link(ifindex)
            .await
            .map_err(|error| dbus_resource_error(resource, error))?;
        let proxy = PropertiesProxy::builder(manager.inner().connection())
            .destination(manager.inner().destination())
            .path(path)
            .build()
            .await
            .map_err(dbus_error)?;
        let mut fields = proxy
            .get_all(LINK_INTERFACE.try_into().expect("valid interface"))
            .await
            .map_err(|error| dbus_resource_error(resource, error.into()))?;
        let missing = || dbus_resource_error(resource, zbus::Error::MissingField);
        let map_error = |error| dbus_resource_error(resource, error);
        let dns = if let Some(dns) = fields.remove("DNSEx") {
            ResolvedDns::Extended(dns.try_into().map_err(map_error)?)
        } else {
            let manager_properties = PropertiesProxy::builder(manager.inner().connection())
                .destination(manager.inner().destination())
                .path(RESOLVED_PATH)
                .build()
                .await
                .map_err(dbus_error)?;
            match manager_properties
                .get(manager.inner().interface().clone(), "DNSEx")
                .await
            {
                Err(zbus::fdo::Error::UnknownProperty(_)) => {}
                Err(error) => return Err(dbus_resource_error(resource, error.into())),
                Ok(_) => {
                    return Err(Error::unsupported(
                        BackendKind::SystemdResolved,
                        "the service supports DNSEx but omitted it from the link properties",
                    ));
                }
            }
            ResolvedDns::Legacy(
                fields
                    .remove("DNS")
                    .ok_or_else(missing)?
                    .try_into()
                    .map_err(map_error)?,
            )
        };
        let snapshot = ResolvedSnapshot {
            dns,
            domains: fields
                .remove("Domains")
                .ok_or_else(missing)?
                .try_into()
                .map_err(map_error)?,
            default_route: fields
                .remove("DefaultRoute")
                .ok_or_else(missing)?
                .try_into()
                .map_err(map_error)?,
        };
        snapshot.validate()?;
        Ok(snapshot)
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
            ResolvedDns::Unverified(_) => unreachable!("prepared before mutation"),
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
            let ifindex = Self::ifindex_of(resource)? as i32;
            let expected = from_platform_snapshot(expected)?;
            linux::detect::verify_file_owner(self.file_owner)?;
            let (conn, owner) = self
                .bus
                .verified_connection(RESOLVED_SERVICE, self.kind())?;
            let manager = block_on(self.mutation_manager(&conn, &owner))?;
            let current = block_on(Self::snapshot_of(&manager, resource, ifindex))?;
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
                let manager = Self::manager(&conn, &owner).await?;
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

    fn ifindex_of(resource: &ResourceId) -> Result<u32> {
        let index = resource
            .as_str()
            .strip_prefix("linux:resolved:ifindex:")
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|index| *index > 0)
            .map(|index| index as u32)
            .ok_or_else(|| {
                Error::invalid_config(format_args!("resource {resource} is not a resolved link"))
            })?;
        Ok(index)
    }

    fn identity_data(
        context: &ObservationContext,
        ifindex: u32,
    ) -> Result<Option<(ResolvedIdentity, File)>> {
        let entry = std::fs::read_dir("/sys/class/net")?
            .filter_map(std::result::Result::ok)
            .find(|entry| {
                std::fs::read_to_string(entry.path().join("ifindex"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    == Some(ifindex)
            });
        let Some(entry) = entry else {
            return Ok(None);
        };
        let path = entry.path();
        let read = |name: &str| {
            std::fs::read_to_string(path.join(name))
                .ok()
                .map(|s| s.trim().to_string())
        };
        let file = File::open(&path)?;
        Ok(Some((
            ResolvedIdentity {
                boot_id: context.boot_id,
                netns: context.netns.clone(),
                ifindex,
                ifname: entry.file_name().to_string_lossy().into_owned(),
                iflink: read("iflink").and_then(|value| value.parse().ok()),
                address: read("address"),
                uevent: read("uevent"),
            },
            file,
        )))
    }
}

fn dbus_error(error: zbus::Error) -> Error {
    Error::Platform {
        backend: BackendKind::SystemdResolved,
        message: error.to_string(),
    }
}

fn dbus_resource_error(resource: &ResourceId, error: zbus::Error) -> Error {
    if matches!(&error, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.freedesktop.resolve1.NoSuchLink")
        || matches!(&error, zbus::Error::FDO(error) if matches!(**error, zbus::fdo::Error::UnknownObject(_)))
    {
        Error::ResourceGone {
            backend: BackendKind::SystemdResolved,
            resource: resource.clone(),
            message: error.to_string(),
        }
    } else {
        Error::ResourcePlatform {
            backend: BackendKind::SystemdResolved,
            resource: resource.clone(),
            message: error.to_string(),
        }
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

    fn resolve_resources(
        &self,
        scope: &DnsScope,
        _plan: &NormalizedConfig,
    ) -> Result<Vec<ResourceId>> {
        match scope {
            DnsScope::Global => Err(Error::unsupported(
                BackendKind::SystemdResolved,
                "global DNS configuration lives in systemd/resolved.conf and has no D-Bus API",
            )),
            DnsScope::Interface(_) => {
                let (ifindex, _name) = linux::resolve_interface_selector(scope)?;
                resolved_resource(ifindex).map(|id| vec![id])
            }
        }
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
        let old = ResolvedIdentity::decode(identity)?;
        let context = ObservationContext::current()?;
        if let Some(status) = classify_observation_context(&old, &context) {
            return Ok(status);
        }
        let _ = self
            .bus
            .verified_connection(RESOLVED_SERVICE, self.kind())?;
        let Some((current, current_file)) = Self::identity_data(&context, old.ifindex)? else {
            return Ok(ResourceStatus::Gone);
        };
        let live_inodes = if let Some(original) = &identity.live_handle {
            Some((original.metadata()?.ino(), current_file.metadata()?.ino()))
        } else {
            None
        };
        Ok(classify_identity(
            &old,
            &context,
            Some(&current),
            live_inodes,
        ))
    }

    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        let ifindex = Self::ifindex_of(resource)? as i32;
        block_on(async {
            let (conn, owner) = self
                .bus
                .service(RESOLVED_SERVICE)
                .await
                .map_err(dbus_error)?;
            let manager = Self::manager(&conn, &owner).await?;
            let snapshot = Self::snapshot_of(&manager, resource, ifindex).await?;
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

    fn public_state(&self, snapshot: &PlatformSnapshot, scope: &DnsScope) -> Result<DnsConfig> {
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
            Self::manager(&conn, &owner)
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
            || {
                linux::interface_names()?
                    .iter()
                    .map(|name| resolved_resource(linux::ifindex_for_name(name)?))
                    .collect()
            },
            async |_, _, message| {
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
                        return Ok(Some(bus::Change::Resync));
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
                    .map(|index| resolved_resource(index).map(bus::Change::Resource))
                    .transpose()
            },
            callback,
        )
    }
}

fn resolved_resource(index: u32) -> Result<ResourceId> {
    ResourceId::new(format!("linux:resolved:ifindex:{index}"))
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
    use super::{
        ObservationContext, ResolvedIdentity, SystemdResolved, classify_identity,
        dbus_resource_error,
    };
    use crate::error::Error;
    use crate::platform::{Backend, ResourceStatus};

    fn identity() -> ResolvedIdentity {
        ResolvedIdentity {
            boot_id: uuid::Uuid::new_v4(),
            netns: "net:[4026531840]".to_string(),
            ifindex: 8,
            ifname: "tun0".to_string(),
            iflink: Some(8),
            address: Some("02:00:00:00:00:01".to_string()),
            uevent: Some("INTERFACE=tun0".to_string()),
        }
    }

    fn context(identity: &ResolvedIdentity) -> ObservationContext {
        ObservationContext {
            boot_id: identity.boot_id,
            netns: identity.netns.clone(),
        }
    }

    #[test]
    fn resolved_resource_parser_validates_the_complete_kind() {
        let malformed = "fake:anything:8".parse().unwrap();
        assert!(SystemdResolved::ifindex_of(&malformed).is_err());
        let valid = "linux:resolved:ifindex:8".parse().unwrap();
        assert_eq!(SystemdResolved::ifindex_of(&valid).unwrap(), 8);
    }

    #[test]
    fn native_no_such_link_is_resource_scoped_when_resolved_is_available() {
        let Ok(backend) = SystemdResolved::connect() else {
            return;
        };
        let resource = "linux:resolved:ifindex:2147483647".parse().unwrap();
        let error = backend.capture(&resource).unwrap_err();
        assert!(matches!(error, Error::ResourceGone { resource: found, .. } if found == resource));
    }

    #[test]
    fn transient_resolved_error_is_not_resource_gone() {
        let resource = "linux:resolved:ifindex:8".parse().unwrap();
        let error = dbus_resource_error(&resource, zbus::Error::Failure("timeout".to_string()));
        assert!(
            matches!(error, Error::ResourcePlatform { resource: found, .. } if found == resource)
        );
    }

    #[test]
    fn live_handle_proof_wins_over_mutable_metadata() {
        let old = identity();
        let mut renamed = old.clone();
        renamed.ifname = "renamed0".to_string();
        renamed.address = Some("02:00:00:00:00:02".to_string());
        renamed.uevent = Some("INTERFACE=renamed0".to_string());
        renamed.iflink = Some(9);
        assert_eq!(
            classify_identity(&old, &context(&old), Some(&renamed), Some((42, 42))),
            ResourceStatus::Same
        );
    }

    #[test]
    fn restart_fingerprints_are_never_replacement_proof() {
        let old = identity();
        assert_eq!(
            classify_identity(&old, &context(&old), Some(&old), None),
            ResourceStatus::Ambiguous
        );
        let mut changed = old.clone();
        changed.ifname = "renamed0".to_string();
        changed.address = None;
        assert_eq!(
            classify_identity(&old, &context(&old), Some(&changed), None),
            ResourceStatus::Ambiguous
        );
    }

    #[test]
    fn different_live_sysfs_object_proves_replacement() {
        let old = identity();
        assert_eq!(
            classify_identity(&old, &context(&old), Some(&old), Some((42, 43))),
            ResourceStatus::Replaced
        );
    }

    #[test]
    fn malformed_persisted_resolved_identity_is_rejected() {
        let resource: crate::ResourceId = "linux:resolved:ifindex:8".parse().unwrap();
        let mut mismatched = identity();
        mismatched.ifindex = 9;
        for data in [
            crate::platform::IdentityData::Untracked,
            crate::platform::IdentityData::SystemdResolved(mismatched),
        ] {
            let identity = crate::platform::ResourceIdentity::new(
                crate::BackendKind::SystemdResolved,
                resource.clone(),
                data,
            );
            assert!(ResolvedIdentity::decode(&identity).is_err());
        }
    }

    #[test]
    fn absence_is_terminal_only_in_the_recorded_observation_context() {
        let old = identity();
        let same = ObservationContext {
            boot_id: old.boot_id,
            netns: old.netns.clone(),
        };
        assert_eq!(
            classify_identity(&old, &same, None, None),
            ResourceStatus::Gone
        );

        let other_namespace = ObservationContext {
            boot_id: old.boot_id,
            netns: "net:[4026531999]".to_string(),
        };
        assert_eq!(
            classify_identity(&old, &other_namespace, None, None),
            ResourceStatus::Ambiguous
        );

        let other_boot = ObservationContext {
            boot_id: uuid::Uuid::new_v4(),
            netns: old.netns.clone(),
        };
        assert_eq!(
            classify_identity(&old, &other_boot, None, None),
            ResourceStatus::Gone
        );

        let unverifiable = ObservationContext {
            boot_id: old.boot_id,
            netns: "unreadable".to_string(),
        };
        assert!(unverifiable.validate().is_err());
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
        let unverified: ResolvedSnapshot = serde_json::from_value(legacy_json).unwrap();
        unverified.validate().unwrap();
        let legacy = ResolvedDns::Legacy(vec![(2, vec![192, 0, 2, 53])]);
        let modern = ResolvedDns::extend(vec![]);
        assert!(unverified.dns.clone().for_service(&legacy).is_err());
        assert!(unverified.dns.for_service(&modern).is_err());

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
    fn unspecified_default_route_preserves_true() {
        let merged = ResolvedSnapshot::merged_from_plan(&current_with(true), &plan_with(None));
        assert!(merged.default_route);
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
        let resource = ResourceId::new(format!("linux:resolved:ifindex:{index}")).unwrap();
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
