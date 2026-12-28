//! The read side of resolve1 is shared by direct link management and
//! NetworkManager delegation. Only the resolved backend needs the setters.
use serde::{Deserialize, Serialize};
use zbus::fdo::PropertiesProxy;
use zbus::names::OwnedUniqueName;
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath, proxy};

use crate::{BackendKind, Error, ResourceId, Result};

pub(super) const RESOLVED_SERVICE: &str = "org.freedesktop.resolve1";
pub(super) const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";

#[proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
pub(super) trait Resolve1Manager {
    fn get_link(&self, ifindex: i32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "SetLinkDNS")]
    #[cfg(feature = "systemd-resolved")]
    fn set_link_dns(&self, ifindex: i32, addresses: &[DnsServer]) -> zbus::Result<()>;

    #[zbus(name = "SetLinkDNSEx")]
    #[cfg(feature = "systemd-resolved")]
    fn set_link_dns_ex(&self, ifindex: i32, addresses: &[DnsServerEx]) -> zbus::Result<()>;

    #[cfg(feature = "systemd-resolved")]
    fn set_link_domains(&self, ifindex: i32, domains: &[(String, bool)]) -> zbus::Result<()>;

    #[cfg(feature = "systemd-resolved")]
    fn set_link_default_route(&self, ifindex: i32, enabled: bool) -> zbus::Result<()>;

    #[cfg(feature = "systemd-resolved")]
    fn flush_caches(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn resolv_conf_mode(&self) -> zbus::Result<String>;
}

const LINK_INTERFACE: &str = "org.freedesktop.resolve1.Link";

pub(super) type DnsServer = (i32, Vec<u8>);
pub(super) type DnsServerEx = (i32, Vec<u8>, u16, String);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum ResolvedDns {
    Legacy(Vec<DnsServer>),
    Extended(Vec<DnsServerEx>),
}

impl ResolvedDns {
    pub(super) fn legacy_addresses(&self) -> Option<Vec<DnsServer>> {
        match self {
            Self::Legacy(dns) => Some(dns.clone()),
            Self::Extended(dns) => dns
                .iter()
                .map(|(family, address, port, name)| {
                    (*port == 0 && name.is_empty()).then(|| (*family, address.clone()))
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ResolvedSnapshot {
    pub(super) dns: ResolvedDns,
    pub(super) domains: Vec<(String, bool)>,
    pub(super) default_route: bool,
}

impl ResolvedSnapshot {
    #[cfg(feature = "network-manager")]
    pub(super) fn reflects(&self, plan: &crate::normalize::NormalizedConfig) -> bool {
        use crate::platform::text_config::{resolved_dns_from_plan, resolved_domains_from_plan};
        // The plugin can group IPv4 and IPv6 differently. Each family's
        // addresses and their relative order must survive the handoff.
        let Some(servers) = self.dns.legacy_addresses() else {
            return false;
        };
        let wanted = resolved_dns_from_plan(plan);
        [2, 10].into_iter().all(|family| {
            servers
                .iter()
                .filter(|s| s.0 == family)
                .eq(wanted.iter().filter(|s| s.0 == family))
        }) && resolved_domains_from_plan(plan)
            .iter()
            .all(|d| self.domains.contains(d))
            && !(plan.is_split_only()
                && (self.default_route || self.domains.iter().any(|(name, _)| name == ".")))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let valid_address = |family, length| matches!((family, length), (2, 4) | (10, 16));
        let valid_dns = match &self.dns {
            ResolvedDns::Legacy(dns) => dns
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
}

pub(super) async fn read_mode(manager: &Resolve1ManagerProxy<'_>) -> Result<Option<String>> {
    match manager.resolv_conf_mode().await {
        Ok(mode) => Ok(Some(mode)),
        Err(zbus::Error::FDO(error)) if matches!(*error, zbus::fdo::Error::UnknownProperty(_)) => {
            Ok(None)
        }
        Err(error) => Err(dbus_error(error)),
    }
}

pub(super) async fn manager<'a>(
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

pub(super) async fn snapshot_of(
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

pub(super) fn dbus_error(error: zbus::Error) -> Error {
    Error::Platform {
        backend: BackendKind::SystemdResolved,
        message: error.to_string(),
    }
}

pub(super) fn dbus_resource_error(resource: &ResourceId, error: zbus::Error) -> Error {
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
