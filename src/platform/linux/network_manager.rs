use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use zbus::names::OwnedUniqueName;
use zbus::proxy::CacheProperties;
use zbus::{Connection, Message, OwnedObjectPath, OwnedVariant, Variant, block_on, proxy};

use crate::capability::{BackendKind, Capabilities};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::linux::{self, bus};
use crate::platform::text_config::NmDnsFields;
use crate::platform::{
    Backend, BoundObservation, IdentityData, MutationAttempt, PlatformSnapshot, ResourceIdentity,
    ResourceStatus, SnapshotData,
};
use crate::watch::{WatchCallback, WatchHandle};

pub(super) const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICES: &str = "/org/freedesktop/NetworkManager/Devices/";
const NM_ACTIVATIONS: &str = "/org/freedesktop/NetworkManager/ActiveConnection/";

#[proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NmManager {
    fn get_device_by_ip_iface(&self, iface: &str) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.DnsManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/DnsManager"
)]
trait NmDnsManager {
    #[zbus(property)]
    fn mode(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn rc_manager(&self) -> zbus::Result<String>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.Device",
    default_service = "org.freedesktop.NetworkManager"
)]
trait NmDevice {
    fn get_applied_connection(&self, flags: u32) -> zbus::Result<AppliedConnection>;

    fn reapply(&self, connection: &Settings, version_id: u64, flags: u32) -> zbus::Result<()>;

    #[zbus(property)]
    fn interface(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn managed(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn active_connection(&self) -> zbus::Result<OwnedObjectPath>;
}

type Settings = HashMap<String, HashMap<String, OwnedVariant>>;
type AppliedConnection = (Settings, u64);

pub(crate) struct NetworkManager {
    bus: Arc<bus::SystemBus>,
    caps: Capabilities,
    dns_mode: String,
    rc_manager: String,
    file_owner: Option<linux::detect::ResolvConfOwner>,
}

impl NetworkManager {
    pub(crate) fn connect() -> Result<Self> {
        block_on(async {
            Self::from_connection(bus::connect().await.map_err(bus::unavailable)?).await
        })
    }

    pub(super) async fn from_connection(conn: Connection) -> Result<Self> {
        let owner = bus::owner(&conn, NM_SERVICE).await.map_err(dbus_error)?;
        let (dns_mode, rc_manager) = Self::read_dns_configuration(&conn, &owner).await?;
        Ok(Self {
            caps: capabilities(&dns_mode),
            bus: Arc::new(bus::SystemBus::new(conn)),
            dns_mode,
            rc_manager,
            file_owner: None,
        })
    }

    pub(super) async fn read_dns_configuration(
        conn: &Connection,
        owner: &OwnedUniqueName,
    ) -> Result<(String, String)> {
        let dns = NmDnsManagerProxy::builder(conn)
            .destination(&**owner)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(dbus_error)?;
        futures_lite::future::try_zip(dns.mode(), dns.rc_manager())
            .await
            .map_err(dbus_error)
    }

    async fn validate_dns_configuration(
        &self,
        conn: &Connection,
        owner: &OwnedUniqueName,
    ) -> Result<()> {
        let (mode, rc_manager) = Self::read_dns_configuration(conn, owner).await?;
        if (mode.as_str(), rc_manager.as_str()) != self.dns_configuration() {
            return Err(Error::BackendUnavailable(
                "NetworkManager DNS configuration changed; rebuild the DNS manager".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn selected_for(mut self, file_owner: linux::detect::ResolvConfOwner) -> Self {
        self.file_owner = Some(file_owner);
        self
    }

    pub(crate) fn dns_configuration(&self) -> (&str, &str) {
        (&self.dns_mode, &self.rc_manager)
    }

    fn mutate_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        fields: &NmDnsFields,
        operation: &str,
    ) -> MutationAttempt {
        let prepared = (|| {
            let recorded = NmResourceIdentity::decode(identity)?;
            linux::detect::verify_file_owner(self.file_owner)?;
            let (conn, owner) = self.bus.verified_connection(NM_SERVICE, self.kind())?;
            Ok((recorded, conn, owner))
        })();
        let (recorded, conn, owner) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        block_on(async {
            let resource = &identity.resource;
            let prepared = async {
                if !recorded.same_service(conn.server_guid().as_str(), owner.as_str()) {
                    return Err(activation_changed(resource, operation, ResourceStatus::Ambiguous));
                }
                let device = Self::device(&conn, &owner, recorded.device_path.as_str())
                    .await
                    .map_err(dbus_error)?;
                let (mut settings, version) = Self::checked_activation(resource, &device, recorded)
                    .await?;
                let expected = Self::snapshot_data(expected)?;
                if expected.version == 0 {
                    return Err(Error::unsupported(
                        self.kind(),
                        "NetworkManager returned no comparison version",
                    ));
                }
                if version != expected.version || dns_fields(&settings).map_err(dbus_error)? != expected.fields {
                    return Err(Error::ExternalModification {
                        resource: resource.clone(),
                        detail: format!("the applied connection changed since ownership was verified (expected version {}, found {version})", expected.version),
                    });
                }
                self.validate_dns_configuration(&conn, &owner).await?;
                Self::with_dns_fields(&mut settings, fields).map_err(dbus_error)?;
                if owner != bus::owner(&conn, NM_SERVICE).await.map_err(dbus_error)? {
                    return Err(activation_changed(resource, operation, ResourceStatus::Ambiguous));
                }
                Ok((device, settings, version))
            }
            .await;
            let (device, settings, version) = match prepared {
                Ok(prepared) => prepared,
                Err(error) => return MutationAttempt::Rejected { error },
            };
            match device.reapply(&settings, version, 0).await {
                Ok(()) => MutationAttempt::Performed { produced: None },
                Err(zbus::Error::MethodError(name, _, _))
                    if name.as_str()
                        == "org.freedesktop.NetworkManager.Device.VersionIdMismatch" =>
                {
                    MutationAttempt::Rejected {
                        error: Error::ExternalModification {
                            resource: resource.clone(),
                            detail: format!(
                                "NetworkManager rejected stale version {version} during {operation}"
                            ),
                        },
                    }
                }
                Err(error) => MutationAttempt::Indeterminate {
                    error: dbus_error(error),
                    produced: None,
                },
            }
        })
    }

    async fn device<'a>(
        conn: &Connection,
        owner: &'a OwnedUniqueName,
        path: impl TryInto<zbus::ObjectPath<'a>, Error: Into<zbus::Error>>,
    ) -> zbus::Result<NmDeviceProxy<'a>> {
        NmDeviceProxy::builder(conn)
            .destination(&**owner)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await
    }

    async fn lookup<'a>(
        conn: &Connection,
        owner: &'a OwnedUniqueName,
        name: &str,
    ) -> zbus::Result<NmDeviceProxy<'a>> {
        let manager = NmManagerProxy::builder(conn)
            .destination(&**owner)
            .build()
            .await?;
        let path = manager.get_device_by_ip_iface(name).await?;
        Self::device(conn, owner, path).await
    }

    async fn checked_activation(
        resource: &ResourceId,
        device: &NmDeviceProxy<'_>,
        recorded: &NmResourceIdentity,
    ) -> Result<AppliedConnection> {
        let active = device
            .active_connection()
            .await
            .map_err(|error| nm_resource_error(resource, error))?;
        if active.as_str() != recorded.active_path {
            return Err(activation_changed(
                resource,
                "access",
                ResourceStatus::Replaced,
            ));
        }
        let applied = device
            .get_applied_connection(0)
            .await
            .map_err(|error| nm_resource_error(resource, error))?;
        if connection_uuid(resource, &applied.0)? != recorded.connection_uuid
            || active
                != device
                    .active_connection()
                    .await
                    .map_err(|error| nm_resource_error(resource, error))?
        {
            return Err(activation_changed(
                resource,
                "access",
                ResourceStatus::Replaced,
            ));
        }
        Ok(applied)
    }

    async fn observe_device(&self, resource: &ResourceId) -> Result<BoundObservation> {
        let name = Self::ifname_of(resource)?;
        let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
        let device = Self::lookup(&conn, &owner, name)
            .await
            .map_err(dbus_error)?;
        let active = device
            .active_connection()
            .await
            .map_err(|error| nm_resource_error(resource, error))?;
        let (settings, version) = device
            .get_applied_connection(0)
            .await
            .map_err(|error| nm_resource_error(resource, error))?;
        if active
            != device
                .active_connection()
                .await
                .map_err(|error| nm_resource_error(resource, error))?
            || owner != bus::owner(&conn, NM_SERVICE).await.map_err(dbus_error)?
        {
            return Err(activation_changed(
                resource,
                "observe",
                ResourceStatus::Ambiguous,
            ));
        }
        let data = NmResourceIdentity {
            ifname: name.to_owned(),
            device_path: device.inner().path().as_str().to_owned(),
            active_path: active.as_str().to_owned(),
            connection_uuid: connection_uuid(resource, &settings)?,
            service_owner: owner.as_str().to_owned(),
            bus_guid: Some(conn.server_guid().as_str().to_owned()),
        };
        let identity = ResourceIdentity::new(
            BackendKind::NetworkManager,
            resource.clone(),
            IdentityData::NetworkManager(data),
        );
        let snapshot = Self::to_platform_snapshot(
            resource,
            dns_fields(&settings).map_err(dbus_error)?,
            version,
        );
        Ok(BoundObservation { identity, snapshot })
    }

    fn with_dns_fields(settings: &mut Settings, fields: &NmDnsFields) -> zbus::Result<()> {
        let ipv4 = settings.entry("ipv4".into()).or_default();
        let ipv4_text = || {
            fields
                .ipv4_dns
                .iter()
                .map(|raw| Ipv4Addr::from(raw.to_ne_bytes()).to_string())
        };
        set_servers(
            ipv4,
            || Variant::from(&fields.ipv4_dns),
            fields.ipv4_dns_data.as_deref(),
            ipv4_text,
        )?;
        ipv4.insert(
            "dns-search".into(),
            Variant::from(&fields.ipv4_dns_search).try_into()?,
        );
        ipv4.insert("ignore-auto-dns".into(), fields.ipv4_ignore_auto_dns.into());
        let ipv6 = settings.entry("ipv6".into()).or_default();
        let ipv6_text = || {
            fields.ipv6_dns.iter().filter_map(|raw| {
                let octets = <[u8; 16]>::try_from(raw.as_slice()).ok()?;
                Some(Ipv6Addr::from(octets).to_string())
            })
        };
        set_servers(
            ipv6,
            || Variant::from(&fields.ipv6_dns),
            fields.ipv6_dns_data.as_deref(),
            ipv6_text,
        )?;
        ipv6.insert(
            "dns-search".into(),
            Variant::from(&fields.ipv6_dns_search).try_into()?,
        );
        ipv6.insert("ignore-auto-dns".into(), fields.ipv6_ignore_auto_dns.into());
        Ok(())
    }

    fn to_platform_snapshot(
        resource: &ResourceId,
        fields: NmDnsFields,
        version: u64,
    ) -> PlatformSnapshot {
        PlatformSnapshot::new(
            BackendKind::NetworkManager,
            resource.clone(),
            SnapshotData::NetworkManager(NmSnapshotData { fields, version }),
        )
    }

    fn fields_from_snapshot(snapshot: &PlatformSnapshot) -> Result<&NmDnsFields> {
        Ok(&Self::snapshot_data(snapshot)?.fields)
    }

    fn snapshot_data(snapshot: &PlatformSnapshot) -> Result<&NmSnapshotData> {
        match &snapshot.data {
            SnapshotData::NetworkManager(data) => Ok(data),
            _ => Err(Error::JournalCorrupt(
                "NetworkManager snapshot has the wrong backend data".to_string(),
            )),
        }
    }

    fn ifname_of(resource: &ResourceId) -> Result<&str> {
        resource
            .as_str()
            .strip_prefix("linux:network-manager:ifname:")
            .ok_or_else(|| {
                Error::invalid_config(format_args!(
                    "resource {resource} is not a NetworkManager device"
                ))
            })
    }
}

fn dbus_error(error: zbus::Error) -> Error {
    Error::Platform {
        backend: BackendKind::NetworkManager,
        message: error.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NmSnapshotData {
    #[serde(deserialize_with = "deserialize_dns_fields")]
    fields: NmDnsFields,
    /// `version_id` from `GetAppliedConnection` at capture time. `0`
    /// carries no comparison token and is rejected for mutation.
    version: u64,
}

fn deserialize_dns_fields<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<NmDnsFields, D::Error> {
    let mut fields = <NmDnsFields as serde::Deserialize>::deserialize(input)?;
    if fields.ipv4_dns_data.is_some() {
        fields.ipv4_dns.clear();
    }
    if fields.ipv6_dns_data.is_some() {
        fields.ipv6_dns.clear();
    }
    Ok(fields)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NmResourceIdentity {
    ifname: String,
    device_path: String,
    active_path: String,
    connection_uuid: uuid::Uuid,
    service_owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bus_guid: Option<String>,
}

impl NmResourceIdentity {
    fn decode(identity: &ResourceIdentity) -> Result<&Self> {
        if identity.backend != BackendKind::NetworkManager {
            return Err(Error::JournalCorrupt(
                "NetworkManager identity has the wrong backend".to_string(),
            ));
        }
        let selector_name = NetworkManager::ifname_of(&identity.resource).map_err(|_| {
            Error::JournalCorrupt("invalid NetworkManager resource selector".to_string())
        })?;
        let IdentityData::NetworkManager(decoded) = &identity.data else {
            return Err(Error::JournalCorrupt(
                "NetworkManager identity has the wrong backend data".to_string(),
            ));
        };
        if decoded.ifname != selector_name
            || decoded
                .bus_guid
                .as_deref()
                .is_some_and(|guid| zbus::Guid::try_from(guid).is_err())
            || zbus::names::UniqueName::try_from(decoded.service_owner.as_str()).is_err()
            || OwnedObjectPath::try_from(decoded.device_path.as_str()).is_err()
            || OwnedObjectPath::try_from(decoded.active_path.as_str()).is_err()
            || !native_object_path(&decoded.device_path, NM_DEVICES)
            || !native_object_path(&decoded.active_path, NM_ACTIVATIONS)
        {
            return Err(Error::JournalCorrupt(
                "invalid NetworkManager resource identity fields".to_string(),
            ));
        }
        Ok(decoded)
    }
    fn same_service(&self, bus_guid: &str, owner: &str) -> bool {
        self.service_owner == owner && self.bus_guid.as_deref() == Some(bus_guid)
    }
}

fn native_object_path(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}

fn activation_changed(resource: &ResourceId, operation: &str, status: ResourceStatus) -> Error {
    Error::ResourceIdentity {
        backend: BackendKind::NetworkManager,
        resource: resource.clone(),
        message: format!("NetworkManager activation is {status:?}; refusing to {operation}"),
    }
}

fn classify_lifetime_result(
    resource: &ResourceId,
    result: Result<ResourceStatus>,
) -> Result<ResourceStatus> {
    match result {
        Err(Error::ResourceGone {
            backend: BackendKind::NetworkManager,
            resource: gone,
            ..
        }) if gone == *resource => Ok(ResourceStatus::Gone),
        other => other,
    }
}

fn nm_resource_error(resource: &ResourceId, error: zbus::Error) -> Error {
    if matches!(&error, zbus::Error::FDO(error) if matches!(**error, zbus::fdo::Error::UnknownObject(_)))
    {
        Error::ResourceGone {
            backend: BackendKind::NetworkManager,
            resource: resource.clone(),
            message: error.to_string(),
        }
    } else {
        Error::ResourcePlatform {
            backend: BackendKind::NetworkManager,
            resource: resource.clone(),
            message: error.to_string(),
        }
    }
}

fn capabilities(dns_mode: &str) -> Capabilities {
    Capabilities::new(BackendKind::NetworkManager)
        .with_read(true)
        .with_global_dns(false)
        .with_per_interface_dns(true)
        .with_search_domains(true)
        .with_split_dns(matches!(dns_mode, "dnsmasq" | "systemd-resolved"))
        .with_default_route(false)
        .with_watch(true)
        .with_cache_flush(false)
        .with_mutation_guard(crate::capability::MutationGuard::CompareAndMutate)
        .with_ownership_identity(crate::capability::OwnershipIdentity::BestEffort)
        .with_resource_binding(crate::capability::ResourceBinding::NativeGuarded)
}

fn connection_uuid(resource: &ResourceId, settings: &Settings) -> Result<uuid::Uuid> {
    settings
        .get("connection")
        .and_then(|connection| connection.get("uuid"))
        .and_then(|uuid| <&str>::try_from(uuid).ok()?.parse().ok())
        .ok_or_else(|| Error::ResourcePlatform {
            backend: BackendKind::NetworkManager,
            resource: resource.clone(),
            message: "the applied connection has no valid UUID".into(),
        })
}

fn set_servers<'a, I: Iterator<Item = String>>(
    section: &mut HashMap<String, OwnedVariant>,
    legacy: impl FnOnce() -> Variant<'a>,
    data: Option<&[String]>,
    plain: impl FnOnce() -> I,
) -> zbus::Result<()> {
    if let Some(data) = data {
        section.remove("dns");
        section.insert("dns-data".into(), Variant::from(data).try_into()?);
    } else if section.contains_key("dns-data") {
        section.remove("dns");
        section.insert(
            "dns-data".into(),
            Variant::from(plain().collect::<Vec<_>>()).try_into()?,
        );
    } else {
        section.insert("dns".into(), legacy().try_into()?);
    }
    Ok(())
}

fn dns_fields(settings: &Settings) -> zbus::Result<NmDnsFields> {
    fn get<'a>(settings: &'a Settings, section: &str, key: &str) -> Option<&'a OwnedVariant> {
        settings.get(section)?.get(key)
    }
    fn array<T>(value: Option<&OwnedVariant>) -> zbus::Result<Vec<T>>
    where
        Vec<T>: TryFrom<OwnedVariant, Error = zbus::Error>,
    {
        value
            .map(|value| value.try_clone()?.try_into())
            .transpose()
            .map(Option::unwrap_or_default)
    }
    let get = |section, key| get(settings, section, key);
    let boolean = |section| {
        get(section, "ignore-auto-dns")
            .map(bool::try_from)
            .transpose()
            .map(Option::unwrap_or_default)
    };
    let mut fields = NmDnsFields {
        ipv4_dns_search: array(get("ipv4", "dns-search"))?,
        ipv4_ignore_auto_dns: boolean("ipv4")?,

        ipv6_dns_search: array(get("ipv6", "dns-search"))?,
        ipv6_ignore_auto_dns: boolean("ipv6")?,
        ..NmDnsFields::default()
    };
    if let Some(data) = get("ipv4", "dns-data") {
        let data: Vec<String> = data.try_clone()?.try_into()?;
        if let Ok(plain) = data
            .iter()
            .map(|entry| {
                entry
                    .parse::<Ipv4Addr>()
                    .map(|ip| u32::from_ne_bytes(ip.octets()))
            })
            .collect()
        {
            fields.ipv4_dns = plain;
        } else {
            fields.ipv4_dns_data = Some(data);
        }
    } else {
        fields.ipv4_dns = array(get("ipv4", "dns"))?;
    }
    if let Some(data) = get("ipv6", "dns-data") {
        let data: Vec<String> = data.try_clone()?.try_into()?;
        if let Ok(plain) = data
            .iter()
            .map(|entry| entry.parse::<Ipv6Addr>().map(|ip| ip.octets().to_vec()))
            .collect()
        {
            fields.ipv6_dns = plain;
        } else {
            fields.ipv6_dns_data = Some(data);
        }
    } else {
        fields.ipv6_dns = array(get("ipv6", "dns"))?;
    }
    Ok(fields)
}

impl Backend for NetworkManager {
    fn kind(&self) -> BackendKind {
        BackendKind::NetworkManager
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn current_capabilities(&self) -> Result<Capabilities> {
        linux::detect::verify_file_owner(self.file_owner)?;
        block_on(async {
            let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
            self.validate_dns_configuration(&conn, &owner).await?;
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
                BackendKind::NetworkManager,
                "NetworkManager has no global DNS API; DNS is per-device",
            )),
            DnsScope::Interface(_) => {
                let (_, name) = linux::resolve_interface_selector(scope)?;
                block_on(async {
                    let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
                    let device = Self::lookup(&conn, &owner, &name)
                        .await
                        .map_err(dbus_error)?;
                    if !device.managed().await.map_err(dbus_error)? {
                        return Err(Error::BackendUnavailable(format!(
                            "interface {name} is not managed by NetworkManager"
                        )));
                    }
                    let iface = device.interface().await.map_err(dbus_error)?;
                    let resource = nm_resource(&iface)?;
                    let (applied, _) =
                        device.get_applied_connection(0).await.map_err(dbus_error)?;
                    connection_uuid(&resource, &applied)?;
                    Ok(vec![resource])
                })
            }
        }
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        linux::list_interfaces()
    }

    fn identify(&self, resource: &ResourceId) -> Result<ResourceIdentity> {
        self.observe(resource)
            .map(|observation| observation.identity)
    }

    fn resource_status(&self, identity: &ResourceIdentity) -> Result<ResourceStatus> {
        let resource = &identity.resource;
        let recorded = NmResourceIdentity::decode(identity)?;
        if recorded.bus_guid.is_none() {
            return Ok(ResourceStatus::Ambiguous);
        }
        classify_lifetime_result(
            resource,
            block_on(async {
                let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
                if !recorded.same_service(conn.server_guid().as_str(), owner.as_str()) {
                    return Ok(ResourceStatus::Ambiguous);
                }
                let device = Self::device(&conn, &owner, recorded.device_path.as_str())
                    .await
                    .map_err(dbus_error)?;
                match Self::checked_activation(resource, &device, recorded).await {
                    Ok(_) => Ok(ResourceStatus::Same),
                    Err(Error::ResourceIdentity { .. }) => Ok(ResourceStatus::Replaced),
                    Err(error) => Err(error),
                }
            }),
        )
    }

    fn observe(&self, resource: &ResourceId) -> Result<BoundObservation> {
        block_on(self.observe_device(resource))
    }

    fn capture(&self, resource: &ResourceId) -> Result<PlatformSnapshot> {
        let name = Self::ifname_of(resource)?;
        block_on(async {
            let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
            let device = Self::lookup(&conn, &owner, name)
                .await
                .map_err(dbus_error)?;
            let (settings, version) = device.get_applied_connection(0).await.map_err(dbus_error)?;
            Ok(Self::to_platform_snapshot(
                resource,
                dns_fields(&settings).map_err(dbus_error)?,
                version,
            ))
        })
    }

    fn apply_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> crate::platform::MutationAttempt {
        self.mutate_bound(
            identity,
            expected,
            &NmDnsFields::from_plan(plan, self.caps.split_dns),
            "apply",
        )
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> crate::platform::MutationAttempt {
        match Self::fields_from_snapshot(target) {
            Ok(fields) => self.mutate_bound(identity, expected, fields, "restore"),
            Err(error) => crate::platform::MutationAttempt::Rejected { error },
        }
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        match (Self::fields_from_snapshot(a), Self::fields_from_snapshot(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        let Ok(current) = Self::fields_from_snapshot(snapshot) else {
            return false;
        };
        *current == NmDnsFields::from_plan(plan, self.caps.split_dns)
    }

    fn public_state(&self, snapshot: &PlatformSnapshot, scope: &DnsScope) -> Result<DnsConfig> {
        let fields = Self::fields_from_snapshot(snapshot)?;
        if fields.ipv4_dns_data.is_some() || fields.ipv6_dns_data.is_some() {
            return Err(Error::unsupported(
                self.kind(),
                "NetworkManager DNS server entries include transport, port, scope, or other data that DnsConfig cannot represent",
            ));
        }
        let mut nameservers = Vec::new();
        for raw in &fields.ipv4_dns {
            nameservers.push(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())));
        }
        for bytes in &fields.ipv6_dns {
            let octets = <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| {
                Error::unsupported(
                    self.kind(),
                    "NetworkManager returned an invalid IPv6 DNS server address",
                )
            })?;
            nameservers.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        let entries = &fields.ipv4_dns_search;
        let (search, routing) = crate::platform::text_config::parse_nm_search_entries(entries);
        Ok(DnsConfig::from_parts(
            scope.clone(),
            nameservers,
            search,
            routing,
            None,
        ))
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let bus = Arc::clone(&self.bus);
        bus::watch(
            self.kind(),
            NM_SERVICE,
            NM_PATH,
            || {
                linux::interface_names()?
                    .iter()
                    .map(|name| nm_resource(name))
                    .collect()
            },
            async move |watch_conn, owner, message| {
                nm_change(&bus, watch_conn, owner, message).await
            },
            callback,
        )
    }
}

fn nm_resource(iface: &str) -> Result<ResourceId> {
    ResourceId::new(format!("linux:network-manager:ifname:{iface}"))
}

async fn nm_change(
    bus: &bus::SystemBus,
    watch_conn: &Connection,
    owner: &OwnedUniqueName,
    message: Message,
) -> Result<Option<bus::Change>> {
    use zbus::fdo::PropertiesChanged;
    let Some(signal) = PropertiesChanged::from_message(message) else {
        return Ok(None);
    };
    let message = signal.message();
    let header = message.header();
    if header
        .path()
        .is_some_and(|path| path.as_str() == "/org/freedesktop/NetworkManager/DnsManager")
    {
        return Ok(Some(bus::Change::Resync));
    }
    let Some(path) = header
        .path()
        .filter(|path| path.as_str().starts_with(NM_DEVICES))
    else {
        return Ok(None);
    };
    // A full signal queue can stall the subscription socket while it awaits a reply.
    let conn = bus.connection().await.map_err(dbus_error)?;
    if conn.server_guid() != watch_conn.server_guid() {
        return Ok(Some(bus::Change::Resync));
    }
    let device = NetworkManager::device(&conn, owner, path)
        .await
        .map_err(dbus_error)?;
    let iface = device.interface().await.map_err(dbus_error)?;
    nm_resource(&iface).map(bus::Change::Resource).map(Some)
}

#[cfg(test)]
mod identity_tests {
    use super::{
        NetworkManager, NmResourceIdentity, Settings, classify_lifetime_result, dns_fields,
        nm_resource_error,
    };
    use crate::Error;
    use crate::platform::ResourceIdentity;
    use crate::platform::ResourceStatus;
    use crate::platform::text_config::NmDnsFields;
    use zbus::{OwnedVariant, Variant};

    #[test]
    fn applying_owned_dns_fields_preserves_unmanaged_priority() {
        let mut settings = Settings::new();
        let ipv4 = settings.entry("ipv4".into()).or_default();
        ipv4.insert("dns-priority".into(), OwnedVariant::from(-50i32));
        let original = vec!["dns+tls://192.0.2.53#resolver.example".to_string()];
        ipv4.insert(
            "dns-data".into(),
            Variant::from(&original).try_into().unwrap(),
        );
        let before = dns_fields(&settings).unwrap();
        NetworkManager::with_dns_fields(&mut settings, &NmDnsFields::default()).unwrap();
        assert_eq!(dns_fields(&settings).unwrap(), NmDnsFields::default());
        NetworkManager::with_dns_fields(&mut settings, &before).unwrap();
        assert_eq!(
            Vec::<String>::try_from(settings["ipv4"]["dns-data"].try_clone().unwrap()).unwrap(),
            original
        );
        assert_eq!(
            i32::try_from(&settings["ipv4"]["dns-priority"]).unwrap(),
            -50
        );
    }

    #[test]
    fn modern_dns_ignores_conflicting_legacy_addresses() {
        let mut settings = Settings::new();
        let ipv4 = settings.entry("ipv4".into()).or_default();
        ipv4.insert("dns".into(), OwnedVariant::from(false));
        ipv4.insert(
            "dns-data".into(),
            Variant::from(vec!["192.0.2.53"]).try_into().unwrap(),
        );
        let ipv6 = settings.entry("ipv6".into()).or_default();
        ipv6.insert(
            "dns".into(),
            Variant::from(vec![vec![1u8; 16]]).try_into().unwrap(),
        );
        let servers = vec!["2001:db8::53", "dns+tls://[2001:db8::54]#resolver.example"];
        ipv6.insert(
            "dns-data".into(),
            Variant::from(&servers).try_into().unwrap(),
        );
        let fields = dns_fields(&settings).unwrap();
        assert_eq!(fields.ipv4_dns, [u32::from_ne_bytes([192, 0, 2, 53])]);
        assert!(fields.ipv6_dns.is_empty());
        assert_eq!(fields.ipv6_dns_data.unwrap(), servers);
    }

    #[test]
    fn reused_owner_requires_the_original_bus_guid() {
        let mut identity: NmResourceIdentity = serde_json::from_value(serde_json::json!({
            "ifname": "eth0",
            "device_path": "/org/freedesktop/NetworkManager/Devices/1",
            "active_path": "/org/freedesktop/NetworkManager/ActiveConnection/1",
            "connection_uuid": uuid::Uuid::nil(),
            "service_owner": ":1.42"
        }))
        .unwrap();
        let original = "12345678901234567890123456789012";
        assert!(!identity.same_service(original, ":1.42"));
        identity.bus_guid = Some(original.into());
        assert!(identity.same_service(original, ":1.42"));
        assert!(!identity.same_service("22345678901234567890123456789012", ":1.42"));
        assert!(!identity.same_service(original, ":1.43"));
    }

    #[test]
    fn malformed_network_manager_identity_is_rejected() {
        let resource: crate::ResourceId = "linux:network-manager:ifname:eth0".parse().unwrap();
        let valid_uuid = uuid::Uuid::new_v4();
        for data in [
            crate::platform::IdentityData::Untracked,
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                ifname: "renamed0".to_string(),
                device_path: "/org/freedesktop/NetworkManager/Devices/1".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/1".to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: None,
            }),
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                ifname: "eth0".to_string(),
                device_path: "not/a/path".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/1".to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: None,
            }),
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                ifname: "eth0".to_string(),
                device_path: "/unrelated/Devices/1".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/not_numeric"
                    .to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: None,
            }),
        ] {
            let identity =
                ResourceIdentity::new(crate::BackendKind::NetworkManager, resource.clone(), data);
            assert!(NmResourceIdentity::decode(&identity).is_err());
        }
    }

    #[test]
    fn transient_network_manager_error_is_not_resource_gone() {
        let resource = "linux:network-manager:ifname:eth0".parse().unwrap();
        let error = nm_resource_error(&resource, zbus::Error::Failure("timeout".to_string()));
        assert!(
            matches!(error, Error::ResourcePlatform { resource: found, .. } if found == resource)
        );
    }

    #[test]
    fn structural_device_disappearance_is_a_terminal_status() {
        let resource = "linux:network-manager:ifname:eth0".parse().unwrap();
        assert_eq!(
            classify_lifetime_result(
                &resource,
                Err(Error::ResourceGone {
                    backend: crate::BackendKind::NetworkManager,
                    resource: resource.clone(),
                    message: "device object vanished".to_string(),
                }),
            )
            .unwrap(),
            ResourceStatus::Gone
        );
    }
}
