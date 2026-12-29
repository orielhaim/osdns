mod dns;
use super::bus::block_on;
use dns::Fields;
use std::collections::HashMap;
use std::sync::Arc;
use zbus::names::OwnedUniqueName;
use zbus::proxy::CacheProperties;
use zbus::{Connection, Message, OwnedObjectPath, OwnedVariant, proxy};

use crate::capability::{BackendKind, Capabilities};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::linux::{self, bus, link, resolve1};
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
    fn ip_interface(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn managed(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn active_connection(&self) -> zbus::Result<OwnedObjectPath>;
}

type Settings = HashMap<String, HashMap<String, OwnedVariant>>;
type AppliedConnection = (Settings, u64);

pub(crate) struct NetworkManager {
    bus: bus::SystemBus,
    caps: Capabilities,
    dns_mode: String,
    rc_manager: String,
    file_owner: Option<linux::detect::ResolvConfOwner>,
}

impl NetworkManager {
    #[cfg(feature = "test-util")]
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
            bus: bus::SystemBus::new(conn),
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

    /// Reapply can return before resolved has consumed this link's settings.
    fn wait_for_resolved(
        &self,
        resource: &ResourceId,
        ready: impl Fn(&resolve1::ResolvedSnapshot) -> bool,
    ) -> Result<()> {
        use std::time::{Duration, Instant};
        let index = link::index(resource)? as i32;
        let deadline = Instant::now() + Duration::from_millis(750);
        block_on(async {
            let (conn, owner) = self
                .bus
                .service(resolve1::RESOLVED_SERVICE)
                .await
                .map_err(dbus_error)?;
            let resolver = resolve1::manager(&conn, &owner).await?;
            loop {
                let actual = resolve1::snapshot_of(&resolver, resource, index).await?;
                if ready(&actual) {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(Error::ActivationFailed {
                        resource: resource.clone(),
                        detail: "NetworkManager did not propagate the link's DNS servers, domains or default-route policy to resolved".into(),
                    });
                }
                zruntime::SharedRuntime::current()?
                    .sleep(Duration::from_millis(30))
                    .await;
            }
        })
    }

    fn mutate_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        fields: &Fields,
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
                if version != expected.version || Fields::read(&settings).map_err(dbus_error)? != expected.fields {
                    return Err(Error::ExternalModification {
                        resource: resource.clone(),
                        detail: format!("the applied connection changed since ownership was verified (expected version {}, found {version})", expected.version),
                    });
                }
                self.validate_dns_configuration(&conn, &owner).await?;
                fields.write(&mut settings).map_err(dbus_error)?;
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
        if device.ip_interface().await.map_err(dbus_error)? != link::current_name(resource)? {
            return Err(Error::ResourcePlatform {
                backend: BackendKind::NetworkManager,
                resource: resource.clone(),
                message: "NetworkManager and the kernel disagree on the active link".into(),
            });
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
        use std::os::unix::fs::MetadataExt;
        let (link, name, live) = link::Identity::capture(resource, self.kind())?;
        let path = std::path::Path::new("/sys/class/net").join(&name);
        let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
        let device = Self::lookup(&conn, &owner, &name)
            .await
            .map_err(dbus_error)?;
        if !device.managed().await.map_err(dbus_error)? {
            return Err(Error::BackendUnavailable(format!(
                "interface {name} is not managed by NetworkManager"
            )));
        }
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
            || live.metadata()?.ino() != std::fs::metadata(path)?.ino()
        {
            return Err(activation_changed(
                resource,
                "observe",
                ResourceStatus::Ambiguous,
            ));
        }
        let data = NmResourceIdentity {
            link,
            device_path: device.inner().path().as_str().to_owned(),
            active_path: active.as_str().to_owned(),
            connection_uuid: connection_uuid(resource, &settings)?,
            service_owner: owner.as_str().to_owned(),
            bus_guid: conn.server_guid().as_str().to_owned(),
        };
        let mut identity = ResourceIdentity::new(
            BackendKind::NetworkManager,
            resource.clone(),
            IdentityData::NetworkManager(data),
        );
        identity.live_handle = Some(Arc::new(live));
        let snapshot = Self::to_platform_snapshot(
            resource,
            Fields::read(&settings).map_err(dbus_error)?,
            version,
        );
        Ok(BoundObservation { identity, snapshot })
    }

    fn to_platform_snapshot(
        resource: &ResourceId,
        fields: Fields,
        version: u64,
    ) -> PlatformSnapshot {
        PlatformSnapshot::new(
            BackendKind::NetworkManager,
            resource.clone(),
            SnapshotData::NetworkManager(NmSnapshotData { fields, version }),
        )
    }

    fn fields_from_snapshot(snapshot: &PlatformSnapshot) -> Result<&Fields> {
        Ok(&Self::snapshot_data(snapshot)?.fields)
    }

    fn desired_fields(
        &self,
        snapshot: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> Result<Fields> {
        let fields = Self::fields_from_snapshot(snapshot)?;
        if self.dns_mode == "systemd-resolved" {
            // Make sure we can identify withdrawals before replacing the
            // native configuration, including when it changed after planning.
            fields.routes()?;
        }
        fields.desired(plan)
    }

    fn snapshot_data(snapshot: &PlatformSnapshot) -> Result<&NmSnapshotData> {
        match &snapshot.data {
            SnapshotData::NetworkManager(data) => Ok(data),
            _ => Err(Error::JournalCorrupt(
                "NetworkManager snapshot has the wrong backend data".to_string(),
            )),
        }
    }
}

fn dbus_error(error: zbus::Error) -> Error {
    Error::Platform {
        backend: BackendKind::NetworkManager,
        message: error.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NmSnapshotData {
    fields: Fields,
    /// `version_id` from `GetAppliedConnection` at capture time. `0`
    /// carries no comparison token and is rejected for mutation.
    version: u64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NmResourceIdentity {
    link: link::Identity,
    device_path: String,
    active_path: String,
    connection_uuid: uuid::Uuid,
    service_owner: String,
    bus_guid: String,
}

impl NmResourceIdentity {
    pub(crate) fn decode(identity: &ResourceIdentity) -> Result<&Self> {
        if identity.backend != BackendKind::NetworkManager {
            return Err(Error::JournalCorrupt(
                "NetworkManager identity has the wrong backend".to_string(),
            ));
        }
        let IdentityData::NetworkManager(decoded) = &identity.data else {
            return Err(Error::JournalCorrupt(
                "NetworkManager identity has the wrong backend data".to_string(),
            ));
        };
        decoded.link.validate(&identity.resource)?;
        if zbus::Guid::try_from(decoded.bus_guid.as_str()).is_err()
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
        self.service_owner == owner && self.bus_guid == bus_guid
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
    let mut caps = Capabilities::new(BackendKind::NetworkManager)
        .with_read(true)
        .with_global_dns(false)
        .with_per_interface_dns(true)
        .with_search_domains(true)
        .with_default_route(false)
        .with_watch(true)
        .with_cache_flush(false)
        .with_mutation_guard(crate::capability::MutationGuard::CompareAndMutate)
        .with_ownership_identity(crate::capability::OwnershipIdentity::BestEffort)
        .with_resource_binding(crate::capability::ResourceBinding::NativeGuarded);
    caps.split_dns = crate::Support::Conditional {
        available: matches!(dns_mode, "dnsmasq" | "systemd-resolved"),
        requirement: "NetworkManager with a split-capable DNS plugin",
    };
    caps.routing_only = caps.split_dns;
    caps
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
            let mut caps = self.capabilities();
            if self.dns_mode == "systemd-resolved" {
                let owner = bus::owner(&conn, resolve1::RESOLVED_SERVICE)
                    .await
                    .map_err(dbus_error)?;
                let manager = resolve1::manager(&conn, &owner).await?;
                let mode = resolve1::read_mode(&manager).await?;
                caps.split_dns = crate::Support::Conditional {
                    available: matches!(mode.as_deref(), Some("stub" | "static")),
                    requirement: "NetworkManager delegation to a live systemd-resolved stub",
                };
                caps.routing_only = caps.split_dns;
            }
            Ok(caps)
        })
    }

    fn activation(
        &self,
        previous: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> Result<crate::Verification> {
        let resource = &previous.resource;
        let caps = self.current_capabilities()?;
        if !plan.routing_domains.is_empty() && !caps.split_dns.available() {
            return Err(Error::ActivationFailed {
                resource: resource.clone(),
                detail: "NetworkManager no longer has an active split DNS resolver".into(),
            });
        }
        if self.dns_mode == "systemd-resolved" {
            let mut removed = Self::fields_from_snapshot(previous)?.routes()?;
            removed.retain(|domain| {
                !plan.routing_domains.contains(domain) || plan.search_domains.contains(domain)
            });
            self.wait_for_resolved(resource, |actual| actual.reflects(plan, &removed))?;
        }
        Ok(crate::Verification::Configuration)
    }

    fn primary_resource(&self, scope: &DnsScope) -> Result<ResourceId> {
        linux::link_resource(scope, self.kind())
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
        // A live kernel handle proves link continuity. After process exit
        // the same bus, owner, device, activation and profile must still agree.
        if let Some(status) = recorded.link.status(identity.live_handle.as_deref())?
            && status != ResourceStatus::Same
        {
            return Ok(status);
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
        let name = link::current_name(resource)?;
        block_on(async {
            let (conn, owner) = self.bus.service(NM_SERVICE).await.map_err(dbus_error)?;
            let device = Self::lookup(&conn, &owner, &name)
                .await
                .map_err(dbus_error)?;
            let (settings, version) = device.get_applied_connection(0).await.map_err(dbus_error)?;
            Ok(Self::to_platform_snapshot(
                resource,
                Fields::read(&settings).map_err(dbus_error)?,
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
        match self.desired_fields(expected, plan) {
            Ok(fields) => self.mutate_bound(identity, expected, &fields, "apply"),
            Err(error) => MutationAttempt::Rejected { error },
        }
    }

    fn restore_bound(
        &self,
        identity: &ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> crate::platform::MutationAttempt {
        let fields = match Self::fields_from_snapshot(target) {
            Ok(fields) => fields,
            Err(error) => return MutationAttempt::Rejected { error },
        };
        let outcome = self.mutate_bound(identity, expected, fields, "restore");
        if matches!(outcome, MutationAttempt::Performed { .. })
            && let Err(error) = self.confirm_release(target, Some(expected))
        {
            // Keep the pre-restore evidence until withdrawal can be verified.
            return MutationAttempt::Indeterminate {
                error,
                produced: None,
            };
        }
        outcome
    }

    fn confirm_release(
        &self,
        target: &PlatformSnapshot,
        previous: Option<&PlatformSnapshot>,
    ) -> Result<()> {
        if self.dns_mode == "systemd-resolved"
            && let Some(previous) = previous
        {
            let mut removed = Self::fields_from_snapshot(previous)?.routes()?;
            let restored = Self::fields_from_snapshot(target)?.routes()?;
            removed.retain(|domain| !restored.contains(domain));
            if !removed.is_empty() {
                self.wait_for_resolved(&target.resource, |actual| {
                    actual.routes_withdrawn(&removed)
                })?;
            }
        }
        Ok(())
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        match (Self::fields_from_snapshot(a), Self::fields_from_snapshot(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    fn owns_current(&self, claimed: &PlatformSnapshot, current: &PlatformSnapshot) -> bool {
        // Reapply has no returned generation, but once verified, the observed
        // version must still agree even when a writer reproduced the same DNS.
        claimed == current
    }

    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        let Ok(current) = Self::fields_from_snapshot(snapshot) else {
            return false;
        };
        current
            .desired(plan)
            .is_ok_and(|desired| *current == desired)
    }

    fn validate_plan(&self, intent: &DnsConfig, _: &Capabilities) -> Result<()> {
        let snapshot = self.primary_snapshot(intent.scope())?;
        self.desired_fields(&snapshot, &intent.policy)?;
        Ok(())
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        Self::fields_from_snapshot(&self.primary_snapshot(scope)?)?.public(scope)
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        bus::watch(self.kind(), NM_SERVICE, NM_PATH, nm_change, callback)
    }
}

// Never block a signal queue on a round trip to resolve a device object
// path. Activation changes invalidate selectors. Resolver inputs invalidate
// the current settings without requiring another route dump.
fn nm_change(message: Message) -> Result<Option<bus::Change>> {
    let Some(signal) = zbus::fdo::PropertiesChanged::from_message(message) else {
        return Ok(None);
    };
    let header = signal.message().header();
    let Some(path) = header.path().map(|p| p.as_str()) else {
        return Ok(None);
    };
    if path == "/org/freedesktop/NetworkManager/DnsManager"
        || path.starts_with("/org/freedesktop/NetworkManager/IP4Config/")
        || path.starts_with("/org/freedesktop/NetworkManager/IP6Config/")
    {
        return Ok(Some(bus::Change::Effective));
    }
    if path != NM_PATH && !path.starts_with(NM_DEVICES) && !path.starts_with(NM_ACTIVATIONS) {
        return Ok(None);
    }
    let args = signal.args().map_err(dbus_error)?;
    let changed = |name: &str| {
        args.changed_properties().contains_key(name)
            || args.invalidated_properties().contains(&name)
    };
    if [
        "ActiveConnection",
        "Interface",
        "IpInterface",
        "Managed",
        "PrimaryConnection",
        "State",
    ]
    .into_iter()
    .any(changed)
    {
        return Ok(Some(bus::Change::Topology(Vec::new())));
    }
    Ok([
        "Ip4Config",
        "Ip6Config",
        "Dhcp4Config",
        "Dhcp6Config",
        "DnsConfiguration",
    ]
    .into_iter()
    .any(changed)
    .then_some(bus::Change::Effective))
}

#[cfg(test)]
mod identity_tests {
    use super::{NmResourceIdentity, classify_lifetime_result, nm_resource_error};
    use crate::Error;
    use crate::platform::{ResourceIdentity, ResourceStatus};

    #[test]
    fn reused_owner_requires_the_original_bus_guid() {
        let mut identity: NmResourceIdentity = serde_json::from_value(serde_json::json!({
            "link": {
                "context": {"boot_id": uuid::Uuid::new_v4(), "netns":"net:[42]"},
                "ifindex": 8
            },
            "device_path": "/org/freedesktop/NetworkManager/Devices/1",
            "active_path": "/org/freedesktop/NetworkManager/ActiveConnection/1",
            "connection_uuid": uuid::Uuid::nil(),
            "service_owner": ":1.42",
            "bus_guid": "22345678901234567890123456789012"
        }))
        .unwrap();
        let original = "12345678901234567890123456789012";
        assert!(!identity.same_service(original, ":1.42"));
        identity.bus_guid = original.into();
        assert!(identity.same_service(original, ":1.42"));
        assert!(!identity.same_service("22345678901234567890123456789012", ":1.42"));
        assert!(!identity.same_service(original, ":1.43"));
    }

    fn link_data(index: u32) -> super::link::Identity {
        serde_json::from_value(serde_json::json!({
            "context": {"boot_id": uuid::Uuid::new_v4(), "netns": "net:[42]"},
            "ifindex": index
        }))
        .unwrap()
    }

    #[test]
    fn malformed_network_manager_identity_is_rejected() {
        let resource: crate::ResourceId = super::link::resource(8).unwrap();
        let valid_uuid = uuid::Uuid::new_v4();
        for data in [
            crate::platform::IdentityData::Untracked,
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                link: link_data(9),
                device_path: "/org/freedesktop/NetworkManager/Devices/1".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/1".to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: "12345678901234567890123456789012".into(),
            }),
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                link: link_data(8),
                device_path: "not/a/path".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/1".to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: "12345678901234567890123456789012".into(),
            }),
            crate::platform::IdentityData::NetworkManager(NmResourceIdentity {
                link: link_data(8),
                device_path: "/unrelated/Devices/1".to_string(),
                active_path: "/org/freedesktop/NetworkManager/ActiveConnection/not_numeric"
                    .to_string(),
                connection_uuid: valid_uuid,
                service_owner: ":1.42".to_string(),
                bus_guid: "12345678901234567890123456789012".into(),
            }),
        ] {
            let identity =
                ResourceIdentity::new(crate::BackendKind::NetworkManager, resource.clone(), data);
            assert!(NmResourceIdentity::decode(&identity).is_err());
        }
    }

    #[test]
    fn transient_network_manager_error_is_not_resource_gone() {
        let resource = super::link::resource(8).unwrap();
        let error = nm_resource_error(&resource, zbus::Error::Failure("timeout".to_string()));
        assert!(
            matches!(error, Error::ResourcePlatform { resource: found, .. } if found == resource)
        );
    }

    #[test]
    fn structural_device_disappearance_is_a_terminal_status() {
        let resource = super::link::resource(8).unwrap();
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
