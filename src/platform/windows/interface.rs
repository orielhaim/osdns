//! Per-interface DNS settings via the native IP Helper API
//! (`GetInterfaceDnsSettings`/`SetInterfaceDnsSettings`, Windows 10 19041+),
//! adapter enumeration, and interface selection.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::ptr::{NonNull, null_mut};

use uuid::Uuid;
use windows_strings::PCWSTR;

use crate::capability::BackendKind;
use crate::config::InterfaceSelector;
use crate::error::{Error, Result};
use crate::platform::ResourceStatus;
use crate::platform::windows::error::{check_status, from_status, map_error, registry_not_found};
use crate::platform::windows::ffi::{
    self, ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    DNS_SETTING_SEARCHLIST, ERROR_BUFFER_OVERFLOW, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GUID, IP_ADAPTER_ADDRESSES_LH, IfOperStatusUp,
    open_hklm,
};

pub(crate) struct AdapterInfo {
    pub(crate) id: Uuid,
    luid: u64,
    pub(crate) friendly_name: String,
    pub(crate) index: u32,
    pub(crate) is_up: bool,
}

pub(super) fn guid_uuid(guid: &GUID) -> Uuid {
    Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4)
}

pub(crate) fn parse_uuid(text: &str) -> Result<Uuid> {
    let text = text
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(text);
    let uuid = Uuid::parse_str(text)
        .map_err(|_| Error::invalid_config(format_args!("invalid interface GUID {text:?}")))?;
    if !uuid
        .hyphenated()
        .encode_lower(&mut Uuid::encode_buffer())
        .eq_ignore_ascii_case(text)
    {
        return Err(Error::invalid_config(format_args!(
            "invalid interface GUID {text:?}"
        )));
    }
    Ok(uuid)
}

fn uuid_guid(uuid: Uuid) -> GUID {
    let (data1, data2, data3, data4) = uuid.as_fields();
    GUID {
        data1,
        data2,
        data3,
        data4: *data4,
    }
}

pub(crate) fn list_adapters() -> Result<Vec<AdapterInfo>> {
    let mut size: u32 = 16 * 1024;
    let mut buffer = Vec::new();
    loop {
        buffer.resize_with(
            (size as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>()),
            MaybeUninit::<IP_ADAPTER_ADDRESSES_LH>::uninit,
        );
        // SAFETY: the aligned buffer has at least `size` writable bytes.
        let result = unsafe {
            ffi::GetAdaptersAddresses(
                AF_UNSPEC as u32,
                (GAA_FLAG_SKIP_UNICAST
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_DNS_SERVER) as u32,
                null_mut(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        match result {
            // SAFETY: success initializes a linked list rooted in this buffer.
            0 => return unsafe { adapters_from_buffer(&buffer) },
            code if code == ERROR_BUFFER_OVERFLOW as u32 => {
                if size > 64 * 1024 * 1024 {
                    return Err(Error::Platform {
                        backend: BackendKind::WindowsIpHelper,
                        message: "adapter enumeration buffer grew unreasonably large".to_string(),
                    });
                }
                continue;
            }
            error => {
                return Err(from_status(error as i32, "GetAdaptersAddresses"));
            }
        }
    }
}

unsafe fn adapters_from_buffer(
    buffer: &[std::mem::MaybeUninit<IP_ADAPTER_ADDRESSES_LH>],
) -> Result<Vec<AdapterInfo>> {
    let mut adapters = Vec::new();
    let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !current.is_null() {
        // SAFETY: GetAdaptersAddresses filled a valid linked list within `buffer`.
        let adapter = unsafe { &*current };
        // SAFETY: adapter strings and documented union members are valid while the buffer lives.
        let (id, friendly_name, index, luid) = unsafe {
            let name = if adapter.AdapterName.is_null() {
                ""
            } else {
                CStr::from_ptr(adapter.AdapterName.cast())
                    .to_str()
                    .unwrap_or_default()
            };
            (
                parse_uuid(name)?,
                read_wide(adapter.FriendlyName).unwrap_or_default(),
                adapter.Anonymous.Anonymous.IfIndex,
                adapter.Luid.Value,
            )
        };
        adapters.push(AdapterInfo {
            id,
            luid,
            friendly_name,
            index,
            is_up: adapter.OperStatus == IfOperStatusUp,
        });
        current = adapter.Next;
    }
    Ok(adapters)
}

unsafe fn read_wide(pointer: *const u16) -> Option<String> {
    // SAFETY: a non-null pointer must reference a readable NUL-terminated string.
    (!pointer.is_null()).then(|| {
        let wide = PCWSTR::from_raw(pointer);
        String::from_utf16_lossy(unsafe { wide.as_wide() })
    })
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawDnsSettings {
    pub(crate) nameserver: Option<String>,
    pub(crate) searchlist: Option<String>,
}

pub(crate) fn get_dns_settings(id: Uuid) -> Result<RawDnsSettings> {
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1 as u32,
        ..Default::default()
    };
    // SAFETY: settings is writable and initialized for VERSION1 with Flags == 0.
    check_status(
        unsafe { ffi::GetInterfaceDnsSettings(uuid_guid(id), &mut settings) },
        "GetInterfaceDnsSettings",
    )?;
    // SAFETY: returned strings belong to settings and remain valid until freed.
    unsafe {
        let raw = read_returned_settings(&settings);
        ffi::FreeInterfaceDnsSettings(&mut settings);
        Ok(raw)
    }
}

unsafe fn read_returned_settings(settings: &DNS_INTERFACE_SETTINGS) -> RawDnsSettings {
    // SAFETY: the caller supplies settings with valid or null string pointers.
    unsafe {
        RawDnsSettings {
            nameserver: read_wide(settings.NameServer),
            searchlist: read_wide(settings.SearchList),
        }
    }
}

fn settings_key(id: Uuid, protocol: &str) -> Result<Option<windows_registry::Key>> {
    let path =
        format!(r"SYSTEM\CurrentControlSet\Services\{protocol}\Parameters\Interfaces\{{{id}}}");
    match open_hklm(&path, false) {
        Ok(key) => Ok(Some(key)),
        Err(error) if registry_not_found(&error) => Ok(None),
        Err(error) => Err(map_error(
            error,
            "cannot inspect persistent adapter settings",
        )),
    }
}

pub(super) fn status(id: Uuid) -> Result<ResourceStatus> {
    if list_adapters()?.iter().any(|adapter| adapter.id == id) {
        return Ok(ResourceStatus::Same);
    }
    // Disabling a device removes it from IP Helper enumeration even though
    // both stacks can retain overrides. Never discard their journals while
    // the GUID still has persistent state, or write through a dormant key.
    for protocol in ["Tcpip", "Tcpip6"] {
        if settings_key(id, protocol)?.is_some() {
            return Ok(ResourceStatus::Ambiguous);
        }
    }
    Ok(ResourceStatus::Gone)
}

/// `GetInterfaceDnsSettings` requires `Flags = 0` and returns the IPv4 stack.
/// There is no documented Get selector for IPv6, so configured IPv6 overrides
/// are read from the Tcpip6 interface registry key.
pub(crate) fn get_ipv6_dns_settings(id: Uuid) -> Result<RawDnsSettings> {
    let Some(key) = settings_key(id, "Tcpip6")? else {
        return Ok(RawDnsSettings::default());
    };
    let read = |name: &str| -> Result<Option<String>> {
        match key.get_string(name) {
            Ok(value) => Ok(Some(value)),
            Err(error) if registry_not_found(&error) => Ok(None),
            Err(error) => Err(map_error(error, &format!("cannot read IPv6 {name}"))),
        }
    };
    Ok(RawDnsSettings {
        nameserver: read("NameServer")?,
        searchlist: read("SearchList")?,
    })
}

pub(crate) fn set_dns_settings(
    id: Uuid,
    ipv6_stack: bool,
    nameserver: Option<&str>,
    searchlist: Option<&str>,
) -> Result<()> {
    let mut flags = 0u64;
    if ipv6_stack {
        flags |= DNS_SETTING_IPV6 as u64;
    }
    let mut nameserver_wide = nameserver.map(to_wide);
    let mut searchlist_wide = searchlist.map(to_wide);
    if nameserver_wide.is_some() {
        flags |= DNS_SETTING_NAMESERVER as u64;
    }
    if searchlist_wide.is_some() {
        flags |= DNS_SETTING_SEARCHLIST as u64;
    }
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1 as u32,
        Flags: flags,
        NameServer: nameserver_wide.as_mut().map_or(null_mut(), Vec::as_mut_ptr),
        SearchList: searchlist_wide.as_mut().map_or(null_mut(), Vec::as_mut_ptr),
        ..Default::default()
    };
    // SAFETY: the settings and their input buffers live through the call.
    let status = unsafe { ffi::SetInterfaceDnsSettings(uuid_guid(id), &settings) };
    check_status(status, "SetInterfaceDnsSettings")
}

pub(crate) fn parse_address_list(text: &str) -> Result<Vec<IpAddr>> {
    text.split([',', ' ', ';'])
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry.parse::<IpAddr>().map_err(|_| {
                Error::unsupported(
                    BackendKind::WindowsIpHelper,
                    "native DNS address cannot be represented as an IP address",
                )
            })
        })
        .collect()
}

fn select_default<T: Copy + Eq>(routes: &[(ADDRESS_FAMILY, u64, T)]) -> Result<T> {
    let mut selected = None;
    for family in [AF_INET as ADDRESS_FAMILY, AF_INET6 as ADDRESS_FAMILY] {
        let routes = || routes.iter().filter(|route| route.0 == family);
        if let Some((_, minimum, _)) = routes().min_by_key(|route| route.1) {
            for &(_, _, interface) in routes().filter(|route| route.1 == *minimum) {
                if selected.is_some_and(|previous| previous != interface) {
                    return Err(Error::invalid_config(
                        "default routes select multiple interfaces; select an interface explicitly",
                    ));
                }
                selected = Some(interface);
            }
        }
    }
    selected.ok_or_else(|| Error::invalid_config("no default route is available"))
}

pub(crate) fn default_route_adapter() -> Result<AdapterInfo> {
    struct RouteTable(NonNull<ffi::MIB_IPFORWARD_TABLE2>);
    impl Drop for RouteTable {
        fn drop(&mut self) {
            unsafe { ffi::FreeMibTable(self.0.as_ptr().cast()) };
        }
    }
    let mut table = std::ptr::null_mut();
    let status = unsafe { ffi::GetIpForwardTable2(AF_UNSPEC as ADDRESS_FAMILY, &mut table) };
    check_status(status, "GetIpForwardTable2")?;
    let table = RouteTable(NonNull::new(table).ok_or_else(|| {
        Error::platform(
            BackendKind::WindowsIpHelper,
            "GetIpForwardTable2 returned a null table",
        )
    })?);
    let raw = table.0.as_ptr();
    // SAFETY: IP Helper owns this variable-length table until FreeMibTable.
    let rows = unsafe {
        std::slice::from_raw_parts(
            &raw const (*raw).Table as *const ffi::MIB_IPFORWARD_ROW2,
            (*raw).NumEntries as usize,
        )
    };
    let mut candidates = Vec::new();
    for route in rows {
        if route.DestinationPrefix.PrefixLength != 0
            || route.Loopback != 0
            || route.ValidLifetime == 0
        {
            continue;
        }
        let family = unsafe { route.DestinationPrefix.Prefix.si_family };
        let mut interface = ffi::MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: route.InterfaceLuid,
            ..Default::default()
        };
        let status = unsafe { ffi::GetIpInterfaceEntry(&mut interface) };
        check_status(status, "GetIpInterfaceEntry (default route)")?;
        if interface.Connected == 0 || interface.DisableDefaultRoutes != 0 {
            continue;
        }
        candidates.push((
            family,
            u64::from(route.Metric) + u64::from(interface.Metric),
            // SAFETY: Value is the integer representation of every NET_LUID.
            unsafe { route.InterfaceLuid.Value },
        ));
    }
    let selected = select_default(&candidates)?;
    list_adapters()?
        .into_iter()
        .find(|a| a.luid == selected)
        .ok_or_else(|| Error::invalid_config("default-route interface disappeared"))
}

pub(crate) fn adapter_for_selector(selector: &InterfaceSelector) -> Result<AdapterInfo> {
    match selector {
        InterfaceSelector::Default => default_route_adapter(),
        InterfaceSelector::Index(index) => list_adapters()?
            .into_iter()
            .find(|a| a.index == *index)
            .ok_or_else(|| {
                Error::invalid_config(format_args!("interface with index {index} does not exist"))
            }),
        InterfaceSelector::Name(name) => {
            let wanted = name.to_string_lossy();
            list_adapters()?
                .into_iter()
                .find(|a| {
                    a.friendly_name.eq_ignore_ascii_case(&wanted)
                        || a.id
                            .hyphenated()
                            .encode_lower(&mut Uuid::encode_buffer())
                            .eq_ignore_ascii_case(&wanted)
                })
                .ok_or_else(|| {
                    Error::invalid_config(format_args!("interface named {wanted:?} does not exist"))
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_settings_do_not_use_the_write_mask() {
        let mut servers = to_wide("192.0.2.53,2001:db8::53");
        let mut search = to_wide("osdns.test");
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1 as u32,
            NameServer: servers.as_mut_ptr(),
            SearchList: search.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: the owned wide buffers outlive the read.
        let raw = unsafe { read_returned_settings(&settings) };
        assert_eq!(raw.nameserver.as_deref(), Some("192.0.2.53,2001:db8::53"));
        assert_eq!(raw.searchlist.as_deref(), Some("osdns.test"));
        assert_eq!(
            unsafe {
                read_returned_settings(&DNS_INTERFACE_SETTINGS {
                    Version: DNS_INTERFACE_SETTINGS_VERSION1 as u32,
                    ..Default::default()
                })
            },
            RawDnsSettings::default()
        );
    }

    #[test]
    fn guid_string_roundtrip() {
        let uuid = Uuid::from_u128(0x1234_5678_9abc_def0_1122_3344_5566_7788);
        assert_eq!(guid_uuid(&uuid_guid(uuid)), uuid);
        assert_eq!(
            parse_uuid("{12345678-9ABC-DEF0-1122-334455667788}").unwrap(),
            uuid
        );
    }

    #[test]
    fn parse_guid_rejects_garbage() {
        assert!(parse_uuid("not-a-guid").is_err());
    }

    #[test]
    fn address_list_parsing() {
        let list = parse_address_list("1.1.1.1, 8.8.8.8 ; 2606:4700:4700::1111 ,").unwrap();
        assert_eq!(
            list,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ]
        );
        assert!(parse_address_list("").unwrap().is_empty());
        assert!(parse_address_list("garbage 1.1.1.1").is_err());
    }

    #[test]
    fn adapter_enumeration_read_only() {
        let adapters = list_adapters().unwrap();
        assert!(!adapters.is_empty());
        for adapter in &adapters {
            assert!(adapter.index > 0);
        }
    }

    #[test]
    fn reading_settings_is_read_only() {
        let adapters = list_adapters().unwrap();
        let id = adapters.first().unwrap().id;
        let _ = get_dns_settings(id).unwrap();
        let _ = get_ipv6_dns_settings(id).unwrap();
    }

    #[test]
    fn system_registry_opens_use_wow64_64() {
        // open_hklm always pins wow64_64. A missing path must fail as NotFound.
        let error = open_hklm(
            r"SYSTEM\CurrentControlSet\Services\osdns-missing-key-for-test",
            false,
        )
        .unwrap_err();
        assert!(registry_not_found(&error));
    }
    #[rstest::rstest]
    #[case(vec![(2, 10, "a"), (2, 20, "b")], Some("a"))]
    #[case(vec![(2, 10, "a"), (23, 10, "a")], Some("a"))]
    #[case(vec![(2, 10, "a"), (23, 10, "b")], None)]
    #[case(vec![(2, 10, "a"), (2, 10, "b")], None)]
    #[case(vec![], None)]
    fn defaults_use_metrics_and_reject_ambiguity(
        #[case] routes: Vec<(u16, u64, &str)>,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(select_default(&routes).ok(), expected);
    }

    #[test]
    fn native_default_routes_are_read_only() {
        match default_route_adapter() {
            Ok(adapter) => assert!(adapter.is_up),
            Err(Error::InvalidConfig(_)) => {}
            Err(error) => panic!("{error:?}"),
        }
    }
}
