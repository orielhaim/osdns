#[cfg(any(feature = "systemd-resolved", feature = "network-manager"))]
mod bus;
pub(crate) mod detect;
#[cfg(feature = "resolv-conf")]
pub(crate) mod direct;
#[cfg(any(feature = "systemd-resolved", feature = "network-manager"))]
pub(crate) mod link;
#[cfg(feature = "network-manager")]
pub(crate) mod network_manager;
#[cfg(any(feature = "systemd-resolved", feature = "network-manager"))]
pub(crate) mod resolve1;
#[cfg(feature = "systemd-resolved")]
pub(crate) mod resolved;
#[cfg(any(feature = "systemd-resolved", feature = "network-manager"))]
pub(crate) mod route;
#[cfg(any(
    feature = "resolv-conf",
    feature = "openresolv",
    feature = "debian-resolvconf"
))]
pub(crate) mod watch;

pub(crate) use crate::platform::unix::detect::RESOLV_CONF_PATH;

#[cfg(any(feature = "systemd-resolved", feature = "network-manager"))]
pub(crate) use route::{link_resource, list_interfaces};

#[cfg(all(
    not(any(feature = "systemd-resolved", feature = "network-manager")),
    any(
        feature = "resolv-conf",
        feature = "openresolv",
        feature = "debian-resolvconf"
    )
))]
pub(crate) fn list_interfaces() -> crate::Result<Vec<crate::InterfaceInfo>> {
    // File-only users do not need the Netlink packet stack.
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let path = entry.path();
        let read = |field| std::fs::read_to_string(path.join(field));
        let (index, state) = match (read("ifindex"), read("operstate")) {
            (Ok(index), Ok(state)) => (index, state),
            (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        };
        let index = index.trim().parse().map_err(|_| {
            crate::Error::BackendUnavailable("invalid interface index in sysfs".into())
        })?;
        out.push(crate::InterfaceInfo {
            index,
            name: entry.file_name(),
            friendly_name: None,
            guid: None,
            is_up: matches!(state.trim(), "up" | "unknown"),
        });
    }
    out.sort_unstable_by_key(|i| i.index);
    Ok(out)
}
