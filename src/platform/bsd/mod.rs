#[cfg(feature = "resolv-conf")]
pub(crate) mod direct;
pub(crate) mod watch;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::OsString;
use std::sync::Arc;

use nix::ifaddrs::getifaddrs;
use nix::net::if_::{InterfaceFlags, if_nametoindex};

use crate::BackendKind;
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::platform::Backend;
use crate::platform::unix::detect::{self, ResolvConfState};

pub(crate) fn list_interfaces() -> Result<Vec<InterfaceInfo>> {
    let mut interfaces = BTreeMap::<String, (u32, InterfaceFlags)>::new();
    for address in getifaddrs().map_err(std::io::Error::from)? {
        match interfaces.entry(address.interface_name) {
            Entry::Occupied(mut entry) => entry.get_mut().1 |= address.flags,
            Entry::Vacant(entry) => {
                let index = if_nametoindex(entry.key().as_str()).map_err(std::io::Error::from)?;
                entry.insert((index, address.flags));
            }
        }
    }
    Ok(interfaces
        .into_iter()
        .map(|(name, (index, flags))| InterfaceInfo {
            index,
            name: OsString::from(name),
            friendly_name: None,
            guid: None,
            is_up: interface_is_up(flags),
        })
        .collect())
}

fn interface_is_up(flags: InterfaceFlags) -> bool {
    flags.contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
}

pub(crate) fn validate_resolver_limits(plan: &NormalizedConfig) -> Result<()> {
    const MAX_NAMESERVERS: usize = 3;
    const MAX_SEARCH_DOMAINS: usize = 6;
    #[cfg(target_os = "freebsd")]
    const MAX_SEARCH_CHARACTERS: usize = 256;
    #[cfg(target_os = "netbsd")]
    const MAX_SEARCH_CHARACTERS: usize = 1024;
    if plan.nameservers.len() > MAX_NAMESERVERS {
        return Err(Error::invalid_config(format_args!(
            "the BSD libc resolver accepts at most {MAX_NAMESERVERS} nameservers"
        )));
    }
    let (domains, characters) = plan
        .search_domains
        .iter()
        .filter(|domain| !domain.is_root())
        .fold((0usize, 0usize), |(count, length), domain| {
            (count + 1, length + domain.as_str().len())
        });
    if domains > MAX_SEARCH_DOMAINS {
        return Err(Error::invalid_config(format_args!(
            "the BSD libc resolver accepts at most {MAX_SEARCH_DOMAINS} search domains"
        )));
    }
    if characters + domains.saturating_sub(1) > MAX_SEARCH_CHARACTERS {
        return Err(Error::invalid_config(format_args!(
            "the BSD libc resolver accepts at most {MAX_SEARCH_CHARACTERS} search-list characters"
        )));
    }
    Ok(())
}

pub(crate) fn select(owner: &str) -> Result<Arc<dyn Backend>> {
    let _ = owner;
    match detect::classify(std::path::Path::new(detect::RESOLV_CONF_PATH)) {
        ResolvConfState::OpenResolv => {
            #[cfg(feature = "openresolv")]
            {
                crate::platform::unix::records::new(BackendKind::Openresolv, owner, None)
            }
            #[cfg(not(feature = "openresolv"))]
            {
                Err(Error::BackendNotCompiled(BackendKind::Openresolv))
            }
        }
        ResolvConfState::Unmanaged | ResolvConfState::Missing => {
            detect::allow_direct()?;
            #[cfg(feature = "resolv-conf")]
            {
                Ok(Arc::new(direct::new()))
            }
            #[cfg(not(feature = "resolv-conf"))]
            {
                Err(Error::BackendNotCompiled(BackendKind::ResolvConfFile))
            }
        }
        ResolvConfState::Foreign => Err(Error::BackendUnavailable(
            "/etc/resolv.conf has an unknown or foreign DNS manager signature".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_up_requires_administrative_and_running_flags() {
        assert!(!interface_is_up(InterfaceFlags::empty()));
        assert!(!interface_is_up(InterfaceFlags::IFF_UP));
        assert!(!interface_is_up(InterfaceFlags::IFF_RUNNING));
        assert!(interface_is_up(
            InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING
        ));
    }
}
