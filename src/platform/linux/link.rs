//! Both D-Bus APIs can control DNS on the same kernel link. Use one lock
//! namespace across backends. A name can change, and the kernel can reuse
//! an index. Neither identifies a link incarnation on its own.
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

use rustix::net::{AddressFamily, SocketFlags, SocketType, netdevice, socket_with};
use serde::{Deserialize, Serialize};

use crate::platform::ResourceStatus;
use crate::{Error, ResourceId, Result};

const PREFIX: &str = "linux:link:ifindex:";

pub(super) fn resource(index: u32) -> Result<ResourceId> {
    if !(1..=i32::MAX as u32).contains(&index) {
        return Err(Error::invalid_config("invalid kernel interface index"));
    }
    ResourceId::new(format!("{PREFIX}{index}"))
}

pub(super) fn index(id: &ResourceId) -> Result<u32> {
    id.as_str()
        .strip_prefix(PREFIX)
        .filter(|s| !s.starts_with('0'))
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|i| *i > 0)
        .map(|i| i as u32)
        .ok_or_else(|| Error::invalid_config(format!("{id} is not a canonical Linux link")))
}

fn name(ifindex: u32) -> Result<Option<String>> {
    let socket = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(std::io::Error::from)?;
    match netdevice::index_to_name(&socket, ifindex) {
        Ok(name) => Ok(Some(name)),
        Err(rustix::io::Errno::NODEV | rustix::io::Errno::NXIO) => Ok(None),
        Err(error) => Err(std::io::Error::from(error).into()),
    }
}

#[cfg(feature = "network-manager")]
pub(super) fn current_name(id: &ResourceId) -> Result<String> {
    name(index(id)?)?.ok_or_else(|| Error::ResourceGone {
        backend: crate::BackendKind::NetworkManager,
        resource: id.clone(),
        message: "kernel link disappeared".into(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    boot_id: uuid::Uuid,
    netns: String,
}

impl Context {
    fn current() -> Result<Self> {
        let context = Self {
            boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .parse()
                .map_err(|_| Error::BackendUnavailable("invalid Linux boot ID".into()))?,
            netns: std::fs::read_link("/proc/thread-self/ns/net")?
                .to_string_lossy()
                .into_owned(),
        };
        if !context.valid() {
            return Err(Error::BackendUnavailable(
                "cannot establish Linux network namespace".into(),
            ));
        }
        Ok(context)
    }

    fn valid(&self) -> bool {
        !self.boot_id.is_nil()
            && self
                .netns
                .strip_prefix("net:[")
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
    }

    fn changed(&self, now: &Self) -> Option<ResourceStatus> {
        if self.boot_id != now.boot_id {
            Some(ResourceStatus::Gone)
        } else if self.netns != now.netns {
            Some(ResourceStatus::Ambiguous)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    context: Context,
    ifindex: u32,
}

impl Identity {
    pub(crate) fn validate(&self, id: &ResourceId) -> Result<()> {
        if !self.context.valid() || index(id).ok() != Some(self.ifindex) {
            return Err(Error::JournalCorrupt(
                "Linux link identity and selector disagree".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn capture(
        id: &ResourceId,
        backend: crate::BackendKind,
    ) -> Result<(Self, String, File)> {
        let ifindex = index(id)?;
        let context = Context::current()?;
        let (name, file) = pin(ifindex)?.ok_or_else(|| Error::ResourceGone {
            backend,
            resource: id.clone(),
            message: "kernel link is absent".into(),
        })?;
        Ok((Self { context, ifindex }, name, file))
    }

    /// None means an orphan still has a candidate link, with no live handle
    /// to prove continuity. Only an independent daemon identity can resolve it.
    pub(super) fn status(&self, live: Option<&File>) -> Result<Option<ResourceStatus>> {
        if let Some(status) = self.context.changed(&Context::current()?) {
            return Ok(Some(status));
        }
        let Some((_, current)) = pin(self.ifindex)? else {
            return Ok(Some(ResourceStatus::Gone));
        };
        let Some(live) = live else { return Ok(None) };
        let old = live.metadata()?;
        let now = current.metadata()?;
        Ok(Some(if (old.dev(), old.ino()) == (now.dev(), now.ino()) {
            ResourceStatus::Same
        } else {
            ResourceStatus::Replaced
        }))
    }
}

fn pin(ifindex: u32) -> Result<Option<(String, File)>> {
    use rustix::fs::{Mode, OFlags, openat};
    // Only a kernel negative lookup proves absence. A failed sysfs read
    // can equally mean a rename, unavailable mount or permissions problem.
    let Some(name) = name(ifindex)? else {
        return Ok(None);
    };
    let file = File::open(std::path::Path::new("/sys/class/net").join(&name))?;
    let index = openat(
        &file,
        "ifindex",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let mut text = String::new();
    File::from(index).read_to_string(&mut text)?;
    if text.trim().parse().ok() != Some(ifindex) {
        return Err(Error::BackendUnavailable(
            "link changed while pinning sysfs identity".into(),
        ));
    }
    Ok(Some((name, file)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_selectors_cannot_alias_a_lock() {
        let id = resource(8).unwrap();
        assert_eq!(index(&id).unwrap(), 8);
        for value in [
            "fake:anything:8",
            "linux:link:ifindex:08",
            "linux:link:ifindex:0",
            "linux:link:ifindex:2147483648",
        ] {
            assert!(index(&value.parse().unwrap()).is_err(), "{value}");
        }
    }

    #[test]
    fn only_a_reboot_proves_expiry_across_observation_contexts() {
        let original = Context::current().unwrap();
        let mut now = original.clone();
        assert_eq!(original.changed(&now), None);
        now.netns = "net:[99999999999999]".into();
        assert_eq!(original.changed(&now), Some(ResourceStatus::Ambiguous));
        now.boot_id = uuid::Uuid::new_v4();
        assert_eq!(original.changed(&now), Some(ResourceStatus::Gone));
        now.netns = "unreadable".into();
        assert!(!now.valid());
    }

    #[test]
    fn live_handle_proof_is_lost_across_restart() {
        let id = resource(crate::platform::linux::list_interfaces().unwrap()[0].index).unwrap();
        let (identity, _, handle) = Identity::capture(&id, crate::BackendKind::Fake).unwrap();
        assert_eq!(
            identity.status(Some(&handle)).unwrap(),
            Some(ResourceStatus::Same)
        );
        assert_eq!(identity.status(None).unwrap(), None);
        assert_eq!(
            identity.status(Some(&File::open("/").unwrap())).unwrap(),
            Some(ResourceStatus::Replaced)
        );
        assert!(
            identity
                .validate(&resource(if identity.ifindex == 1 { 2 } else { 1 }).unwrap())
                .is_err()
        );
    }
}
