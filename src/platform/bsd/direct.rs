use std::fs::{File, FileTimes};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomic_write_file::unix::OpenOptionsExt;
use nix::errno::Errno;
use nix::libc;
use nix::sys::stat::{SFlag, fstat};

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::bsd;
use crate::platform::unix::detect::{self, ResolvConfState};
use crate::platform::unix::direct::{
    DirectFileMetadata, DirectPolicy, DirectResolvConf, FileOwner, FileTime,
};

struct BsdDirectPolicy {
    resource: ResourceId,
}

impl BsdDirectPolicy {
    fn new() -> Self {
        Self {
            resource: ResourceId::new(format!("{}:resolv-conf", std::env::consts::OS))
                .expect("valid resource"),
        }
    }
}

impl DirectPolicy for BsdDirectPolicy {
    fn check_usable(&self, path: &Path) -> Result<()> {
        if path == Path::new(detect::RESOLV_CONF_PATH) {
            detect::allow_direct()?;
        }
        match detect::classify(path) {
            ResolvConfState::Missing => Ok(()),
            ResolvConfState::Unmanaged => self.reject_protected_metadata(path),
            ResolvConfState::OpenResolv => Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "/etc/resolv.conf is managed by openresolv",
            )),
            ResolvConfState::Foreign => Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "/etc/resolv.conf is managed by another DNS configuration system",
            )),
        }
    }

    fn metadata(&self, file: &File) -> Result<DirectFileMetadata> {
        let stat = fstat(file).map_err(io::Error::from)?;
        if SFlag::from_bits_truncate(stat.st_mode) != SFlag::S_IFREG || stat.st_nlink != 1 {
            return Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "/etc/resolv.conf must be a single-link regular file",
            ));
        }
        #[cfg(target_os = "freebsd")]
        let nanoseconds = stat.st_mtime_nsec;
        #[cfg(target_os = "netbsd")]
        let nanoseconds = stat.st_mtimensec;
        let nanoseconds = u32::try_from(nanoseconds)
            .ok()
            .filter(|value| *value < 1_000_000_000 && stat.st_mtime >= 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid modification time")
            })?;
        #[allow(clippy::useless_conversion)]
        Ok(DirectFileMetadata {
            mode: stat.st_mode.into(),
            owner: Some(FileOwner {
                uid: stat.st_uid,
                gid: stat.st_gid,
            }),
            flags: Some(stat.st_flags.into()),
            links: Some(stat.st_nlink.into()),
            modified: Some(FileTime {
                seconds: stat.st_mtime.into(),
                nanoseconds,
            }),
        })
    }

    fn write(
        &self,
        path: &Path,
        content: &[u8],
        metadata: Option<&DirectFileMetadata>,
        restore_modified_time: bool,
        verify_expected: &dyn Fn() -> Result<()>,
    ) -> Result<std::fs::File> {
        if restore_modified_time
            && metadata.is_none_or(|metadata| {
                metadata.owner.is_none()
                    || metadata.flags.is_none()
                    || metadata.links.is_none()
                    || metadata.modified.is_none()
            })
        {
            return Err(Error::JournalCorrupt(
                "BSD resolv.conf journal record lacks required file metadata".to_string(),
            ));
        }
        self.reject_protected_metadata(path)?;
        let mut options = atomic_write_file::OpenOptions::new();
        options.preserve_mode(true).preserve_owner(true);
        options.mode(metadata.map(|metadata| metadata.mode).unwrap_or(0o644));
        let mut file = options.open(path)?;
        clear_file_flags(file.as_file())?;
        std::io::Write::write_all(&mut file, content)?;
        if restore_modified_time
            && let Some(time) = metadata.and_then(|metadata| metadata.modified.as_ref())
        {
            file.as_file()
                .set_times(FileTimes::new().set_modified(system_time_value(time)?))?;
        }
        file.sync_all()?;
        let committed_file = file.as_file().try_clone()?;
        verify_expected()?;
        file.commit()?;
        // Only the staging file may have its flags cleared. Preserve any
        // external change made to the published object, even during commit.
        self.reject_protected_file(&committed_file)?;
        Ok(committed_file)
    }

    fn metadata_equivalent(
        &self,
        left: Option<&DirectFileMetadata>,
        right: Option<&DirectFileMetadata>,
    ) -> bool {
        left == right
    }

    fn mutation_metadata_preserved(
        &self,
        before: Option<&DirectFileMetadata>,
        after: Option<&DirectFileMetadata>,
    ) -> bool {
        let Some(before) = before else {
            return true;
        };
        let Some(after) = after else {
            return false;
        };
        before.mode == after.mode
            && before.owner == after.owner
            && before.flags == after.flags
            && before.links == after.links
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        bsd::list_interfaces()
    }

    fn validate_plan(&self, plan: &NormalizedConfig) -> Result<()> {
        bsd::validate_resolver_limits(plan)
    }

    fn resource(&self) -> &ResourceId {
        &self.resource
    }
}

fn clear_file_flags(file: &File) -> Result<()> {
    Errno::result(unsafe { libc::fchflags(file.as_raw_fd(), 0) }).map_err(io::Error::from)?;
    Ok(())
}

impl BsdDirectPolicy {
    fn reject_protected_metadata(&self, path: &Path) -> Result<()> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        self.reject_protected_file(&file)
    }

    fn reject_protected_file(&self, file: &File) -> Result<()> {
        let stat = fstat(file).map_err(io::Error::from)?;
        if stat.st_flags != 0 {
            return Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "refusing to replace /etc/resolv.conf while BSD file flags are set",
            ));
        }
        if has_extended_attributes(file)? {
            return Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "refusing to replace /etc/resolv.conf with ACLs or extended attributes",
            ));
        }
        if stat.st_nlink != 1 {
            return Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "refusing to replace a multiply-linked /etc/resolv.conf",
            ));
        }
        Ok(())
    }
}

fn has_extended_attributes(file: &File) -> Result<bool> {
    for namespace in [libc::EXTATTR_NAMESPACE_USER, libc::EXTATTR_NAMESPACE_SYSTEM] {
        let size =
            unsafe { libc::extattr_list_fd(file.as_raw_fd(), namespace, std::ptr::null_mut(), 0) };
        match Errno::result(size) {
            Ok(size) if size > 0 => return Ok(true),
            Ok(_) => {}
            Err(error) if [Errno::ENOTSUP, Errno::EOPNOTSUPP, Errno::ENOATTR].contains(&error) => {}
            Err(error) => return Err(io::Error::from(error).into()),
        }
    }
    Ok(false)
}

fn system_time_value(time: &FileTime) -> Result<SystemTime> {
    if time.seconds >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::new(time.seconds as u64, time.nanoseconds))
            .ok_or_else(|| {
                Error::JournalCorrupt("resolv.conf timestamp is out of range".to_string())
            })
    } else {
        let seconds = time.seconds.unsigned_abs();
        let duration = Duration::new(seconds, 0)
            .checked_sub(Duration::from_nanos(time.nanoseconds as u64))
            .ok_or_else(|| {
                Error::JournalCorrupt("resolv.conf timestamp is out of range".to_string())
            })?;
        UNIX_EPOCH.checked_sub(duration).ok_or_else(|| {
            Error::JournalCorrupt("resolv.conf timestamp is out of range".to_string())
        })
    }
}

pub(crate) fn new() -> DirectResolvConf {
    DirectResolvConf::new(
        PathBuf::from(detect::RESOLV_CONF_PATH),
        Box::new(BsdDirectPolicy::new()),
    )
}
