use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::detect::{self, MAX_CONFIG_BYTES, ResolvConfState};
use super::stamp::FileStamp;
use crate::capability::{BackendKind, Capabilities, ResourceBinding};
use crate::config::{DnsConfig, DnsScope};
use crate::error::{Error, Result};
use crate::interface::InterfaceInfo;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::text_config::{build_resolv_conf_content, parse_resolv_conf_content};
use crate::platform::unix::ResourceMapper;
use crate::platform::{Backend, PlatformSnapshot, SnapshotData};
use crate::watch::{WatchCallback, WatchHandle};

/// Replace just the libc DNS inputs. Preserve comments, options, sortlist,
/// and other directives byte-for-byte, including non-UTF8 comments.
fn overlay(current: &[u8], plan: &NormalizedConfig) -> Vec<u8> {
    let mut bytes = build_resolv_conf_content(plan);
    for line in current.split_inclusive(|&b| b == b'\n') {
        let directive = line
            .trim_ascii_start()
            .split(|b| b.is_ascii_whitespace())
            .next()
            .unwrap_or_default();
        if !matches!(directive, b"nameserver" | b"search" | b"domain") {
            bytes.extend_from_slice(line);
        }
    }
    bytes
}

pub(crate) trait DirectPolicy: Send + Sync {
    fn check_usable(&self, path: &Path) -> Result<()>;
    fn metadata(&self, file: &std::fs::File) -> Result<DirectFileMetadata>;
    fn write(
        &self,
        path: &Path,
        content: &[u8],
        metadata: Option<&DirectFileMetadata>,
        restore_modified_time: bool,
        verify_expected: &dyn Fn() -> Result<()>,
    ) -> Result<std::fs::File>;
    fn metadata_equivalent(
        &self,
        left: Option<&DirectFileMetadata>,
        right: Option<&DirectFileMetadata>,
    ) -> bool;
    fn mutation_metadata_preserved(
        &self,
        before: Option<&DirectFileMetadata>,
        after: Option<&DirectFileMetadata>,
    ) -> bool;
    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>>;
    fn validate_plan(&self, plan: &NormalizedConfig) -> Result<()>;
    fn resource(&self) -> &ResourceId;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirectFileMetadata {
    pub(crate) mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<FileOwner>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) flags: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) links: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) modified: Option<FileTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileOwner {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileTime {
    pub(crate) seconds: i64,
    pub(crate) nanoseconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectSnapshot {
    stamp: Option<FileStamp>,
    pub(crate) content: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) metadata: Option<DirectFileMetadata>,
}

impl DirectSnapshot {
    pub(crate) fn validate(&self) -> Result<()> {
        let valid = self.stamp.as_ref().is_none_or(FileStamp::valid)
            && self.stamp.is_some() == self.content.is_some()
            && match (&self.content, &self.metadata) {
                (None, None) => true,
                (Some(_), Some(metadata)) => metadata
                    .modified
                    .as_ref()
                    .is_none_or(|time| time.nanoseconds < 1_000_000_000),
                _ => false,
            };
        if valid {
            Ok(())
        } else {
            Err(Error::JournalCorrupt(
                "resolver file snapshot has inconsistent content or metadata".to_string(),
            ))
        }
    }
}

pub(crate) struct DirectResolvConf {
    path: PathBuf,
    resource: ResourceId,
    caps: Capabilities,
    policy: Box<dyn DirectPolicy>,
}

impl DirectResolvConf {
    pub(crate) fn new(path: PathBuf, policy: Box<dyn DirectPolicy>) -> Self {
        Self {
            path,
            resource: policy.resource().clone(),
            caps: capabilities(),
            policy,
        }
    }

    fn read_current(&self) -> Result<DirectSnapshot> {
        use std::io::Read;
        self.policy.check_usable(&self.path)?;
        let mut file: std::fs::File = match rustix::fs::open(
            &self.path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(file) => file.into(),
            Err(rustix::io::Errno::NOENT) => {
                return Ok(DirectSnapshot {
                    stamp: None,
                    content: None,
                    metadata: None,
                });
            }
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        let before = file.metadata()?;
        if !before.is_file() {
            return Err(Error::UnsafeFilesystem(
                "resolver configuration is not a regular file".to_string(),
            ));
        }
        let metadata = self.policy.metadata(&file)?;
        let mut content = Vec::new();
        Read::by_ref(&mut file)
            .take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut content)?;
        if content.len() > MAX_CONFIG_BYTES {
            return Err(Error::unsupported(
                self.kind(),
                "resolver configuration exceeds the storage budget",
            ));
        }
        let after = file.metadata()?;
        if before.len() != after.len()
            || FileStamp::from(&before) != FileStamp::from(&after)
            || FileStamp::from(&after) != FileStamp::from(&std::fs::symlink_metadata(&self.path)?)
            || metadata != self.policy.metadata(&file)?
        {
            return Err(Error::ResourcePlatform {
                backend: self.kind(),
                resource: self.resource.clone(),
                message: "resolver configuration changed during capture".to_string(),
            });
        }
        Ok(DirectSnapshot {
            stamp: Some(FileStamp::from(&after)),
            content: Some(content),
            metadata: Some(metadata),
        })
    }

    fn apply_snapshot(&self, current: &DirectSnapshot, desired: &[u8]) -> Result<DirectSnapshot> {
        let published = self.write_content(desired, current, false, current)?;
        let observed = self.read_current()?;
        let preserved = observed.stamp == Some(FileStamp::from(&published.metadata()?))
            && observed.content.as_deref() == Some(desired)
            && self
                .policy
                .mutation_metadata_preserved(current.metadata.as_ref(), observed.metadata.as_ref());
        if !preserved {
            let detail = if observed.content.as_deref() == Some(desired) {
                "resolv.conf metadata changed before write verification completed"
            } else {
                "resolv.conf changed before write verification completed"
            };
            return Err(Error::ResourcePlatform {
                backend: BackendKind::ResolvConfFile,
                resource: self.resource.clone(),
                message: detail.to_string(),
            });
        }
        Ok(observed)
    }

    fn verify_expected(&self, expected: &DirectSnapshot) -> Result<()> {
        if self.read_current()? != *expected {
            return Err(Error::ExternalModification {
                resource: self.resource.clone(),
                detail: "resolv.conf changed before publication".to_string(),
            });
        }
        Ok(())
    }

    fn write_content(
        &self,
        content: &[u8],
        snapshot: &DirectSnapshot,
        restore_modified_time: bool,
        expected: &DirectSnapshot,
    ) -> Result<std::fs::File> {
        self.policy.check_usable(&self.path)?;
        self.policy.write(
            &self.path,
            content,
            snapshot.metadata.as_ref(),
            restore_modified_time,
            &|| self.verify_expected(expected),
        )
    }

    fn to_platform(&self, snapshot: DirectSnapshot) -> PlatformSnapshot {
        PlatformSnapshot::new(
            BackendKind::ResolvConfFile,
            self.resource.clone(),
            SnapshotData::ResolvConfFile(snapshot),
        )
    }

    fn from_platform(snapshot: &PlatformSnapshot) -> Result<&DirectSnapshot> {
        match &snapshot.data {
            SnapshotData::ResolvConfFile(data) => {
                data.validate()?;
                Ok(data)
            }
            _ => Err(Error::JournalCorrupt(
                "resolv.conf snapshot has the wrong backend data".to_string(),
            )),
        }
    }

    fn remove_current(&self) -> Result<()> {
        self.policy.check_usable(&self.path)?;
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                if let Some(parent) = self.path.parent() {
                    crate::fsutil::fsync_dir(parent)?;
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(BackendKind::ResolvConfFile)
        .with_read(true)
        .with_global_dns(true)
        .with_per_interface_dns(false)
        .with_search_domains(true)
        .with_split_dns(false)
        .with_watch(true)
        .with_cache_flush(false)
        .with_ownership_identity(crate::OwnershipIdentity::Durable)
        .with_resource_binding(ResourceBinding::PreflightOnly)
}

impl Backend for DirectResolvConf {
    fn kind(&self) -> BackendKind {
        BackendKind::ResolvConfFile
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn current_capabilities(&self) -> Result<Capabilities> {
        self.policy.check_usable(&self.path)?;
        Ok(self.capabilities())
    }

    fn primary_resource(&self, scope: &DnsScope) -> Result<ResourceId> {
        match scope {
            DnsScope::Global => Ok(self.resource.clone()),
            DnsScope::Interface(_) => Err(Error::unsupported(
                BackendKind::ResolvConfFile,
                "per-interface DNS is not representable in /etc/resolv.conf",
            )),
        }
    }

    fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        self.policy.list_interfaces()
    }

    fn resource_status(
        &self,
        identity: &crate::platform::ResourceIdentity,
    ) -> Result<crate::platform::ResourceStatus> {
        if identity.backend != self.kind()
            || identity.resource != self.resource
            || !matches!(identity.data, crate::platform::IdentityData::Untracked)
        {
            return Err(Error::JournalCorrupt(
                "resolver identity does not name this backend's file resource".to_string(),
            ));
        }
        Ok(crate::platform::ResourceStatus::Same)
    }

    fn capture(&self, _resource: &ResourceId) -> Result<PlatformSnapshot> {
        Ok(self.to_platform(self.read_current()?))
    }

    fn apply_bound(
        &self,
        identity: &crate::platform::ResourceIdentity,
        expected: &PlatformSnapshot,
        plan: &NormalizedConfig,
    ) -> crate::platform::MutationAttempt {
        let preparation = (|| {
            self.resource_status(identity)?;
            if expected.resource != self.resource || expected.backend != self.kind() {
                return Err(Error::JournalCorrupt(
                    "resolver snapshot targets a different resource".to_string(),
                ));
            }
            let expected = Self::from_platform(expected)?;
            self.verify_expected(expected)?;
            let desired = overlay(expected.content.as_deref().unwrap_or_default(), plan);
            if desired.len() > MAX_CONFIG_BYTES {
                return Err(Error::unsupported(
                    self.kind(),
                    "resolver configuration exceeds the storage budget",
                ));
            }
            // Removing directives can move a preserved ownership marker into the header.
            if detect::classify_parts(None, Some(&desired)) != ResolvConfState::Unmanaged {
                return Err(Error::unsupported(
                    self.kind(),
                    "the resulting resolver configuration would appear managed by another service",
                ));
            }
            Ok((expected, desired))
        })();
        match preparation {
            Ok((expected, desired)) => match self.apply_snapshot(expected, &desired) {
                Ok(snapshot) => crate::platform::MutationAttempt::Performed {
                    produced: Some(self.to_platform(snapshot)),
                },
                Err(error) => crate::platform::MutationAttempt::from_apply_result(Err(error)),
            },
            Err(error) => crate::platform::MutationAttempt::Rejected { error },
        }
    }

    fn restore_bound(
        &self,
        identity: &crate::platform::ResourceIdentity,
        expected: &PlatformSnapshot,
        target: &PlatformSnapshot,
    ) -> crate::platform::MutationAttempt {
        let preparation = (|| {
            self.resource_status(identity)?;
            if [expected, target]
                .iter()
                .any(|s| s.resource != self.resource || s.backend != self.kind())
            {
                return Err(Error::JournalCorrupt(
                    "resolver snapshot targets a different resource".to_string(),
                ));
            }
            let expected = Self::from_platform(expected)?;
            let target = Self::from_platform(target)?;
            self.verify_expected(expected)?;
            Ok((expected, target))
        })();
        match preparation {
            Ok((expected, target)) => {
                let result = (|| {
                    if let Some(content) = target.content.as_deref() {
                        let file = self.write_content(content, target, true, expected)?;
                        let mut restored = target.clone();
                        restored.stamp = Some(FileStamp::from(&file.metadata()?));
                        Ok(Some(self.to_platform(restored)))
                    } else {
                        self.verify_expected(expected)?;
                        self.remove_current()?;
                        Ok(None)
                    }
                })();
                match result {
                    Ok(produced) => crate::platform::MutationAttempt::Performed { produced },
                    Err(error) => crate::platform::MutationAttempt::Indeterminate {
                        error,
                        produced: None,
                    },
                }
            }
            Err(error) => crate::platform::MutationAttempt::Rejected { error },
        }
    }

    fn proves_current(&self, proof: &PlatformSnapshot, current: &PlatformSnapshot) -> bool {
        proof == current
    }

    fn equivalent(&self, a: &PlatformSnapshot, b: &PlatformSnapshot) -> bool {
        match (Self::from_platform(a), Self::from_platform(b)) {
            (Ok(a), Ok(b)) => {
                a.content == b.content
                    && self
                        .policy
                        .metadata_equivalent(a.metadata.as_ref(), b.metadata.as_ref())
            }
            _ => false,
        }
    }

    fn matches_desired(&self, snapshot: &PlatformSnapshot, plan: &NormalizedConfig) -> bool {
        let Ok(current) = Self::from_platform(snapshot) else {
            return false;
        };
        current
            .content
            .as_deref()
            .is_some_and(|bytes| bytes == overlay(bytes, plan))
    }

    fn validate_plan(&self, intent: &DnsConfig, _: &Capabilities) -> Result<()> {
        self.policy.validate_plan(&intent.policy)
    }

    fn snapshot(&self, scope: &DnsScope) -> Result<DnsConfig> {
        let snapshot = &self.primary_snapshot(scope)?;
        let snapshot = Self::from_platform(snapshot)?;
        let Some(bytes) = snapshot.content.as_deref() else {
            return Ok(DnsConfig::from_parts(
                scope.clone(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ));
        };
        let live = parse_resolv_conf_content(bytes)?;
        Ok(DnsConfig::from_parts(
            scope.clone(),
            live.nameservers,
            live.search,
            Vec::new(),
            None,
        ))
    }

    fn start_watch(&self, callback: WatchCallback) -> Result<WatchHandle> {
        let resource = self.resource.clone();
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf")
            .to_string();
        let mapper: ResourceMapper = Arc::new(move |path| {
            if path.file_name().and_then(|name| name.to_str()) == Some(file_name.as_str()) {
                Some(resource.clone())
            } else {
                None
            }
        });
        let parent = self
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/etc"));
        super::watch_directories(BackendKind::ResolvConfFile, &[parent], mapper, callback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::MutationAttempt;
    use std::sync::Mutex;

    struct MetadataChangingPolicy {
        resource: ResourceId,
        mode: Mutex<u32>,
    }

    impl DirectPolicy for MetadataChangingPolicy {
        fn check_usable(&self, _path: &Path) -> Result<()> {
            Ok(())
        }

        fn metadata(&self, _file: &std::fs::File) -> Result<DirectFileMetadata> {
            Ok(DirectFileMetadata {
                mode: *self.mode.lock().unwrap(),
                owner: None,
                flags: None,
                links: None,
                modified: None,
            })
        }

        fn write(
            &self,
            path: &Path,
            content: &[u8],
            _metadata: Option<&DirectFileMetadata>,
            _restore_modified_time: bool,
            verify_expected: &dyn Fn() -> Result<()>,
        ) -> Result<std::fs::File> {
            verify_expected()?;
            std::fs::write(path, content)?;
            *self.mode.lock().unwrap() = 0o600;
            Ok(std::fs::File::open(path)?)
        }

        fn metadata_equivalent(
            &self,
            _left: Option<&DirectFileMetadata>,
            _right: Option<&DirectFileMetadata>,
        ) -> bool {
            true
        }

        fn mutation_metadata_preserved(
            &self,
            _before: Option<&DirectFileMetadata>,
            _after: Option<&DirectFileMetadata>,
        ) -> bool {
            false
        }

        fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>> {
            Ok(Vec::new())
        }

        fn validate_plan(&self, _plan: &NormalizedConfig) -> Result<()> {
            Ok(())
        }

        fn resource(&self) -> &ResourceId {
            &self.resource
        }
    }

    #[test]
    fn overlay_preserves_unrelated_directives_and_is_idempotent() {
        let original = b"# note\n  nameserver 192.0.2.1\ndomain old.test\noptions ndots:3 timeout:1\nsortlist 10.0.0.0\n# \xff";
        let plan = NormalizedConfig {
            nameservers: vec!["192.0.2.2".parse().unwrap()],
            ..Default::default()
        };
        let applied = overlay(original, &plan);
        assert_eq!(
            applied,
            b"nameserver 192.0.2.2\n# note\noptions ndots:3 timeout:1\nsortlist 10.0.0.0\n# \xff"
        );
        assert_eq!(applied, overlay(&applied, &plan));
    }

    fn apply_to_file(path: &Path) -> MutationAttempt {
        let resource = ResourceId::new("unix:resolv-conf").unwrap();
        let backend = DirectResolvConf::new(
            path.to_owned(),
            Box::new(MetadataChangingPolicy {
                resource: resource.clone(),
                mode: Mutex::new(0o100644),
            }),
        );
        let plan = NormalizedConfig {
            nameservers: vec!["192.0.2.20".parse().unwrap()],
            ..NormalizedConfig::default()
        };
        let current = backend.observe(&resource).unwrap();
        backend.apply_bound(&current.identity, &current.snapshot, &plan)
    }

    #[rstest::rstest]
    #[case::size_limit(vec![b'#'; MAX_CONFIG_BYTES])]
    #[case::owner_marker(b"nameserver 192.0.2.1\nsearch old.test\n#\n#\n#\n# Do not edit\n".to_vec())]
    fn unreadable_overlay_is_rejected_before_publication(#[case] original: Vec<u8>) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        std::fs::write(&path, &original).unwrap();
        assert_eq!(detect::classify(&path), ResolvConfState::Unmanaged);
        assert!(matches!(
            apply_to_file(&path),
            MutationAttempt::Rejected {
                error: Error::Unsupported { .. }
            }
        ));
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[test]
    fn metadata_mismatch_after_commit_is_indeterminate() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        std::fs::write(&path, b"nameserver 192.0.2.10\n").unwrap();
        assert!(matches!(
            apply_to_file(&path),
            MutationAttempt::Indeterminate {
                error: Error::ResourcePlatform { .. },
                ..
            }
        ));
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "nameserver 192.0.2.20\n"
        );
    }
}
