use parking_lot::Mutex;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, LazyLock, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ConflictReason, Error, Result};
use crate::fsutil::{ensure_private_dir, private_error};

/// A native target such as `linux:link:ifindex:7`. Persistent targets have
/// an inter-process lock and a journal. Native sessions manage their own keys.
/// A resource ID denotes a selector whose underlying object can be replaced.
/// Backends check native identity separately. IDs use lowercase ASCII segments
/// separated by colons and a bounded label plus a stable hash for filenames.
/// Obtain IDs from [`crate::Lease::resources`] or [`crate::RecoveryOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(Arc<str>);

impl ResourceId {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        validate_resource_id(&value)?;
        Ok(Self(value.into()))
    }

    /// The canonical string form, e.g. `linux:link:ifindex:7`.
    ///
    /// Suitable as a current-process map key or for logging. Backend-specific
    /// lifetime rules determine whether it remains meaningful after restart.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Bounded filename label. Callers append the full resource's stable hash
    /// for uniqueness, including on case-insensitive filesystems.
    pub(crate) fn slug(&self) -> String {
        self.0[..self.0.len().min(128)].replace(':', "+")
    }

    /// Stable content hash of this id. It covers the id only, never the
    /// lock namespace, so every manager sharing a lock directory contends
    /// on the same file.
    pub(crate) fn stable_hash(&self) -> String {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, self.0.as_bytes())
            .simple()
            .to_string()
    }
}

fn validate_resource_id(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::invalid_config("resource id must not be empty"));
    }
    for c in value.chars() {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '-' | '_' | '.')) {
            return Err(Error::invalid_config(format_args!(
                "resource id {value:?} contains invalid character {c:?}"
            )));
        }
    }
    if value.split(':').any(str::is_empty) {
        return Err(Error::invalid_config(format_args!(
            "resource id {value:?} contains an empty segment"
        )));
    }
    Ok(())
}

impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ResourceId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        ResourceId::new(s)
    }
}

impl TryFrom<String> for ResourceId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        ResourceId::new(value)
    }
}

impl Serialize for ResourceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ResourceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        validate_resource_id(&raw).map_err(serde::de::Error::custom)?;
        Ok(Self(raw.into()))
    }
}

const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// One lockable OS resource inside one ownership universe. The namespace
/// identifies the mutated state (the global OS for real backends, one
/// simulated instance per test fake); exclusion applies exactly when both
/// match, independent of journal storage configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RegistryKey {
    namespace: Arc<str>,
    resource: ResourceId,
}

/// Namespace for real operating-system resources: globally authoritative.
pub(crate) const GLOBAL_LOCK_NAMESPACE: &str = "osdns:global-os";

static HELD: LazyLock<Mutex<HashSet<RegistryKey>>> = LazyLock::new(Mutex::default);

/// Exclusive inter-process locks over DNS resources. The lock directory is
/// independent of journal storage, so managers with different state
/// directories still exclude each other on the same resource.
#[derive(Debug)]
pub(crate) struct ResourceLockManager {
    lock_dir: PathBuf,
    lock_timeout: Duration,
    namespace: Arc<str>,
    directory: OnceLock<private_fs::PrivateDir>,
}

impl ResourceLockManager {
    pub(crate) fn new(lock_dir: PathBuf, lock_timeout: Duration) -> Self {
        Self::with_namespace(lock_dir, lock_timeout, GLOBAL_LOCK_NAMESPACE)
    }

    pub(crate) fn with_namespace(
        lock_dir: PathBuf,
        lock_timeout: Duration,
        namespace: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            lock_dir,
            lock_timeout,
            namespace: namespace.into(),
            directory: OnceLock::new(),
        }
    }

    pub(crate) fn ensure_dir(&self) -> Result<()> {
        if self.directory.get().is_none() {
            let directory = ensure_private_dir(&self.lock_dir)?;
            let _ = self.directory.set(directory);
        }
        Ok(())
    }

    pub(crate) fn acquire(&self, resource: &ResourceId) -> Result<ResourceLock> {
        self.lock(resource, true)?.ok_or_else(|| Error::Conflict {
            resource: resource.clone(),
            reason: ConflictReason::AlreadyLeasedInProcess,
        })
    }

    /// Sort the set before taking locks. A failed collection drops every
    /// guard already acquired in this call.
    pub(crate) fn acquire_all(&self, resources: &[ResourceId]) -> Result<Vec<ResourceLock>> {
        let mut sorted: Vec<_> = resources.iter().collect();
        sorted.sort_unstable();
        sorted.dedup();
        sorted.into_iter().map(|id| self.acquire(id)).collect()
    }

    pub(crate) fn try_acquire(&self, resource: &ResourceId) -> Result<Option<ResourceLock>> {
        self.lock(resource, false)
    }

    fn lock(&self, resource: &ResourceId, wait: bool) -> Result<Option<ResourceLock>> {
        self.ensure_dir()?;
        let key = RegistryKey {
            namespace: self.namespace.clone(),
            resource: resource.clone(),
        };
        let file = self.open_lock_file(resource)?;
        let start = Instant::now();
        loop {
            if HELD.lock().contains(&key) {
                return Ok(None);
            }
            match file.try_lock() {
                Ok(()) => {
                    // Recheck atomically after taking the native lock. Managers
                    // sharing a simulated OS may have different lock directories.
                    if !HELD.lock().insert(key.clone()) {
                        file.unlock()?;
                        return Ok(None);
                    }
                    return Ok(Some(ResourceLock {
                        file,
                        key,
                        #[cfg(unix)]
                        pid: std::process::id(),
                    }));
                }
                Err(std::fs::TryLockError::WouldBlock) if !wait => return Ok(None),
                Err(std::fs::TryLockError::WouldBlock) => {
                    let remaining = self.lock_timeout.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        return Err(Error::Timeout {
                            resource: resource.clone(),
                            operation: "acquiring the resource lock".into(),
                        });
                    }
                    thread::sleep(LOCK_POLL_INTERVAL.min(remaining));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }

    fn open_lock_file(&self, resource: &ResourceId) -> Result<File> {
        // The name excludes the ownership namespace so every manager
        // sharing this directory contends on the same file.
        let name = format!("{}-{}.lock", resource.slug(), resource.stable_hash());
        let private = self
            .directory
            .get()
            .expect("lock directory initialized")
            .open_file_with(
                &name,
                private_fs::OpenOptions {
                    access: private_fs::FileAccess::ReadWrite,
                    creation: private_fs::FileCreation::OpenOrCreate,
                    ..Default::default()
                },
            )
            .map_err(private_error)?;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        let file = {
            use std::os::fd::AsFd;
            File::from(private.as_fd().try_clone_to_owned()?)
        };
        #[cfg(windows)]
        let file = {
            use std::os::windows::io::AsHandle;
            File::from(private.as_handle().try_clone_to_owned()?)
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            windows
        )))]
        {
            let _ = private;
            Err(Error::unsupported_platform())
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            windows
        ))]
        Ok(file)
    }
}

/// A held exclusive lock over one resource. Released on drop.
#[derive(Debug)]
pub(crate) struct ResourceLock {
    file: File,
    key: RegistryKey,
    #[cfg(unix)]
    pid: u32,
}

impl ResourceLock {
    pub(crate) fn resource(&self) -> &ResourceId {
        &self.key.resource
    }
}

impl Drop for ResourceLock {
    fn drop(&mut self) {
        // A concurrent fork may keep the open file description alive until
        // exec. Closing our descriptor alone would delay flock release. An
        // inherited guard must never unlock the parent's lease.
        #[cfg(unix)]
        if self.pid != std::process::id() {
            return;
        }
        if let Err(_error) = self.file.unlock() {
            osdns_warn!(resource = %self.key.resource, error = %_error, "resource unlock failed");
        }
        HELD.lock().remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    #[test]
    fn releasing_a_lock_is_independent_of_forked_descriptor_lifetime() {
        let root = tempfile::tempdir().unwrap();
        let locks = ResourceLockManager::new(root.path().join("locks"), Duration::from_secs(1));
        let id = ResourceId::new("fake:fork-test").unwrap();
        let held = locks.acquire(&id).unwrap();
        // A simultaneous fork inherits a duplicate until the child's exec.
        let inherited = held.file.try_clone().unwrap();
        assert!(locks.try_acquire(&id).unwrap().is_none());
        drop(held);
        assert!(locks.try_acquire(&id).unwrap().is_some());
        drop(inherited);
    }

    #[test]
    fn slugs_and_hashes_are_collision_free() {
        // Ids differing only in separator placement must never share a
        // lock file.
        let a = ResourceId::new("fake:a_b").unwrap();
        let b = ResourceId::new("fake:a:b").unwrap();
        assert_ne!(a.slug(), b.slug());
        assert_ne!(a.stable_hash(), b.stable_hash());
        assert_ne!(
            format!("{}-{}.lock", a.slug(), a.stable_hash()),
            format!("{}-{}.lock", b.slug(), b.stable_hash())
        );
    }

    #[test]
    fn windows_guid_resources_slug_without_collisions() {
        let a = ResourceId::new("windows:interface:11111111-2222-3333-4444-555555555555").unwrap();
        let b = ResourceId::new("windows:interface:11111111-2222-3333-4444-555555555556").unwrap();
        assert_ne!(a.stable_hash(), b.stable_hash());
    }
}
