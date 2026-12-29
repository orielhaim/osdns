use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::fsutil::{ensure_private_dir, private_error};
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::{IdentityData, PlatformSnapshot, ResourceIdentity, SnapshotData};

/// Current journal schema. Records with any other version are rejected
/// (fail-closed) rather than guessed at.
pub(crate) const SCHEMA_VERSION: u32 = 5;
// A symmetric storage budget, including preserved native fields.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct JournalEnvelope {
    schema_version: u32,
}

/// The phase a journal record reached before its writer stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Phase {
    /// The transaction persisted its intent but the mutation has not been
    /// verified (it may or may not have taken effect).
    Prepared,
    /// The mutation was applied and verified by read-back.
    Applied,
}

/// One durable transaction record: what the resource looked like before, what
/// we intended to apply, and (once known) what we actually applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JournalRecord {
    pub(crate) schema_version: u32,
    pub(crate) owner: String,
    pub(crate) lease_id: Uuid,
    pub(crate) resource: ResourceId,
    pub(crate) backend: BackendKind,
    pub(crate) identity: ResourceIdentity,
    pub(crate) phase: Phase,
    pub(crate) before: PlatformSnapshot,
    pub(crate) desired: NormalizedConfig,
    /// In Applied, the verified mutation. In Prepared, optional recovery
    /// evidence from a prior or incomplete mutation, never proof that `desired`
    /// was verified. Only successfully published evidence survives a crash.
    pub(crate) applied: Option<PlatformSnapshot>,
}

fn record_file_name(lease_id: &Uuid, resource: &ResourceId) -> String {
    format!(
        "{}-{}-{}.json",
        lease_id.simple(),
        resource.slug(),
        resource.stable_hash()
    )
}

fn publication_error(error: private_fs::Error) -> Error {
    match error {
        private_fs::Error::AtomicCommit {
            may_have_published,
            source,
        } => Error::JournalPublication {
            may_have_published,
            source: *source,
        },
        error => private_error(error),
    }
}

/// Durable store of journal records, one file per (lease, resource).
///
/// Writes are atomic and fsynced. Readers reject incompatible versions from
/// the minimal envelope, then deserialize and validate the current schema.
#[derive(Debug)]
pub(crate) struct JournalStore {
    dir: PathBuf,
    handle: OnceLock<private_fs::PrivateDir>,
    #[cfg(feature = "test-util")]
    fail_writes: std::sync::atomic::AtomicBool,
    #[cfg(feature = "test-util")]
    fail_writes_skip: std::sync::atomic::AtomicU32,
    #[cfg(feature = "test-util")]
    fail_removes: std::sync::atomic::AtomicBool,
    #[cfg(feature = "test-util")]
    fail_after_io: std::sync::atomic::AtomicBool,
}

impl JournalStore {
    #[cfg(feature = "test-util")]
    pub(crate) fn open(dir: PathBuf) -> Result<Self> {
        let store = Self::new(dir);
        store.directory()?;
        Ok(store)
    }

    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            handle: OnceLock::new(),
            #[cfg(feature = "test-util")]
            fail_writes: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "test-util")]
            fail_writes_skip: std::sync::atomic::AtomicU32::new(0),
            #[cfg(feature = "test-util")]
            fail_removes: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "test-util")]
            fail_after_io: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn directory(&self) -> Result<&private_fs::PrivateDir> {
        if let Some(handle) = self.handle.get() {
            return Ok(handle);
        }
        let handle = ensure_private_dir(&self.dir)?;
        let _ = self.handle.set(handle);
        Ok(self.handle.get().expect("directory initialized"))
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn set_fail_writes(&self, fail: bool) {
        self.fail_writes
            .store(fail, std::sync::atomic::Ordering::SeqCst);
        if !fail {
            self.fail_writes_skip
                .store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn set_fail_writes_after(&self, skip: u32) {
        self.fail_writes_skip
            .store(skip, std::sync::atomic::Ordering::SeqCst);
        self.fail_writes
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn set_fail_removes(&self, fail: bool) {
        self.fail_removes
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn set_fail_after_io(&self, fail: bool) {
        self.fail_after_io
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn write(&self, record: &JournalRecord) -> Result<()> {
        #[cfg(feature = "test-util")]
        if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
            let skip = self
                .fail_writes_skip
                .load(std::sync::atomic::Ordering::SeqCst);
            if skip > 0 {
                self.fail_writes_skip
                    .store(skip - 1, std::sync::atomic::Ordering::SeqCst);
            } else {
                return Err(Error::platform(
                    record.backend,
                    format_args!("injected journal write failure"),
                ));
            }
        }
        let bytes = serde_json::to_vec(record).map_err(|e| {
            Error::platform(
                record.backend,
                format_args!("journal record serialization failed: {e}"),
            )
        })?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(Error::JournalCorrupt(
                "journal record exceeds the 16 MiB storage budget".to_string(),
            ));
        }
        self.directory()?
            .write_atomic_durable(record_file_name(&record.lease_id, &record.resource), &bytes)
            .map_err(publication_error)?;
        #[cfg(feature = "test-util")]
        if self.fail_after_io.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::JournalPublication {
                may_have_published: true,
                source: private_fs::Error::Io(std::io::Error::other(
                    "injected post-publication failure",
                )),
            });
        }
        Ok(())
    }

    pub(crate) fn remove(&self, lease_id: &Uuid, resource: &ResourceId) -> Result<()> {
        #[cfg(feature = "test-util")]
        if self.fail_removes.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::platform(
                BackendKind::Fake,
                "injected journal removal failure",
            ));
        }
        let directory = self.directory()?;
        match directory.remove_file(
            record_file_name(lease_id, resource),
            private_fs::Durability::Full,
        ) {
            Ok(()) => {}
            Err(private_fs::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                // Absence can follow a removal whose directory flush failed.
                directory
                    .sync_all()
                    .map_err(|source| Error::JournalRemoval {
                        may_have_removed: true,
                        source,
                    })?;
            }
            Err(private_fs::Error::Removal {
                may_have_removed,
                source,
            }) => {
                return Err(Error::JournalRemoval {
                    may_have_removed,
                    source: *source,
                });
            }
            Err(error) => return Err(private_error(error)),
        }
        #[cfg(feature = "test-util")]
        if self.fail_after_io.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::JournalRemoval {
                may_have_removed: true,
                source: private_fs::Error::Io(std::io::Error::other(
                    "injected post-cleanup failure",
                )),
            });
        }
        Ok(())
    }

    /// An OS-owned session needs no new durable storage. If the directory
    /// already exists, reject incompatible claims before touching the OS.
    pub(crate) fn check_existing(&self) -> Result<()> {
        self.records().map(drop)
    }

    fn read_named(&self, name: &std::ffi::OsStr) -> Result<Option<JournalRecord>> {
        let file = match self.directory()?.open_file(name) {
            Ok(file) => file,
            // An unrelated live lease can end between enumeration and open.
            Err(private_fs::Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(private_error(error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
        let path = self.dir.join(name);
        let record = decode_record(&path, &bytes)?;
        if name != record_file_name(&record.lease_id, &record.resource).as_str() {
            return Err(Error::JournalCorrupt(format!(
                "{}: filename does not match the lease and resource",
                path.display()
            )));
        }
        Ok(Some(record))
    }

    /// The initial scan identifies candidates only. A writer may have finalized,
    /// replaced or withdrawn the record before we acquired its lock.
    pub(crate) fn reread(&self, id: &Uuid, resource: &ResourceId) -> Result<Option<JournalRecord>> {
        let name = record_file_name(id, resource);
        let record = self.read_named(name.as_ref())?;
        if record
            .as_ref()
            .is_some_and(|r| &r.resource != resource || &r.lease_id != id)
        {
            return Err(Error::JournalCorrupt(
                "journal target changed during recovery".into(),
            ));
        }
        Ok(record)
    }

    pub(crate) fn records(&self) -> Result<Vec<JournalRecord>> {
        // A read-only recovery scan or a session-only manager needs no
        // journal directory. Once open, always use the retained handle.
        if self.handle.get().is_none() {
            match std::fs::symlink_metadata(&self.dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(error.into()),
                Ok(_) => {}
            }
        }
        let mut out = Vec::new();
        let mut claimed = std::collections::HashSet::new();
        for name in self.directory()?.entries().map_err(private_error)? {
            if Path::new(&name).extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(record) = self.read_named(&name)? else {
                continue;
            };
            if !claimed.insert(record.resource.clone()) {
                return Err(Error::JournalCorrupt(format!(
                    "{}: multiple records claim one resource",
                    self.dir.join(name).display()
                )));
            }
            out.push(record);
        }
        Ok(out)
    }

    pub(crate) fn records_for(&self, resource: &ResourceId) -> Result<Vec<JournalRecord>> {
        Ok(self
            .records()?
            .into_iter()
            .filter(|record| &record.resource == resource)
            .collect())
    }
}

fn decode_record(path: &Path, bytes: &[u8]) -> Result<JournalRecord> {
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(Error::JournalCorrupt(
            "journal record exceeds the 16 MiB storage budget".to_string(),
        ));
    }
    let envelope: JournalEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| Error::JournalCorrupt(format!("{}: {e}", path.display())))?;
    if envelope.schema_version != SCHEMA_VERSION {
        return Err(Error::UnsupportedJournalVersion {
            path: path.to_path_buf(),
            found: envelope.schema_version,
            supported: SCHEMA_VERSION,
        });
    }
    let record: JournalRecord = serde_json::from_slice(bytes).map_err(|error| {
        // A reduced feature build cannot deserialize a missing backend's
        // private payload. Preserve the record and give an actionable error.
        #[derive(Deserialize)]
        struct Header {
            backend: BackendKind,
        }
        if let Ok(header) = serde_json::from_slice::<Header>(bytes)
            && !header.backend.is_compiled()
        {
            return Error::BackendNotCompiled(header.backend);
        }
        Error::JournalCorrupt(format!("{}: {error}", path.display()))
    })?;
    let corrupt = |error| Error::JournalCorrupt(format!("{}: {error}", path.display()));
    validate_claims(&record).map_err(corrupt)?;
    // Both resolvconf backends can decode the same snapshot format.
    if !record.backend.is_compiled() {
        return Err(Error::BackendNotCompiled(record.backend));
    }
    validate_snapshots(&record).map_err(corrupt)?;
    Ok(record)
}

fn validate_claims(record: &JournalRecord) -> Result<()> {
    if record
        .desired
        .nameservers
        .iter()
        .any(|server| server.is_unspecified())
    {
        return Err(Error::JournalCorrupt(
            "desired configuration contains an unspecified nameserver".to_string(),
        ));
    }
    crate::manager::validate_owner(&record.owner)
        .map_err(|error| Error::JournalCorrupt(error.to_string()))?;
    if record.phase == Phase::Applied && record.applied.is_none() {
        return Err(Error::JournalCorrupt(
            "Applied record has no applied snapshot".into(),
        ));
    }
    if record.backend != record.before.backend
        || record.backend != record.identity.backend
        || record.resource != record.before.resource
        || record.resource != record.identity.resource
        || record.applied.as_ref().is_some_and(|snapshot| {
            snapshot.backend != record.backend || snapshot.resource != record.resource
        })
    {
        return Err(Error::JournalCorrupt(
            "record, identity, and snapshots name different resources or backends".into(),
        ));
    }
    let identity_matches = match &record.identity.data {
        IdentityData::Untracked => matches!(
            record.backend,
            BackendKind::Openresolv
                | BackendKind::DebianResolvconf
                | BackendKind::ResolvConfFile
                | BackendKind::WindowsIpHelper
                | BackendKind::MacosSystemConfiguration
        ),
        #[cfg(feature = "test-util")]
        IdentityData::Fake(_) => record.backend == BackendKind::Fake,
        #[cfg(all(target_os = "linux", feature = "systemd-resolved"))]
        IdentityData::SystemdResolved(link) => {
            link.validate(&record.resource)?;
            record.backend == BackendKind::SystemdResolved
        }
        #[cfg(all(target_os = "linux", feature = "network-manager"))]
        IdentityData::NetworkManager(_) => {
            crate::platform::linux::network_manager::NmResourceIdentity::decode(&record.identity)?;
            record.backend == BackendKind::NetworkManager
        }
    };
    if !identity_matches {
        return Err(Error::JournalCorrupt(
            "identity does not match the recorded backend".into(),
        ));
    }
    Ok(())
}

fn validate_snapshots(record: &JournalRecord) -> Result<()> {
    for (is_before, snapshot) in
        std::iter::once((true, &record.before)).chain(record.applied.iter().map(|s| (false, s)))
    {
        let _ = is_before;
        let backend = match &snapshot.data {
            #[cfg(feature = "test-util")]
            SnapshotData::Fake(_) => Some(BackendKind::Fake),
            #[cfg(all(target_os = "linux", feature = "systemd-resolved"))]
            SnapshotData::SystemdResolved(data) => {
                data.validate()?;
                Some(BackendKind::SystemdResolved)
            }
            #[cfg(all(target_os = "linux", feature = "network-manager"))]
            SnapshotData::NetworkManager(_) => Some(BackendKind::NetworkManager),
            #[cfg(all(
                any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
                any(
                    feature = "openresolv",
                    all(target_os = "linux", feature = "debian-resolvconf")
                )
            ))]
            SnapshotData::Resolvconf(data) => {
                data.validate(record, snapshot, is_before)?;
                Some(record.backend)
            }
            #[cfg(all(target_os = "windows", feature = "windows"))]
            SnapshotData::WindowsIpHelper(_) => {
                crate::platform::windows::WindowsBackend::validate_snapshot(
                    snapshot,
                    &record.owner,
                    is_before,
                )?;
                Some(BackendKind::WindowsIpHelper)
            }
            #[cfg(all(target_os = "macos", feature = "macos"))]
            SnapshotData::MacosSystemConfiguration(_) => {
                crate::platform::macos::MacosBackend::validate_snapshot(snapshot, &record.owner)?;
                Some(BackendKind::MacosSystemConfiguration)
            }
            #[cfg(all(
                any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
                feature = "resolv-conf"
            ))]
            SnapshotData::ResolvConfFile(data) => {
                data.validate()?;
                if snapshot.resource.as_str().strip_suffix(":resolv-conf")
                    != Some(std::env::consts::OS)
                    || data.metadata.as_ref().is_some_and(|metadata| {
                        metadata.owner.is_none() || metadata.links != Some(1)
                    })
                {
                    return Err(Error::JournalCorrupt(
                    "resolver file snapshot has an invalid native resource or ownership metadata"
                        .to_string(),
                ));
                }
                Some(BackendKind::ResolvConfFile)
            }
            SnapshotData::NoOsBackend => None,
        };
        if backend != Some(record.backend) {
            return Err(Error::JournalCorrupt(
                "snapshot data does not match the recorded backend".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "test-util")]
pub(crate) fn decode_for_fuzzing(bytes: &[u8]) -> Result<()> {
    decode_record(Path::new("fuzz-journal.json"), bytes).map(|_| ())
}
