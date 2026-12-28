use std::fmt;

use crate::capability::BackendKind;
use crate::ownership::ResourceId;

/// Crate-wide result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors from policy validation, native execution, observation and recovery.
///
/// Builder and [preflight](crate::DnsManager::validate) errors leave DNS
/// untouched. An error from a live operation can describe one step of a
/// multi-resource change. Always retain the lease until release succeeds
/// or you deliberately relinquish its remaining claims.
///
/// - [Verification](Self::VerificationFailed) checks native settings.
///   [Activation](Self::ActivationFailed) checks propagation and precedence.
/// - [Pending publication](Self::UpdatePending) and [pending cleanup](Self::CleanupPending)
///   mean the new intent has been accepted. Retry [refresh](crate::Lease::refresh).
/// - [Indeterminate mutations](Self::IndeterminateMutation) require observation.
///   [Transaction failures](Self::TransactionFailed) retain secondary errors
///   encountered while reverting or publishing evidence.
/// - [Conflicts](Self::Conflict) and [external modifications](Self::ExternalModification)
///   protect contested resources. An incompatible or corrupt journal cannot
///   authorize restoration. Inspect [recovery outcomes](crate::RecoveryOutcome)
///   and the [current status](crate::Lease::status) before deciding how to proceed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The active or required backend was excluded from this build.
    #[error("DNS backend {0} is not compiled for this target")]
    BackendNotCompiled(BackendKind),
    /// The owned record was installed, but resolver propagation or precedence failed.
    #[error("resolver activation failed for {resource}: {detail}")]
    ActivationFailed {
        /// The source record whose policy was ineffective.
        resource: ResourceId,
        /// What failed to propagate.
        detail: String,
    },
    /// Publication failed. Preserve transaction state even if the new record is visible.
    #[error(
        "journal publication failed; publication may have occurred: {may_have_published}: {source}"
    )]
    JournalPublication {
        /// Whether the failed operation may have replaced the journal record.
        may_have_published: bool,
        /// Native filesystem failure.
        #[source]
        source: private_fs::Error,
    },
    /// Removal failed. Retry cleanup; absence alone does not prove durable removal.
    #[error("journal removal failed; removal may have occurred: {may_have_removed}: {source}")]
    JournalRemoval {
        /// Whether the failed operation may have removed the journal record.
        may_have_removed: bool,
        /// Native filesystem failure.
        #[source]
        source: private_fs::Error,
    },
    /// The operation failed and recovery or journal cleanup also failed.
    /// Retained journal state must be reconciled before assuming rollback completed.
    #[error("transaction failed: {primary}; {} recovery or cleanup operation(s) also failed", cleanup.len())]
    TransactionFailed {
        /// Original transaction error.
        primary: Box<Error>,
        /// Errors encountered while retaining or cleaning up transaction state.
        cleanup: Vec<Error>,
    },
    /// State storage failed ownership, privacy, type or path-resolution checks.
    /// Inspect the directory; automatic permission repair is never attempted.
    #[error("unsafe state filesystem: {0}")]
    UnsafeFilesystem(String),
    /// Native mutation may have happened; preserve the journal and inspect
    /// current state before retrying. Equality with desired values is not proof.
    #[error("indeterminate mutation on {backend}: {message}")]
    IndeterminateMutation {
        /// Backend whose operation could not be completed or verified.
        backend: BackendKind,
        /// Native failure or execution bound that interrupted the operation.
        message: String,
    },
    /// Lease teardown has started; only restore or abandon is safe next.
    #[error("lease teardown has started; retry restore or abandon the remaining resources")]
    LeaseEnding,
    /// The backend proved that this native resource incarnation is gone and
    /// can no longer carry osdns-owned state.
    #[error("resource is gone on {backend}: {resource}: {message}")]
    ResourceGone {
        /// Backend that established disappearance.
        backend: BackendKind,
        /// Historical mutation target.
        resource: ResourceId,
        /// Native diagnostic detail.
        message: String,
    },
    /// A resource-scoped native failure with a programmatically available target.
    #[error("platform error on {backend} for {resource}: {message}")]
    ResourcePlatform {
        /// Backend that failed.
        backend: BackendKind,
        /// Resource being operated on.
        resource: ResourceId,
        /// Native diagnostic detail.
        message: String,
    },
    /// The current native target cannot be proven to be the recorded incarnation.
    #[error("resource identity mismatch on {backend} for {resource}: {message}")]
    ResourceIdentity {
        /// Backend validating the identity.
        backend: BackendKind,
        /// Historical mutation target.
        resource: ResourceId,
        /// Why equality could not be established.
        message: String,
    },
    /// This compilation target has no operating-system DNS backend.
    ///
    /// The crate can still compile on targets such as Android. Constructing
    /// a system manager there fails before probing the OS.
    #[error("unsupported platform ({os}): no OS DNS backend is implemented for this target")]
    UnsupportedPlatform {
        /// `std::env::consts::OS` for the compiled target.
        os: &'static str,
    },
    /// The active backend cannot represent or perform the requested operation.
    ///
    /// Check [`Capabilities`](crate::Capabilities) before
    /// retrying with a different configuration.
    #[error("unsupported operation on {backend}: {reason}")]
    Unsupported {
        /// The backend that rejected the operation.
        backend: BackendKind,
        /// Why the operation is not supported.
        reason: String,
    },
    /// The current process lacks the privileges required for the operation.
    ///
    /// A sequential native mutation may have partially succeeded before failure.
    /// Inspect retained state before retrying; osdns never elevates privileges.
    #[error("operation requires elevated privileges: {0}")]
    RequiresPrivilege(String),
    /// The backend or an OS resource it depends on is not available.
    ///
    /// Recheck the resolver path before retrying or rediscovering its owner.
    #[error("backend is unavailable: {0}")]
    BackendUnavailable(String),
    /// A bounded operation (e.g. acquiring a resource lock) exceeded its deadline.
    ///
    /// Another lease may hold the resource. Retry with backoff.
    #[error("operation timed out on {resource}: {operation}")]
    Timeout {
        /// The resource the operation targeted.
        resource: ResourceId,
        /// What timed out.
        operation: String,
    },
    /// The resource cannot be mutated right now because someone else owns it
    /// or a previous transaction blocks ownership.
    ///
    /// See [`ConflictReason`]. The calling
    /// lease, if any, remains usable.
    #[error("resource conflict on {resource}: {reason}")]
    Conflict {
        /// The contended resource.
        resource: ResourceId,
        /// Why the conflict occurred.
        reason: ConflictReason,
    },
    /// Another actor changed the DNS state after we applied ours.
    ///
    /// Further writes to the contested resource are refused. An identical
    /// rewrite can also change native ownership evidence. With a live lease,
    /// retry [`Lease::restore`](crate::Lease::restore) or
    /// [`Lease::abandon`](crate::Lease::abandon) it.
    #[error("external modification detected on {resource}: {detail}")]
    ExternalModification {
        /// The resource whose state changed externally.
        resource: ResourceId,
        /// Detail about what was detected.
        detail: String,
    },
    /// The requested configuration is invalid or not representable.
    ///
    /// This can also arise while decoding a native value.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// The new intent verified, but final publication is incomplete. The lease
    /// keeps the new intent, pending evidence and any displaced resources.
    #[error("new DNS intent verified with {} outstanding publication failure(s)", failures.len())]
    UpdatePending {
        /// Failures encountered while finalizing verified resources.
        failures: Vec<Error>,
    },
    /// The new intent was installed, but displaced resources need cleanup.
    /// Retry with [`crate::Lease::refresh`] or release the lease.
    #[error("new DNS intent installed with {} outstanding cleanup failure(s)", failures.len())]
    CleanupPending {
        /// Why each displaced resource could not be released.
        failures: Vec<Error>,
    },
    /// A mutation was applied but the read-back from the system did not match
    /// the desired semantics.
    ///
    /// Compensation uses any available ownership evidence. Unresolved durable
    /// claims remain available to
    /// [`DnsManager::recover_stale`](crate::DnsManager::recover_stale). The
    /// outcome can include failures on other resources.
    #[error("verification failed on {resource}: {detail}")]
    VerificationFailed {
        /// The resource that failed verification.
        resource: ResourceId,
        /// Detail about the mismatch.
        detail: String,
    },
    /// A journal record uses an intentionally incompatible format version.
    ///
    /// Use the writing version to recover its records before upgrading.
    #[error(
        "unsupported journal schema version {found} in {path} (supported: {supported}); recover with the writing version before upgrading"
    )]
    UnsupportedJournalVersion {
        /// Journal file containing the incompatible record.
        path: std::path::PathBuf,
        /// Version found in the record envelope.
        found: u32,
        /// Version understood by this build.
        supported: u32,
    },
    /// A current-schema journal record is malformed or internally inconsistent.
    ///
    /// This record cannot authorize a mutation. Inspect the state directory.
    #[error("journal is corrupt: {0}")]
    JournalCorrupt(String),
    /// An I/O error occurred while operating on state or lock files.
    ///
    /// The effect depends on when the failure happened; assume state may have
    /// changed and use read-back or recovery before retrying.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A platform API returned an unexpected error.
    ///
    /// The effect is backend-dependent; assume state may have changed, keep
    /// the lease, and verify with
    /// [`DnsManager::snapshot`](crate::DnsManager::snapshot) before retrying.
    #[error("platform error on {backend}: {message}")]
    Platform {
        /// The backend that produced the error.
        backend: BackendKind,
        /// Detail from the platform API.
        message: String,
    },
}

impl Error {
    pub(crate) fn invalid_config(message: impl fmt::Display) -> Self {
        Error::InvalidConfig(message.to_string())
    }

    pub(crate) fn unsupported(backend: BackendKind, reason: impl fmt::Display) -> Self {
        Error::Unsupported {
            backend,
            reason: reason.to_string(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn unsupported_platform() -> Self {
        Error::UnsupportedPlatform {
            os: std::env::consts::OS,
        }
    }

    pub(crate) fn platform(backend: BackendKind, message: impl fmt::Display) -> Self {
        Error::Platform {
            backend,
            message: message.to_string(),
        }
    }

    /// Returns `true` when this error is [`Error::ExternalModification`].
    pub fn is_external_modification(&self) -> bool {
        matches!(self, Error::ExternalModification { .. })
    }
}

/// Why a resource conflict occurred.
///
/// All variants imply nothing was mutated by the call that reported them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConflictReason {
    /// A live lease in this process already owns the resource.
    #[error("the resource is already owned by an active lease in this process")]
    AlreadyLeasedInProcess,
    /// A journal record from a previous lease exists and cannot be safely
    /// resolved automatically (typically because the current state matches
    /// neither the recorded applied state nor the original state).
    #[error("an unresolved journal record from a previous lease blocks this operation: {detail}")]
    StaleJournalUnresolved {
        /// Detail about the unresolved journal.
        detail: String,
    },
    /// The lease has already been restored, abandoned, or invalidated.
    #[error("the lease is no longer active")]
    LeaseNotActive,
    /// The resource already exists and is claimed by someone else (another
    /// osdns owner or a manual configuration). Nothing was mutated.
    #[error("the resource is already occupied and is not owned by this lease: {detail}")]
    ResourceOccupied {
        /// Detail about the existing claim.
        detail: String,
    },
}
