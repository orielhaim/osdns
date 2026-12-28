//! Transactions for resources that outlive their creator. Native sessions bypass
//! the journal and compensation entirely.
use uuid::Uuid;

use crate::capability::OwnershipIdentity;
use crate::error::{Error, Result};
use crate::fault::TxPoint;
use crate::journal::{JournalRecord, Phase};
use crate::manager::Inner;
use crate::normalize::NormalizedConfig;
use crate::ownership::ResourceId;
use crate::platform::{MutationAttempt, PlatformSnapshot, ResourceIdentity, ResourceStatus};

/// Verified evidence for publication or rollback. A durable backend must issue
/// this snapshot in the mutation itself. Only a best-effort backend may use a
/// successful read-back as its strongest available evidence.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedMutation(PlatformSnapshot);

/// Shared transaction intent and its authoritative runtime lifecycle.
/// `record` is the schema-5 publication payload, not proof of publication.
/// `state` controls whether it is safe to finalize, compensate, or mutate.
pub(crate) struct LiveRecord {
    pub(crate) record: JournalRecord,
    pub(crate) state: LiveState,
}

/// Runtime progress is separate from the last journal intent. Only `Committed`
/// permits callers to interpret `record.applied` as a verified active overlay.
#[derive(Clone)]
pub(crate) enum LiveState {
    /// Applied publication completed durably.
    Committed,
    /// The old incarnation was proved gone while we still held its lock.
    /// A retry must never use it to clear a replacement attempt's journal.
    Expired,
    /// Durable intent with no outstanding native mutation. Enforce may replace
    /// it with a new durable intent without claiming ownership of current state.
    Unmutated,
    /// A native attempt started without a verified active overlay. This is
    /// conservative until its outcome or ownership is established.
    Prepared,
    /// Desired state was verified; Applied publication remains outstanding.
    Verified(VerifiedMutation),
    /// Resolve native residue against its actual evidence and rollback target.
    Compensating {
        pending: PendingRollback,
        resume: Box<JournalRecord>,
    },
    /// Publish `record` before interpreting or advancing the enclosed state.
    Repair(Box<LiveState>),
}

impl LiveRecord {
    pub(crate) fn applied(&self) -> Option<&PlatformSnapshot> {
        match self.state {
            LiveState::Committed => self.record.applied.as_ref(),
            _ => None,
        }
    }
}

pub(crate) struct MutatePoints {
    apply: TxPoint,
    readback: TxPoint,
    verify: TxPoint,
    suppress_events: bool,
}

pub(crate) const INITIAL_POINTS: MutatePoints = MutatePoints {
    apply: TxPoint::AfterApply,
    readback: TxPoint::AfterReadback,
    verify: TxPoint::AfterVerify,
    suppress_events: true,
};

pub(crate) const RECONCILE_POINTS: MutatePoints = MutatePoints {
    suppress_events: false,
    ..INITIAL_POINTS
};

const UPDATE_POINTS: MutatePoints = MutatePoints {
    apply: TxPoint::AfterUpdateApply,
    readback: TxPoint::AfterUpdateReadback,
    verify: TxPoint::AfterUpdateVerify,
    suppress_events: true,
};

#[derive(Clone)]
pub(crate) struct PendingRollback {
    /// Backend-issued mutation evidence, or the previously committed snapshot
    /// interpreted under the backend's declared ownership contract.
    pub(crate) evidence: Option<PlatformSnapshot>,
    pub(crate) target: PlatformSnapshot,
}

pub(crate) enum MutationResidue {
    Unchanged,
    Restored(Option<PlatformSnapshot>),
    Pending(PendingRollback),
}

pub(crate) struct MutationFailure {
    pub(crate) error: Error,
    pub(crate) residue: MutationResidue,
}

pub(crate) struct PreparedLease {
    pub(crate) records: Vec<LiveRecord>,
    pub(crate) was_noop: bool,
    pub(crate) pending: Vec<Error>,
}

pub(crate) fn transaction_error(primary: Error, cleanup: Vec<Error>) -> Error {
    if cleanup.is_empty() {
        primary
    } else {
        Error::TransactionFailed {
            primary: Box::new(primary),
            cleanup,
        }
    }
}

impl Inner {
    /// Callers hold every target lock. Read recovery evidence only *after*
    /// acquiring those locks, including during a live resource transition.
    pub(crate) fn install(
        &self,
        lease_id: Uuid,
        resources: &[ResourceId],
        plan: &NormalizedConfig,
    ) -> Result<PreparedLease> {
        self.fire(TxPoint::AfterLock)?;
        let mut journals = self.journal.records()?;
        for resource in resources {
            if let Some(index) = journals.iter().position(|r| &r.resource == resource) {
                self.recover_for_resource(journals.swap_remove(index))?;
            }
        }
        self.fire(TxPoint::AfterRecovery)?;
        let mut observations = Vec::with_capacity(resources.len());
        for resource in resources {
            let observation = self.backend.observe(resource)?;
            self.backend.check_vacant(&observation.snapshot)?;
            observations.push(observation);
            self.fire(TxPoint::AfterCapture)?;
        }
        self.fire(TxPoint::AfterNoopDecision)?;
        self.transact_with_locks(lease_id, observations, plan)
    }

    /// Applies `plan` and verifies by read-back.
    ///
    /// `expected_current` is the caller's fresh ownership read. Backends with
    /// [`MutationGuard::CompareAndMutate`] refuse to overwrite a concurrent
    /// external change. A CAS rejection never rolls back. Rollback after a
    /// performed or proven-partial mutation uses the backend-issued proof,
    /// never a fresh post-failure read.
    pub(crate) fn mutate_and_verify(
        &self,
        identity: &ResourceIdentity,
        expected_current: &PlatformSnapshot,
        plan: &NormalizedConfig,
        points: MutatePoints,
    ) -> std::result::Result<VerifiedMutation, Box<MutationFailure>> {
        self.suppressions
            .mutation(&identity.resource, |suppression| {
                self.mutate_locked(identity, expected_current, plan, points, suppression)
            })
    }

    fn mutate_locked(
        &self,
        identity: &ResourceIdentity,
        expected_current: &PlatformSnapshot,
        plan: &NormalizedConfig,
        points: MutatePoints,
        suppression: &mut Option<PlatformSnapshot>,
    ) -> std::result::Result<VerifiedMutation, Box<MutationFailure>> {
        let resource = &identity.resource;
        let mut rollback = |produced| {
            let residue = self.rollback_locked(identity, produced, expected_current, suppression);
            if !points.suppress_events {
                *suppression = None;
            }
            residue
        };
        match self.backend.apply_bound(identity, expected_current, plan) {
            MutationAttempt::Rejected { error } => Err(Box::new(MutationFailure {
                error,
                residue: MutationResidue::Unchanged,
            })),
            MutationAttempt::Indeterminate { error, produced } => Err(Box::new(MutationFailure {
                error,
                residue: rollback(produced),
            })),
            MutationAttempt::Performed { produced } => {
                let mut fail = |produced: Option<PlatformSnapshot>, error: Error| {
                    Err(Box::new(MutationFailure {
                        error,
                        residue: rollback(produced),
                    }))
                };
                if let Err(error) = self.fire(points.apply) {
                    return fail(produced, error);
                }
                match self.backend.resource_status(identity) {
                    Ok(ResourceStatus::Same) => {}
                    Ok(status) => {
                        return fail(
                            produced,
                            Error::ResourceIdentity {
                                backend: self.backend.kind(),
                                resource: resource.clone(),
                                message: format!(
                                    "resource incarnation became {status:?} during mutation"
                                ),
                            },
                        );
                    }
                    Err(error) => return fail(produced, error),
                }
                match self.backend.readback(resource) {
                    Ok(actual) => {
                        if let Err(error) = self.fire(points.readback) {
                            return fail(produced, error);
                        }
                        if !self.backend.matches_desired(&actual, plan) {
                            return fail(
                                produced,
                                Error::VerificationFailed {
                                    resource: resource.clone(),
                                    detail: "the state read back from the system does not match the desired configuration"
                                        .to_string(),
                                },
                            );
                        }
                        match self.backend.resource_status(identity) {
                            Ok(ResourceStatus::Same) => {}
                            Ok(status) => {
                                return fail(
                                    produced,
                                    Error::ResourceIdentity {
                                        backend: self.backend.kind(),
                                        resource: resource.clone(),
                                        message: format!(
                                            "resource incarnation became {status:?} during verification"
                                        ),
                                    },
                                );
                            }
                            Err(error) => return fail(produced, error),
                        }
                        if let Err(error) = self.fire(points.verify) {
                            return fail(produced, error);
                        }
                        // Validate native ownership before testing propagation.
                        // A completed, verified write can be compensated if a
                        // downstream plugin rejects the policy.
                        let proof = match self.backend.ownership_identity(resource) {
                            OwnershipIdentity::Durable => {
                                let Some(produced) = produced else {
                                    return fail(
                                        None,
                                        Error::VerificationFailed {
                                            resource: resource.clone(),
                                            detail: "the mutation issued no ownership proof"
                                                .to_string(),
                                        },
                                    );
                                };
                                if !self.backend.proves_current(&produced, &actual) {
                                    return fail(
                                        Some(produced),
                                        Error::ExternalModification {
                                            resource: resource.clone(),
                                            detail: "the state read back does not carry the identity of our mutation"
                                                .to_string(),
                                        },
                                    );
                                }
                                produced
                            }
                            OwnershipIdentity::BestEffort => produced.unwrap_or(actual),
                        };
                        if let Err(error) = self.backend.activation(resource, plan) {
                            return fail(Some(proof), error);
                        }
                        *suppression = points.suppress_events.then(|| proof.clone());
                        Ok(VerifiedMutation(proof))
                    }
                    Err(error) => fail(produced, error),
                }
            }
        }
    }

    /// Compensation can issue a new identity even when it fails or read-back
    /// fails. Retain that identity rather than retrying with the superseded one.
    fn rollback_proven(
        &self,
        identity: &ResourceIdentity,
        proof: Option<PlatformSnapshot>,
        target: &PlatformSnapshot,
    ) -> MutationResidue {
        self.suppressions
            .mutation(&identity.resource, |suppression| {
                self.rollback_locked(identity, proof, target, suppression)
            })
    }

    fn rollback_locked(
        &self,
        identity: &ResourceIdentity,
        proof: Option<PlatformSnapshot>,
        target: &PlatformSnapshot,
        suppression: &mut Option<PlatformSnapshot>,
    ) -> MutationResidue {
        *suppression = None;
        let mut pending = PendingRollback {
            evidence: proof,
            target: target.clone(),
        };
        match self.compensate_locked(identity, &mut pending, None, suppression) {
            Ok(restored) => MutationResidue::Restored(restored),
            Err(_) => MutationResidue::Pending(pending),
        }
    }

    pub(crate) fn compensate(
        &self,
        identity: &ResourceIdentity,
        pending: &mut PendingRollback,
        after_restore: Option<TxPoint>,
    ) -> Result<Option<PlatformSnapshot>> {
        self.suppressions
            .mutation(&identity.resource, |suppression| {
                self.compensate_locked(identity, pending, after_restore, suppression)
            })
    }

    fn compensate_locked(
        &self,
        identity: &ResourceIdentity,
        pending: &mut PendingRollback,
        after_restore: Option<TxPoint>,
        suppression: &mut Option<PlatformSnapshot>,
    ) -> Result<Option<PlatformSnapshot>> {
        if self.backend.resource_status(identity)? != ResourceStatus::Same {
            return Err(Error::ResourceIdentity {
                backend: self.backend.kind(),
                resource: identity.resource.clone(),
                message: "cannot prove the compensation target incarnation".to_string(),
            });
        }
        let current = self.backend.readback(&identity.resource)?;
        // A target match needs no write and grants no new ownership identity.
        if self.backend.equivalent(&current, &pending.target) {
            let proof = pending
                .evidence
                .as_ref()
                .filter(|proof| self.backend.owns_current(proof, &current));
            return Ok(proof.cloned().or_else(|| {
                self.backend
                    .owns_current(&pending.target, &current)
                    .then(|| pending.target.clone())
            }));
        }
        let proof = pending
            .evidence
            .as_ref()
            .ok_or_else(|| Error::IndeterminateMutation {
                backend: self.backend.kind(),
                message: "compensation has no backend-issued ownership evidence".to_string(),
            })?;
        if !self.backend.owns_current(proof, &current) {
            return Err(Error::ExternalModification {
                resource: identity.resource.clone(),
                detail: "pending compensation evidence no longer names current state".to_string(),
            });
        }
        match self.backend.restore_bound(identity, proof, &pending.target) {
            MutationAttempt::Performed { produced } => {
                *suppression = None;
                pending.evidence = produced;
            }
            MutationAttempt::Indeterminate { error, produced } => {
                *suppression = None;
                if let Some(produced) = produced {
                    pending.evidence = Some(produced);
                }
                return Err(error);
            }
            MutationAttempt::Rejected { error } => return Err(error),
        }
        if let Some(point) = after_restore {
            self.fire(point)?;
        }
        let now = self.backend.readback(&identity.resource)?;
        if self.backend.resource_status(identity)? != ResourceStatus::Same
            || !self.backend.equivalent(&now, &pending.target)
        {
            return Err(Error::VerificationFailed {
                resource: identity.resource.clone(),
                detail: "compensation failed read-back verification".to_string(),
            });
        }
        let verified = pending
            .evidence
            .as_ref()
            .filter(|proof| self.backend.owns_current(proof, &now))
            .cloned()
            .or_else(|| {
                (pending.evidence.is_none()
                    && self.backend.ownership_identity(&identity.resource)
                        == OwnershipIdentity::BestEffort)
                    .then_some(now)
            });
        suppression.clone_from(&verified);
        Ok(verified)
    }

    fn persist_unmutated(&self, records: &[JournalRecord]) -> Result<()> {
        for (index, record) in records.iter().enumerate() {
            if let Err(primary) = self.journal.write(record) {
                // Failed publication may already be visible, but no native mutation has begun.
                let cleanup = records[..=index]
                    .iter()
                    .filter_map(|record| {
                        self.journal
                            .remove(&record.lease_id, &record.resource)
                            .err()
                    })
                    .collect();
                return Err(transaction_error(primary, cleanup));
            }
        }
        Ok(())
    }

    /// Runs one apply transaction over already-locked resources.
    ///
    /// Returns the journal records plus whether the transaction was a
    /// semantic no-op (every `before` already expressed the plan). No-ops
    /// persist `Applied` records with `applied == before` and never touch
    /// the OS, but the returned lease is otherwise a fully owned,
    /// enforceable lease: it holds live records, active registration, and
    /// a lease id.
    fn transact_with_locks(
        &self,
        lease_id: Uuid,
        observations: Vec<crate::platform::BoundObservation>,
        plan: &NormalizedConfig,
    ) -> Result<PreparedLease> {
        let mut records = Vec::with_capacity(observations.len());
        for crate::platform::BoundObservation {
            snapshot: before,
            identity,
        } in observations
        {
            let matches = self.backend.matches_desired(&before, plan);
            if matches {
                self.backend.activation(&identity.resource, plan)?;
            }
            records.push(JournalRecord {
                schema_version: crate::journal::SCHEMA_VERSION,
                owner: self.owner.clone(),
                lease_id,
                resource: identity.resource.clone(),
                backend: self.backend.kind(),
                identity,
                phase: if matches {
                    Phase::Applied
                } else {
                    Phase::Prepared
                },
                applied: matches.then(|| before.clone()),
                before,
                desired: plan.clone(),
            });
        }
        let was_noop = records.iter().all(|r| r.phase == Phase::Applied);
        self.persist_unmutated(&records)?;
        if was_noop {
            self.fire(TxPoint::AfterApplied)?;
            return Ok(PreparedLease {
                records: records
                    .into_iter()
                    .map(|record| LiveRecord {
                        record,
                        state: LiveState::Committed,
                    })
                    .collect(),
                was_noop,
                pending: vec![],
            });
        }
        self.fire(TxPoint::AfterPrepared)?;
        let mut mutations = Vec::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            if record.phase == Phase::Applied {
                mutations.push(None);
                continue;
            }
            match self.mutate_and_verify(&record.identity, &record.before, plan, INITIAL_POINTS) {
                Ok(mutation) => mutations.push(Some(mutation)),
                Err(failure) => {
                    let MutationFailure { error, residue } = *failure;
                    let mut cleanup = Vec::new();
                    for (record, mutation) in records[..index].iter().zip(mutations).rev() {
                        let Some(mutation) = mutation else {
                            if let Err(error) =
                                self.journal.remove(&record.lease_id, &record.resource)
                            {
                                cleanup.push(error);
                            }
                            continue;
                        };
                        match self.rollback_proven(
                            &record.identity,
                            Some(mutation.0),
                            &record.before,
                        ) {
                            MutationResidue::Restored(_) => {
                                if let Err(error) =
                                    self.journal.remove(&record.lease_id, &record.resource)
                                {
                                    cleanup.push(error);
                                }
                            }
                            MutationResidue::Pending(pending) => {
                                let mut retained = record.clone();
                                retained.applied = pending.evidence;
                                if let Err(error) = self.journal.write(&retained) {
                                    cleanup.push(error);
                                }
                                cleanup.push(Error::IndeterminateMutation {
                                    backend: self.backend.kind(),
                                    message: format!(
                                        "apply rollback could not restore {}",
                                        record.resource
                                    ),
                                });
                            }
                            MutationResidue::Unchanged => unreachable!(),
                        }
                    }
                    let failed = &records[index];
                    match residue {
                        MutationResidue::Pending(pending) => {
                            let mut retained = failed.clone();
                            retained.applied = pending.evidence;
                            if let Err(error) = self.journal.write(&retained) {
                                cleanup.push(error);
                            }
                        }
                        MutationResidue::Restored(_) | MutationResidue::Unchanged => {
                            if let Ok(now) = self.backend.readback(&failed.resource)
                                && self.backend.equivalent(&now, &failed.before)
                                && let Err(error) =
                                    self.journal.remove(&failed.lease_id, &failed.resource)
                            {
                                cleanup.push(error);
                            }
                        }
                    }
                    for record in &records[index + 1..] {
                        if let Err(error) = self.journal.remove(&record.lease_id, &record.resource)
                        {
                            cleanup.push(error);
                        }
                    }
                    return Err(transaction_error(error, cleanup));
                }
            }
        }
        let mut live: Vec<LiveRecord> = records
            .into_iter()
            .map(|record| LiveRecord {
                record,
                state: LiveState::Prepared,
            })
            .collect();
        let mut pending = Vec::new();
        for (record, mutation) in live.iter_mut().zip(mutations) {
            let Some(mutation) = mutation else {
                record.state = LiveState::Committed;
                continue;
            };
            if let Err(_error) = self.commit_verified(record, mutation) {
                osdns_warn!(resource = %record.record.resource, error = %_error,
                    "verified mutation remains pending until journal finalization succeeds");
                pending.push(_error);
            }
        }
        if pending.is_empty() {
            self.fire(TxPoint::AfterApplied)?;
        }
        Ok(PreparedLease {
            records: live,
            was_noop: false,
            pending,
        })
    }

    /// An error before commit leaves the old intent authoritative, including on
    /// incomplete rollback. Once every mutation has verified, expose outstanding
    /// publication errors separately so the caller adopts the new intent and
    /// retains the new resources, even if durable publication has to be retried.
    pub(crate) fn transact_update(
        &self,
        live: &mut [&mut LiveRecord],
        plan: &NormalizedConfig,
    ) -> Result<Vec<Error>> {
        self.fire(TxPoint::AfterUpdateResolve)?;
        let mut changed = Vec::with_capacity(live.len());
        for entry in live.iter_mut() {
            self.resolve_live(entry, None)?;
            let applied = entry.applied().ok_or_else(|| Error::ExternalModification {
                resource: entry.record.resource.clone(),
                detail: "the lease has no verified applied state".into(),
            })?;
            let current = self.backend.readback(&entry.record.resource)?;
            self.fire(TxPoint::AfterUpdateCapture)?;
            if !self.backend.owns_current(applied, &current) {
                return Err(Error::ExternalModification {
                    resource: entry.record.resource.clone(),
                    detail: "the current state no longer matches the state applied by this lease"
                        .into(),
                });
            }
            let needs_write = !self.backend.matches_desired(&current, plan);
            if !needs_write {
                self.backend.activation(&entry.record.resource, plan)?;
            }
            changed.push(needs_write);
        }
        if !changed.iter().any(|&value| value) {
            self.fire(TxPoint::AfterUpdateNoopCheck)?;
            if live.iter().all(|entry| entry.record.desired == *plan) {
                return Ok(Vec::new());
            }
        }
        let old: Vec<_> = live.iter().map(|e| e.record.clone()).collect();
        // Even a semantic no-op can change the future rebase policy. Persist
        // that intent while leaving matching native generations untouched.
        for (index, entry) in live.iter_mut().enumerate() {
            entry.record.desired.clone_from(plan);
            if changed[index] {
                entry.record.phase = Phase::Prepared;
                entry.state = LiveState::Unmutated;
            }
            if let Err(error) = self.journal.write(&entry.record) {
                let cleanup = old
                    .into_iter()
                    .zip(live)
                    .take(index + 1)
                    .filter_map(|(before, entry)| self.persist_live(entry, before).err())
                    .collect();
                return Err(transaction_error(error, cleanup));
            }
        }
        if let Err(error) = self.fire(TxPoint::AfterUpdatePrepared) {
            let cleanup = old
                .into_iter()
                .zip(live)
                .filter_map(|(before, entry)| self.persist_live(entry, before).err())
                .collect();
            return Err(transaction_error(error, cleanup));
        }
        let mut mutations = Vec::with_capacity(live.len());
        for (index, entry) in live.iter_mut().enumerate() {
            if !changed[index] {
                continue;
            }
            let expected = old[index].applied.as_ref().expect("verified at preflight");
            entry.state = LiveState::Prepared;
            match self.mutate_and_verify(&old[index].identity, expected, plan, UPDATE_POINTS) {
                Ok(mutation) => mutations.push((index, mutation)),
                Err(failure) => {
                    let MutationFailure { error, residue } = *failure;
                    let mut cleanup = Vec::new();
                    let mut residues: Vec<_> = (0..live.len())
                        .map(|_| MutationResidue::Unchanged)
                        .collect();
                    for (i, mutation) in mutations.into_iter().rev() {
                        residues[i] = self.rollback_proven(
                            &old[i].identity,
                            Some(mutation.0),
                            old[i].applied.as_ref().expect("verified at preflight"),
                        );
                    }
                    residues[index] = residue;
                    for ((mut previous, guard), residue) in old.into_iter().zip(live).zip(residues)
                    {
                        let restored = match residue {
                            MutationResidue::Pending(pending) => {
                                cleanup.push(Error::IndeterminateMutation {
                                    backend: self.backend.kind(),
                                    message: format!(
                                        "update rollback could not restore {}",
                                        previous.resource
                                    ),
                                });
                                self.retain_compensation(guard, pending, previous)
                            }
                            MutationResidue::Restored(identity) => {
                                // Rollback may have changed the generation.
                                previous.applied = identity;
                                if previous.applied.is_none() {
                                    previous.phase = Phase::Prepared;
                                }
                                self.persist_live(guard, previous)
                            }
                            MutationResidue::Unchanged => self.persist_live(guard, previous),
                        };
                        if let Err(error) = restored {
                            cleanup.push(error);
                        }
                    }
                    return Err(transaction_error(error, cleanup));
                }
            }
        }
        let mut pending: Vec<_> = mutations
            .into_iter()
            .filter_map(|(index, mutation)| self.commit_verified(live[index], mutation).err())
            .collect();
        if pending.is_empty()
            && let Err(error) = self.fire(TxPoint::AfterUpdateApplied)
        {
            pending.push(error);
        }
        Ok(pending)
    }

    /// Publishes a verified state or intent after compensation has resolved the
    /// native outcome. A Prepared payload here carries no outstanding mutation.
    fn persist_live(&self, live: &mut LiveRecord, candidate: JournalRecord) -> Result<()> {
        let next = if candidate.phase == Phase::Applied {
            LiveState::Committed
        } else {
            LiveState::Unmutated
        };
        match self.journal.write(&candidate) {
            Ok(()) => {
                live.record = candidate;
                live.state = next;
                Ok(())
            }
            Err(error) => {
                live.record = candidate;
                live.state = LiveState::Repair(Box::new(next));
                Err(error)
            }
        }
    }

    /// Every new native attempt first replaces the previous Applied record
    /// with durable Prepared intent. Failed publication restores the old intent
    /// or blocks mutation behind an explicit journal repair.
    pub(crate) fn prepare_live(
        &self,
        live: &mut LiveRecord,
        candidate: JournalRecord,
    ) -> Result<()> {
        let old = live.record.clone();
        let state = live.state.clone();
        if let Err(error) = self.journal.write(&candidate) {
            if self.journal.write(&old).is_err() {
                live.state = LiveState::Repair(Box::new(state));
            }
            return Err(error);
        }
        live.record = candidate;
        live.state = LiveState::Unmutated;
        Ok(())
    }

    pub(crate) fn commit_verified(
        &self,
        live: &mut LiveRecord,
        mutation: VerifiedMutation,
    ) -> Result<()> {
        live.state = LiveState::Verified(mutation);
        self.resolve_live(live, None)
    }

    fn retain_compensation(
        &self,
        live: &mut LiveRecord,
        pending: PendingRollback,
        resume: JournalRecord,
    ) -> Result<()> {
        live.record.phase = Phase::Prepared;
        live.record.applied = pending.evidence.clone();
        live.record.desired = resume.desired.clone();
        live.state = LiveState::Compensating {
            pending,
            resume: Box::new(resume),
        };
        if let Err(error) = self.journal.write(&live.record) {
            live.state = LiveState::Repair(Box::new(live.state.clone()));
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn resolve_live(
        &self,
        live: &mut LiveRecord,
        current: Option<&PlatformSnapshot>,
    ) -> Result<()> {
        if let LiveState::Repair(next) = &live.state {
            self.journal.write(&live.record)?;
            live.state = *next.clone();
        }
        match live.state.clone() {
            LiveState::Committed | LiveState::Unmutated => Ok(()),
            LiveState::Expired => Err(Error::ResourceGone {
                backend: self.backend.kind(),
                resource: live.record.resource.clone(),
                message: "the previous incarnation has been retired".into(),
            }),
            LiveState::Prepared => Err(Error::ExternalModification {
                resource: live.record.resource.clone(),
                detail: "prepared intent has no verified applied mutation".to_string(),
            }),
            LiveState::Verified(mutation) => {
                let owned;
                let current = match current {
                    Some(current) => current,
                    None => {
                        owned = self.backend.readback(&live.record.resource)?;
                        &owned
                    }
                };
                if self.backend.resource_status(&live.record.identity)? != ResourceStatus::Same
                    || !self.backend.owns_current(&mutation.0, current)
                {
                    return Err(Error::ExternalModification {
                        resource: live.record.resource.clone(),
                        detail: "verified mutation no longer names current native state"
                            .to_string(),
                    });
                }
                let mut candidate = live.record.clone();
                candidate.phase = Phase::Applied;
                candidate.applied = Some(mutation.0);
                self.journal.write(&candidate)?;
                live.record = candidate;
                live.state = LiveState::Committed;
                Ok(())
            }
            LiveState::Compensating {
                mut pending,
                mut resume,
            } => {
                match self.compensate(&live.record.identity, &mut pending, None) {
                    Ok(identity) => {
                        if resume.phase == Phase::Applied {
                            resume.applied = identity;
                            if resume.applied.is_none() {
                                resume.phase = Phase::Prepared;
                            }
                        }
                        self.persist_live(live, *resume)
                    }
                    Err(error) => {
                        // A restoration attempt may have issued a newer identity.
                        // Publish it conservatively as Prepared recovery evidence.
                        let _ = self.retain_compensation(live, pending, *resume);
                        Err(error)
                    }
                }
            }
            LiveState::Repair(_) => unreachable!("journal repair is resolved first"),
        }
    }

    /// Restores one live-lease resource to its `before` snapshot, failing
    /// with [`Error::ExternalModification`] when the current state is no
    /// longer the verified applied state.
    pub(crate) fn restore_live_state(&self, live: &mut LiveRecord) -> Result<()> {
        let record = &live.record;
        let resource = &record.resource;
        if matches!(live.state, LiveState::Expired) {
            // Only the subsequent failed install can have a record here.
            // Its evidence must be evaluated independently of the dead link.
            if let Some(current) = self.journal.reread(&record.lease_id, resource)? {
                self.recover_for_resource(current)?;
            }
            return Ok(());
        }
        match self.backend.resource_status(&record.identity)? {
            ResourceStatus::Gone | ResourceStatus::Replaced => {
                self.journal.remove(&record.lease_id, resource)?;
                return Ok(());
            }
            ResourceStatus::Ambiguous => {
                return Err(Error::ResourceIdentity {
                    backend: self.backend.kind(),
                    resource: resource.clone(),
                    message: "the backend cannot prove that the current target is the leased native resource incarnation".to_string(),
                });
            }
            ResourceStatus::Same => {}
        }
        let mut current = match self.backend.readback(resource) {
            Ok(current) => current,
            Err(Error::ResourceGone { .. }) => {
                self.journal.remove(&record.lease_id, resource)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        self.fire(TxPoint::AfterRestoreReadback)?;
        if self.backend.equivalent(&current, &record.before) {
            self.backend.confirm_release(resource)?;
            self.journal.remove(&record.lease_id, resource)?;
            self.fire(TxPoint::AfterRestoreJournal)?;
            return Ok(());
        }
        if !matches!(live.state, LiveState::Committed) {
            self.resolve_live(live, Some(&current))?;
            current = self.backend.readback(&live.record.resource)?;
            if self.backend.equivalent(&current, &live.record.before) {
                self.backend.confirm_release(&live.record.resource)?;
                self.journal
                    .remove(&live.record.lease_id, &live.record.resource)?;
                self.fire(TxPoint::AfterRestoreJournal)?;
                return Ok(());
            }
        }
        let record = &live.record;
        let resource = &record.resource;
        let applied = live.applied().ok_or_else(|| Error::ExternalModification {
            resource: resource.clone(),
            detail: "the lease record carries no verified applied state; refusing to overwrite indeterminate state"
                .to_string(),
        })?;
        if !self.backend.owns_current(applied, &current) {
            return Err(Error::ExternalModification {
                resource: resource.clone(),
                detail: "the current state is neither the state applied by this lease nor the original state"
                    .to_string(),
            });
        }
        let mut pending = PendingRollback {
            evidence: Some(applied.clone()),
            target: record.before.clone(),
        };
        let mut resume = record.clone();
        resume.phase = Phase::Prepared;
        resume.applied = None;
        // Record the operation before calling the backend. Errors and failed
        // verification must keep the latest restoration identity for retry.
        live.state = LiveState::Compensating {
            pending: pending.clone(),
            resume: Box::new(resume.clone()),
        };
        let outcome = self.compensate(
            &live.record.identity,
            &mut pending,
            Some(TxPoint::AfterRestoreRestore),
        );
        if let Err(error) = outcome {
            let _ = self.retain_compensation(live, pending, resume);
            return Err(error);
        }
        live.state = LiveState::Compensating {
            pending,
            resume: Box::new(resume),
        };
        let record = &live.record;
        let resource = &record.resource;
        self.journal.remove(&record.lease_id, resource)?;
        self.fire(TxPoint::AfterRestoreJournal)?;
        Ok(())
    }
}
