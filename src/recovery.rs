//! Recovery interprets only published journal evidence under the resource lock.
use crate::error::{ConflictReason, Error, Result};
use crate::fault::TxPoint;
use crate::journal::{JournalRecord, Phase};
use crate::manager::{Inner, RecoveryOutcome};
use crate::ownership::ResourceId;
use crate::platform::ResourceStatus;
use crate::transaction::PendingRollback;

impl Inner {
    /// Recovery uses only published evidence. Prepared may carry backend-issued
    /// residue that authorizes guarded restoration, without asserting that the
    /// desired state was verified. Desired-state equality alone and volatile
    /// live evidence never authorize crash recovery.
    fn recover_record(&self, record: JournalRecord) -> Result<RecoveryOutcome> {
        let resource = record.resource.clone();
        if record.backend != self.backend.kind() {
            return Err(Error::BackendUnavailable(format!(
                "recovery requires {}, current manager is {}",
                record.backend,
                self.backend.kind()
            )));
        }
        match self.backend.resource_status(&record.identity)? {
            ResourceStatus::Gone => {
                self.journal.remove(&record.lease_id, &resource)?;
                return Ok(RecoveryOutcome::Gone {
                    resource,
                    lease_id: record.lease_id,
                });
            }
            ResourceStatus::Replaced => {
                self.journal.remove(&record.lease_id, &resource)?;
                return Ok(RecoveryOutcome::Replaced {
                    resource,
                    lease_id: record.lease_id,
                });
            }
            ResourceStatus::Ambiguous => {
                return Ok(RecoveryOutcome::IdentityMismatch {
                    resource,
                    lease_id: record.lease_id,
                });
            }
            ResourceStatus::Same => {}
        }
        let current = match self.backend.capture(&resource) {
            Ok(current) => current,
            Err(Error::ResourceGone { .. }) => {
                self.journal.remove(&record.lease_id, &resource)?;
                return Ok(RecoveryOutcome::Gone {
                    resource,
                    lease_id: record.lease_id,
                });
            }
            Err(error) => return Err(error),
        };
        self.fire(TxPoint::AfterRecoveryReadback)?;
        if self.backend.equivalent(&current, &record.before) {
            self.backend
                .confirm_release(&record.before, record.applied.as_ref())?;
            self.journal.remove(&record.lease_id, &resource)?;
            self.fire(TxPoint::AfterRecoveryJournal)?;
            return Ok(RecoveryOutcome::JournalCleared {
                resource,
                lease_id: record.lease_id,
            });
        }
        let owned = record
            .applied
            .as_ref()
            .is_some_and(|applied| self.backend.owns_current(applied, &current));
        if owned {
            let mut pending = PendingRollback {
                evidence: record.applied.clone(),
                target: record.before.clone(),
            };
            if let Err(error) = self.compensate(
                &record.identity,
                &mut pending,
                Some(TxPoint::AfterRecoveryRestore),
            ) {
                let mut retained = record.clone();
                retained.phase = Phase::Prepared;
                retained.applied = pending.evidence;
                self.journal.write(&retained)?;
                if error.is_external_modification() {
                    return Ok(RecoveryOutcome::ExternalConflict {
                        resource,
                        lease_id: record.lease_id,
                    });
                }
                return Err(error);
            }
            self.journal.remove(&record.lease_id, &resource)?;
            self.fire(TxPoint::AfterRecoveryJournal)?;
            return Ok(RecoveryOutcome::Restored {
                resource,
                lease_id: record.lease_id,
            });
        }
        Ok(RecoveryOutcome::ExternalConflict {
            resource,
            lease_id: record.lease_id,
        })
    }

    pub(crate) fn recover_for_resource(&self, record: JournalRecord) -> Result<()> {
        let resource = record.resource.clone();
        let blocked = |detail| Error::Conflict {
            resource: resource.clone(),
            reason: ConflictReason::StaleJournalUnresolved { detail },
        };
        if record.owner != self.owner {
            return Err(blocked(format!(
                "journal belongs to application owner {}",
                record.owner
            )));
        }
        match self.recover_record(record) {
            Ok(RecoveryOutcome::ExternalConflict { .. }) => Err(blocked(
                "the resource no longer has a verified applied or original state".into(),
            )),
            Ok(RecoveryOutcome::IdentityMismatch { .. }) => Err(blocked(
                "the recorded native incarnation cannot be recovered safely".into(),
            )),
            Ok(_) => Ok(()),
            Err(error @ Error::JournalCorrupt(_)) => Err(error),
            Err(error) => Err(blocked(error.to_string())),
        }
    }

    pub(crate) fn recover_stale(&self) -> Result<Vec<RecoveryOutcome>> {
        let records = self.journal.records()?;
        self.fire(TxPoint::AfterRecoveryScan)?;
        let mut outcomes = Vec::new();
        for record in records {
            let resource = record.resource.clone();
            let lease_id = record.lease_id;
            if record.owner != self.owner {
                outcomes.push(RecoveryOutcome::ForeignOwner {
                    resource,
                    owner: record.owner,
                });
                continue;
            }
            match self.locks.try_acquire(&resource) {
                Ok(Some(_lock)) => {
                    let current = self.journal.reread(&lease_id, &resource);
                    let outcome = match current {
                        Ok(None) => continue,
                        Ok(Some(latest)) if latest.owner != self.owner => {
                            Ok(RecoveryOutcome::ForeignOwner {
                                resource: resource.clone(),
                                owner: latest.owner,
                            })
                        }
                        Ok(Some(latest)) => self.recover_record(latest),
                        Err(error) => Err(error),
                    };
                    outcomes.push(outcome.unwrap_or_else(|error| RecoveryOutcome::Failed {
                        resource,
                        lease_id,
                        detail: error.to_string(),
                    }));
                }
                Ok(None) => outcomes.push(RecoveryOutcome::Busy { resource }),
                Err(Error::Conflict { .. }) => {
                    outcomes.push(RecoveryOutcome::Busy { resource });
                }
                Err(error) => outcomes.push(RecoveryOutcome::Failed {
                    resource,
                    lease_id,
                    detail: error.to_string(),
                }),
            }
        }
        Ok(outcomes)
    }

    pub(crate) fn abandon_journal(&self, resource: &ResourceId) -> Result<()> {
        let lock = self.locks.acquire(resource)?;
        let records = self.journal.records_for(resource)?;
        if records.iter().any(|record| record.owner != self.owner) {
            return Err(Error::Conflict {
                resource: resource.clone(),
                reason: ConflictReason::ResourceOccupied {
                    detail: "journal belongs to another application owner".to_string(),
                },
            });
        }
        let mut result = Ok(());
        for record in records {
            if let Err(error) = self.journal.remove(&record.lease_id, resource) {
                result = Err(error);
                break;
            }
        }
        drop(lock);
        result
    }
}
